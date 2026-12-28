"""The fetcher, against hostile addresses and a real local server."""

import socket
import ssl
import tempfile
import threading
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest import mock

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from django.test import SimpleTestCase

from guard import fetch as module
from guard.fetch import FetchError, fetch, normalise, public_address


def resolves_to(*addresses):
    found = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (a, 443)) for a in addresses]
    return mock.patch.object(module.socket, "getaddrinfo", return_value=found)


class NormaliseTests(SimpleTestCase):
    def test_accepts_what_people_type(self):
        for typed, url in {
            "example.com": "https://example.com/",
            "  HTTP://Example.com/a?b=1#c ": "http://example.com/a?b=1",
            "https://example.com:443": "https://example.com/",
            "नेपाल.com": "https://xn--l2bey1c2b.com/",
        }.items():
            self.assertEqual(normalise(typed), url)

    def test_refuses_everything_else(self):
        for typed in (
            "",
            "localhost",
            "file:///etc/passwd",
            "gopher://example.com",
            "https://example.com:22",
            "https://user:pw@example.com",
            "https://example.com/\r\nHost: evil",
            "https://[::1",
            "https://example.com:99999",
            "https://exa mple.com",
        ):
            with self.subTest(typed), self.assertRaises(FetchError):
                normalise(typed)


class PublicAddressTests(SimpleTestCase):
    def test_refuses_private_addresses(self):
        for address in (
            "127.0.0.1",
            "10.0.0.8",
            "192.168.1.1",
            "172.16.0.1",
            "169.254.169.254",
            "0.0.0.0",
            "100.64.0.1",
            "::1",
            "fe80::1%eth0",
            "fc00::1",
            "::ffff:127.0.0.1",
            "224.0.0.1",
        ):
            with self.subTest(address), resolves_to(address), self.assertRaises(FetchError):
                public_address("example.com", 443)

    def test_one_private_address_is_enough_to_refuse(self):
        with resolves_to("93.184.215.14", "127.0.0.1"), self.assertRaises(FetchError):
            public_address("example.com", 443)

    def test_accepts_a_public_address(self):
        with resolves_to("93.184.215.14"):
            self.assertEqual(public_address("example.com", 443), "93.184.215.14")


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        routes = {"/go": "/end", "/loop": "/loop", "/inside": "http://intranet.example/"}
        self.send_response(302 if self.path in routes else 200)
        if self.path in routes:
            self.send_header("Location", routes[self.path])
        self.send_header("X-Host", self.headers["Host"])
        self.send_header("Set-Cookie", "a=1; Secure")
        self.send_header("Set-Cookie", "b=2")
        self.end_headers()

    def log_message(self, *args):
        pass


class FetchTests(SimpleTestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.server = HTTPServer(("127.0.0.1", 0), Handler)
        cls.addClassCleanup(cls.server.server_close)
        cls.addClassCleanup(cls.server.shutdown)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    def setUp(self):
        ports = {"http": self.server.server_port, "https": 443}
        self.enterContext(mock.patch.object(module, "_connect_port", ports.__getitem__))

    @staticmethod
    def resolve(host, port):
        if host == "intranet.example":
            raise FetchError("private")
        return "127.0.0.1"

    def test_follows_redirects_and_reads_headers(self):
        page = fetch("http://shop.example/go", self.resolve)
        self.assertEqual((page.url, page.status), ("http://shop.example/end", 200))
        self.assertTrue(page.headers["x-host"].startswith("shop.example"))
        self.assertEqual(page.cookies, ["a=1; Secure", "b=2"])

    def test_checks_the_address_again_after_a_redirect(self):
        with self.assertRaisesMessage(FetchError, "private"):
            fetch("http://shop.example/inside", self.resolve)

    def test_gives_up_on_a_redirect_loop(self):
        with self.assertRaisesMessage(FetchError, "too many times"):
            fetch("http://shop.example/loop", self.resolve)


class TlsTests(SimpleTestCase):
    """Uses a throwaway certificate, made when the test runs."""

    def setUp(self):
        self.pem = Path(self.enterContext(tempfile.TemporaryDirectory())) / "site.pem"
        self.expires = datetime.now(UTC).replace(microsecond=0) + timedelta(days=40)
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "shop.example")])
        certificate = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(1)
            .not_valid_before(datetime.now(UTC) - timedelta(days=1))
            .not_valid_after(self.expires)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("shop.example")]), False)
            .sign(key, hashes.SHA256())
        )
        pem = serialization.Encoding.PEM
        private = serialization.PrivateFormat.PKCS8
        self.pem.write_bytes(
            certificate.public_bytes(pem)
            + key.private_bytes(pem, private, serialization.NoEncryption())
        )
        server = HTTPServer(("127.0.0.1", 0), Handler)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(self.pem)
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        server.handle_error = lambda *args: None
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.enterContext(
            mock.patch.object(module, "_connect_port", return_value=server.server_port)
        )

    def visit(self, url, trusted=True):
        tls = ssl.create_default_context(cafile=str(self.pem)) if trusted else None
        return fetch(url, lambda host, port: "127.0.0.1", tls)

    def test_reads_the_expiry_date_of_a_trusted_certificate(self):
        self.assertEqual(self.visit("https://shop.example/").certificate_expires, self.expires)

    def test_refuses_a_certificate_for_another_name(self):
        with self.assertRaisesMessage(FetchError, "not valid"):
            self.visit("https://other.example/")

    def test_refuses_an_untrusted_certificate(self):
        with self.assertRaisesMessage(FetchError, "not valid"):
            self.visit("https://shop.example/", trusted=False)
