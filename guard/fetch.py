"""Fetches one page from the public internet, safely.

A server that opens any address a visitor types can be tricked into reaching private
machines (server-side request forgery). Four rules prevent that here:

* only http and https on their normal ports;
* every address that a name resolves to must be public;
* the connection goes to the exact address that was checked, so the name cannot
  resolve to something else a moment later (DNS rebinding);
* every redirect goes through the same checks again.
"""

import http.client
import ipaddress
import socket
import ssl
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from urllib.parse import urljoin, urlsplit

PORTS = {"http": 80, "https": 443}
REDIRECTS = {301, 302, 303, 307, 308}
MAX_REDIRECTS = 5
TIMEOUT = 6.0

Resolver = Callable[[str, int], str]


class FetchError(Exception):
    """The page could not be checked. The message is safe to show to the visitor."""


@dataclass(frozen=True)
class Page:
    """What a browser would learn from the final response, without the body."""

    url: str
    status: int
    headers: dict[str, str]
    cookies: list[str] = field(default_factory=list)
    certificate_expires: datetime | None = None

    @property
    def is_https(self) -> bool:
        return self.url.startswith("https://")


def normalise(text: str) -> str:
    """Turns what someone typed into a clean URL. Assumes https when no scheme is given."""
    text = text.strip()
    if "://" not in text:
        text = f"https://{text}"
    try:
        parts = urlsplit(text)
        port = parts.port
        host = (parts.hostname or "").encode("idna").decode("ascii")
    except (ValueError, UnicodeError):
        raise FetchError("That does not look like a web address.") from None
    if parts.scheme not in PORTS:
        raise FetchError("Only http and https addresses can be checked.")
    if port not in (None, PORTS[parts.scheme]):
        raise FetchError("Only the standard web ports, 80 and 443, can be checked.")
    if parts.username is not None or parts.password is not None:
        raise FetchError("Remove the user name and password from the address.")
    if not host or ("." not in host and ":" not in host):
        raise FetchError("Enter a full address, such as example.com.")
    target = parts.path or "/"
    if parts.query:
        target += f"?{parts.query}"
    if any(ord(c) <= 32 or ord(c) >= 127 for c in host + target):
        raise FetchError("The address contains characters that are not allowed.")
    return f"{parts.scheme}://{f'[{host}]' if ':' in host else host}{target}"


def public_address(host: str, port: int) -> str:
    """Resolves a name, and refuses it if any of its addresses is not public."""
    try:
        found = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        raise FetchError(f"No website was found at {host}.") from None
    addresses = [str(item[4][0]) for item in found]
    for address in addresses:
        ip = ipaddress.ip_address(address.split("%")[0])
        mapped = getattr(ip, "ipv4_mapped", None)
        ip = mapped or ip
        if not ip.is_global or ip.is_multicast:
            raise FetchError("That address points to a private network, so it cannot be checked.")
    if not addresses:
        raise FetchError(f"No website was found at {host}.")
    return addresses[0]


class _PinnedConnection(http.client.HTTPConnection):
    """Connects to an address chosen in advance, while still naming the real host."""

    def __init__(self, host: str, port: int, address: str, tls: ssl.SSLContext | None) -> None:
        super().__init__(host, port, timeout=TIMEOUT)
        self._address = address
        self._tls = tls

    def connect(self) -> None:
        self.sock = socket.create_connection((self._address, self.port), TIMEOUT)
        if self._tls:
            self.sock = self._tls.wrap_socket(self.sock, server_hostname=self.host)


def _connect_port(scheme: str) -> int:
    return PORTS[scheme]


def _request(url: str, resolve: Resolver, tls: ssl.SSLContext) -> tuple[Page, str | None]:
    parts = urlsplit(url)
    host = parts.hostname or ""
    port = _connect_port(parts.scheme)
    connection = _PinnedConnection(
        host, port, resolve(host, port), tls if parts.scheme == "https" else None
    )
    try:
        connection.request(
            "GET",
            parts.path + (f"?{parts.query}" if parts.query else ""),
            headers={"User-Agent": "SiteGuard/1.0", "Accept": "text/html", "Connection": "close"},
        )
        expires = None
        if isinstance(connection.sock, ssl.SSLSocket):
            certificate = connection.sock.getpeercert() or {}
            if "notAfter" in certificate:
                seconds = ssl.cert_time_to_seconds(str(certificate["notAfter"]))
                expires = datetime.fromtimestamp(seconds, UTC)
        response = connection.getresponse()
        headers: dict[str, str] = {}
        for name, value in response.getheaders():
            key = name.lower()
            headers[key] = f"{headers[key]}, {value}" if key in headers else value
        cookies = response.headers.get_all("Set-Cookie") or []
        page = Page(url, response.status, headers, cookies, expires)
        follow = response.getheader("Location") if response.status in REDIRECTS else None
        return page, follow
    except ssl.SSLCertVerificationError as error:
        raise FetchError(f"The certificate is not valid: {error.verify_message}.") from None
    except TimeoutError:
        raise FetchError("The website took too long to answer.") from None
    except (OSError, http.client.HTTPException):
        raise FetchError("The website did not answer correctly.") from None
    finally:
        connection.close()


def fetch(text: str, resolve: Resolver = public_address, tls: ssl.SSLContext | None = None) -> Page:
    """Follows redirects to the final page. The body is never read."""
    url = normalise(text)
    context = tls or ssl.create_default_context()
    for _ in range(MAX_REDIRECTS + 1):
        page, follow = _request(url, resolve, context)
        if follow is None:
            return page
        url = normalise(urljoin(url, follow))
    raise FetchError("The website redirects too many times.")
