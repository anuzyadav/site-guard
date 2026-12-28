"""The rules, one page at a time."""

from datetime import UTC, datetime, timedelta

from django.test import SimpleTestCase

from guard import checks
from guard.fetch import Page

STRONG = {
    "strict-transport-security": "max-age=31536000; includeSubDomains",
    "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer, strict-origin-when-cross-origin",
}


def page(headers=None, url="https://example.com/", **rest):
    return Page(url, 200, headers or {}, **rest)


class CheckTests(SimpleTestCase):
    def test_a_strong_site_gets_full_marks(self):
        score, findings = checks.run(page(STRONG))
        self.assertEqual(score, 100)
        self.assertEqual({f.fix for f in findings}, {""})

    def test_a_bare_http_site_scores_badly(self):
        score, findings = checks.run(page(url="http://example.com/"))
        self.assertLess(score, 20)
        self.assertEqual(findings[0].status, "fail")
        self.assertTrue(all(f.fix for f in findings if f.status != "pass"))

    def test_content_policy(self):
        for policy, status in {
            "default-src 'self'": "pass",
            "script-src 'unsafe-inline'": "warn",
            "script-src 'unsafe-inline' 'nonce-abc'": "pass",
            "default-src 'none'; script-src *": "warn",
            "script-src https:": "warn",
            "img-src 'self'": "warn",
            "": "fail",
        }.items():
            with self.subTest(policy):
                found = checks.content_policy(page({"content-security-policy": policy}))
                self.assertEqual(found.status, status)

    def test_hsts(self):
        for value, status in {
            "max-age=31536000": "pass",
            'max-age="31536000"': "pass",
            "max-age=300": "warn",
            "max-age=0": "fail",
            "includeSubDomains": "fail",
        }.items():
            with self.subTest(value):
                found = checks.hsts(page({"strict-transport-security": value}))
                self.assertEqual(found.status, status)

    def test_frame_ancestors_overrides_the_older_header(self):
        headers = {"x-frame-options": "DENY", "content-security-policy": "frame-ancestors *"}
        self.assertEqual(checks.framing(page(headers)).status, "fail")
        self.assertEqual(checks.framing(page({"x-frame-options": "SAMEORIGIN"})).status, "pass")

    def test_cookies_name_what_is_missing(self):
        found = checks.cookies(
            page(cookies=["sid=1; Secure; HttpOnly; SameSite=Lax", "t=2; secure"])
        )
        self.assertEqual(found.detail, "t lacks HttpOnly, SameSite.")

    def test_a_certificate_that_expires_soon(self):
        soon = datetime.now(UTC) + timedelta(days=5)
        self.assertEqual(checks.https(page(certificate_expires=soon)).status, "warn")
