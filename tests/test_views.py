"""Pages and API."""

from unittest import mock

from django.core.cache import cache
from django.test import TestCase, override_settings

from guard.fetch import FetchError, Page
from guard.models import Report

LOCMEM = {"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}}


@override_settings(CACHES=LOCMEM, SECURE_SSL_REDIRECT=False)
class ViewTests(TestCase):
    def setUp(self):
        cache.clear()
        page = Page("https://example.com/a?token=secret", 200, {}, ["<b>x</b>=1"])
        self.fetch = self.enterContext(mock.patch("guard.views.fetch", return_value=page))

    def test_a_check_leads_to_a_saved_report(self):
        response = self.client.post("/", {"url": "example.com"}, follow=True)
        self.assertContains(response, "Limits which scripts can run")
        self.assertContains(response, "&lt;b&gt;x&lt;/b&gt;")
        self.assertNotContains(response, "<b>x</b>")

    def test_private_query_strings_are_not_stored(self):
        self.client.post("/", {"url": "example.com"})
        self.assertEqual(Report.objects.get().url, "https://example.com/a")

    def test_the_api_returns_the_same_result(self):
        response = self.client.post("/api/scans/", {"url": "example.com"})
        self.assertEqual(response.status_code, 201)
        saved = Report.objects.get()
        self.assertEqual(response.json()["grade"], saved.grade)
        self.assertEqual(response.json()["findings"], saved.findings)
        self.assertEqual(self.client.get("/api/scans/").status_code, 405)

    def test_a_failed_check_explains_why_and_keeps_the_address(self):
        self.fetch.side_effect = FetchError("No website was found at nope.example.")
        response = self.client.post("/", {"url": "nope.example"})
        self.assertContains(response, "No website was found", status_code=422)
        self.assertContains(response, 'value="nope.example"', status_code=422)
        self.assertEqual(self.client.post("/api/scans/", {"url": "x"}).status_code, 422)

    @override_settings(SCANS_PER_MINUTE=2)
    def test_too_many_checks_are_refused(self):
        self.enterContext(mock.patch("guard.views.time.time", return_value=6000.0))
        codes = [self.client.post("/api/scans/", {"url": "a.com"}).status_code for _ in range(3)]
        self.assertEqual(codes, [201, 201, 429])

    def test_the_site_passes_its_own_header_checks(self):
        from guard import checks

        headers = {k.lower(): v for k, v in self.client.get("/").headers.items()}
        page = Page("https://example.com/", 200, headers)
        for check in (checks.content_policy, checks.framing, checks.content_type, checks.referrer):
            self.assertEqual(check(page).status, "pass", check.__name__)
