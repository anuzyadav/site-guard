"""The rules. Each check is a plain function from a page to one finding."""

import re
from collections.abc import Callable
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from typing import Any, Literal

from .fetch import Page

Status = Literal["pass", "warn", "fail"]
SIX_MONTHS = 15_768_000


@dataclass(frozen=True)
class Finding:
    title: str
    status: Status
    detail: str
    weight: int
    fix: str = ""

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def https(page: Page) -> Finding:
    title, weight = "Encrypted connection", 25
    if not page.is_https:
        return Finding(
            title,
            "fail",
            "The page loads over plain http, so others can read and change it.",
            weight,
            "Get a free certificate from Let's Encrypt and redirect http to https.",
        )
    if page.certificate_expires:
        days = (page.certificate_expires - datetime.now(UTC)).days
        if days < 14:
            return Finding(
                title,
                "warn",
                f"The certificate expires in {days} days.",
                weight,
                "Renew the certificate, and check that automatic renewal works.",
            )
        return Finding(title, "pass", f"Valid certificate, {days} days left.", weight)
    return Finding(title, "pass", "The page loads over https.", weight)


def hsts(page: Page) -> Finding:
    title, weight = "Always uses https", 15
    fix = "Strict-Transport-Security: max-age=31536000; includeSubDomains"
    value = page.headers.get("strict-transport-security", "")
    match = re.search(r'max-age\s*=\s*"?(\d+)', value, re.IGNORECASE)
    if not page.is_https or not match or int(match[1]) == 0:
        return Finding(title, "fail", "Browsers are not told to insist on https.", weight, fix)
    if int(match[1]) < SIX_MONTHS:
        return Finding(title, "warn", "Browsers forget this rule within six months.", weight, fix)
    return Finding(title, "pass", "Browsers will refuse to use plain http.", weight)


def _directives(policy: str) -> dict[str, list[str]]:
    found: dict[str, list[str]] = {}
    for part in policy.split(";"):
        words = part.split()
        if words:
            found.setdefault(words[0].lower(), [w.lower() for w in words[1:]])
    return found


def content_policy(page: Page) -> Finding:
    title, weight = "Limits which scripts can run", 25
    fix = "Content-Security-Policy: default-src 'self'; object-src 'none'; base-uri 'none'"
    policy = page.headers.get("content-security-policy", "")
    if not policy:
        return Finding(
            title,
            "fail",
            "Injected scripts would run, because there is no content policy.",
            weight,
            fix,
        )
    rules = _directives(policy)
    sources = rules.get("script-src", rules.get("default-src"))
    if sources is None:
        return Finding(title, "warn", "The policy does not restrict scripts.", weight, fix)
    trusted = any(s.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for s in sources)
    if "'unsafe-inline'" in sources and not trusted:
        return Finding(
            title,
            "warn",
            "The policy allows inline scripts, which weakens it.",
            weight,
            "Move inline scripts to files, then remove 'unsafe-inline' from script-src.",
        )
    if "*" in sources or ("https:" in sources and not trusted):
        return Finding(
            title,
            "warn",
            "The policy allows scripts from any website.",
            weight,
            "List only the websites that you load scripts from.",
        )
    return Finding(title, "pass", "Only approved scripts can run.", weight)


def framing(page: Page) -> Finding:
    title, weight = "Cannot be hidden inside another site", 10
    rules = _directives(page.headers.get("content-security-policy", ""))
    legacy = page.headers.get("x-frame-options", "").strip().lower()
    ancestors = rules.get("frame-ancestors")
    safe = "*" not in ancestors if ancestors is not None else legacy in {"deny", "sameorigin"}
    if safe:
        return Finding(title, "pass", "Other sites cannot frame this page.", weight)
    return Finding(
        title,
        "fail",
        "Another site could load this page invisibly and capture clicks.",
        weight,
        "Content-Security-Policy: frame-ancestors 'self'",
    )


def content_type(page: Page) -> Finding:
    title, weight = "Files keep their type", 10
    if page.headers.get("x-content-type-options", "").strip().lower() == "nosniff":
        return Finding(title, "pass", "Browsers will not guess file types.", weight)
    return Finding(
        title,
        "fail",
        "A browser may treat an uploaded file as a script.",
        weight,
        "X-Content-Type-Options: nosniff",
    )


def referrer(page: Page) -> Finding:
    title, weight = "Keeps page addresses private", 5
    # With several policies, browsers use the last one they understand.
    policy = page.headers.get("referrer-policy", "").split(",")[-1].strip().lower()
    if policy in {"unsafe-url", "no-referrer-when-downgrade"}:
        return Finding(
            title,
            "fail",
            "Full page addresses are sent to other sites.",
            weight,
            "Referrer-Policy: strict-origin-when-cross-origin",
        )
    if not policy:
        return Finding(
            title,
            "warn",
            "Not set, so it depends on the visitor's browser.",
            weight,
            "Referrer-Policy: strict-origin-when-cross-origin",
        )
    return Finding(title, "pass", "Other sites do not see full page addresses.", weight)


def cookies(page: Page) -> Finding:
    title, weight = "Cookies are protected", 10
    if not page.cookies:
        return Finding(title, "pass", "This page sets no cookies.", weight)
    problems = []
    for cookie in page.cookies:
        name = cookie.split("=", 1)[0].strip()
        flags = {part.split("=")[0].strip().lower() for part in cookie.split(";")[1:]}
        missing = [
            label
            for flag, label in (
                ("secure", "Secure"),
                ("httponly", "HttpOnly"),
                ("samesite", "SameSite"),
            )
            if flag not in flags
        ]
        if missing:
            problems.append(f"{name} lacks {', '.join(missing)}")
    if problems:
        return Finding(
            title,
            "warn",
            "; ".join(problems[:4]) + ".",
            weight,
            "Set-Cookie: name=value; Secure; HttpOnly; SameSite=Lax",
        )
    return Finding(title, "pass", "Every cookie has the safe settings.", weight)


CHECKS: tuple[Callable[[Page], Finding], ...] = (
    https,
    content_policy,
    hsts,
    framing,
    content_type,
    cookies,
    referrer,
)


def run(page: Page) -> tuple[int, list[Finding]]:
    """Returns a score from 0 to 100 and the findings, worst first."""
    findings = [check(page) for check in CHECKS]
    share = {"pass": 1.0, "warn": 0.5, "fail": 0.0}
    earned = sum(f.weight * share[f.status] for f in findings)
    score = round(100 * earned / sum(f.weight for f in findings))
    order = {"fail": 0, "warn": 1, "pass": 2}
    return score, sorted(findings, key=lambda f: (order[f.status], -f.weight))
