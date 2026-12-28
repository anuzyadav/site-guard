"""Pages and the JSON API. Both use the same scan function."""

import time
from urllib.parse import urlsplit, urlunsplit

from django.conf import settings
from django.core.cache import cache
from django.http import HttpRequest, HttpResponse, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from . import checks
from .fetch import FetchError, fetch
from .models import Report


class TooManyScans(Exception):
    """This visitor has reached the limit for now."""


def _limit(request: HttpRequest) -> None:
    """Counts checks in one-minute windows, separately for each visitor."""
    window = int(time.time() // 60)
    key = f"scans:{request.META.get('REMOTE_ADDR', '')}:{window}"
    count = cache.get(key, 0) + 1
    if count > settings.SCANS_PER_MINUTE:
        raise TooManyScans("That is a lot of checks. Wait a minute, then try again.")
    cache.set(key, count, timeout=120)


def _scan(request: HttpRequest) -> Report:
    _limit(request)
    page = fetch(request.POST.get("url", "")[:2000])
    score, findings = checks.run(page)
    # Query strings can hold private tokens, so they are not stored.
    url = urlunsplit(urlsplit(page.url)._replace(query=""))
    return Report.objects.create(url=url, score=score, findings=[f.as_dict() for f in findings])


@require_http_methods(["GET", "POST"])
def home(request: HttpRequest) -> HttpResponse:
    if request.method == "GET":
        return render(request, "guard/home.html")
    try:
        return redirect(_scan(request))
    except (FetchError, TooManyScans) as error:
        context = {"error": str(error), "url": request.POST.get("url", "")}
        status = 429 if isinstance(error, TooManyScans) else 422
        return render(request, "guard/home.html", context, status=status)


@require_GET
def report(request: HttpRequest, pk: str) -> HttpResponse:
    return render(request, "guard/report.html", {"report": get_object_or_404(Report, pk=pk)})


# No login or cookie is involved, so there is no session for a forged request to misuse.
@csrf_exempt
@require_POST
def api_scan(request: HttpRequest) -> JsonResponse:
    try:
        saved = _scan(request)
    except (FetchError, TooManyScans) as error:
        status = 429 if isinstance(error, TooManyScans) else 422
        return JsonResponse({"error": str(error)}, status=status)
    return JsonResponse(
        {
            "url": saved.url,
            "score": saved.score,
            "grade": saved.grade,
            "report": request.build_absolute_uri(saved.get_absolute_url()),
            "findings": saved.findings,
        },
        status=201,
    )
