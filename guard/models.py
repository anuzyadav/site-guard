"""Saved reports."""

import uuid

from django.db import models
from django.urls import reverse

GRADES = ((90, "A"), (75, "B"), (60, "C"), (40, "D"), (0, "F"))


class Report(models.Model):
    """One finished check. The random id keeps reports from being listed by guessing."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    url = models.URLField(max_length=2000)
    score = models.PositiveSmallIntegerField()
    findings = models.JSONField()
    created = models.DateTimeField(auto_now_add=True)

    def __str__(self) -> str:
        return f"{self.url}: {self.grade}"

    def get_absolute_url(self) -> str:
        return reverse("report", args=[self.pk])

    @property
    def grade(self) -> str:
        return next(letter for limit, letter in GRADES if self.score >= limit)

    @property
    def problems(self) -> int:
        return sum(f["status"] != "pass" for f in self.findings)
