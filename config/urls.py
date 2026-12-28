"""Routes."""

from django.urls import path

from guard import views

urlpatterns = [
    path("", views.home, name="home"),
    path("reports/<uuid:pk>/", views.report, name="report"),
    path("api/scans/", views.api_scan, name="api-scan"),
]
