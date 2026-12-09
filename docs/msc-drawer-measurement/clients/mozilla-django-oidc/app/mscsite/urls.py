from django.contrib.auth.decorators import login_required
from django.http import HttpResponse
from django.urls import include, path


def index(request):
    return HttpResponse('<p>mozilla-django-oidc Client. <a href="/oidc/authenticate/">Log in</a></p>')


@login_required
def profile(request):
    return HttpResponse(f"<p>Logged in as {request.user.email}</p>")


urlpatterns = [
    path("", index),
    path("profile/", profile),
    path("oidc/", include("mozilla_django_oidc.urls")),
]
