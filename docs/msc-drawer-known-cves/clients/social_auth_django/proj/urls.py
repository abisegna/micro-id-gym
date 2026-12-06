"""URLs: /begin/<backend>/ starts the login with a GET (a browser navigation), social-auth provides
/complete/<backend>/ (the redirect_uri), and /me/ is the protected resource whose GET after a completed
login is the access to the application (transition T6)."""
from django.urls import path, include
from django.http import HttpResponse
from social_django.utils import psa
from social_core.actions import do_auth


@psa('social:complete')
def begin(request, backend):
    return do_auth(request.backend)


def me(request):
    if not request.user.is_authenticated:
        return HttpResponse('not logged in', status=403)
    return HttpResponse('user=%s' % request.user.get_username())


def home(request):
    return HttpResponse('ok')


urlpatterns = [
    path('begin/<str:backend>/', begin),
    path('me/', me),
    path('', include('social_django.urls', namespace='social')),
    path('', home),
]
