from django.urls import path, include
from app_views import app_page, login_begin

urlpatterns = [
    path("app", app_page),
    path("login", login_begin),          # convenience: /login -> /login/saml/?idp=testidp
    path("", include("social_django.urls", namespace="social")),
]
