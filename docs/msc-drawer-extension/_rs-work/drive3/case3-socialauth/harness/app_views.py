import json
from django.http import HttpResponse, HttpResponseRedirect


def login_begin(request):
    # SP-initiated: hand off to social-auth saml begin with the IdP selected
    return HttpResponseRedirect("/login/saml/?idp=testidp&next=/app")


def app_page(request):
    if request.user.is_authenticated:
        body = {"authenticated": "True", "username": request.user.get_username()}
        return HttpResponse(json.dumps(body), content_type="application/json")
    return HttpResponse(json.dumps({"authenticated": "False"}),
                        status=401, content_type="application/json")
