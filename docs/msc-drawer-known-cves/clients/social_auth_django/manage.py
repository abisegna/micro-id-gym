#!/usr/bin/env python
"""Minimal Django project that uses python-social-auth (social-auth-app-django) as an OpenID Connect
Relying Party of the local Keycloak. One confidential Client, msc-rp-django, with the registered
redirect http://localhost:5050/complete/oidc-kc/. The unmodified social-auth-core library (installed in
the venv chosen by the harness) does the protocol work. Started by evaluation/social_auth_eval.py.

The custom backend only names the IdP; the nonce handling that the CVE concerns is entirely in the
library (social_core/backends/open_id_connect.py), which we do not modify.
"""
import os, sys

if __name__ == '__main__':
    os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'proj.settings')
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from django.core.management import execute_from_command_line
    execute_from_command_line(sys.argv)
