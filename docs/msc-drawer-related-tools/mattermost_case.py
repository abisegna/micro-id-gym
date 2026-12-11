"""Mattermost 11.0.3 (affected) / 11.0.4 (fixed), CVE-2025-12419, as a case of the MoScan and PrOfESSOS harnesses.
The containers are those of the OIDF runs (oidf-client/mattermost_start.sh: Postgres on a private network, socat
container holding the network namespace, the Mattermost image unchanged). Mattermost's OpenID settings are static
(authorization, token and UserInfo endpoints; the server takes the account from the UserInfo response). Its Go client
never proxies 'localhost', so the socat container forwards the container's localhost:<issuer port> to the MSC Logger's
back-channel listener, which forwards by Host header (as for the other Clients of these harnesses).
Login: GET /oauth/openid/login; callback /signup/openid/complete; the account is shown by GET /api/v4/users/me."""
import json, os, subprocess, urllib.request
HERE = os.path.dirname(os.path.abspath(__file__))
RELEASES = ['11.0.3', '11.0.4']


class Containers:
    def __init__(self, *names): self.names = names
    def terminate(self): subprocess.run(['docker', 'rm', '-f', '-v', *self.names], capture_output=True)


def start(rel, d, port, issuer, client_id, back_port, secret=None):
    """Start Mattermost REL on PORT, configured for the provider ISSUER (endpoints read from its discovery document)."""
    disc = json.load(urllib.request.urlopen(issuer.rstrip('/') + '/.well-known/openid-configuration', timeout=30))
    issuer_port = str(urllib.request.urlparse(issuer).port or 80)
    env = dict(os.environ, OIDC_DISCOVERY=issuer.rstrip('/') + '/.well-known/openid-configuration', OIDC_AUTH=disc['authorization_endpoint'],
               OIDC_TOKEN=disc['token_endpoint'], OIDC_USERINFO=disc['userinfo_endpoint'], OIDC_CLIENT_ID=client_id, SUITE_PORT=issuer_port)
    if secret: env['OIDC_CLIENT_SECRET'] = secret
    env.setdefault('MSC_TEST_PASSWORD', 'Db-' + os.urandom(8).hex())   # the throw-away Postgres only: a value generated per run
    out = subprocess.run([os.path.join(HERE, 'oidf-client', 'mattermost_start.sh'), rel, str(port), f'host.docker.internal:{back_port}'],
                         capture_output=True, text=True, env=env)
    open(os.path.join(d, 'client.out'), 'w').write(out.stdout + out.stderr)
    return Containers(f'msc-unseen-mm-app-{port}', f'msc-unseen-mm-db-{port}', f'msc-unseen-mm-net-{port}')
