# MSC Drawer and related tools on the unseen CVEs

Two black-box tools for SSO Clients, run on the same deployments as MSC Drawer (affected and fixed release of each
OIDC case of `../msc-drawer-unseen/`), to compare which CVEs each one tells apart. PORTA is not run (it needs a paid
model key); it is described from its code only.

| Tool | Paper | Upstream commit | Role in the run |
|---|---|---|---|
| MoScan | Wei et al., ISSTA 2021 | `moscan/UPSTREAM-COMMIT` | two mitmproxy instances (attacker's browser, victim's browser); the attacker's code or state is put into the victim's login |
| PrOfESSOS | Mainka et al., EuroS&P 2017 | `professos/UPSTREAM-COMMIT` | plays the OpenID Provider (honest and attacker OP) and runs its RP test plan against the Client |

Neither tool speaks SAML, so CVEs 10-14 (GPUStack, lightsaml, SimpleSAMLphp, simplesamlphp/saml2 HTTP-Artifact) are
outside both. Airflow's provider is Keycloak-specific (its auth manager calls Keycloak's own API), so PrOfESSOS, which
replaces the OP, does not apply to it.

## MoScan

`moscan_eval.py`, adapted scripts in `moscan/` (changes for Keycloak and mitmproxy 9 or later in
`moscan/MOSCAN-KEYCLOAK.diff`: the RP and the IdP come from the environment, Keycloak's authorization endpoint, header
names compared without case, a logging shim for `ctx.log`). Targets: `code=` (MoScan's code-injection branch) and
`state=` (its state branch). Verdicts are MoScan's own lines: `[CSRF] Succeed` (the victim's browser shows the
attacker's account) and `[CSRF] Succeed, but login with origin user`. The attacker user `moscan-attacker` is a second
user of the test realm.

    MSC_PROFILE=v2 python3 moscan_eval.py [case ...]

## PrOfESSOS

`professos/`: a Docker image as upstream's (Ubuntu 18.04, OpenJDK 11, Chromium, WildFly 17) with the war built from the
upstream commit (`maven:3.8-openjdk-11`; `professos.war` is not committed, rebuild it), Apache with the upstream
rewrite rule on ports 8701 (honest OP) and 8702 (attacker OP), and socat forwarding the Clients' ports (5050, 5090) to
the host. Each Client gets the discovery URL of PrOfESSOS's attacker OP for one test object; the test configuration is
set through the REST API (`/api/rp/<id>/config`) instead of the learning step; every step of the RP test plan is run.
PrOfESSOS reports FAIL when the attack succeeded and PASS when it did not.

    docker build -t msc-related-professos professos/
    docker run -d --name msc-professos -p 8701-8704:8701-8704 -p 8790:8790 -e CLIENT_PORTS="5050 5090" \
      -e JDK_JAVA_OPTIONS=-Djdk.lang.Process.launchMechanism=POSIX_SPAWN msc-related-professos
    MSC_PROFILE=v2 PROFESSOS_STEP_TIMEOUT=150 python3 professos_eval.py [--reuse] [case ...]

Hangs (fixed 2026-12-11 in the harness, PrOfESSOS unchanged). The image is amd64 and runs under Rosetta on the arm64
host; WildFly's JVM starts a new ChromeDriver for each browser (two per step), and now and then the forked child stays
between fork and exec (state S, still named after the Java thread, e.g. `Exec Default Ex`). The JVM then waits on it and
every later API call hangs: the earlier run (`runs/_professos_v2.log`) recorded 84 `ERROR TimeoutError` steps for
fastapi-users and then a urllib timeout in `create-test-object` (roadiz). Changes: the JVM spawns through
`POSIX_SPAWN` (`JDK_JAVA_OPTIONS` above); `professos_eval.py` waits until the API answers (WildFly needs about 80 s
after a start), runs a watchdog during every step that kills such stuck children (`unstick`), runs a step that errors
again (at most 3 tries), records every step in `partial.json`, and, if the API stops answering, restarts the container
and resumes the release from the steps already measured (with a new test object). `results.json` of each release
lists the retries and killed children per step. PROFESSOS_STEPS and PROFESSOS_RELEASES restrict a run (set-up tests).

PrOfESSOS's ports 8703-8704 are also used by the attacker IdP of the HTTP-Artifact cases: stop one before running the
other.

## Results

See `RESULTS.md`.
