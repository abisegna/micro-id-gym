# Brief for the IdP-side harness agents (2026-12-10)

Goal: for each assigned CVE, reproduce the advisory on the affected and the fixed release of the IdP / authorization
server, and capture it with the MSC Logger so that MSC Checker reports the predicted requirement (PREDICTIONS-IDP.md
in ../msc-drawer-full-coverage) on the affected release only.

Read first: ../msc-drawer-full-coverage/PROTOCOL.md (Amendment 6), ../msc-drawer-full-coverage/PREDICTIONS-IDP.md,
../msc-drawer-full-coverage/SCREENING-IDP.md (your rows), evaluation/idp_runner.py, evaluation/authlib_as_eval.py
(a finished example: 3 CVEs, run `MSC_DEV=1 JAR=tools/msc-logger-v3-dev.jar ../msc-drawer-conformance-clients/.venv/bin/python evaluation/authlib_as_eval.py --smoke`),
and the models in ../../frontend/msc-logger-2/config/: reference-oidc-idp-authz.json (I1 redirect target, I4/I5 scope),
reference-oidc-idp-code.json (I2/I3 code bound to client, I6/I7 PKCE verifier syntax, I8/I9 verifier match),
reference-saml-idp.json (I1 Response Destination = registered ACS, I10/I11 signed AuthnRequest).

Rules
- Write only under docs/msc-drawer-idp/: servers/<case>*, clients/<case>*, evaluation/<case>_eval.py, runs/<case>-*,
  and venvs/node_modules under docs/msc-drawer-idp/.deps/<case>/ (gitignored). Do not edit idp_runner.py, the
  models, or anything in frontend/msc-logger-2 (if you need a Logger/Checker change, describe it in your report).
- Use only your assigned ports (UA_PORT/CLIENT_PORT env for idp_runner, plus your server ports). Never use 8080-8082,
  8091-8092, 8765, 8701-8704, 8790, 5050, 5060, 5070.
- Docker: you may pull images and create containers/volumes named msc-idp-<case>-*; remove only those you created;
  never delete other images or containers. No pushes, no accounts on external services, no contact with maintainers.
- Test values only (passwords/secrets you generate; keep them in the eval script or a gitignored .env under .deps).
- Do not invent results: if a CVE does not reproduce, say so with the evidence; if you had to adapt the released code
  or configuration, apply the same change to both releases and document it.
- Eval script: same shape as authlib_as_eval.py; scenarios 'conforming' and 'attack'; `--smoke` = 1 run each;
  results via idp_runner.summarize (writes evaluation/<slug>-results.md). Run the smoke with
  `MSC_DEV=1 JAR=tools/msc-logger-v3-dev.jar UA_PORT=.. CLIENT_PORT=.. ../msc-drawer-conformance-clients/.venv/bin/python evaluation/<case>_eval.py --smoke`.
- If the generic model does not fit the product (e.g. a SPA whose redirect is done by JavaScript, a SAML POST
  binding whose signature is in the XML), adapt the Logger config labels/metadata in your eval script and the
  deployment parameters, not the model; explain.
- Final report (under 300 words): per CVE, reproduced yes/no (evidence), smoke line of summarize, changes or
  blockers, files written, containers left running (should be none).
