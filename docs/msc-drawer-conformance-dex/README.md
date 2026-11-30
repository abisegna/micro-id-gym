# Frozen reference model applied to an independent OpenID Provider (Dex)

The reference model `reference-oidc-code-confidential.json` of MSC Logger 2 was refined while it was tested on
other deployments. To check it on a deployment it had never seen, it was frozen (SHA-256 of its semantic content in `model.sha256`,
verified by `evaluate.py` before every check) and applied unchanged to [Dex](https://dexidp.io) v2.41.1, an
OpenID Provider written independently of the deployments used to build the model.

What was written for Dex, before running the checker:

- `config-dex.json`: the Endpoint List and labels of MSC Logger 2 for Dex (deployment-specific, not part of the model);
- `expected.json`: the deviations expected in each scenario, derived from the specifications and from what the scenario does.

## Run

```
python3 make_config.py          # writes dex-config.yaml from .env (create .env with TEST_USER, TEST_USER_PASSWORD, RP_CLIENT_SECRET)
docker compose up -d
JAVA_HOME=... python3 evaluate.py
```

`evaluate.py` runs five scenarios five times each through the logger proxy, with the test Client `rp/rp.py`
and the scripted browser `verify_flow.py`, and writes `results.md`.

## Result

See `results.md`: all 25 runs reported exactly the expected deviations; Dex itself conforms to the model.

The frozen model is in `reference-model-frozen.json`. After the runs, `Pragma: no-cache` (RFC 6749, Section 5.1) was added to the current model of MSC Logger 2; `recheck-current-model.md` shows that the 25 recorded runs give the same deviations with it.

## Record of the freeze

`results.md`, written when the runs were made, prints a model digest (`ac65e3c35e1c2cb7...`) that differs from the digest in
`model.sha256` (`3ab25f57849b92b2...`), which `evaluate.py` now verifies; the repository does not record which content the first
digest was computed on. The model, `expected.json`, and the runs entered the repository in the same commit, so the repository
identifies the model that checked the runs but does not show that the model and the expected deviations preceded the runs.
`replay_frozen.py` checks the 25 saved runs again with the model of `model.sha256`, without running Dex: the deviations equal the
expected ones and those recorded at the time of the runs in 25 of 25 runs (`replay-frozen-model.md`).
