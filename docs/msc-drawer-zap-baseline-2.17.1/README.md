# The passive scanner of OWASP ZAP 2.17.1 on the wire-mutation logins

`../msc-drawer-wire-mutations` compared MSC Checker with the passive scanner of OWASP ZAP 2.11.1, the version installed on
the test machine, not the latest one: one login per wire-mutation operator (24) plus five unchanged logins, ZAP as the
proxy of the browser driver and of the test Client in place of MSC Logger, no active scan
(`../msc-drawer-wire-mutations/evaluation/zap-baseline.md`). This experiment repeats that comparison, with the same
procedure and inputs, with the latest stable release of ZAP. The 2.11.1 results are not touched.

## Version

Latest stable release, read on 2026-12-08 from the GitHub releases of zaproxy/zaproxy
(`https://api.github.com/repos/zaproxy/zaproxy/releases/latest`): **ZAP 2.17.1, published 2026-11-29T16:02:47Z**
(`https://github.com/zaproxy/zaproxy/releases/tag/v2.17.1`). The newer entries of the releases page (`w2026-11-25`,
`w2026-12-03`) are weekly builds marked as pre-releases.

Image: the official `zaproxy/zap-stable:2.17.1`, pinned by digest
`zaproxy/zap-stable@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c` (arm64, created
2026-11-29T16:31:59Z). ZAP is started with `-silent`, so it neither checks for updates nor downloads add-ons: the passive
scan rules are those shipped in the image; their add-on versions are recorded in `evaluation/zap-baseline.json`.

## Set-up, frozen before the runs

Same inputs as the 2.11.1 run: Keycloak 26.4.0 (`127.0.0.1:8080`, realm `msc-study`), the test Client
`../msc-drawer-conformance-keycloak/rp/rp.py`, mitmproxy 10.0.0 with `../msc-drawer-wire-mutations/wire_addon.py` (reverse
proxy of the IdP on 8090, upstream proxy of the Client on 9092), the browser driver
`../msc-drawer-wire-mutations/wire_flow.py`, the table of operators of `../msc-drawer-wire-mutations/evaluation/wire_eval.py`
(read from that file, not copied). Same procedure: a new ZAP session per login; five unchanged logins, then one login
per operator (24), with one unchanged login before `swap-T5-id_token` to stash the previous ID Token; wait until the
passive scanner has no records left; collect all alerts; an alert type is (name, path of the URL); an alert type is
attributed to an operator when it does not occur in any of the five unchanged logins; all passive scan rules of the
default configuration; no active scan, no spider.

`evaluation/zap_baseline.py` is a copy of `../msc-drawer-wire-mutations/evaluation/zap_baseline.py`; the full diff is
`evaluation/diff-from-2.11.1.patch`. The differences:

1. ZAP runs from the pinned official image instead of `/Applications/OWASP ZAP.app` 2.11.1 on the host. Inside a
   container, `localhost` is the container: ZAP therefore shares the network namespace of `alpine/socat:1.8.0.3`
   containers that forward `localhost:5050` (test Client), `:8090` (mitmproxy in front of Keycloak) and `:8080`
   (Keycloak) to the same ports of the host (`host.docker.internal`), and its port 8095 is published on `127.0.0.1:8095`.
   The browser driver and the Client use `127.0.0.1:8095` as before; the URLs and `Host` headers that ZAP sees are the same
   (`localhost:5050`, `localhost:8090`).
2. ZAP options: `-silent` (see above); `-host 0.0.0.0` and `api.addrs.addr.name=.*` (regex) so that the API accepts
   requests that reach the container through the published port; no `-dir` (a fresh home in each container, as the
   2.11.1 run used a fresh home directory).
3. Paths: `wire_addon.py`, `wire_flow.py` and the operator table are read from `../msc-drawer-wire-mutations` (the
   processes run with that folder as working directory, as before); the stash file and the outputs are in this folder.
4. `--smoke`: one unchanged login that prints only whether it completed and how many messages ZAP saw, no alerts.
5. `zap-baseline.json` also records the image, the number of enabled passive rules and the installed add-ons.

The set-up was tested with `--smoke` before this file was committed: ZAP reported version 2.17.1 and 62 passive scan
rules, the unchanged login completed through ZAP, and ZAP saw 12 messages (as in the unchanged logins of 2.11.1); no
alert was printed or read. No alert of ZAP 2.17.1 on these logins
was looked at before this file was committed and pushed.

## Predictions, fixed before the runs

- Z1: as for 2.11.1, the passive scan rules of ZAP 2.17.1 inspect one message at a time and have no model of the flow, so
  **no alert raised in a mutated login concerns the deviation that the operator injected**. An attributed alert
  "concerns the deviation" if its URL is that of the changed message (or of the message that is missing, replayed,
  inserted or swapped) and its name or description refers to the changed element (parameter, header, value, order); this
  is judged by hand for every attributed alert, and reported as obtained.
- Z2: some operators may still have attributed alerts that do not concern the deviation (2.11.1: 2/24,
  "Timestamp Disclosure - Unix" on a page of the IdP); we do not predict their number.
- Z3: the set of alert types in the unchanged logins will differ from that of 2.11.1 (rules added, changed or removed
  between 2.11.1 and 2.17.1); we do not predict which. Every difference is listed.
- Z4: ZAP sees the same number of messages per login as 2.11.1 within ±1 (it sees the same traffic).

Whatever the outcome, the script and the predictions are not changed; the results are reported as obtained in
`results.md`, with each alert of 2.17.1 not raised by 2.11.1 listed.

```
python3 evaluation/zap_baseline.py --smoke   # one unchanged login, no alerts printed (done before this file was committed)
python3 evaluation/zap_baseline.py           # 5 unchanged logins + 24 operators
```

## Limits, known before the runs

One login per operator (as in the 2.11.1 run); ZAP in a container with port forwarders instead of on the host; default
passive rules only, no active scan, no scan policy tuned to OAuth/OIDC; the classification of attributed alerts in Z1 is
by the authors.

## Results

`results.md` (29 logins; the script and predictions were not changed after `333b6ee`). ZAP 2.17.1, with 62 passive scan
rules, attributes no alert type to any of the 24 operators (2.11.1: 2/24, an incidental "Timestamp Disclosure - Unix"
on a page of the IdP): every alert in a mutated login also occurs in the unchanged logins. The new version flags no
deviation that 2.11.1 did not, and neither flags any injected deviation. Its baseline differs (23 alert types against 17,
mostly CSP, headers and informational session alerts). All four predictions held.
