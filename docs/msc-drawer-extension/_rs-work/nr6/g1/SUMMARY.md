# nr6 g1: auth0 family (NOT-RUN advisories), 2026-12-13

Jar: `git show HEAD:frontend/msc-logger-2/msc-logger-2.jar` at HEAD 9ae472f5, SHA-256 `1a3175d7ea831c185dbbad0ed28d021539d86fe007b111423d5d6d24fe2cc63d`.
Counts are runs with the code in `checker-report.json`; R6 is the party requirement. All three runnable cases use a
local throw-away signer in place of the Auth0 tenant (** reconstruction of the issuer only, see each RESULTS.md).

| Advisory | Release pair (affected / fixed) | R6 affected attack | R6 fixed attack | Conforming (both releases) | Verdict |
|---|---|---|---|---|---|
| GHSA-j2vm-wrq3-f7gf (CVE-2025-68129) | auth0/auth0-php 8.17.0 / 8.18.0 | 5/5 | 0/5 | no violation, 10/10 | DETECTED ** |
| GHSA-7hh9-gp72-wh7h | auth0/login 7.19.0 (+ auth0-php 8.17.0) / 7.20.0 (+ 8.18.0) | 5/5 | 0/5 | no violation, 10/10 | DETECTED ** |
| GHSA-f3r2-88mq-9v4g | auth0/symfony 5.5.0 (+ auth0-php 8.17.0) / 5.6.0 (+ 8.18.0) | 5/5 | 0/5 (answered 500) | no violation, 10/10 | DETECTED ** |
| GHSA-vvg7-8rmq-92g7 | auth0/wordpress 5.4.0 / 5.5.0 | not run | not run | not run | NOT-VERIFIABLE: the plugin never validates a presented access token (login client only), the advisory's condition has no message in the plugin |

In the attack runs R1 (aud) and R9 (kind) are violated 5/5 on both releases of the three run cases (they describe the
message). Files: `<GHSA>/RESULTS.md`, `<GHSA>/runs/<release>/<cell>/<n>/{events.jsonl,checker-report.json}`, `common/`.
Nothing left running; no image built or pulled (existing `php:8.3-cli` and `composer:2` used).
