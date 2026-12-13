# Case 51 - GHSA-jjhc-v7c2-5hh6 (CVE-2026-35030) - LiteLLM

- Product: litellm (pip). Patched-versions field: affected < 1.83.0; first_patched 1.83.0.
- Advisory (read in full): with enable_jwt_auth:true (non-default), the OIDC userinfo cache uses
  token[:20] as the cache key; two tokens sharing the same first 20 chars (same JWT header) collide,
  so an attacker's token hits a legitimate user's cache entry and inherits that identity. Fixed by
  hashing the full token as the cache key.
- Assessment against selection condition 1: this is a cache-key collision, NOT the omission or
  wrong performance of a required check (signature / audience / issuer / expiry / algorithm / kind)
  on the presented token. The presented token is itself validated; the flaw is in a cache lookup
  keyed on a truncation. It therefore does not map to any presented-token requirement (R1-R10b).
- Attack: n/a.
- Verdict counts: none.
- Status: NOT-VERIFIABLE. Cause: the advisory does not describe an omitted presented-token check;
  the vulnerability (truncated cache key) is outside the presented-token selection condition and
  cannot be expressed as a violation of the shipped model. Per the task instruction, no run was
  forced.
- Commit: see tokrest commit. Leftovers: none.
