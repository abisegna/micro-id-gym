# Application candidate query

Source: GitHub REST search, unauthenticated, User-Agent "msc-measure-script".

| page | URL | fetched (UTC) | total_count | raw file |
|---|---|---|---|---|
| 1 | https://api.github.com/search/repositories?q=topic:self-hosted+%22OIDC%22+in:readme&sort=stars&order=desc&per_page=100&page=1 | 2026-12-08T21:44:48Z | 3716 | raw/search_p1_20261208T214448Z.json |
| 2 | https://api.github.com/search/repositories?q=topic:self-hosted+%22OIDC%22+in:readme&sort=stars&order=desc&per_page=100&page=2 | 2026-12-08T21:44:53Z | 3717 | raw/search_p2_20261208T214453Z.json |
| 3 | https://api.github.com/search/repositories?q=topic:self-hosted+%22OIDC%22+in:readme&sort=stars&order=desc&per_page=100&page=3 | 2026-12-08T21:44:59Z | 3717 | raw/search_p3_20261208T214459Z.json |

Page 3 was fetched up front but not needed: screening stopped inside page 1.
total_count moved from 3716 to 3717 between page 1 and page 2 (index update during the fetch); ranks are positions in the concatenated pages as fetched.

Screened: ranks 1-44 (44 repositories), stopping at the 30th ELIGIBLE (rank 44).
Result: 30 ELIGIBLE, X1 0, X2 1, X3 4, X4 9, X5 0.

READMEs were read from raw.githubusercontent.com on the default branch (same day). Where the README was unclear, the official docs page in evidence_url was read.
Latest release: GitHub API releases/latest (excludes pre-releases and drafts), fetched 2026-12-08; LibreChat has no GitHub releases, so its highest non-rc tag (v0.8.9) and that tag's commit date were used.
Language: the "language" field of the search API response.
