# Library candidate list: queries, fetch times, filters, substitutes

Date of run: 2026-12-08. All requests sent with `User-Agent: msc-measure-script`, unauthenticated. Nothing installed or run.
Raw responses: `raw/` (UTC timestamp `YYYYMMDDTHHMMSSZ` in every file name). Scripts: `scripts/` (`npm_meta.py`, `pypi_meta.py`, `maven_stars.py`, `decisions.py`, `build_csv.py`). Output: `libs-screened.csv` is rebuilt from `raw/` plus `scripts/decisions.py` by `python3 -I scripts/build_csv.py`.

## Ranking sources (exact URLs, fetch time UTC)

| Ecosystem | URL(s) | Fetched | Metric / ordering |
|---|---|---|---|
| PyPI | https://hugovk.github.io/top-pypi-packages/top-pypi-packages.min.json (dataset `last_update` 2026-12-01 06:58:41, 15,000 rows) | 20261208T214451Z | 30-day `download_count`; filter: project name matches regex `oauth\|oidc\|openid\|authlib\|social-auth\|sso` (53 hits, all screened). Metadata: `https://pypi.org/pypi/<name>/json` at 20261208T214746Z |
| npm | https://registry.npmjs.org/-/v1/search?text=keywords:oidc&size=250 ; ...text=keywords:oauth2&size=250 ; ...text=keywords:openid-connect&size=250 | 20261208T214451Z | union = 597 names; ranked by `https://api.npmjs.org/downloads/point/last-month/<pkg>` (bulk for unscoped, single for scoped) at 20261208T214603Z; metadata `https://registry.npmjs.org/<pkg>` at 20261208T214644Z (top 110) and 20261208T215202Z (top 170) |
| Go | https://pkg.go.dev/search?q=oauth2+oidc&m=package (first page, 20261208T214451Z); then with `&limit=100` for q = `oauth2 oidc`, `oidc`, `oauth2`, `openid connect` | 20261208T214514Z | "Imported by" count shown in each search snippet; union of the four result sets, sorted by imported-by desc, ties by path |
| Maven Central | https://mvnrepository.com/search?q=oauth2+client ; https://mvnrepository.com/search?q=openid+connect | 20261208T214451Z | **unreadable** (Cloudflare "Just a moment..." challenge page saved as `raw/mvn_*`). Substitute below |
| NuGet | https://azuresearch-usnc.nuget.org/query?q=openidconnect&take=100 ; ...q=oauth2&take=100 | 20261208T214451Z | union (198 ids) by `totalDownloads` desc |
| Packagist | https://packagist.org/search.json?q=oauth2&per_page=100 ; ...q=openid-connect&per_page=100 | 20261208T214451Z | first page of each (100+100, union 193) by `downloads` desc; totals were 4,941 and 347, later pages not fetched |
| RubyGems | https://rubygems.org/api/v1/search.json?query=omniauth-openid ; ...query=oauth2 ; ...query=openid_connect | 20261208T214451Z | union (72) by `downloads` desc (first page of each, 30/30/12 hits) |

## Substitutes used

- **Maven (Used-By -> GitHub stars).** mvnrepository.com returns a bot-challenge page; it was not bypassed. Candidate set taken from Maven Central search instead: `https://search.maven.org/solrsearch/select?q=oauth2+client&rows=200&wt=json` (159 artifacts) and `...q=openid+connect&rows=200&wt=json` (28), fetched 20261208T214908Z. For each artifact: default version and source repository from deps.dev (`https://api.deps.dev/v3/systems/maven/packages/<g:a>` and `.../versions/<v>`, `relatedProjects` with `SOURCE_REPO`), then GitHub stars of that repository from `https://api.deps.dev/v3/projects/<repo>` (`starsCount`), fetched 20261208T214922Z. Ranked by stars desc, ties by `g:a`; 42 artifacts with no resolvable repository rank last. Stars are per repository, so all modules of a monorepo share one value (e.g. spring-boot starter = 82k stars).
- **Go**: pkg.go.dev was readable, no substitute for the metric. Deviation: the literal query `oauth2 oidc` returned mostly forks/vendored copies (max imported-by 18), so the union with `oidc`, `oauth2` and `openid connect` (limit=100 each) was used.
- Archived status: GitHub REST API `https://api.github.com/repos/<owner>/<repo>` (20261208T215149Z, 20261208T215321Z; unauthenticated limit hit after ~57 calls); remaining checks by looking for the archive banner on the repository HTML page; GitLab API was not readable for `gitlab-org/gitlab-omniauth-openid-connect` (archive state not determined; README has no deprecation notice).
- Latest stable versions: npm `dist-tags.latest`; PyPI JSON `info.version` + earliest upload time; NuGet registration `https://api.nuget.org/v3/registration5-gz-semver2/<id>/index.json` (last listed non-prerelease); Packagist `https://repo.packagist.org/p2/<name>.json` (first version without `-`/dev); RubyGems `https://rubygems.org/api/v1/versions/<gem>.json` (first non-prerelease); Maven `https://repo1.maven.org/maven2/<g>/<a>/maven-metadata.xml` + deps.dev publishedAt; Go `https://proxy.golang.org/<module>/@latest`. Fetched 20261208T215441Z-20261208T215634Z (`raw/versions_misc_*.json`, `raw/mavenmeta_*`, `raw/packagist_p2_*`).
- Docs read for decisions: `raw/readmes/*`, `raw/gopages/*` (pkg.go.dev package pages), npm/PyPI README fields stored in the metadata dumps.

## Screening rules as applied

First matching rule wins, in order X1, X2, X3, X4, X5.
- X1: the listed tools, plus packages that are plugins/forks/sub-packages of them (better-auth plugins, oauth2-proxy and its bitly/pusher predecessors, python-social-auth Django app, a Socialite provider for authentik, an openid-client adapter).
- X2: archived repo, NuGet `deprecation`, Packagist `abandoned`, PyPI classifier "7 - Inactive", or explicit README/synopsis notice ("no longer maintained", "DEPRECATED", "You SHOULD use Authlib instead", "[not maintained]").
- X3 operationalised: (a) servers/providers, token validation, resource-server middleware, CLI/loopback/device or native-mobile flows; (b) **in-browser SPA libraries** (public clients, cannot act as the confidential server-side Client); (c) **primitives** are eligible only if the library itself builds the authorization request, processes the callback (state/error check), and makes the token request; libraries whose callback API takes a bare `code` and leave the state comparison to the caller are X3; (d) regex false positives (e.g. "sso" in "processor", "compressor"); (e) "client flow not documented" where the docs could not be read or say nothing about the flow. Full-flow middleware/handlers are eligible without checking how well they validate state (that is what the measurement tests).
- X4: only named IdPs (single-provider strategies/SDKs, or a fixed list without a generic provider).
- X5: typing stubs, BOMs/parent POMs, starters/metapackages without own code, WebJars, vendored copies, internal sub-packages/modules of applications or frameworks.

## Screening depth

Screened in rank order until the 6th ELIGIBLE, or end of list:
PyPI all 53 filtered names (list exhausted, 4 eligible); npm ranks 1-159; Go ranks 1-110 (stopped there: imported-by already ≤ 6, 4 eligible; ranking not exhausted, about 230 union entries); Maven ranks 1-100; NuGet ranks 1-103; Packagist ranks 1-76; RubyGems ranks 1-38.

## Known limitations

- Registry search recall depends on query terms/keywords: e.g. express-openid-connect is not keyword-tagged on npm; zitadel/oidc (`pkg/client/rp`) and markbates/goth (root/openidConnect) do not appear in the Go search results; pac4j and Nimbus oauth2-oidc-sdk do not match the Maven Central queries. They were not added, to keep the protocol fixed.
- Packagist and RubyGems rankings use the first page of each search only.
- Maven stars are a substitute that favours monorepos.

## Redaction (2026-12-08)

In `raw/npm_meta_top110_20261208T214644Z.json` and `raw/npm_meta_top170_20261208T215202Z.json`, the README of the
npm package `better-auth-telegram` quotes the example bot token of the Telegram Bot API documentation (2 occurrences
per file). GitHub secret scanning flagged it, so it is replaced by `[REDACTED: example Telegram bot token from the
package README]`. Nothing else in the files changed. That package is not a candidate. The original bytes are in commit
`6493f1aa`.
