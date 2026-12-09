# Selection of the Clients (Phase 0)

Committed and pushed before any login. No candidate has been installed, started or run.

## Sources, with dates

| Type | Source | Consulted (UTC) | Files |
|---|---|---|---|
| Applications | GitHub repository search `topic:self-hosted "OIDC" in:readme`, sorted by stars, descending: public software with documented OIDC login | 2026-12-08 21:44 | `sources/apps/` (query, raw responses, 44 repositories screened, 30 eligible) |
| Libraries | most downloaded OIDC/OAuth client packages per language: PyPI (30-day downloads), npm (last-month downloads), NuGet (total downloads), Packagist (downloads), RubyGems (downloads); Go ranked by "Imported by" on pkg.go.dev and Maven Central by the GitHub stars of the source repository, since these two publish no download counts | 2026-12-08 21:44–22:56 | `sources/libs/` (queries, raw responses, 639 packages screened, 38 eligible) |
| Versions and digests | the registries of each artifact (container registries, PyPI, npm, sum.golang.org, Maven Central, NuGet, Packagist, RubyGems) | 2026-12-09 | `sources/digests/` |

The list of OpenID-certified Relying Parties was not used as a source: it lists certified deployments and services,
most of them not runnable locally from a published image or package.

## Inclusion criteria

1. Open source.
2. Runnable locally from a published image or package, at the exact version and digest listed below.
3. Authorization Code Flow with a confidential Client towards a generic OIDC IdP (issuer or endpoints, client id and
   client secret set by configuration).
4. Default configuration: only the settings that connect the Client to the IdP are changed (applications); for
   libraries, only routing code (a login route and a callback route) around the library, as for the libraries of
   Section S3.5. A library counts only if it builds the authorization request, processes the callback including the
   `state` check, and sends the token request; with a library that leaves the `state` check to the caller, the
   routing code would have to implement it, and the measurement would test that code, not the library.

## Exclusion criteria

Each excluded candidate is recorded in the table of excluded candidates below, with its reason:

- **E1 does not start**: it does not start from the published artifact with the settings of criterion 4.
- **E2 requires a specific IdP**: it cannot be connected to a generic OIDC IdP.
- **E3 more than 3 hours of set-up**: the trial login (PROTOCOL.md, 1.4) does not complete after 3 hours of work.
- **E4 does not meet an inclusion criterion**: for example, it is a public Client or does not use the Authorization
  Code Flow. The criterion not met is named.

Archived or deprecated projects were already removed while building the candidate list (`sources/`).

## Candidates that meet the criteria but cannot be measured with the frozen harness

They are not excluded candidates (no criterion E1-E4 applies) and are not among the measured Clients.

| # | Candidate | Why it cannot be measured | Date |
|---|---|---|---|
| 8 | spring-security-oauth2-client 7.2.0 | FAULTS.md F1: MSC Logger does not forward a token request that asks for an HTTP/2 cleartext upgrade; without MSC Logger the trial login completes. | 2026-12-09 |
| 11 | Beszel (PocketBase) | The browser's JavaScript SDK holds a realtime (SSE) connection whose id is the `state`, receives code and state from the server's redirect relay, compares the state in JavaScript and then posts the code to a separate API endpoint that sends the token request without any `state`. The driver runs no JavaScript; reproducing the SDK would put the `state` comparison in the driver's own code. | 2026-12-09 |
| 37 | BookOrbit | The browser app builds the authorization request (state, nonce, PKCE) and checks the callback `state` in JavaScript (`useOidc.ts`), then posts the code to the backend, which sends the token request. Reproducing it in the driver would measure the driver's own code. | 2026-12-09 |
| 47 | Grimmory | As BookOrbit: the browser app builds the authorization request and checks the callback `state` in JavaScript before posting the code to the backend. | 2026-12-09 |
| 53 | Hi.Events v2.2.0 | The redirection URI is a JavaScript page whose script posts code, state and a browser-stored binding value to `/api/auth/sso/exchange`, the only place that checks the state and sends the token request; the driver runs no JavaScript. | 2026-12-09 |

## Clients already tested (not among the 40)

These 15 OIDC Clients are kept apart in the results ("already tested"):

| Client | Version(s) tested | Where |
|---|---|---|
| oauth2-proxy | 7.9.0 | S3.5 |
| Grafana | 12.0.0 | S3.5 |
| Gitea | 1.24 | S3.5 |
| openid-client | 6.9.1 | S3.5 |
| passport-openidconnect | 0.1.2 | S3.5 |
| express-openid-connect | 2.20.2 | S3.5 |
| passport-oauth2 | 1.8.0 | S3.5 |
| HedgeDoc | 1.12.3 | S3.10 |
| Vouch Proxy | 0.51.0 | S3.10 |
| traefik-forward-auth | 2.2.0 | S3.10 |
| Gatekeeper | 5.1.0, 5.2.0-rc2 | S3.10 |
| fastapi-sso | 0.18.0, 0.19.0 | S3.11 |
| Authlib | 1.6.5, 1.6.6 | S3.11 |
| better-auth | 1.6.1, 1.6.2 | S3.11 |
| python-social-auth (social-auth-core) | 6.1.1, 6.2.0 | S3.11 |

authentik, used in the paper as a SAML Service Provider (S3.11), is also excluded from the candidates.

## Order rule

The candidates are taken in the order of the table below, which alternates applications and libraries, until 40 are
included. Applications follow the order of the GitHub search. Libraries follow a round-robin over the ecosystems in the
order PyPI, npm, Go, Maven Central, NuGet, Packagist, RubyGems, taking at each round the next eligible package of each
ecosystem. An excluded candidate is replaced by the next one in the table. If the 60 candidates are exhausted before 40
are included, the measurement stops at the number reached, which is declared; the criteria are not relaxed.

## Candidates in order, with exact version and digest

The digest is that of the published artifact:
- **container image:** the digest of the tag's index or manifest list;
- **PyPI:** the sha256 of the wheel; the sdist hash is in `sources/digests/digests.csv`;
- **npm:** `dist.integrity`;
- **Go:** the `h1` hash of sum.golang.org;
- **Maven Central:** the sha1 of the jar, plus sha256 and sha512 where published, in `sources/digests/digests.csv`;
- **NuGet:** the catalog `packageHash`;
- **RubyGems:** sha256;
- **Packagist:** the git commit, since Packagist publishes no archive hash for these packages.

Each Client is installed by this digest.

| # | Candidate | Type | Language | Version | Artifact | Digest | Note |
|---|---|---|---|---|---|---|---|
| 1 | LibreChat-AI/LibreChat | application | TypeScript | v0.8.9 | `registry.librechat.ai/librechat-ai/librechat:v0.8.9` | sha256 `sha256:4a3967a47031c1fdba8302a6a341be7671101e40b617f7934ba25aac69fcea2b` | every GitHub release of the project is marked prerelease, including tags without `-rc`; v0.8.9 is the latest tag without `-rc` |
| 2 | requests-oauthlib | library | Python | 2.0.0 | `pypi:requests-oauthlib==2.0.0` | sha256 `7dd8a5c40426b779b0868c404bdef9768deccf22749cde15852df527e6269b36` |  |
| 3 | siyuan-note/siyuan | application | TypeScript | v3.8.12 | `docker.io/b3log/siyuan:v3.8.12` | sha256 `sha256:3e1b65ce633e437fed4ed440367d0dc316039b02d4554a47bdda16790b6a973d` |  |
| 4 | next-auth | library | JavaScript/TypeScript | 4.24.15 | `npm:next-auth@4.24.15` | sha512 (SRI) `sha512-NnjYtjrSOAx/TIVFGTX4IfI/9yHnNpi4B7FuLUwuV20v2Zxgr2OGP/YN0ynJuI7y8QOnTBPitfOdEXZrVvhIuA==` |  |
| 5 | gethomepage/homepage | application | JavaScript | v2.9.1 | `ghcr.io/gethomepage/homepage:v2.9.1` | sha256 `sha256:62d91aa40aaa6ce04facb0d378d683f0b1e1b55c5d529153ecf589d87e5fd35e` |  |
| 6 | github.com/dghubble/gologin/v2 | library | Go | v2.5.0 | `go:github.com/dghubble/gologin/v2@v2.5.0` | h1 (go dirhash sha256) `h1:guLaBPqpj15CVchii7AZryKXo5joKOhQKMD4JXVjcac=` |  |
| 7 | onyx-dot-app/onyx | application | Python | v5.2.0 | `docker.io/onyxdotapp/onyx-backend:v5.2.0` | sha256 `sha256:c3d3858d5c117267d82a76bc097f3f2c057d3f8fd547850f6d3c2665085347d3` |  |
| 8 | org.springframework.security:spring-security-oauth2-client | library | Java | 7.2.0 | `maven:org.springframework.security:spring-security-oauth2-client:7.2.0 (spring-security-oauth2-client-7.2.0.jar)` | sha1 `33580a7f546ee5046572c813e22b9ac0dff47bec` |  |
| 9 | ArchiveBox/ArchiveBox | application | Python | v0.9.77 | `docker.io/archivebox/archivebox:0.9.77` | sha256 `sha256:f63170551ec48d7aa087c71e2d093156dbf4b4ed8680e2f97f22483e3bc71e55` |  |
| 10 | Microsoft.AspNetCore.Authentication.OpenIdConnect | library | .NET (C#) | 11.0.1 | `nuget:Microsoft.AspNetCore.Authentication.OpenIdConnect/11.0.1 (microsoft.aspnetcore.authentication.openidconnect.11.0.1.nupkg)` | SHA512 (base64) `w5MPhk4ZNNDmJoVvQluVSZomfVdzhcBPeNAw03p7YiDjJ7zXP/0cyYDFvRA5zmZf2ve9mBTm+4gbirRb3z3DkA==` |  |
| 11 | henrygd/beszel | application | Go | v0.21.2 | `docker.io/henrygd/beszel:0.21.2` | sha256 `sha256:b0be90bd4aee2993fde763032a5098ce4386fba43cfe5031ec017b8d9e8c97a2` |  |
| 12 | hwi/oauth-bundle | library | PHP | 2.6.0 | `packagist:hwi/oauth-bundle:2.6.0` | git commit sha1 (dist.reference) `3853da9b574e70821f2c642fbd21940a177990ea` | Packagist publishes no archive hash: the digest is the git commit |
| 13 | lissy93/dashy | application | Vue | 4.10.0 | `docker.io/lissy93/dashy:4.10.0` | sha256 `sha256:c181b9d1fdfce269546755c4456f63152d3690dac80fb32d159053089bcc8199` |  |
| 14 | omniauth_openid_connect | library | Ruby | 0.8.2 | `rubygems:omniauth_openid_connect-0.8.2.gem` | sha256 `28f5ae421935b70b12b68c38f4e483ed350881280d4a1ff7efe880c57fed88cb` |  |
| 15 | DuarteSantos8/openGym | application | JavaScript | v1.4.6 | `ghcr.io/duartesantos8/opengym-api:1.4.6` | sha256 `sha256:1913df42d97a3187a02281359b4b8b4835c844ea0f6665cb17cca07e74ec7f00` |  |
| 16 | mozilla-django-oidc | library | Python | 5.0.2 | `pypi:mozilla-django-oidc==5.0.2` | sha256 `965a3533b0e299288cdf38ec2f8b550217c302ffe78ce5bd0b2d2f4bc436878b` |  |
| 17 | liketrek/TREK | application | TypeScript | v5.2.2 | `docker.io/mauriceboe/trek:5.2.2` | sha256 `sha256:593377c1aa873fca6d5b513b00abde369fbcfae22ec57754bf1a287e2682d1ee` |  |
| 18 | grant | library | JavaScript/TypeScript | 5.4.24 | `npm:grant@5.4.24` | sha512 (SRI) `sha512-PD5AvSI7wgCBDi2mEd6M/TIe+70c/fVc3Ik4B0s4mloWTy9J800eUEcxivOiyqSP9wvBy2QjWq1JR8gOfDMnEg==` |  |
| 19 | rommapp/romm | application | Python | 5.5.2 | `docker.io/rommapp/romm:5.5.2` | sha256 `sha256:2a25d29b01e74189b6d64565a9a71ca4c5bd578a2acf45abdc13477599da7076` |  |
| 20 | github.com/goincremental/negroni-oauth2 | library | Go | v0.0.0-20160817190200-5527e0c9ae56 | `go:github.com/goincremental/negroni-oauth2@v0.0.0-20160817190200-5527e0c9ae56` | h1 (go dirhash sha256) `h1:WPFSwsE09I4m0+GGMxw3mMedV9eZszFi5fzrk3Myw5E=` |  |
| 21 | ccfos/nightingale | application | Go | v9.4.0 | `docker.io/flashcatcloud/nightingale:9.4.0` | sha256 `sha256:0c93515bb7d1a1c4e7fa56f5613bda36d543f8823771fdf2bf006945f6d1097a` |  |
| 22 | org.mitre:openid-connect-client | library | Java | 1.3.4 | `maven:org.mitre:openid-connect-client:1.3.4 (openid-connect-client-1.3.4.jar)` | sha1 `0b97b263c13a51e4add555551216b590e72e9921` |  |
| 23 | TwiN/gatus | application | Go | v5.38.0 | `ghcr.io/twin/gatus:v5.38.0` | sha256 `sha256:085ed63da963728965d00a3c78aa6167e3bf135218485b893201758e079e8415` |  |
| 24 | Microsoft.AspNetCore.Authentication.OAuth | library | .NET (C#) | 2.3.14 | `nuget:Microsoft.AspNetCore.Authentication.OAuth/2.3.14 (microsoft.aspnetcore.authentication.oauth.2.3.14.nupkg)` | SHA512 (base64) `gNNp4TQbe/PrFM7BILFg5HJduedvoBLVYAPrXnfIA8ueQWgSUe7RSvnOuT17AeZY5uqw0xDIzUCyBVOAmzo6Pg==` |  |
| 25 | Kareadita/Kavita | application | C# | v0.9.1.4 | `docker.io/jvmilazz0/kavita:0.9.1` | sha256 `sha256:31181a32f0dda73cae68721867028a7253d57881b58bea5754cd9e578e75421a` | release v0.9.1.4 has no image tag; image `0.9.1` (pushed on the release day) is used |
| 26 | knpuniversity/oauth2-client-bundle | library | PHP | v2.20.2 | `packagist:knpuniversity/oauth2-client-bundle:v2.20.2` | git commit sha1 (dist.reference) `9ce4fcea69dbbf4d19ee7368b8d623ec2d73d3c7` | Packagist publishes no archive hash: the digest is the git commit |
| 27 | sissbruecker/linkding | application | Python | v1.47.0 | `docker.io/sissbruecker/linkding:1.47.0` | sha256 `sha256:e35cb50e0581178f245125ffaa909c565416c94c9f22ace305a7d234a4345522` |  |
| 28 | omniauth-oauth2-generic | library | Ruby | 0.2.8 | `rubygems:omniauth-oauth2-generic-0.2.8.gem` | sha256 `ce6e8539019d5ebf2f48867072b9f248f148bb4cbe7166dee655865abfae7613` |  |
| 29 | wealthfolio/wealthfolio | application | Rust | v3.13.1 | `docker.io/wealthfolio/wealthfolio:3.13.1` | sha256 `sha256:a51bf08440ec3c517b728e4d5a7d9134cc564e1749eec45bd4f0b7f39573336e` |  |
| 30 | requests-oauth2client | library | Python | 1.8.0 | `pypi:requests-oauth2client==1.8.0` | sha256 `afff45c7dcabe3d7762bcc3e25c002b3645cee6f3ce99776dff54c1f6048b83d` |  |
| 31 | beenuar/AiSOC | application | Python | v24.4.0 | `ghcr.io/beenuar/aisoc-core-api:v24.4.0` | sha256 `sha256:b1dea1531dd1fc1575ddc19378c2c4888c5fd1e4174d127a234a3498d17b80f5` |  |
| 12 | hwi/oauth-bundle | E4 (criterion 4) | With the default `options.csrf: false` of the generic `oauth2` resource owner the library sends no `state` and `isCsrfTokenValid()` returns true; the `state` check is not made by default. | 2026-12-09 |
| 48 | gobuild-oauth2 (golang.org/x/oauth2 Macaron middleware) | E4 (criterion 4) | The library sends the post-login path as `state` and never checks it in the callback (`oauth2.go` L171, L184-197 at the pinned commit); no `state` check is made. | 2026-12-09 |
| 50 | google-oauth-client-servlet 1.39.0 | E4 (criterion 4) | The servlet sends no `state` unless a subclass adds it (`AbstractAuthorizationCodeServlet` Javadoc, L164-190 at v1.39.0) and the callback servlet never reads `state` before the token request (`AbstractAuthorizationCodeCallbackServlet` L101-124); the `state` check is left to the caller. | 2026-12-09 |
| 32 | @auth/sveltekit | library | JavaScript/TypeScript | 1.11.3 | `npm:@auth/sveltekit@1.11.3` | sha512 (SRI) `sha512-nfI/CFHD9hpJG4W+u+xtMrw9XSrA1k6kbgbGc9PvbiEf67oPMuzLAvLDj6/3yd98kFz+51Rq04JLBckKp8T5Kg==` |  |
| 33 | ellite/Wallos | application | PHP | v5.13.1 | `docker.io/bellamy/wallos:5.13.1` | sha256 `sha256:250a81b57e51c85c76c5763e262183c953226a8404752e8a469e373659fed58e` |  |
| 34 | github.com/go-pkgz/auth/provider | library | Go | v1.31.0 | `go:github.com/go-pkgz/auth@v1.31.0` | h1 (go dirhash sha256) `h1:30tEcD7aKeICm6SXzxJfSVJfKh+Qpiw+YkYYcK7Y4b0=` | package of module `github.com/go-pkgz/auth` |
| 35 | nicotsx/zerobyte | application | TypeScript | v0.46.0 | `ghcr.io/nicotsx/zerobyte:v0.46.0` | sha256 `sha256:6716f979d7bdc5116943304171a86cc2b6292d667ea7c4cdda31953fa5c3f96d` |  |
| 36 | org.glassfish.jersey.security:oauth2-client | library | Java | 4.0.3 | `maven:org.glassfish.jersey.security:oauth2-client:4.0.3 (oauth2-client-4.0.3.jar)` | sha1 `0f454894d7303ca8b4c50488e1c352c3a382241b` |  |
| 37 | bookorbit/bookorbit | application | TypeScript | v3.12.0 | `ghcr.io/bookorbit/bookorbit:3.12.0` | sha256 `sha256:c0f918854cfe3c19f2e7f0480e38ddadb0a577d182c902ecc7f0dffc0e634a92` |  |
| 38 | Microsoft.Owin.Security.OpenIdConnect | library | .NET (C#) | 4.2.3 | `nuget:Microsoft.Owin.Security.OpenIdConnect/4.2.3 (microsoft.owin.security.openidconnect.4.2.3.nupkg)` | SHA512 (base64) `JIkhuvMviwhiR7Ig7qCUauo0+4cnduAT1aZ3JpVZT9IG5S0ZQ3P0rWUfoN3JFX+vtiGM5khdFAfbOmZbZ9bD/A==` |  |
| 39 | CodeWithCJ/SparkyFitness | application | TypeScript | v1.13.2 | `docker.io/codewithcj/sparkyfitness_server:v1.13.2` | sha256 `sha256:4fb4dbf6b10683c838141574bfe01cd64e0793a321a1c0b3c8f2d9c60e2c043c` |  |
| 40 | jumbojett/openid-connect-php | library | PHP | v1.0.2 | `packagist:jumbojett/openid-connect-php:v1.0.2` | git commit sha1 (dist.reference) `f327e7eb0626d55ddb6abc7b7c9e6ad3af4e5d51` | Packagist publishes no archive hash: the digest is the git commit |
| 41 | crocodilestick/Calibre-Web-Automated | application | JavaScript | v4.0.8 | `docker.io/crocodilestick/calibre-web-automated:v4.0.8` | sha256 `sha256:5e00373854247750cc3e4479b492ae09293ff5e06ed10177f226634d97888679` |  |
| 42 | gitlab-omniauth-openid-connect | library | Ruby | 0.10.1 | `rubygems:gitlab-omniauth-openid-connect-0.10.1.gem` | sha256 `6d952dc347b0b09bfa8bc94a5e44596ac5090ed054d56657f2f322b38c63e9de` |  |
| 43 | mayswind/ezbookkeeping | application | Go | v2.2.0 | `docker.io/mayswind/ezbookkeeping:2.2.0` | sha256 `sha256:3ffc7b62ac20ccafa6c09c4cd69ba197e257c0dc0adaa0655a0532264c41f982` |  |
| 44 | flask-oidc | library | Python | 2.4.0 | `pypi:flask-oidc==2.4.0` | sha256 `5aa398dd3e593c5ed9d94f23a948c635606d619b974b5df25de8aeb725b6ea8d` |  |
| 45 | withcoral/coral | application | Rust | v1.14.0 | `ghcr.io/withcoral/coral:1.14.0` | sha256 `sha256:575af63e1d467206d06144987017a1e7aa9684dce366bda9176c6f3ac57e301f` | image for linux/amd64 only (runs under emulation) |
| 46 | payload-oauth2 | library | JavaScript/TypeScript | 1.0.21 | `npm:payload-oauth2@1.0.21` | sha512 (SRI) `sha512-YSdgiob3o/HN4od0n0FqMoZyENBC2z0YTPLT7DNtpbwUxCnP81Y5lHzIt1tYmGMzPYiA47pJLnsqT7z9UCyNbg==` |  |
| 47 | grimmory-tools/grimmory | application | Java | v3.5.1 | `ghcr.io/grimmory-tools/grimmory:v3.5.1` | sha256 `sha256:678d8e8af92f3587d4cfae28ffbe44854105ea56fed6b9590fc56b454f512585` |  |
| 48 | github.com/gobuild/oauth2 | library | Go | v0.0.0-20150914052255-7639baf61756 | `go:github.com/gobuild/oauth2@v0.0.0-20150914052255-7639baf61756` | h1 (go dirhash sha256) `h1:rMa9TtqU9FSVoFu66QZk0YTfbngjTxyGfJlMxsFoNAk=` |  |
| 49 | muety/wakapi | application | Go | 2.19.0 | `ghcr.io/muety/wakapi:2.19.0` | sha256 `sha256:37eb795c9c228b95a1e61ee173f6def1bbbed00b686683a62a7218a487aeec51` |  |
| 50 | com.google.oauth-client:google-oauth-client-servlet | library | Java | 1.39.0 | `maven:com.google.oauth-client:google-oauth-client-servlet:1.39.0 (google-oauth-client-servlet-1.39.0.jar)` | sha1 `372fdcdfa226111cf35d9092410fce552413f921` |  |
| 51 | skyhook-io/radar | application | Go | v1.23.1 | `ghcr.io/skyhook-io/radar:1.23.1` | sha256 `sha256:2d32004cdf0674ba9dd0590ff904eb6e4ccc9a725f4fb605ef208de2bd428bd9` |  |
| 52 | OpenIddict.Client.AspNetCore | library | .NET (C#) | 7.10.1 | `nuget:OpenIddict.Client.AspNetCore/7.10.1 (openiddict.client.aspnetcore.7.10.1.nupkg)` | SHA512 (base64) `Vw/jMbDeuu0jMXQTjAKMQ3fJSiqaSr8B1JVynjXZEz/aKJDmxpdIzhkloCpJC3yB6ih7BcANq6hXWlYleL5CqA==` |  |
| 53 | HiEventsDev/Hi.Events | application | PHP | v2.2.0 | `docker.io/daveearley/hi.events-all-in-one:v2.2.0` | sha256 `sha256:435728539250541d69f4161804056aeb52e5b9d99ecd44960f7a1a2fb44e3b74` |  |
| 54 | yiisoft/yii2-authclient | library | PHP | 2.2.19 | `packagist:yiisoft/yii2-authclient:2.2.19` | git commit sha1 (dist.reference) `afb7b222ad5433852c0378469f26ca5ecfbb8481` | Packagist publishes no archive hash: the digest is the git commit |
| 55 | seanmorley15/AdventureLog | application | Python | v0.14.0 | `ghcr.io/seanmorley15/adventurelog:v0.14.0` | sha256 `sha256:9b375cba3ba49cca2d020c0b0b6932a3153d8e3dbc08075c1c9384bfd4797807` |  |
| 56 | openid_connect_client | library | Ruby | 0.1.6 | `rubygems:openid_connect_client-0.1.6.gem` | sha256 `aa0d9a0dea4f93c5b0b1ec0ed559b9d71c56f81442d2fb2c0fc84c9f022f6e32` |  |
| 57 | FuzzyGrim/Yamtrack | application | Python | v0.26.3 | `ghcr.io/fuzzygrim/yamtrack:0.26.3` | sha256 `sha256:78497b454b2b52d3b1062f6fd238351d714cff0895db4369e49ace36f4622e75` |  |
| 58 | @auth/qwik | library | JavaScript/TypeScript | 0.9.3 | `npm:@auth/qwik@0.9.3` | sha512 (SRI) `sha512-DBQXuds7Inna78djvURx6oCfBZ11hyYM56sEfU03Z4iKpYa4QPSN4UGajGGP1oiYOeJXvnRypKnwzRUqDa2uyQ==` |  |
| 59 | AtalayaLabs/OxiCloud | application | Rust | v0.10.1 | `docker.io/diocrafts/oxicloud:0.10.1` | sha256 `sha256:e51843bdb8967ca825bc9b14dd3a35519591b52d4f9beadedd86646129077cf6` |  |
| 60 | fish.payara.security.connectors:security-connector-oauth2-client | library | Java | 4.1.0 | `maven:fish.payara.security.connectors:security-connector-oauth2-client:4.1.0 (security-connector-oauth2-client-4.1.0.jar)` | sha1 `7db9bb4568dd078b24e683a1c2ba2707f7fa5406` |  |

## Excluded candidates

| # | Candidate | Criterion | Reason | Date |
|---|---|---|---|---|
| 1 | LibreChat v0.8.9 | E4 (criterion 4) | Its OpenID strategy calls openid-client 6 `discovery()` without the option that allows plain HTTP (`api/strategies/openidStrategy.js` L978-985 at the tag) and no setting adds it; at the trial login it logged "only requests to HTTPS are allowed" and did not register the strategy. Connecting to the local plain-HTTP IdP needs a code change. | 2026-12-09 |
| 3 | SiYuan v3.8.12 | E4 (criterion 4) | For a browser that is not on loopback SiYuan requires an https redirection URL (`kernel/model/oidc.go` L563-576 at the tag); at the trial login the start answered "OIDC login failed" ("Public OIDC redirect URL must use HTTPS"). | 2026-12-09 |
| 45 | withcoral/coral 1.14.0 | E4 (criterion 4) | Coral's OIDC sign-in starts only from its own OAuth server, called by its web UI. With the UI on plain-HTTP localhost Coral does not trust the UI as a client (`crates/coral-app/src/auth/config.rs` L319-340 at the tag: only HTTPS adds client trust, loopback HTTP needs an explicit OAuth registration); at the trial login `/oauth/authorize` answered 400 "client_id or redirect_uri is invalid". Making it work needs an OAuth client registration in Coral or an HTTPS UI, neither an IdP setting. | 2026-12-09 |
| 7 | Onyx v5.2.0 | E4 (criterion 4) | The SSO client refuses any IdP URL that is not https, including discovered endpoints (`backend/onyx/auth/sso_url_guard.py` L22-54 at the tag); connecting to the local plain-HTTP IdP needs a code change. | 2026-12-09 |
| 9 | ArchiveBox | E4 (criterion 3) | No OIDC/OAuth client: the documentation at the tag lists OAuth2/OpenID authentication as not yet supported (`docs/Setting-up-Authentication.md` L101-114). | 2026-12-09 |
| 13 | Dashy | E4 (criterion 3) | Public Client: the authorization request, `state` check and token request run in the browser (oidc-client-ts), without a client secret, as its documentation requires. | 2026-12-09 |
| 17 | TREK | E4 (criterion 4) | With the image default `NODE_ENV=production` it refuses any issuer that is not https; the only way to connect it to the local plain-HTTP IdP is `NODE_ENV=development`, which is not an IdP setting. | 2026-12-09 |
| 25 | Kavita | E4 (criterion 4) | Outside the ASP.NET `Development` environment OIDC is turned off when the IdP address is not https (`IdentityServiceExtensions.cs` L172-176 at the tag); `Development` is not an IdP setting. | 2026-12-09 |
| 38 | Microsoft.Owin.Security.OpenIdConnect 4.2.3 | E1 | The package ships only `lib/net45` (.NET Framework); it cannot run on the Linux .NET runtime of the official SDK image. | 2026-12-09 |
| 46 | payload-oauth2 1.0.21 | E4 (criterion 4) | The library generates no `state` and never reads it in the callback (`src/authorize-endpoint.ts` L52-54 at the tag); the `state` check would be left to the caller. | 2026-12-09 |
| 12 | hwi/oauth-bundle | E4 (criterion 4) | With the default `options.csrf: false` of the generic `oauth2` resource owner the library sends no `state` and `isCsrfTokenValid()` returns true; the `state` check is not made by default. | 2026-12-09 |
| 48 | gobuild-oauth2 (golang.org/x/oauth2 Macaron middleware) | E4 (criterion 4) | The library sends the post-login path as `state` and never checks it in the callback (`oauth2.go` L171, L184-197 at the pinned commit); no `state` check is made. | 2026-12-09 |
| 50 | google-oauth-client-servlet 1.39.0 | E4 (criterion 4) | The servlet sends no `state` unless a subclass adds it (`AbstractAuthorizationCodeServlet` Javadoc, L164-190 at v1.39.0) and the callback servlet never reads `state` before the token request (`AbstractAuthorizationCodeCallbackServlet` L101-124); the `state` check is left to the caller. | 2026-12-09 |
| 32 | @auth/sveltekit 1.11.3 | E4 (criterion 4) | With the default configuration (@auth/core 0.41.3, `checks = ["pkce"]`) the library sends no `state` and makes no `state` check in the callback; it relies on PKCE. Criterion 4 requires the library to make the `state` check. | 2026-12-09 |
| 58 | @auth/qwik 0.9.3 | E4 (criterion 4) | Same core and default as @auth/sveltekit: no `state` sent or checked by default. | 2026-12-09 |

## Outcome of the selection (2026-12-09, before any MSC Checker run)

All 60 candidates were examined in the order of the table. 40 meet the criteria and completed the set-up and the
trial login, 15 are excluded, and 5 meet the criteria but cannot be measured with the frozen harness (tables
above). The measurement therefore has **40 new Clients**. Included, by selection number:
2, 4, 5, 6, 10, 14, 15, 16, 18, 19, 20, 21, 22, 23, 24, 26, 27, 28, 29, 30, 31, 33, 34, 35, 36, 39, 40, 41, 42, 43, 44, 49, 51, 52, 54, 55, 56, 57, 59, 60.

Two included Clients do not complete a conforming login because of a defect of the Client itself after the token
request (54 yii2-authclient: the ID Token signature is rejected by its JOSE dependency, although the same token verifies
with another implementation; 56 openid_connect_client: the signature check calls a method that Ruby 3 no longer has).
They are measured, with "login completed: no"; E3 concerns set-up effort and was not applied to them.
