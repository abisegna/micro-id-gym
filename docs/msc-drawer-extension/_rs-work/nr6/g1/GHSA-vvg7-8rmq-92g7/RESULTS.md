# GHSA-vvg7-8rmq-92g7, auth0/wordpress (Auth0 WordPress plugin)

Release pair (advisory: `>= 5.0.0-BETA0, <= 5.4.0`, fixed 5.5.0): affected 5.4.0, fixed 5.5.0. Both release archives were
obtained (dist of Packagist; SHA-256 in `evidence.txt`). The plugin directory of wordpress.org lists the plugin only up
to 4.6.2 (`api.wordpress.org/plugins/info/1.0/auth0.json`, read 2026-12-13), so 5.x exists on Packagist only.

## Verdict

**NOT-VERIFIABLE. No run was made (0 runs, no counts).**

Reason: the advisory's condition ("affected applications may accept ID tokens as Access tokens") needs a party that
validates a presented access token. In auth0/auth0-php 8.17.0 the only place where a token is validated as an access
token is `Auth0::getBearerToken` -> `processBearerToken` (`src/Auth0.php:854`) or a direct `decode(..., TYPE_ACCESS_TOKEN)`.
The plugin, at 5.4.0 and at 5.5.0, calls neither, reads no `Authorization` header and registers no REST authentication
hook (`evidence.txt`: no match in the 32 PHP files of each release; the SDK methods it calls are login, exchange,
getCredentials, renew, logout, handleBackchannelLogout and the management API). It is a login client only: in
`exchange` the SDK validates the ID Token as an ID Token. So there is no HTTP message of the plugin in which an ID Token
can be presented as an access token, and no attack run that reproduces the advisory can be built on the plugin itself.
The 5.4.0 -> 5.5.0 change is the dependency constraint (`auth0/auth0-php ^8.17` -> `^8.18`) and version strings only.
A run would have to add custom code that calls the SDK's bearer validation inside WordPress; that would test
auth0/auth0-php (GHSA-j2vm-wrq3-f7gf, run in `../GHSA-j2vm-wrq3-f7gf/`), not the plugin, and is not presented as this advisory.
Second obstacle, not reached: the plugin's login needs the tenant endpoints at `https://<domain>/authorize` and
`/oauth/token` (Auth0 public cloud, or a TLS stand-in for the domain).

This is not a miss of the Checker and not a detection.

Jar pinned for the group (not used here): SHA-256 `1a3175d7ea831c185dbbad0ed28d021539d86fe007b111423d5d6d24fe2cc63d`.
