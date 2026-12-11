// Copy of ../../../msc-drawer-idp/servers/better_auth_as.mjs for the third-party tools (IDP-RESULTS.md). Two changes,
// the same on both releases: BASE (the issuer) comes from BASE_URL, so that the suite's container reaches the server
// as http://idp.localhost:<port>; REDIRECT_URI is a comma-separated list (the tools' callbacks are registered too).
// Minimal authorization server with Better Auth and @better-auth/oauth-provider, as the plugin documentation shows
// (betterAuth({ plugins: [jwt(), oauthProvider({ loginPage, consentPage, validAudiences })] }) served with
// toNodeHandler), with the in-memory adapter. The release under test is the one installed under
// .deps/better-auth-<release> (the eval script runs this file from a copy placed there, so that ESM imports resolve).
// At start it signs up the test user and creates a trusted (skip_consent) confidential client with the admin API, then
// writes client_id/client_secret to CLIENT_FILE. Two resource servers are allow-listed (RESOURCES, comma separated).
// Same file for both releases. The allow-list of resource servers is passed under both option names, since the
// option changed between releases: validAudiences (1.6.x) and resources (1.7.x, where a resource must also be configured);
// enforcePerClientResources: false (1.7.x only) keeps the 1.6.x semantics of one global allow-list for every client.
// The redirect URI is https on a non-loopback host because 1.7.x accepts only those for confidential (web) clients;
// the browser never fetches it. Each release ignores the options it does not know.
import http from 'node:http';
import fs from 'node:fs';
import { betterAuth } from 'better-auth';
import { memoryAdapter } from 'better-auth/adapters/memory';
import { jwt } from 'better-auth/plugins';
import { toNodeHandler } from 'better-auth/node';
import { oauthProvider } from '@better-auth/oauth-provider';

const PORT = parseInt(process.env.PORT || '5132', 10);
const BASE = process.env.BASE_URL || `http://localhost:${PORT}`;
const RESOURCES = (process.env.RESOURCES || `http://localhost:5133/api,http://localhost:5134/api`).split(',');
const REDIRECT = (process.env.REDIRECT_URI || 'https://client.example/cb').split(',');
const CLIENT_ID = process.env.CLIENT_ID || 'msc-idp-client', CLIENT_SECRET = process.env.CLIENT_SECRET || process.env.MSC_TEST_SECRET;
const EMAIL = process.env.TEST_EMAIL || 'alice@example.test', PASSWORD = process.env.TEST_PASSWORD || process.env.MSC_TEST_PASSWORD;

const provider = oauthProvider({ loginPage: '/sign-in', consentPage: '/consent', validAudiences: RESOURCES, resources: RESOURCES, enforcePerClientResources: false,
  generateClientId: () => CLIENT_ID, generateClientSecret: () => CLIENT_SECRET });
const jwtPlugin = jwt();
// in-memory tables: the core ones and those of the plugins' schema in this release (1.7.0 adds e.g. oauthResource)
const tables = ['user', 'session', 'account', 'verification', ...Object.keys(jwtPlugin.schema || {}), ...Object.keys(provider.schema || {})];
const db = Object.fromEntries(tables.map((t) => [t, []]));

const auth = betterAuth({
  baseURL: BASE,
  basePath: '/api/auth',
  secret: process.env.AUTH_SECRET || process.env.MSC_TEST_SECRET,
  database: memoryAdapter(db),
  emailAndPassword: { enabled: true },
  plugins: [jwtPlugin, provider],
});

await auth.api.signUpEmail({ body: { email: EMAIL, password: PASSWORD, name: 'Alice' } });
// the admin API needs a session: the test user's, obtained server side
const { headers: h } = await auth.api.signInEmail({ body: { email: EMAIL, password: PASSWORD }, returnHeaders: true });
const cookie = (h.getSetCookie ? h.getSetCookie() : [h.get('set-cookie')]).map((x) => x.split(';')[0]).join('; ');
const c = await auth.api.adminCreateOAuthClient({
  headers: new Headers({ cookie }),
  body: { redirect_uris: REDIRECT, client_name: 'msc-idp-client', token_endpoint_auth_method: 'client_secret_basic',
    grant_types: ['authorization_code', 'refresh_token'], response_types: ['code'], skip_consent: true,
    scope: 'openid profile email offline_access' },
});
if (process.env.CLIENT_FILE) fs.writeFileSync(process.env.CLIENT_FILE, JSON.stringify({ client_id: c.client_id, client_secret: c.client_secret }));

const handler = toNodeHandler(auth);
http.createServer((req, res) => {
  if (req.url === '/' || req.url.startsWith('/sign-in') || req.url.startsWith('/consent')) {
    res.writeHead(200, { 'Content-Type': 'text/plain' }); return res.end('better-auth AS');
  }
  if (req.url.startsWith('/api/auth')) return handler(req, res);
  res.writeHead(404); res.end();
}).listen(PORT, '127.0.0.1', () => console.log('listening on', PORT, 'client', c.client_id));
