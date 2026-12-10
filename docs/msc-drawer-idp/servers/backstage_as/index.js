// I13 (CVE-2026-73563): minimal Backstage backend with @backstage/plugin-auth-backend as an OAuth authorization
// server (experimental dynamic client registration enabled in app-config.yaml) and the guest sign-in provider.
// No frontend: the consent page of the Backstage app (oauth2/authorize/:sessionId, which calls
// POST /api/auth/v1/sessions/:id/approve and navigates to the returned redirectUrl) is replaced by the backend plugin
// 'consent' below, served on the same origin, which approves for the signed-in user and answers 302 to the
// redirectUrl computed by the auth backend. Same file for both releases; node_modules from NODE_PATH.
const { createBackend } = require('@backstage/backend-defaults');
const { createBackendPlugin, coreServices } = require('@backstage/backend-plugin-api');
const Router = require('express-promise-router');

const consent = createBackendPlugin({
  pluginId: 'consent',
  register(env) {
    env.registerInit({
      deps: { http: coreServices.httpRouter, discovery: coreServices.discovery },
      async init({ http, discovery }) {
        const router = Router();
        router.get('/oauth2/authorize/:sessionId', async (req, res) => {
          const auth = await discovery.getBaseUrl('auth');
          const r = await fetch(`${auth}/v1/sessions/${encodeURIComponent(req.params.sessionId)}/approve`, {
            method: 'POST', headers: { authorization: req.headers.authorization ?? '', 'content-type': 'application/json' }, body: '{}',
          });
          const body = await r.json();
          if (r.ok && body.redirectUrl) return res.redirect(body.redirectUrl);
          return res.status(r.status).json(body);
        });
        http.use(router);
        http.addAuthPolicy({ path: '/', allow: 'unauthenticated' });
      },
    });
  },
});

const backend = createBackend();
backend.add(require('@backstage/plugin-auth-backend'));
backend.add(require('@backstage/plugin-auth-backend-module-guest-provider'));
backend.add(consent);
backend.start();
