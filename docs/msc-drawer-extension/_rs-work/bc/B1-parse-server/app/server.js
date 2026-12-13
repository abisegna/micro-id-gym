// Minimal Parse Server with the Keycloak auth adapter. Values come from the environment (set by the driver).
const express = require('express');
const { ParseServer } = require('parse-server');
(async () => {
  const server = new ParseServer({
    databaseURI: process.env.DB_URI,
    appId: 'app',
    masterKey: process.env.MASTER_KEY,
    serverURL: 'http://localhost:1337/parse',
    auth: { keycloak: { config: { 'auth-server-url': process.env.KC_URL, realm: 'bc', 'client-id': 'parse-app' } } },
  });
  await server.start();
  const app = express();
  app.use('/parse', server.app);
  app.listen(1337, '0.0.0.0', () => console.log('parse-server ready'));
})().catch(e => { console.error(e); process.exit(1); });
