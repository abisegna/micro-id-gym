// Feathers application with OAuth login through Keycloak, used unchanged with @feathersjs/* 5.0.41 (affected by
// GHSA-wg9x-qfgw-pxhj) and 5.0.42 (fixed). This file only declares the users service (in memory), the JWT and OAuth
// strategies and the Keycloak provider for grant (the library performs the flow, the token request and the profile
// request, and issues the JWT). The browser reaches the app at http://localhost:5050.
const { feathers } = require('@feathersjs/feathers')
const express = require('@feathersjs/express')
const { AuthenticationService, JWTStrategy } = require('@feathersjs/authentication')
const { oauth, OAuthStrategy } = require('@feathersjs/authentication-oauth')
const { MemoryService } = require('@feathersjs/memory')

const KC = 'http://localhost:8080/realms/msc-study/protocol/openid-connect'
const app = express.default(feathers())
app.use(express.json()); app.use(express.urlencoded({ extended: true })); app.configure(express.rest())
app.set('host', 'localhost'); app.set('port', 5050)
app.set('authentication', {
  secret: process.env.JWT_SECRET, entity: 'user', service: 'users', authStrategies: ['jwt'],
  jwtOptions: { header: { typ: 'access' }, audience: 'http://localhost:5050', algorithm: 'HS256', expiresIn: '1d' },
  oauth: {
    redirect: 'http://localhost:5050/done',
    defaults: { origin: 'http://localhost:5050' },
    keycloak: {
      key: process.env.CLIENT_ID, secret: process.env.CLIENT_SECRET, oauth: 2,
      // FEATHERS_*_URL: for the related-tool runs only (PrOfESSOS's Attacker OP); default Keycloak
      authorize_url: process.env.FEATHERS_AUTHORIZE_URL || KC + '/auth', access_url: process.env.FEATHERS_ACCESS_URL || KC + '/token',
      profile_url: process.env.FEATHERS_PROFILE_URL || KC + '/userinfo',
      scope: ['openid', 'profile'], response: ['tokens', 'profile'], nonce: true
    }
  }
})
app.use('users', new MemoryService())
const auth = new AuthenticationService(app)
auth.register('jwt', new JWTStrategy())
auth.register('keycloak', new OAuthStrategy())
app.use('authentication', auth)
app.configure(oauth())
app.get('/done', (req, res) => res.send(process.env.MSC_SHOW_USER
  // for the related-tool runs only: what a Feathers frontend does with the token in the fragment (authenticate with it,
  // drop the fragment, show the account), so that MoScan and PrOfESSOS find the account on a page with a fixed URL
  ? `<p id="u">Login completed (ok).</p><script>
const t = new URLSearchParams(location.hash.slice(1)).get('access_token'); history.replaceState(null, '', '/done')
fetch('/authentication', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ strategy: 'jwt', accessToken: t }) })
  .then(r => r.json()).then(j => { document.getElementById('u').textContent = 'Logged in as ' + JSON.stringify(j.user) })</script>`
  : 'Login completed (ok). Token in the fragment.'))
app.get('/', (req, res) => res.send('Feathers app. /oauth/keycloak to log in.'))
app.use(express.errorHandler())
app.listen(5050).then(() => console.log('listening'))
