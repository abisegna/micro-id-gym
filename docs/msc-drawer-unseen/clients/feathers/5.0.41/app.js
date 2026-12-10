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
      authorize_url: KC + '/auth', access_url: KC + '/token', profile_url: KC + '/userinfo',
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
app.get('/done', (req, res) => res.send('Login completed (ok). Token in the fragment.'))
app.get('/', (req, res) => res.send('Feathers app. /oauth/keycloak to log in.'))
app.use(express.errorHandler())
app.listen(5050).then(() => console.log('listening'))
