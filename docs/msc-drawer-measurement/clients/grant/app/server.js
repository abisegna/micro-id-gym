// grant README, "HTTP Frameworks > Express" and "Configuration: Basics", with a custom provider
// ("Misc: Custom Providers"). Login: GET /connect/msc; callback: GET /connect/msc/callback (both served by grant);
// page after login: /hello (the `callback` route, response data in the session transport).
var express = require('express')
var session = require('express-session')
var grant = require('grant').express()

var issuer = process.env.OIDC_ISSUER

var app = express()
app.use(session({secret: process.env.SESSION_SECRET}))
app.use(grant({
  defaults: {origin: process.env.ORIGIN, transport: 'session', state: true},
  msc: {
    authorize_url: issuer + '/protocol/openid-connect/auth',
    access_url: issuer + '/protocol/openid-connect/token',
    oauth: 2,
    key: process.env.CLIENT_ID,
    secret: process.env.CLIENT_SECRET,
    scope: ['openid', 'email', 'profile'],
    scope_delimiter: ' ',   // grant config option; the default for a custom provider is ','
    nonce: true,
    callback: '/hello'
  }
}))

app.get('/hello', (req, res) => {
  var response = req.session.grant && req.session.grant.response
  if (!response || !response.access_token || !response.id_token) {
    return res.status(401).json({error: 'not signed in', response: response || null})
  }
  var claims = JSON.parse(Buffer.from(response.id_token.split('.')[1], 'base64url').toString('utf8'))
  res.status(200).json({email: claims.email || null})
})

app.listen(Number(process.env.PORT), '0.0.0.0')
