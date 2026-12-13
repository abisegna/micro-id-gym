# Minimal SAML 2.0 Service Provider on ruby-saml (SP-initiated, HTTP-POST Response).
# Signature verification is left ON (a normal deployment). One protected page /app prints the signed-in
# account as JSON so the app-level outcome is observable. Served by WEBrick (no framework).
# The only thing that differs between deployments is the ruby-saml release (set in the Gemfile/image).
require 'webrick'
require 'securerandom'
require 'json'
require 'base64'
require 'onelogin/ruby-saml'

CID   = ENV['CID']        # SP entityID == Keycloak clientId
IDP   = ENV['IDP_SSO']    # Keycloak SAML SSO URL
ACS   = ENV['ACS']        # http://localhost:<port>/acs
CERT  = ENV['IDP_CERT']   # realm signing certificate, base64 DER (no PEM headers)
PORT  = (ENV['PORT'] || '9942').to_i
RELAY = ENV['RELAY'] || 'rs-relay-state'

def settings
  s = OneLogin::RubySaml::Settings.new
  s.assertion_consumer_service_url = ACS
  s.issuer = CID
  s.idp_sso_target_url = IDP
  s.idp_cert = "-----BEGIN CERTIFICATE-----\n" + CERT.scan(/.{1,64}/).join("\n") + "\n-----END CERTIFICATE-----\n"
  s.soft = true
  s.security[:authn_requests_signed] = false
  s.security[:want_assertions_signed] = true
  s.security[:digest_method] = XMLSecurity::Document::SHA256
  s.security[:signature_method] = XMLSecurity::Document::RSA_SHA256
  s
end

SESS = {}   # sid -> username (in-memory)

server = WEBrick::HTTPServer.new(BindAddress: '0.0.0.0', Port: PORT,
                                 Logger: WEBrick::Log.new($stderr, WEBrick::Log::WARN),
                                 AccessLog: [])

server.mount_proc '/login' do |req, res|
  r = OneLogin::RubySaml::Authrequest.new
  url = r.create(settings, 'RelayState' => RELAY)
  res.status = 302
  res['Location'] = url
end

server.mount_proc '/acs' do |req, res|
  params = WEBrick::HTTPUtils.parse_query(req.body.to_s)
  saml = params['SAMLResponse']
  resp = OneLogin::RubySaml::Response.new(saml, settings: settings)
  ok = false
  begin
    ok = resp.is_valid?
  rescue => e
    ok = false
  end
  if ok && resp.name_id
    sid = SecureRandom.hex(16)
    SESS[sid] = resp.name_id.to_s
    res.status = 302
    res['Set-Cookie'] = "sid=#{sid}; Path=/"
    res['Location'] = '/app'
  else
    res.status = 401
    res['Content-Type'] = 'text/plain'
    res.body = 'access rejected: ' + (resp.errors.join('; ') rescue 'invalid')
  end
end

server.mount_proc '/app' do |req, res|
  sid = (req['Cookie'].to_s[/sid=([0-9a-f]+)/, 1])
  res['Content-Type'] = 'application/json'
  if sid && SESS[sid]
    res.body = JSON.generate(authenticated: 'True', username: SESS[sid])
  else
    res.body = JSON.generate(authenticated: 'False')
  end
end

trap('INT') { server.shutdown }
trap('TERM') { server.shutdown }
server.start
