# Minimal OmniAuth-SAML Service Provider (SP-initiated). Routes mirror the ruby harness: /login starts the SAML
# request phase, /acs is the ACS (OmniAuth callback), /app prints the signed-in account. The vulnerable code
# under test is omniauth-saml (+ the ruby-saml it bundles). Signature verification is ON.
require 'webrick'
require 'rack'
require 'json'
require 'omniauth'
require 'omniauth-saml'

CID  = ENV['CID']
IDP  = ENV['IDP_SSO']
ACS  = ENV['ACS']            # http://localhost:PORT/acs
CERT = ENV['IDP_CERT']
PORT = (ENV['PORT'] || '11702').to_i
PEM  = "-----BEGIN CERTIFICATE-----\n" + CERT.scan(/.{1,64}/).join("\n") + "\n-----END CERTIFICATE-----\n"

OmniAuth.config.allowed_request_methods = [:get, :post]
OmniAuth.config.silence_get_warning = true if OmniAuth.config.respond_to?(:silence_get_warning=)
OmniAuth.config.logger = Logger.new($stderr)
OmniAuth.config.request_validation_phase = nil if OmniAuth.config.respond_to?(:request_validation_phase=)
OmniAuth.config.on_failure = proc { |env|
  [401, {'Content-Type' => 'text/plain'}, ['auth failure: ' + env['omniauth.error'].to_s + ' ' + env['omniauth.error.type'].to_s]]
}

SESS = {}

app = Rack::Builder.new do
  use Rack::Session::Cookie, key: 'rack.session', secret: (ENV['APP_SECRET'] || 'x' * 64) + ('y' * 64)
  use OmniAuth::Builder do
    provider :saml,
      :assertion_consumer_service_url => ACS,
      :issuer                         => CID,
      :idp_sso_target_url             => IDP,
      :idp_sso_service_url            => IDP,
      :idp_cert                       => PEM,
      :name_identifier_format         => 'urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified',
      :security                       => { :want_assertions_signed => true },
      :request_path                   => '/login',
      :callback_path                  => '/acs'
  end
  run lambda { |env|
    req = Rack::Request.new(env)
    case req.path
    when '/app'
      sid = req.cookies['sid']
      if sid && SESS[sid]
        [200, {'Content-Type' => 'application/json'}, [JSON.generate(authenticated: 'True', username: SESS[sid])]]
      else
        [200, {'Content-Type' => 'application/json'}, [JSON.generate(authenticated: 'False')]]
      end
    when '/acs'
      auth = env['omniauth.auth']
      if auth && auth['uid']
        sid = SecureRandom.hex(16) rescue (require 'securerandom'; SecureRandom.hex(16))
        SESS[sid] = auth['uid'].to_s
        [302, {'Content-Type' => 'text/plain', 'Set-Cookie' => "sid=#{sid}; Path=/", 'Location' => '/app'}, ['ok']]
      else
        [401, {'Content-Type' => 'text/plain'}, ['no auth']]
      end
    else
      [404, {'Content-Type' => 'text/plain'}, ['nf']]
    end
  }
end.to_app

require 'securerandom'
Rack::Handler::WEBrick.run(app, BindAddress: '0.0.0.0', Port: PORT, Logger: WEBrick::Log.new($stderr, WEBrick::Log::WARN), AccessLog: [])
