# Routing code around gitlab-omniauth-openid-connect 0.10.1 (README "Usage", options as documented there), in Sinatra.
# The strategy creates and checks state and nonce itself (session keys omniauth.state / omniauth.nonce).
require 'sinatra'
require 'omniauth'
require 'omniauth_openid_connect'

BASE = ENV.fetch('BASE_URL')                       # http://localhost:4142
ISSUER = ENV.fetch('OIDC_ISSUER')                  # http://localhost:8080/realms/msc-study

set :server, 'webrick'
set :bind, '0.0.0.0'
set :port, Integer(ENV.fetch('PORT'))
enable :sessions

# Plain-HTTP IdP: discovery builds https:// URLs unless the swd url_builder is http (swd lib/swd.rb).
SWD.url_builder = URI::HTTP
OmniAuth.config.full_host = BASE
# The requests-based driver cannot submit a form: allow GET on /auth/openid_connect (OmniAuth wiki, CVE-2015-9284).
OmniAuth.config.allowed_request_methods = %i[get post]
OmniAuth.config.silence_get_warning = true

use OmniAuth::Builder do
  provider :openid_connect, {
    name: :openid_connect,
    issuer: ISSUER,
    discovery: true,
    scope: %i[openid email profile],
    response_type: :code,
    client_options: {
      scheme: 'http',
      host: 'localhost',
      port: 8080,
      identifier: ENV.fetch('OIDC_CLIENT_ID'),
      secret: ENV.fetch('OIDC_CLIENT_SECRET'),
      redirect_uri: "#{BASE}/auth/openid_connect/callback",
    },
  }
end

get '/' do
  '<a href="/auth/openid_connect">Log in</a>'
end

get '/auth/openid_connect/callback' do
  auth = request.env['omniauth.auth']
  session[:user] = { 'sub' => auth.uid, 'email' => auth.info.email }
  redirect '/profile'
end

get '/auth/failure' do
  status 401
  "login failed: #{Rack::Utils.escape_html(params[:message].to_s)}"
end

get '/profile' do
  halt 401, 'not logged in' unless session[:user]
  "logged in: #{Rack::Utils.escape_html(session[:user]['email'].to_s)} (sub #{Rack::Utils.escape_html(session[:user]['sub'].to_s)})"
end
