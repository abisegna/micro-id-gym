# Routing code around omniauth-oauth2-generic 0.2.8 (README "Usage", minimum configuration), in Sinatra.
# State is created and checked by omniauth-oauth2 (OmniAuth::Strategies::OAuth2, which OAuth2Generic subclasses).
require 'sinatra'
require 'omniauth'
require 'omniauth-oauth2-generic'

BASE = ENV.fetch('BASE_URL')                       # http://localhost:4128
IDP = ENV.fetch('OIDC_SITE')                       # http://localhost:8080
REALM = '/realms/msc-study/protocol/openid-connect'

set :server, 'webrick'
set :bind, '0.0.0.0'
set :port, Integer(ENV.fetch('PORT'))
enable :sessions

OmniAuth.config.full_host = BASE
# The requests-based driver cannot submit a form: allow GET on /auth/oauth2_generic (OmniAuth wiki, CVE-2015-9284).
OmniAuth.config.allowed_request_methods = %i[get post]
OmniAuth.config.silence_get_warning = true

use OmniAuth::Builder do
  provider :oauth2_generic,
           ENV.fetch('OIDC_CLIENT_ID'), ENV.fetch('OIDC_CLIENT_SECRET'),
           client_options: {
             site: IDP,
             authorize_url: "#{REALM}/auth",
             token_url: "#{REALM}/token",
             user_info_url: "#{REALM}/userinfo",
           },
           user_response_structure: {
             id_path: 'sub',
           },
           scope: 'openid email profile'
end

get '/' do
  '<a href="/auth/oauth2_generic">Log in</a>'
end

get '/auth/oauth2_generic/callback' do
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
