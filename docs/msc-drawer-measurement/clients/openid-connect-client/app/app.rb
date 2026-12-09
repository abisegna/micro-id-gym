# Routing code around openid_connect_client 0.1.6, following its README and example.rb (NYNY replaced by Sinatra).
# The library creates state and nonce in oidc.state; as in the README the app keeps that hash in the session
# (session[:state] = oidc.state) and gives it back; the library compares the state in authenticate().
require 'json'
require 'sinatra'
require 'rack/session/pool'
require 'openid_connect_client'

BASE = ENV.fetch('BASE_URL')                       # http://localhost:4156
ISSUER = ENV.fetch('OIDC_ISSUER')                  # http://localhost:8080/realms/msc-study

set :server, 'webrick'
set :bind, '0.0.0.0'
set :port, Integer(ENV.fetch('PORT'))
# oidc.state also holds the whole discovery document (> 4 KB): server-side session instead of a cookie session.
set :session_store, Rack::Session::Pool
enable :sessions

helpers do
  def get_client(params = nil)
    oidc = OpenIDConnectClient::Client.new(ISSUER, ENV.fetch('OIDC_CLIENT_ID'), ENV.fetch('OIDC_CLIENT_SECRET'))
    oidc.well_known_config_url = "#{ISSUER}/.well-known/openid-configuration"
    oidc.redirect_url = "#{BASE}/callback"
    oidc.scopes = 'openid email profile'

    oidc.state = session[:state]
    oidc.params = params if params

    oidc
  end
end

get '/' do
  '<a href="/login">Log in</a>'
end

get '/login' do
  oidc = get_client
  oidc.authorize

  session[:state] = oidc.state
  redirect oidc.auth_endpoint
end

get '/callback' do
  oidc = get_client(params)
  begin
    ok = oidc.authenticate
    halt 401, 'login failed: no code' unless ok
    session[:user] = { 'sub' => oidc.get('sub'), 'email' => oidc.get('email') }
  rescue OpenIDConnectClient::OpenIDConnectClientException, StandardError => e
    halt 401, "login failed: #{Rack::Utils.escape_html(e.class.name)}: #{Rack::Utils.escape_html(e.message.to_s)}"
  end
  redirect '/profile'
end

get '/profile' do
  halt 401, 'not logged in' unless session[:user]
  "logged in: #{Rack::Utils.escape_html(session[:user]['email'].to_s)} (sub #{Rack::Utils.escape_html(session[:user]['sub'].to_s)})"
end
