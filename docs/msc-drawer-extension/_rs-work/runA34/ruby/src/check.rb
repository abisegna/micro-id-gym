# Offline ruby-saml validator: reads a SAMLResponse XML file (decoded) from ARGV[0], validates with the SP
# settings, prints is_valid?, collected errors, and the name_id that would be served. Env: CID, IDP_SSO, ACS, IDP_CERT.
require 'onelogin/ruby-saml'
CID=ENV['CID']; IDP=ENV['IDP_SSO']; ACS=ENV['ACS']; CERT=ENV['IDP_CERT']
s=OneLogin::RubySaml::Settings.new
s.assertion_consumer_service_url=ACS; s.issuer=CID; s.idp_sso_target_url=IDP
s.idp_cert="-----BEGIN CERTIFICATE-----\n"+CERT.scan(/.{1,64}/).join("\n")+"\n-----END CERTIFICATE-----\n"
s.soft=true
s.security[:want_assertions_signed]=true
xml=File.read(ARGV[0])
r=OneLogin::RubySaml::Response.new(xml, settings: s)
def r.validate_conditions; true; end
def r.validate_subject_confirmation; true; end
def r.validate_session_expiration; true; end
valid=false
begin; valid=r.is_valid?(true); rescue=>e; puts "EXC #{e.class}: #{e.message}"; end
puts "VALID=#{valid}"
puts "NAMEID=#{(r.name_id rescue 'ERR').inspect}"
puts "SIGNED_ELEMENT_ID=#{(r.document.signed_element_id rescue 'ERR').inspect}"
puts "ERRORS=#{r.errors.inspect}"
