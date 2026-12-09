package msc;

import jakarta.enterprise.context.ApplicationScoped;

import fish.payara.security.annotations.OAuth2AuthenticationDefinition;

// As in the Payara "OAuth2 Support" documentation example. The client secret placeholder is overridden by the
// MicroProfile Config key payara.security.oauth2.clientSecret (env PAYARA_SECURITY_OAUTH2_CLIENTSECRET).
@ApplicationScoped
@OAuth2AuthenticationDefinition(
    authEndpoint = "http://localhost:8080/realms/msc-study/protocol/openid-connect/auth",
    tokenEndpoint = "http://localhost:8080/realms/msc-study/protocol/openid-connect/token",
    clientId = "msc-m-fish-payara-security-connectors-security",
    clientSecret = "set-by-mp-config",
    redirectURI = "http://localhost:4160/callback",
    scope = "openid")
public class SecurityBean {
}
