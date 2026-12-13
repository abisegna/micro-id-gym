package com.msc;

import org.apache.camel.main.Main;
import org.apache.camel.builder.RouteBuilder;
import org.apache.camel.component.keycloak.security.KeycloakSecurityPolicy;

public class App {
    public static void main(String[] args) throws Exception {
        final int port = Integer.parseInt(System.getenv().getOrDefault("RS_PORT", "12271"));
        Main main = new Main();
        main.configure().httpServer().withEnabled(true).withPort(port).withHost("127.0.0.1");
        main.configure().addRoutesBuilder(new RouteBuilder() {
            @Override
            public void configure() {
                KeycloakSecurityPolicy policy = new KeycloakSecurityPolicy();
                policy.setServerUrl(System.getenv("KC_SERVER"));
                policy.setRealm(System.getenv("KC_REALM"));
                policy.setClientId("cli");
                policy.setAllowTokenFromHeader(true);
                try { policy.getClass().getMethod("setAutoFetchPublicKey", boolean.class).invoke(policy, true); } catch (Exception e) { /* not in this release */ }
                policy.setUsername("alice");
                policy.setPassword("password");
                policy.setUseResourceOwnerPasswordCredentials(true);
                String roles = System.getenv("REQUIRED_ROLES");
                if (roles != null && !roles.isEmpty()) {
                    policy.setRequiredRoles(roles);
                }
                getCamelContext().getRegistry().bind("kcPolicy", policy);
                from("platform-http:/api?httpMethodRestrict=GET")
                    .policy(policy)
                    .setBody(constant("resource-served"));
            }
        });
        main.run();
    }
}
