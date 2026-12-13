package com.msc;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.security.oauth2.config.annotation.web.configuration.EnableResourceServer;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Minimal Spring Boot 1.5 OAuth2 Resource Server using the Spring Cloud SSO Connector
 * (CVE-2018-1256). The resource server reads JWT access tokens with a JwkTokenStore keyed on
 * security.oauth2.resource.jwk.key-set-uri. When the connector's IssuerCheckConfiguration is
 * active (fixed 2.1.3 under these properties), that TokenStore carries an IssuerClaimVerifier
 * and the token's iss is validated against the SSO service's issuer; in the affected 2.1.2 the
 * IssuerCheckConfiguration is gated on an unset property, so no issuer verification is wired.
 */
@SpringBootApplication
@EnableResourceServer
public class RsApplication {
    public static void main(String[] args) {
        SpringApplication.run(RsApplication.class, args);
    }

    @RestController
    static class AppController {
        @GetMapping("/app")
        public String app() {
            return "resource-ok";
        }
    }
}
