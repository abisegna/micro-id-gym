package com.msc;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.Customizer;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@SpringBootApplication
@RestController
public class RsApplication {
    public static void main(String[] args) {
        SpringApplication.run(RsApplication.class, args);
    }

    @GetMapping("/app")
    public String app() {
        return "resource-served";
    }

    // Reconstruction of GHSA-cvc6-q2cp-2xhw: the decoder is built with
    // withIssuerLocation(...).build() and NO separate issuer validator is configured.
    // In the affected releases this leaves issuer validation off; the fix restores it.
    @Bean
    public JwtDecoder jwtDecoder() {
        String issuer = System.getenv("IDP_ISSUER");
        return NimbusJwtDecoder.withIssuerLocation(issuer).build();
    }

    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        http
            .authorizeHttpRequests(a -> a.anyRequest().authenticated())
            .oauth2ResourceServer(o -> o.jwt(Customizer.withDefaults()));
        return http.build();
    }
}
