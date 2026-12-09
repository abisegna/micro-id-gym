package msc;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

// Spring Boot's default security configuration (all requests authenticated, oauth2Login) is used unchanged:
// login starts at /oauth2/authorization/msc, the callback is /login/oauth2/code/msc; the library creates and
// checks state, nonce and PKCE. This file only adds the page shown after login.
@SpringBootApplication
@RestController
public class App {
  @GetMapping("/")
  public String home(@AuthenticationPrincipal OidcUser user) {
    return "<p>msc-protected-ok: logged in as " + user.getPreferredUsername() + " (" + user.getEmail() + ")</p>";
  }

  public static void main(String[] args) {
    SpringApplication.run(App.class, args);
  }
}
