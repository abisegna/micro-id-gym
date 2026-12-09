package msc;

import java.security.Principal;

import org.mitre.openid.connect.model.OIDCAuthenticationToken;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseBody;

// Pages only: login and callback are both handled by OIDCAuthenticationFilter at /openid_connect_login.
@Controller
public class HomeController {
  @RequestMapping("/")
  @ResponseBody
  public String home() {
    return "<p>MITREid openid-connect-client. <a href=\"/openid_connect_login\">Log in</a></p>";
  }

  @RequestMapping("/user")
  @ResponseBody
  public String user(Principal p) {
    OIDCAuthenticationToken t = (OIDCAuthenticationToken) p;
    String name = t.getUserInfo() != null ? t.getUserInfo().getPreferredUsername() : t.getSub();
    return "<p>msc-protected-ok: logged in as " + name + "</p>";
  }
}
