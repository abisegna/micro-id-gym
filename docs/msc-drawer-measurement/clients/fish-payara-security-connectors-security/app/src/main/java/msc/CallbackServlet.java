package msc;

import java.io.IOException;

import jakarta.inject.Inject;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import fish.payara.security.oauth2.api.OAuth2AccessToken;

// Redirect URI resource, as in the documentation: the mechanism handles code/state before this runs.
@WebServlet("/callback")
public class CallbackServlet extends HttpServlet {
  @Inject
  OAuth2AccessToken token;

  @Override
  protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
    resp.setContentType("text/html");
    boolean ok = req.getUserPrincipal() != null && token.getAccessToken() != null;
    resp.getWriter().print(ok ? "<p>Login completed.</p>" : "<p>Not logged in.</p>");
  }
}
