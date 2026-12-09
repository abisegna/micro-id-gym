package msc;

import java.io.IOException;

import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import com.google.api.client.auth.oauth2.AuthorizationCodeFlow;
import com.google.api.client.extensions.servlet.auth.oauth2.jakarta.AbstractAuthorizationCodeServlet;

// /protected: without a stored credential the library redirects to the authorization endpoint; with one, doGet runs.
public class MainServlet extends AbstractAuthorizationCodeServlet {
  @Override
  protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
    resp.setContentType("text/html");
    resp.getWriter().print("<p>msc-protected-ok: logged in (access token stored).</p>");
  }

  @Override
  protected String getRedirectUri(HttpServletRequest req) {
    return Flow.REDIRECT;
  }

  @Override
  protected AuthorizationCodeFlow initializeFlow() throws IOException {
    return Flow.build();
  }

  @Override
  protected String getUserId(HttpServletRequest req) throws ServletException, IOException {
    return req.getSession(true).getId();
  }
}
