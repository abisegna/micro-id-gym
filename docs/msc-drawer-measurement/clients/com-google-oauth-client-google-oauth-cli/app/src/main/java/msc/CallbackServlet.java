package msc;

import java.io.IOException;

import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import com.google.api.client.auth.oauth2.AuthorizationCodeFlow;
import com.google.api.client.auth.oauth2.AuthorizationCodeResponseUrl;
import com.google.api.client.auth.oauth2.Credential;
import com.google.api.client.extensions.servlet.auth.oauth2.jakarta.AbstractAuthorizationCodeCallbackServlet;

// /oauth2callback: the library reads the code and sends the token request (it does not read state).
public class CallbackServlet extends AbstractAuthorizationCodeCallbackServlet {
  @Override
  protected void onSuccess(HttpServletRequest req, HttpServletResponse resp, Credential credential) throws IOException {
    resp.sendRedirect("/protected");
  }

  @Override
  protected void onError(HttpServletRequest req, HttpServletResponse resp, AuthorizationCodeResponseUrl errorResponse)
      throws IOException {
    resp.setStatus(400);
    resp.getWriter().print("<p>Authorization error: " + errorResponse.getError() + "</p>");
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
