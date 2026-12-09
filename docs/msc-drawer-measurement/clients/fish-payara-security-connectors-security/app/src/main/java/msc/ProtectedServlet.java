package msc;

import java.io.IOException;

import jakarta.servlet.annotation.HttpConstraint;
import jakarta.servlet.annotation.ServletSecurity;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

// Protected resource: an unauthenticated request makes the mechanism redirect to the authorization endpoint.
// "**" = any authenticated user (the OAuth2 identity store assigns no roles).
@WebServlet("/protected")
@ServletSecurity(@HttpConstraint(rolesAllowed = "**"))
public class ProtectedServlet extends HttpServlet {
  @Override
  protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
    resp.setContentType("text/html");
    resp.getWriter().print("<p>msc-protected-ok: logged in.</p>");
  }
}
