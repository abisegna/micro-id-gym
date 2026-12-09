package msc;

import java.net.URI;
import java.security.SecureRandom;
import java.util.HexFormat;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

import jakarta.ws.rs.CookieParam;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.QueryParam;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.NewCookie;
import jakarta.ws.rs.core.Response;

import org.glassfish.grizzly.http.server.HttpServer;
import org.glassfish.jersey.client.oauth2.ClientIdentifier;
import org.glassfish.jersey.client.oauth2.OAuth2ClientSupport;
import org.glassfish.jersey.client.oauth2.OAuth2CodeGrantFlow;
import org.glassfish.jersey.client.oauth2.TokenResult;
import org.glassfish.jersey.grizzly2.httpserver.GrizzlyHttpServerFactory;
import org.glassfish.jersey.server.ResourceConfig;

// Routing only, following the Jersey user guide "Building OAuth 2 Authorization Flow" (security.xml at tag 4.0.3):
// the flow object creates the state in start() and checks it in finish(code, state). The app keeps one flow per
// browser (cookie "sid"), since the library has no session store.
@Path("/")
public class App {
  static final String BASE = "http://localhost:8080/realms/msc-study/protocol/openid-connect";
  static final String REDIRECT = "http://localhost:4136/cb";
  static final Map<String, OAuth2CodeGrantFlow> FLOWS = new ConcurrentHashMap<>();
  static final Set<String> LOGGED_IN = ConcurrentHashMap.newKeySet();
  static final SecureRandom RND = new SecureRandom();

  @GET
  @Produces(MediaType.TEXT_HTML)
  public String home() {
    return "<p>Jersey oauth2-client. <a href=\"/login\">Log in</a></p>";
  }

  @GET
  @Path("login")
  public Response login() {
    OAuth2CodeGrantFlow flow = OAuth2ClientSupport.authorizationCodeGrantFlowBuilder(
            new ClientIdentifier("msc-m-org-glassfish-jersey-security-oauth2-cli", System.getenv("CLIENT_SECRET")),
            BASE + "/auth", BASE + "/token")
        .redirectUri(REDIRECT)
        .scope("openid email profile")
        .build();
    String authorizationUri = flow.start();
    byte[] b = new byte[16];
    RND.nextBytes(b);
    String sid = HexFormat.of().formatHex(b);
    FLOWS.put(sid, flow);
    return Response.status(302).location(URI.create(authorizationUri))
        .cookie(new NewCookie.Builder("sid").value(sid).path("/").httpOnly(true).build()).build();
  }

  @GET
  @Path("cb")
  @Produces(MediaType.TEXT_HTML)
  public Response callback(@QueryParam("code") String code, @QueryParam("state") String state,
                           @CookieParam("sid") String sid) {
    OAuth2CodeGrantFlow flow = sid == null ? null : FLOWS.get(sid);
    if (flow == null) {
      return Response.status(400).entity("<p>No login in progress.</p>").build();
    }
    try {
      TokenResult t = flow.finish(code, state);
      if (t.getAccessToken() == null) {
        return Response.status(400).entity("<p>No access token.</p>").build();
      }
      LOGGED_IN.add(sid);
      return Response.ok("<p>Login completed.</p>").build();
    } catch (RuntimeException e) {
      return Response.status(400).entity("<p>Callback rejected by the library (" + e.getClass().getSimpleName() + ").</p>").build();
    }
  }

  @GET
  @Path("protected")
  @Produces(MediaType.TEXT_HTML)
  public Response protectedPage(@CookieParam("sid") String sid) {
    if (sid != null && LOGGED_IN.contains(sid)) {
      return Response.ok("<p>msc-protected-ok: logged in (access token obtained).</p>").build();
    }
    return Response.status(401).entity("<p>Not logged in.</p>").build();
  }

  public static void main(String[] args) throws Exception {
    HttpServer server = GrizzlyHttpServerFactory.createHttpServer(URI.create("http://0.0.0.0:4136/"),
        new ResourceConfig(App.class));
    Thread.currentThread().join();
  }
}
