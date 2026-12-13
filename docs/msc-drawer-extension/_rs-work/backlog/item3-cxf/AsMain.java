package demo;

import java.nio.charset.StandardCharsets;
import java.security.Principal;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import javax.ws.rs.container.ContainerRequestContext;
import javax.ws.rs.container.ContainerRequestFilter;
import javax.ws.rs.core.Response;
import javax.ws.rs.core.SecurityContext;
import org.apache.cxf.jaxrs.JAXRSServerFactoryBean;
import org.apache.cxf.rs.security.oauth2.common.Client;
import org.apache.cxf.rs.security.oauth2.common.ServerAccessToken;
import org.apache.cxf.rs.security.oauth2.common.UserSubject;
import org.apache.cxf.rs.security.oauth2.grants.code.AbstractAuthorizationCodeDataProvider;
import org.apache.cxf.rs.security.oauth2.grants.code.AuthorizationCodeGrantHandler;
import org.apache.cxf.rs.security.oauth2.grants.code.ServerAuthorizationCodeGrant;
import org.apache.cxf.rs.security.oauth2.provider.OAuthJSONProvider;
import org.apache.cxf.rs.security.oauth2.provider.OAuthServiceException;
import org.apache.cxf.rs.security.oauth2.services.AccessTokenService;
import org.apache.cxf.rs.security.oauth2.services.AuthorizationCodeGrantService;
import org.apache.cxf.rs.security.oauth2.tokens.refresh.RefreshToken;

/**
 * Authorization server under test (Apache CXF OAuth 2.0 services). Deployment values come from the environment.
 * Clients A (victim) and B (attacker, also a registered confidential client). The token endpoint's client
 * authentication is established by a request filter (HTTP Basic, validated against the registered secrets), which
 * sets the security context principal, as a container authentication would: the path of CXF that CVE-2019-12419 is in
 * is taken when the request has an authenticated principal.
 */
public class AsMain {
    static final Map<String, Client> CLIENTS = new ConcurrentHashMap<>();
    static final Map<String, ServerAccessToken> ACCESS = new ConcurrentHashMap<>();
    static final Map<String, RefreshToken> REFRESH = new ConcurrentHashMap<>();
    static final Map<String, ServerAuthorizationCodeGrant> CODES = new ConcurrentHashMap<>();

    /** In-memory data provider (the CXF samples use EHCache or JPA; these are not needed for the test). */
    static class MemoryProvider extends AbstractAuthorizationCodeDataProvider {
        @Override protected void saveAccessToken(ServerAccessToken t) { ACCESS.put(t.getTokenKey(), t); }
        @Override protected void saveRefreshToken(RefreshToken t) { REFRESH.put(t.getTokenKey(), t); }
        @Override protected void doRevokeAccessToken(ServerAccessToken t) { ACCESS.remove(t.getTokenKey()); }
        @Override protected void doRevokeRefreshToken(RefreshToken t) { REFRESH.remove(t.getTokenKey()); }
        @Override protected RefreshToken getRefreshToken(String key) { return REFRESH.get(key); }
        @Override protected Client doGetClient(String clientId) { return CLIENTS.get(clientId); }
        @Override protected void doRemoveClient(Client c) { CLIENTS.remove(c.getClientId()); }
        @Override public ServerAccessToken getAccessToken(String key) throws OAuthServiceException { return ACCESS.get(key); }
        @Override public ServerAuthorizationCodeGrant createCodeGrant(org.apache.cxf.rs.security.oauth2.grants.code.AuthorizationCodeRegistration reg)
                throws OAuthServiceException {
            ServerAuthorizationCodeGrant g = super.createCodeGrant(reg);
            CODES.put(g.getCode(), g);
            return g;
        }
        @Override public ServerAuthorizationCodeGrant removeCodeGrant(String code) { return CODES.remove(code); }
        @Override public List<ServerAuthorizationCodeGrant> getCodeGrants(Client c, UserSubject s) {
            List<ServerAuthorizationCodeGrant> l = new ArrayList<>();
            for (ServerAuthorizationCodeGrant g : CODES.values()) if (c == null || c.getClientId().equals(g.getClient().getClientId())) l.add(g);
            return l;
        }
        @Override public List<ServerAccessToken> getAccessTokens(Client c, UserSubject s) { return new ArrayList<>(); }
        @Override public void setClient(Client c) { CLIENTS.put(c.getClientId(), c); }
        @Override public List<Client> getClients(UserSubject s) { return new ArrayList<>(CLIENTS.values()); }
        @Override public List<RefreshToken> getRefreshTokens(Client c, UserSubject s) { return new ArrayList<>(); }
    }

    /** Establishes the authenticated principal: the resource owner at /authorize, the client at /token (Basic). */
    static class AuthFilter implements ContainerRequestFilter {
        final String user, password;
        AuthFilter(String user, String password) { this.user = user; this.password = password; }
        @Override public void filter(ContainerRequestContext ctx) {
            String path = ctx.getUriInfo().getPath();
            String auth = ctx.getHeaderString("Authorization");
            if (auth == null || !auth.startsWith("Basic ")) { ctx.abortWith(Response.status(401).header("WWW-Authenticate", "Basic").build()); return; }
            String decoded = new String(Base64.getDecoder().decode(auth.substring(6).trim()), StandardCharsets.UTF_8);
            int c = decoded.indexOf(':');
            String name = decoded.substring(0, c), secret = decoded.substring(c + 1);
            boolean ok;
            if (path.contains("authorize")) ok = user.equals(name) && password.equals(secret);
            else {
                Client cl = CLIENTS.get(name);
                ok = cl != null && cl.getClientSecret().equals(secret);
            }
            if (!ok) { ctx.abortWith(Response.status(401).header("WWW-Authenticate", "Basic").build()); return; }
            final String principal = name;
            // CXF reads the authenticated user of the authorization endpoint from its own security context property
            final Principal cxfPrincipal = () -> principal;
            org.apache.cxf.phase.PhaseInterceptorChain.getCurrentMessage().put(org.apache.cxf.security.SecurityContext.class.getName(),
                    new org.apache.cxf.security.SecurityContext() {
                        @Override public Principal getUserPrincipal() { return cxfPrincipal; }
                        @Override public boolean isUserInRole(String role) { return false; }
                    });
            ctx.setSecurityContext(new SecurityContext() {
                @Override public Principal getUserPrincipal() { return () -> principal; }
                @Override public boolean isUserInRole(String role) { return false; }
                @Override public boolean isSecure() { return false; }
                @Override public String getAuthenticationScheme() { return "BASIC"; }
            });
        }
    }

    static String env(String k) {
        String v = System.getenv(k);
        if (v == null) throw new IllegalStateException("missing " + k);
        return v;
    }

    public static void main(String[] args) throws Exception {
        String base = "http://localhost:" + env("AS_PORT") + "/";
        String redirect = env("REDIRECT_URI");
        for (String[] c : new String[][] {{env("CLIENT_A_ID"), env("CLIENT_A_SECRET")}, {env("CLIENT_B_ID"), env("CLIENT_B_SECRET")}}) {
            Client cl = new Client(c[0], c[1], true, c[0]);
            cl.setRedirectUris(Collections.singletonList(redirect));
            cl.setRegisteredScopes(Collections.singletonList("read"));
            CLIENTS.put(c[0], cl);
        }
        MemoryProvider provider = new MemoryProvider();
        provider.setSupportedScopes(Collections.singletonMap("read", "read"));
        AuthorizationCodeGrantService authz = new AuthorizationCodeGrantService();
        authz.setDataProvider(provider);
        authz.setScopesRequiringNoConsent(Collections.singletonList("read"));
        AccessTokenService token = new AccessTokenService();
        token.setDataProvider(provider);
        AuthorizationCodeGrantHandler handler = new AuthorizationCodeGrantHandler();
        handler.setDataProvider(provider);
        token.setGrantHandler(handler);
        JAXRSServerFactoryBean sf = new JAXRSServerFactoryBean();
        sf.setAddress(base);
        sf.setServiceBeans(Arrays.asList(authz, token));
        sf.setProviders(Arrays.asList(new OAuthJSONProvider(), new AuthFilter(env("AS_USER"), env("AS_PASSWORD"))));
        sf.create();
        System.out.println("cxf authorization server listening at " + base);
        Thread.currentThread().join();
    }
}
