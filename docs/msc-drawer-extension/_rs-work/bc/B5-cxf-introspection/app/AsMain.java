package demo;

import java.nio.charset.StandardCharsets;
import java.security.Principal;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import jakarta.ws.rs.container.ContainerRequestContext;
import jakarta.ws.rs.container.ContainerRequestFilter;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.core.SecurityContext;
import org.apache.cxf.jaxrs.JAXRSServerFactoryBean;
import org.apache.cxf.rs.security.oauth2.common.Client;
import org.apache.cxf.rs.security.oauth2.common.ServerAccessToken;
import org.apache.cxf.rs.security.oauth2.common.UserSubject;
import org.apache.cxf.rs.security.oauth2.grants.code.AbstractAuthorizationCodeDataProvider;
import org.apache.cxf.rs.security.oauth2.grants.code.ServerAuthorizationCodeGrant;
import org.apache.cxf.rs.security.oauth2.provider.OAuthJSONProvider;
import org.apache.cxf.rs.security.oauth2.provider.OAuthServiceException;
import org.apache.cxf.rs.security.oauth2.services.TokenIntrospectionService;
import org.apache.cxf.rs.security.oauth2.tokens.bearer.BearerAccessToken;
import org.apache.cxf.rs.security.oauth2.tokens.refresh.RefreshToken;

/**
 * Apache CXF TokenIntrospectionService with its default settings (adapted from backlog/item3-cxf/AsMain.java to
 * CXF 4 / jakarta). Deployment values come from the environment. One registered confidential client (the protected
 * resource that introspects) and one access token issued before the start. A request filter validates HTTP Basic
 * credentials when the request carries them and sets the principal, as a container authentication would; a request
 * without credentials is passed on, so that the service's own check (blockUnauthorizedRequests, on by default) is
 * what answers it: this is the deployment the advisory describes ("someone forgot to enable authentication").
 */
public class AsMain {
    static final Map<String, Client> CLIENTS = new ConcurrentHashMap<>();
    static final Map<String, ServerAccessToken> ACCESS = new ConcurrentHashMap<>();

    static class MemoryProvider extends AbstractAuthorizationCodeDataProvider {
        @Override protected void saveAccessToken(ServerAccessToken t) { ACCESS.put(t.getTokenKey(), t); }
        @Override protected void saveRefreshToken(RefreshToken t) { }
        @Override protected void doRevokeAccessToken(ServerAccessToken t) { ACCESS.remove(t.getTokenKey()); }
        @Override protected void doRevokeRefreshToken(RefreshToken t) { }
        @Override protected RefreshToken getRefreshToken(String key) { return null; }
        @Override protected Client doGetClient(String clientId) { return CLIENTS.get(clientId); }
        @Override protected void doRemoveClient(Client c) { CLIENTS.remove(c.getClientId()); }
        @Override public ServerAccessToken getAccessToken(String key) throws OAuthServiceException { return ACCESS.get(key); }
        @Override public ServerAuthorizationCodeGrant removeCodeGrant(String code) { return null; }
        @Override public List<ServerAuthorizationCodeGrant> getCodeGrants(Client c, UserSubject s) { return new ArrayList<>(); }
        @Override public List<ServerAccessToken> getAccessTokens(Client c, UserSubject s) { return new ArrayList<>(ACCESS.values()); }
        @Override public void setClient(Client c) { CLIENTS.put(c.getClientId(), c); }
        @Override public List<Client> getClients(UserSubject s) { return new ArrayList<>(CLIENTS.values()); }
        @Override public List<RefreshToken> getRefreshTokens(Client c, UserSubject s) { return new ArrayList<>(); }
    }

    static class AuthFilter implements ContainerRequestFilter {
        @Override public void filter(ContainerRequestContext ctx) {
            String auth = ctx.getHeaderString("Authorization");
            if (auth == null) return;                       // no credentials: left to the service
            boolean ok = false;
            String name = null;
            if (auth.startsWith("Basic ")) {
                String decoded = new String(Base64.getDecoder().decode(auth.substring(6).trim()), StandardCharsets.UTF_8);
                int c = decoded.indexOf(':');
                name = c < 0 ? decoded : decoded.substring(0, c);
                Client cl = CLIENTS.get(name);
                ok = c >= 0 && cl != null && cl.getClientSecret().equals(decoded.substring(c + 1));
            }
            if (!ok) { ctx.abortWith(Response.status(401).header("WWW-Authenticate", "Basic").build()); return; }
            final String principal = name;
            final Principal p = () -> principal;
            org.apache.cxf.phase.PhaseInterceptorChain.getCurrentMessage().put(org.apache.cxf.security.SecurityContext.class.getName(),
                    new org.apache.cxf.security.SecurityContext() {
                        @Override public Principal getUserPrincipal() { return p; }
                        @Override public boolean isUserInRole(String role) { return false; }
                    });
            ctx.setSecurityContext(new SecurityContext() {
                @Override public Principal getUserPrincipal() { return p; }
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
        Client rs = new Client(env("RS_ID"), env("RS_SECRET"), true, env("RS_ID"));
        CLIENTS.put(rs.getClientId(), rs);
        BearerAccessToken t = new BearerAccessToken(rs, env("ACCESS_TOKEN"), 3600L, System.currentTimeMillis() / 1000);
        t.setSubject(new UserSubject("alice"));
        ACCESS.put(t.getTokenKey(), t);
        MemoryProvider provider = new MemoryProvider();
        TokenIntrospectionService intro = new TokenIntrospectionService();   // default settings
        intro.setDataProvider(provider);
        JAXRSServerFactoryBean sf = new JAXRSServerFactoryBean();
        sf.setAddress(base);
        sf.setServiceBeans(Arrays.asList(intro));
        sf.setProviders(Arrays.asList(new OAuthJSONProvider(), new AuthFilter()));
        sf.create();
        System.out.println("cxf introspection service listening at " + base);
        Thread.currentThread().join();
    }
}
