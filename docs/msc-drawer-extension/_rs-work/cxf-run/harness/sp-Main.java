package sp;
import org.apache.cxf.jaxrs.JAXRSServerFactoryBean;
import org.apache.cxf.rs.security.saml.sso.RequestAssertionConsumerService;
import org.apache.cxf.rs.security.saml.sso.SamlRedirectBindingFilter;
import org.apache.cxf.rs.security.saml.sso.state.MemorySPStateManager;
import javax.ws.rs.GET;
import javax.ws.rs.Path;
import javax.ws.rs.Produces;
import javax.ws.rs.core.Context;
import javax.ws.rs.core.SecurityContext;

/** Minimal CXF JAX-RS SAML Web SSO Service Provider (cxf-rt-rs-security-sso-saml).
 *  Protected resource /app returns JSON {"username": <SAML subject served>}.
 *  ACS at /racs/sso (RequestAssertionConsumerService). Env: PORT, IDP_SSO, ISSUER, ACS. */
public final class Main {
  @Path("/")
  public static final class App {
    @GET @Produces("application/json")
    public String root(@Context SecurityContext sc) { return body(sc); }
    @GET @Path("me") @Produces("application/json")
    public String me(@Context SecurityContext sc) { return body(sc); }
    private static String body(SecurityContext sc) {
      String n = (sc != null && sc.getUserPrincipal() != null) ? sc.getUserPrincipal().getName() : "";
      return "{\"username\":\"" + n + "\"}";
    }
  }
  public static void main(String[] args) throws Exception {
    int port = Integer.parseInt(System.getenv().getOrDefault("PORT", "12451"));
    String base = "http://0.0.0.0:" + port;
    String idp = System.getenv().getOrDefault("IDP_SSO", "http://localhost:8080/realms/msc-rs-runa78/protocol/saml");
    String issuer = System.getenv().getOrDefault("ISSUER", "urn:runa78:cxf-sso-sp");
    String acs = System.getenv().getOrDefault("ACS", "http://localhost:" + port + "/racs/sso");
    MemorySPStateManager state = new MemorySPStateManager();

    SamlRedirectBindingFilter filter = new SamlRedirectBindingFilter();
    filter.setIdpServiceAddress(idp);
    filter.setAssertionConsumerServiceAddress(acs);
    filter.setIssuerId(issuer);
    filter.setStateProvider(state);
    filter.setSignRequest(false);
    filter.setAddWebAppContext(false);
    filter.setAddEndpointAddressToContext(false);

    RequestAssertionConsumerService racs = new RequestAssertionConsumerService();
    racs.setStateProvider(state);
    racs.setSupportBase64Encoding(true);
    racs.setSupportDeflateEncoding(false);
    racs.setEnforceKnownIssuer(false);
    racs.setEnforceAssertionsSigned(false);
    racs.setSignaturePropertiesFile("crypto.properties");

    JAXRSServerFactoryBean app = new JAXRSServerFactoryBean();
    app.setAddress(base + "/app");
    app.setServiceBean(new App());
    app.setProvider(filter);
    app.create();

    JAXRSServerFactoryBean r = new JAXRSServerFactoryBean();
    r.setAddress(base + "/racs");
    r.setServiceBean(racs);
    r.create();
    System.out.println("CXF SSO SP up on " + port + " cxf=" + org.apache.cxf.version.Version.getCompleteVersionString());
    Thread.currentThread().join();
  }
}
