package probe;
import com.nimbusds.jwt.JWT;
import com.nimbusds.jwt.JWTParser;
import com.nimbusds.openid.connect.sdk.op.OIDCProviderMetadata;
import org.pac4j.oidc.config.OidcConfiguration;
import org.pac4j.oidc.profile.creator.TokenValidator;
import java.util.Base64;

/** Confirms, for a given pac4j-oidc configuration profile, whether the TokenValidator can be BUILT (the 5.3.1 fix is a
 *  fail-closed start-up refusal) and whether it ACCEPTS an alg:none ID Token. No HTTP, no JWKS fetch needed for none. */
public class Probe {
    public static void main(String[] a) throws Exception {
        String profile = a[0];                      // rs256-code | code-unsigned | idtoken-unsigned
        OidcConfiguration cfg = new OidcConfiguration();
        cfg.setClientId("rp");
        String md = "{\"issuer\":\"http://idalg-idp\",\"jwks_uri\":\"http://127.0.0.1:1/jwks.json\","
            + "\"response_types_supported\":[\"code\",\"id_token\"],\"subject_types_supported\":[\"public\"],"
            + "\"id_token_signing_alg_values_supported\":[\"RS256\",\"none\"],"
            + "\"authorization_endpoint\":\"http://idalg-idp/authorize\",\"token_endpoint\":\"http://idalg-idp/token\"}";
        cfg.setProviderMetadata(OIDCProviderMetadata.parse(md));
        if (profile.equals("rs256-code")) cfg.setPreferredJwsAlgorithm(com.nimbusds.jose.JWSAlgorithm.RS256);
        if (profile.contains("unsigned")) cfg.setAllowUnsignedIdTokens(true);
        if (profile.contains("idtoken")) cfg.setResponseType("id_token"); else cfg.setResponseType("code");
        TokenValidator v;
        try { v = new TokenValidator(cfg); }
        catch (Throwable t) { System.out.println(profile + " | STARTUP=FAIL | " + t.getClass().getSimpleName()+": "+t.getMessage()); return; }
        System.out.println(profile + " | STARTUP=OK");
        String h = Base64.getUrlEncoder().withoutPadding().encodeToString("{\"alg\":\"none\",\"typ\":\"JWT\"}".getBytes());
        long exp = System.currentTimeMillis()/1000 + 3600;
        String p = Base64.getUrlEncoder().withoutPadding().encodeToString(("{\"iss\":\"http://idalg-idp\",\"sub\":\"alice\",\"aud\":\"rp\",\"iat\":"+(exp-3600)+",\"exp\":"+exp+"}").getBytes());
        JWT jwt = JWTParser.parse(h + "." + p + ".");
        try { v.validate(jwt, null); System.out.println(profile + " | NONE_TOKEN=ACCEPT"); }
        catch (Throwable t) { System.out.println(profile + " | NONE_TOKEN=REJECT | " + t.getClass().getSimpleName()+": "+t.getMessage()); }
    }
}
