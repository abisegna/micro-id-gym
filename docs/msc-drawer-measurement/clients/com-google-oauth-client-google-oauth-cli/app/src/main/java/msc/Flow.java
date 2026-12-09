package msc;

import java.util.List;

import com.google.api.client.auth.oauth2.AuthorizationCodeFlow;
import com.google.api.client.auth.oauth2.BearerToken;
import com.google.api.client.http.BasicAuthentication;
import com.google.api.client.http.GenericUrl;
import com.google.api.client.http.javanet.NetHttpTransport;
import com.google.api.client.json.gson.GsonFactory;
import com.google.api.client.util.store.MemoryDataStoreFactory;

// Shared settings for the two servlets, as in the class Javadoc samples of
// AbstractAuthorizationCodeServlet / AbstractAuthorizationCodeCallbackServlet (jakarta variant).
final class Flow {
  static final String BASE = "http://localhost:8080/realms/msc-study/protocol/openid-connect";
  static final String CLIENT_ID = "msc-m-com-google-oauth-client-google-oauth-cli";
  static final String REDIRECT = "http://localhost:4150/oauth2callback";

  static AuthorizationCodeFlow build() throws java.io.IOException {
    return new AuthorizationCodeFlow.Builder(BearerToken.authorizationHeaderAccessMethod(),
        new NetHttpTransport(),
        GsonFactory.getDefaultInstance(),
        new GenericUrl(BASE + "/token"),
        new BasicAuthentication(CLIENT_ID, System.getenv("CLIENT_SECRET")),
        CLIENT_ID,
        BASE + "/auth")
        .setScopes(List.of("openid", "email", "profile"))
        .setDataStoreFactory(MemoryDataStoreFactory.getDefaultInstance())
        .build();
  }

  private Flow() {}
}
