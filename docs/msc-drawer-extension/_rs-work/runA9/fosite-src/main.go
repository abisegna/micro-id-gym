// Minimal OAuth2/OIDC authorization server on ory/fosite for CVE-2020-15222 (jti reuse in private_key_jwt
// client authentication). Deployment configuration only; fosite is used unmodified at the version in go.mod.
// One client uses token_endpoint_auth_method=private_key_jwt; the authorize endpoint issues codes with a fixed
// session (no login UI). The server serves the client's public JWKS at /jwks (read from JWKS_FILE).
package main

import (
	"crypto/rand"
	"crypto/rsa"
	"io/ioutil"
	"log"
	"net/http"
	"os"

	"github.com/ory/fosite"
	"github.com/ory/fosite/compose"
	"github.com/ory/fosite/storage"
)

func main() {
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	base := "http://localhost:" + port
	store := storage.NewMemoryStore()
	// Confidential client authenticating with private_key_jwt; its public keys are served at /jwks.
	store.Clients["msc-pkjwt-client"] = &fosite.DefaultOpenIDConnectClient{
		DefaultClient: &fosite.DefaultClient{
			ID:            "msc-pkjwt-client",
			RedirectURIs:  []string{"http://localhost:12229/cb"},
			ResponseTypes: []string{"code"},
			GrantTypes:    []string{"authorization_code", "refresh_token"},
			Scopes:        []string{"openid", "photos", "offline"},
			Public:        false,
		},
		JSONWebKeysURI:          base + "/jwks",
		TokenEndpointAuthMethod: "private_key_jwt",
	}
	secret := []byte("some-cool-secret-that-is-32bytes")
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		log.Fatal(err)
	}
	cfg := new(compose.Config)
	cfg.TokenURL = base + "/token"
	oauth2 := compose.ComposeAllEnabled(cfg, store, secret, key)

	http.HandleFunc("/jwks", func(rw http.ResponseWriter, req *http.Request) {
		b, e := ioutil.ReadFile(os.Getenv("JWKS_FILE"))
		if e != nil {
			http.Error(rw, e.Error(), 500)
			return
		}
		rw.Header().Set("Content-Type", "application/json")
		rw.Write(b)
	})
	http.HandleFunc("/authorize", func(rw http.ResponseWriter, req *http.Request) {
		ctx := req.Context()
		ar, err := oauth2.NewAuthorizeRequest(ctx, req)
		if err != nil {
			oauth2.WriteAuthorizeError(rw, ar, err)
			return
		}
		for _, s := range ar.GetRequestedScopes() {
			ar.GrantScope(s)
		}
		session := &fosite.DefaultSession{Subject: "peter"}
		response, err := oauth2.NewAuthorizeResponse(ctx, ar, session)
		if err != nil {
			oauth2.WriteAuthorizeError(rw, ar, err)
			return
		}
		oauth2.WriteAuthorizeResponse(rw, ar, response)
	})
	http.HandleFunc("/token", func(rw http.ResponseWriter, req *http.Request) {
		ctx := req.Context()
		session := new(fosite.DefaultSession)
		ar, err := oauth2.NewAccessRequest(ctx, req, session)
		if err != nil {
			oauth2.WriteAccessError(rw, ar, err)
			return
		}
		response, err := oauth2.NewAccessResponse(ctx, ar)
		if err != nil {
			oauth2.WriteAccessError(rw, ar, err)
			return
		}
		oauth2.WriteAccessResponse(rw, ar, response)
	})
	http.HandleFunc("/healthz", func(rw http.ResponseWriter, req *http.Request) { rw.Write([]byte("ok")) })
	log.Printf("fosite server on :%s", port)
	log.Fatal(http.ListenAndServe(":"+port, nil))
}
