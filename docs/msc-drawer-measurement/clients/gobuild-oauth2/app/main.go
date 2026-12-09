// OAuth 2.0 Client built with github.com/gobuild/oauth2 (Macaron middleware), following the library's example_test.go
// and README at the pinned commit: a session middleware, oauth2.NewOAuth2Provider (the generic provider) with
// Keycloak's endpoints, an open / and /restrict behind oauth2.LoginRequired. The example in the repository is still
// written for Martini (martini-contrib); the same calls are made on Macaron, the framework the library code imports.
// The library serves /login, /oauth2callback and /logout; the state parameter is handled by the library only.
package main

import (
	"net/http"
	"os"

	"github.com/Unknwon/macaron"
	"github.com/gobuild/oauth2"
	"github.com/macaron-contrib/session"
	goauth2 "golang.org/x/oauth2"
)

const kc = "http://localhost:8080/realms/msc-study/protocol/openid-connect"

func main() {
	m := macaron.Classic()
	m.Use(session.Sessioner())
	m.Use(oauth2.NewOAuth2Provider(&goauth2.Config{
		ClientID:     "msc-m-gobuild-oauth2",
		ClientSecret: os.Getenv("CLIENT_SECRET"),
		Scopes:       []string{"openid", "email", "profile"},
		RedirectURL:  "http://localhost:4148/oauth2callback",
		Endpoint:     goauth2.Endpoint{AuthURL: kc + "/auth", TokenURL: kc + "/token"},
	}))

	// Tokens are injected to the handlers
	m.Get("/", func(tokens oauth2.Tokens) string {
		if tokens.Expired() {
			return `not logged in, or the access token is expired. <a href="/login">Log in</a>`
		}
		return "logged in"
	})

	// Routes that require a logged in user can be protected with oauth2.LoginRequired handler.
	m.Get("/restrict", oauth2.LoginRequired, func(tokens oauth2.Tokens) string {
		return "OK: " + tokens.Access()
	})

	http.ListenAndServe("0.0.0.0:4148", m)
}
