// OAuth 2.0 Client built with github.com/goincremental/negroni-oauth2, following the README usage example of the
// pinned commit: negroni-sessions middleware, oauth2.NewOAuth2Provider (the generic provider the README mentions) with
// Keycloak's endpoints, /restrict behind oauth2.LoginRequired(), and an open /. The library serves /login,
// /oauth2callback, /logout and creates and checks the state itself.
package main

import (
	"fmt"
	"log"
	"net/http"
	"os"

	oauth2 "github.com/goincremental/negroni-oauth2"
	sessions "github.com/goincremental/negroni-sessions"
	"github.com/goincremental/negroni-sessions/cookiestore"
	gsessions "github.com/gorilla/sessions"
	"github.com/urfave/negroni"
)

const kc = "http://localhost:8080/realms/msc-study/protocol/openid-connect"

// fsStore adapts gorilla's server-side FilesystemStore to the negroni-sessions Store interface. The README's
// cookiestore keeps the whole OAuth token in a signed cookie, and a Keycloak token does not fit the 4096-byte limit of
// gorilla/securecookie; the session id cookie of this store does. State handling is unchanged (library code).
type fsStore struct{ *gsessions.FilesystemStore }

func (s fsStore) Options(o sessions.Options) {
	s.FilesystemStore.Options = &gsessions.Options{Path: o.Path, Domain: o.Domain, MaxAge: o.MaxAge, Secure: o.Secure, HttpOnly: o.HTTPOnly}
}

func store(secret []byte) sessions.Store {
	if os.Getenv("MSC_STORE") == "cookie" {
		return cookiestore.New(secret) // README store
	}
	fs := gsessions.NewFilesystemStore("", secret)
	fs.MaxLength(0)
	return fsStore{fs}
}

func main() {
	secureMux := http.NewServeMux()
	secureMux.HandleFunc("/restrict", func(w http.ResponseWriter, req *http.Request) {
		token := oauth2.GetToken(req)
		fmt.Fprintf(w, "OK: %s", token.Access())
	})
	secure := negroni.New()
	secure.Use(oauth2.LoginRequired())
	secure.UseHandler(secureMux)

	n := negroni.New()
	n.Use(sessions.Sessions("my_session", store([]byte(os.Getenv("SESSION_SECRET")))))
	n.Use(oauth2.NewOAuth2Provider(&oauth2.Config{
		ClientID:     "msc-m-goincremental-negroni-oauth2",
		ClientSecret: os.Getenv("CLIENT_SECRET"),
		RedirectURL:  "http://localhost:4120/oauth2callback",
		Scopes:       []string{"openid", "email", "profile"},
	}, kc+"/auth", kc+"/token"))

	router := http.NewServeMux()
	router.HandleFunc("/", func(w http.ResponseWriter, req *http.Request) {
		token := oauth2.GetToken(req)
		if token == nil || !token.Valid() {
			fmt.Fprintf(w, `not logged in, or the access token is expired. <a href="/login">Log in</a>`)
			return
		}
		fmt.Fprintf(w, "logged in")
	})
	router.Handle("/restrict", secure)
	n.UseHandler(router)
	log.Fatal(http.ListenAndServe("0.0.0.0:4120", n))
}
