// OAuth 2.0 Client built with github.com/dghubble/gologin/v2 (oauth2 subpackage), following the GitHub example of the
// library at v2.5.0 (examples/github/main.go): StateHandler + LoginHandler on /login, StateHandler + CallbackHandler on
// /callback, a success handler that issues a cookie session, and a profile page. Only the endpoints, the Client
// credentials, the redirect URI and the scopes are set. State is created and checked by the library.
package main

import (
	"fmt"
	"log"
	"net/http"
	"os"

	"github.com/dghubble/gologin/v2"
	oauth2Login "github.com/dghubble/gologin/v2/oauth2"
	"github.com/dghubble/sessions"
	"golang.org/x/oauth2"
)

const (
	kc          = "http://localhost:8080/realms/msc-study/protocol/openid-connect"
	sessionName = "msc-gologin-app"
	sessionKey  = "loggedIn"
)

var sessionStore = sessions.NewCookieStore[any](sessions.DebugCookieConfig, []byte(os.Getenv("SESSION_SECRET")), nil)

func issueSession() http.Handler {
	fn := func(w http.ResponseWriter, req *http.Request) {
		if _, err := oauth2Login.TokenFromContext(req.Context()); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		session := sessionStore.New(sessionName)
		session.Set(sessionKey, true)
		if err := session.Save(w); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		http.Redirect(w, req, "/profile", http.StatusFound)
	}
	return http.HandlerFunc(fn)
}

func profileHandler(w http.ResponseWriter, req *http.Request) {
	if _, err := sessionStore.Get(req, sessionName); err != nil {
		fmt.Fprint(w, `<p>gologin Client. <a href="/login">Log in</a></p>`)
		return
	}
	fmt.Fprint(w, `<p>You are logged in!</p>`)
}

func main() {
	config := &oauth2.Config{
		ClientID:     "msc-m-dghubble-gologin-v2",
		ClientSecret: os.Getenv("CLIENT_SECRET"),
		RedirectURL:  "http://localhost:4106/callback",
		Endpoint:     oauth2.Endpoint{AuthURL: kc + "/auth", TokenURL: kc + "/token"},
		Scopes:       []string{"openid", "email", "profile"},
	}
	// state param cookies require HTTPS by default; disable for localhost development (as in the example)
	stateConfig := gologin.DebugOnlyCookieConfig
	mux := http.NewServeMux()
	mux.HandleFunc("/", profileHandler)
	mux.Handle("/login", oauth2Login.StateHandler(stateConfig, oauth2Login.LoginHandler(config, nil)))
	mux.Handle("/callback", oauth2Login.StateHandler(stateConfig, oauth2Login.CallbackHandler(config, issueSession(), nil)))
	log.Fatal(http.ListenAndServe("0.0.0.0:4106", mux))
}
