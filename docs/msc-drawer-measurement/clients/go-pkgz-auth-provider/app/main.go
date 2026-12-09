// OAuth 2.0 Client built with github.com/go-pkgz/auth v1.31.0 (package provider), following the README "Usage" and
// "Custom oauth2" sections at the tag: auth.NewService(opts), AddCustomProvider with Keycloak's endpoints, userinfo URL
// and a MapUserFn, service.Handlers() mounted on /auth/, and a /private route behind the Auth middleware. The library
// serves /auth/msc/login and /auth/msc/callback and creates and checks state and PKCE itself.
package main

import (
	"crypto/sha1"
	"fmt"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/go-pkgz/auth"
	"github.com/go-pkgz/auth/provider"
	"github.com/go-pkgz/auth/token"
	"golang.org/x/oauth2"
)

const kc = "http://localhost:8080/realms/msc-study/protocol/openid-connect"

func main() {
	options := auth.Opts{
		SecretReader: token.SecretFunc(func(id string) (string, error) { // secret key for JWT
			return os.Getenv("SESSION_SECRET"), nil
		}),
		TokenDuration:  time.Minute * 5,
		CookieDuration: time.Hour * 24,
		Issuer:         "msc-go-pkgz-auth",
		URL:            "http://localhost:4134",
		// the browser driver runs no JavaScript and cannot copy the XSRF-TOKEN cookie into the X-XSRF-TOKEN header;
		// GET requests to /private are therefore exempted. The OAuth handshake is not affected.
		XSRFIgnoreMethods: []string{"GET"},
	}
	service := auth.NewService(options)
	service.AddCustomProvider("msc", auth.Client{
		Cid:     "msc-m-go-pkgz-auth-provider",
		Csecret: os.Getenv("CLIENT_SECRET"),
	}, provider.CustomHandlerOpt{
		Endpoint: oauth2.Endpoint{AuthURL: kc + "/auth", TokenURL: kc + "/token"},
		InfoURL:  kc + "/userinfo",
		MapUserFn: func(data provider.UserData, _ []byte) token.User {
			sub := data.Value("sub")
			if sub == "" {
				return token.User{} // no id in the response, the login is refused
			}
			return token.User{
				ID:   "msc_" + fmt.Sprintf("%x", sha1.Sum([]byte(sub))),
				Name: data.Value("preferred_username"),
			}
		},
		Scopes: []string{"openid", "email", "profile"},
	})

	m := service.Middleware()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<p>go-pkgz/auth Client. <a href="/auth/msc/login">Log in</a></p>`)
	})
	mux.Handle("GET /private", m.Auth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u := token.MustGetUserInfo(r)
		fmt.Fprintf(w, "MSC private page for %s", u.Name)
	})))
	authRoutes, avaRoutes := service.Handlers()
	mux.Handle("/auth/", authRoutes)
	mux.Handle("/avatar/", avaRoutes)
	log.Fatal(http.ListenAndServe("0.0.0.0:4134", mux))
}
