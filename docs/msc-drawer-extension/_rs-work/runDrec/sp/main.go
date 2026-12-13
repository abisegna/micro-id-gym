// Minimal SAML 2.0 SP on github.com/russellhaering/gosaml2 (SP-initiated: AuthnRequest over HTTP-Redirect,
// Response over HTTP-POST to /acs). Signature validation is ON (gosaml2 default). The only difference between
// the deployments is the gosaml2 release pinned at build time (build_go.sh): v0.4.0 / v0.5.0 / v0.6.0.
// /app answers JSON with the account the session serves (AssertionInfo.NameID).
package main

import (
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io/ioutil"
	"net/http"
	"os"
	"sync"

	saml2 "github.com/russellhaering/gosaml2"
	dsig "github.com/russellhaering/goxmldsig"
)

var (
	mu         sync.Mutex
	servedUser string
)

func env(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

// minimal IdP metadata parse: SSO redirect location + signing certificate(s).
type entityDescriptor struct {
	IDPSSODescriptor struct {
		KeyDescriptors []struct {
			Use             string `xml:"use,attr"`
			X509Certificate string `xml:"KeyInfo>X509Data>X509Certificate"`
		} `xml:"KeyDescriptor"`
		SingleSignOnServices []struct {
			Binding  string `xml:"Binding,attr"`
			Location string `xml:"Location,attr"`
		} `xml:"SingleSignOnService"`
	} `xml:"IDPSSODescriptor"`
}

func main() {
	port := env("PORT", "12600")
	cid := env("CID", "msc-rs-runDrec-gosaml2")
	acs := "http://localhost:" + port + "/acs"
	data, err := ioutil.ReadFile(env("IDP_METADATA_FILE", "/idp.xml"))
	if err != nil {
		panic(err)
	}
	ed := &entityDescriptor{}
	if err := xml.Unmarshal(data, ed); err != nil {
		panic(fmt.Errorf("idp metadata: %v", err))
	}
	var ssoURL, issuer string
	for _, s := range ed.IDPSSODescriptor.SingleSignOnServices {
		if s.Binding == "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" {
			ssoURL = s.Location
		}
	}
	// entityID of the IdP is the realm URL; derive from any descriptor attr via the metadata root.
	var root struct {
		EntityID string `xml:"entityID,attr"`
	}
	xml.Unmarshal(data, &root)
	issuer = root.EntityID

	certStore := &dsig.MemoryX509CertificateStore{Roots: nil}
	for _, kd := range ed.IDPSSODescriptor.KeyDescriptors {
		if kd.X509Certificate == "" {
			continue
		}
		der, e := base64.StdEncoding.DecodeString(trim(kd.X509Certificate))
		if e != nil {
			continue
		}
		c, e := x509ParseCert(der)
		if e != nil {
			continue
		}
		certStore.Roots = append(certStore.Roots, c)
	}

	sp := &saml2.SAMLServiceProvider{
		IdentityProviderSSOURL:      ssoURL,
		IdentityProviderIssuer:      issuer,
		AssertionConsumerServiceURL: acs,
		ServiceProviderIssuer:       cid,
		AudienceURI:                 cid,
		IDPCertificateStore:         certStore,
		SignAuthnRequests:           false,
		AllowMissingAttributes:      true,
	}

	http.HandleFunc("/login", func(w http.ResponseWriter, req *http.Request) {
		u, err := sp.BuildAuthURL("app")
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		http.Redirect(w, req, u, http.StatusFound)
	})
	http.HandleFunc("/acs", func(w http.ResponseWriter, req *http.Request) {
		req.ParseForm()
		enc := req.FormValue("SAMLResponse")
		info, err := sp.RetrieveAssertionInfo(enc)
		mu.Lock()
		servedUser = ""
		mu.Unlock()
		if err != nil {
			w.WriteHeader(401)
			fmt.Fprintf(w, "access rejected: %v", err)
			return
		}
		if info != nil && info.WarningInfo != nil && (info.WarningInfo.InvalidTime || info.WarningInfo.NotInAudience) {
			w.WriteHeader(401)
			fmt.Fprintf(w, "access rejected: warning %+v", info.WarningInfo)
			return
		}
		if info != nil {
			mu.Lock()
			servedUser = info.NameID
			mu.Unlock()
		}
		http.Redirect(w, req, "/app", http.StatusFound)
	})
	http.HandleFunc("/app", func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		mu.Lock()
		u := servedUser
		mu.Unlock()
		if u != "" {
			json.NewEncoder(w).Encode(map[string]string{"authenticated": "True", "username": u})
		} else {
			json.NewEncoder(w).Encode(map[string]string{"authenticated": "False"})
		}
	})
	fmt.Println("SP listening on " + port)
	http.ListenAndServe("0.0.0.0:"+port, nil)
}
