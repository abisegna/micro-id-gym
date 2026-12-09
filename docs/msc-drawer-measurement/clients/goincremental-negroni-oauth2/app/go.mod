module msc/goincremental-negroni-oauth2

go 1.25.0

// The library (2016) and negroni-sessions (2017) have no go.mod, so every module they import is pinned here.
require (
	github.com/goincremental/negroni-oauth2 v0.0.0-20160817190200-5527e0c9ae56
	github.com/goincremental/negroni-sessions v0.0.0-20171223143234-40b49004abee
	github.com/gorilla/context v1.1.2
	github.com/gorilla/securecookie v1.1.2
	github.com/gorilla/sessions v1.4.0
	github.com/urfave/negroni v1.0.0
	golang.org/x/oauth2 v0.36.0
)
