module msc/gobuild-oauth2

go 1.25.0

// The library (2015) and its Macaron dependencies have no go.mod, so every module they import is pinned here:
// Macaron 0.6.8 (github.com/Unknwon/macaron, the import path of the library), macaron-contrib/session at the last
// commit before the library's commit, and the versions of com / ini.v1 that provide the API Macaron 0.6.8 calls.
require (
	cloud.google.com/go/compute/metadata v0.3.0
	github.com/Unknwon/com v0.0.0-20170213072014-0db4a625e949
	github.com/Unknwon/macaron v0.0.0-20170318191419-46ba71862573
	github.com/gobuild/oauth2 v0.0.0-20150914052255-7639baf61756
	github.com/macaron-contrib/session v0.0.0-20150727023336-e48134e803fa
	golang.org/x/oauth2 v0.36.0
	gopkg.in/ini.v1 v1.8.5
)
