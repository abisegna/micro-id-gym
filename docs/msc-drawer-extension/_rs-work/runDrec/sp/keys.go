package main

import (
	"crypto/x509"
	"strings"
)

func trim(s string) string {
	return strings.Join(strings.Fields(s), "")
}

func x509ParseCert(der []byte) (*x509.Certificate, error) {
	return x509.ParseCertificate(der)
}
