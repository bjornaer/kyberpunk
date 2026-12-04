package main

import (
	"crypto/tls"
	"net/http"
)

func main() {
	srv := &http.Server{
		Addr: ":8443",
		TLSConfig: &tls.Config{
			CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
		},
	}
	srv.ListenAndServeTLS("certs/server.crt", "certs/server.key")
}
