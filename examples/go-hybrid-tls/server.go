// Package hybridtls shows the Go side of the migration guide: a TLS server
// that negotiates hybrid post-quantum key exchange (X25519MLKEM768).
package hybridtls

import "crypto/tls"

// ServerConfig returns a TLS config for a server.
//
// Go 1.24+ offers X25519MLKEM768 by default, so the simplest fix is to not set
// CurvePreferences at all. If you must set it (to drop a curve, for example),
// list tls.X25519MLKEM768 first or hybrid key exchange is switched off.
func ServerConfig(cert tls.Certificate) *tls.Config {
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{
			tls.X25519MLKEM768, // hybrid: X25519 + ML-KEM-768
			tls.X25519,         // fallback for clients without PQ support
		},
	}
}
