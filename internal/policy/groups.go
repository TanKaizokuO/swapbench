// Package policy holds the groups SwapBench knows and the policy file format.
//
// Experimental. Not audited. Not for production use.
package policy

import (
	"crypto/tls"
	"slices"
)

// Group is one TLS key exchange group.
type Group struct {
	Name    string // the IANA name, as a policy file writes it
	Hybrid  bool   // ECDH combined with ML-KEM
	GoID    tls.CurveID
	OpenSSL string // the name in an OpenSSL group list
}

// The order is crypto/tls's own preference order (go1.27.3, curvePreferenceOrder
// in defaults.go). Pure ML-KEM groups are left out: they are neither hybrid nor
// classical, and this tool only compares those two.
var groups = []Group{
	{"X25519MLKEM768", true, tls.X25519MLKEM768, "X25519MLKEM768"},
	{"SecP256r1MLKEM768", true, tls.SecP256r1MLKEM768, "SecP256r1MLKEM768"},
	{"SecP384r1MLKEM1024", true, tls.SecP384r1MLKEM1024, "SecP384r1MLKEM1024"},
	{"X25519", false, tls.X25519, "X25519"},
	{"secp256r1", false, tls.CurveP256, "prime256v1"},
	{"secp384r1", false, tls.CurveP384, "secp384r1"},
	{"secp521r1", false, tls.CurveP521, "secp521r1"},
}

// Groups returns every known group.
func Groups() []Group { return slices.Clone(groups) }

// Lookup returns the group with this policy name.
func Lookup(name string) (Group, bool) {
	i := slices.IndexFunc(groups, func(g Group) bool { return g.Name == name })
	if i < 0 {
		return Group{}, false
	}
	return groups[i], true
}
