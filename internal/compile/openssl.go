package compile

import (
	"strings"

	"swapbench/internal/policy"
)

// compileOpenSSL makes every group its own tuple, with "/". In OpenSSL 3.5 the
// groups inside one ":" tuple are equally preferred, and a server takes one the
// client sent a key share for: "SecP384r1MLKEM1024:X25519" negotiates X25519
// with a client that offers "X25519:SecP384r1MLKEM1024", although both support
// the hybrid. "/" makes the server ask for the preferred group instead, at the
// cost of one more round trip.
func compileOpenSSL(p *policy.Policy) Output {
	out := Output{Backend: OpenSSL, Unexpressible: []Limitation{}}
	var names []string
	for _, name := range p.Groups {
		g, _ := policy.Lookup(name)
		names = append(names, g.OpenSSL)
	}
	out.Settings.ECDHCurve = strings.Join(names, "/")
	out.Settings.NodeMinVersion = "TLSv" + p.MinTLS

	if len(p.Groups) > 1 {
		out.Unexpressible = append(out.Unexpressible, Limitation{
			Field: "groups",
			Reason: "The preference order binds only a server. A client can choose which key share " +
				"it sends first, but the server picks the group.",
		})
	}
	if p.MinTLS == "1.2" {
		out.Unexpressible = append(out.Unexpressible, Limitation{
			Field: "min_tls",
			Reason: "ecdhCurve does not govern TLS 1.2 suites without an ephemeral exchange: with an " +
				"RSA certificate a TLS 1.2 client can connect with static RSA and no group at all.",
		})
	}
	return out
}
