package compile

import (
	"slices"
	"strings"

	"swapbench/internal/policy"
)

// compileGo writes the groups in policy order, but that order has no effect.
// The crypto/tls documentation of go1.27.3 says of Config.CurvePreferences:
//
//	"The order of the list is ignored, and key exchange mechanisms are chosen
//	from this list using an internal preference order."
//
// A server (handshake_server_tls13.go) picks among the groups both sides allow:
// a post-quantum one first, then one the client already sent a key share for,
// then the first in curvePreferenceOrder. So a policy cannot make Go prefer one
// group over another; it can only leave a group out.
func compileGo(p *policy.Policy) Output {
	out := Output{Backend: Go, Unexpressible: []Limitation{}}
	for _, name := range p.Groups {
		g, _ := policy.Lookup(name)
		out.Settings.CurvePreferences = append(out.Settings.CurvePreferences, g.GoID.String())
	}
	out.Settings.MinVersion = "VersionTLS" + strings.ReplaceAll(p.MinTLS, ".", "")

	if len(p.Groups) > 1 {
		out.Unexpressible = append(out.Unexpressible, Limitation{
			Field: "groups",
			Reason: "Go ignores the order of CurvePreferences (documented in crypto/tls), " +
				"so the preference order cannot be expressed. Go's own order for these groups is " +
				strings.Join(goOrder(p.Groups), ", ") +
				"; a server also takes a hybrid before a classical group, and among those " +
				"a group the client sent a key share for.",
		})
	}
	return out
}

// goOrder sorts group names by crypto/tls's internal order, which is the order
// of the policy package's group table.
func goOrder(names []string) []string {
	var ordered []string
	for _, g := range policy.Groups() {
		if slices.Contains(names, g.Name) {
			ordered = append(ordered, g.Name)
		}
	}
	return ordered
}
