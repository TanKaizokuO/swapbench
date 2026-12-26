// Package compile turns a policy into the settings of one backend, and says
// what that backend cannot enforce.
//
// Experimental. Not audited. Not for production use.
package compile

import (
	"fmt"

	"swapbench/internal/policy"
)

// The backends.
const (
	Go      = "go"      // Go crypto/tls
	OpenSSL = "openssl" // OpenSSL through Node's tls module
)

// Settings are a backend's own settings, under their native names.
type Settings struct {
	CurvePreferences []string `json:"CurvePreferences,omitempty"` // go
	ECDHCurve        string   `json:"ecdhCurve,omitempty"`        // openssl
	MinVersion       string   `json:"MinVersion,omitempty"`       // go
	NodeMinVersion   string   `json:"minVersion,omitempty"`       // openssl
}

// Limitation is something the policy asks for and the settings do not enforce.
type Limitation struct {
	Field  string `json:"field"` // the policy field
	Reason string `json:"reason"`
}

// Output is one compiled policy.
type Output struct {
	Backend       string       `json:"backend"`
	Settings      Settings     `json:"settings"`
	Unexpressible []Limitation `json:"unexpressible"`
}

// Compile compiles a policy that passed Validate for the named backend.
func Compile(p *policy.Policy, backend string) (Output, error) {
	if err := p.Validate(); err != nil {
		return Output{}, err
	}
	switch backend {
	case Go:
		return compileGo(p), nil
	case OpenSSL:
		return compileOpenSSL(p), nil
	default:
		return Output{}, fmt.Errorf("unknown backend %q, want %q or %q", backend, Go, OpenSSL)
	}
}
