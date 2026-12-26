package policy

import (
	"errors"
	"strings"
	"testing"
)

const valid = `version: 1
groups: [X25519MLKEM768, X25519]   # preference order
forbidden: []
require_hybrid: false
min_tls: "1.3"
`

func TestParseValid(t *testing.T) {
	p, err := Parse([]byte(valid))
	if err != nil {
		t.Fatal(err)
	}
	if p.Version != 1 || strings.Join(p.Groups, ",") != "X25519MLKEM768,X25519" ||
		len(p.Forbidden) != 0 || p.RequireHybrid || p.MinTLS != "1.3" || p.HybridOnly() {
		t.Fatalf("%+v", p)
	}
	strict, err := Parse([]byte("version: 1\ngroups: [SecP384r1MLKEM1024]\nrequire_hybrid: true\nmin_tls: \"1.3\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !strict.HybridOnly() {
		t.Fatalf("%+v", strict)
	}
}

func TestParseErrors(t *testing.T) {
	change := func(old, new string) string {
		if !strings.Contains(valid, old) {
			t.Fatalf("%q is not in the valid policy", old)
		}
		return strings.Replace(valid, old, new, 1)
	}
	for _, c := range []struct {
		name, input, field, text string
	}{
		{"empty file", "", "", "empty"},
		{"not a mapping", "- a\n", "", "mapping"},
		{"syntax", "version: [", "", ""},
		{"two documents", valid + "---\nversion: 1\n", "", "more than one"},
		{"too long", "#" + strings.Repeat("x", maxFile), "", "longer than"},
		{"unknown field", valid + "require_hybird: true\n", "require_hybird", "unknown field"},
		{"duplicate key", valid + "groups: [X25519]\n", "groups", "twice"},
		{"wrong type", change("version: 1", "version: one"), "version", ""},
		{"missing version", change("version: 1\n", ""), "version", "missing"},
		{"missing groups", change("groups: [X25519MLKEM768, X25519]", ""), "groups", "missing"},
		{"missing min_tls", change(`min_tls: "1.3"`, ""), "min_tls", "missing"},
		{"version 2", change("version: 1", "version: 2"), "version", "not supported"},
		{"empty list", change("[X25519MLKEM768, X25519]", "[]"), "groups", "empty"},
		{"null list", change("[X25519MLKEM768, X25519]", "null"), "groups", "empty"},
		{"unknown group", change("X25519]", "x25519]"), "groups", "unknown group"},
		{"pure ML-KEM", change("X25519]", "MLKEM1024]"), "groups", "unknown group"},
		{"repeated group", change("X25519]", "X25519MLKEM768]"), "groups", "twice"},
		{"unknown forbidden", change("forbidden: []", "forbidden: [DES]"), "forbidden", "unknown group"},
		{"repeated forbidden", change("forbidden: []", "forbidden: [secp384r1, secp384r1]"), "forbidden", "twice"},
		{"allowed and forbidden", change("forbidden: []", "forbidden: [X25519]"), "forbidden", "also allowed"},
		{"min_tls", change(`"1.3"`, `"1.1"`), "min_tls", "not supported"},
		{"require_hybrid with classical", change("require_hybrid: false", "require_hybrid: true"), "require_hybrid", "classical"},
		{"require_hybrid with TLS 1.2", "version: 1\ngroups: [X25519MLKEM768]\nrequire_hybrid: true\nmin_tls: \"1.2\"\n", "min_tls", "require_hybrid"},
	} {
		t.Run(c.name, func(t *testing.T) {
			p, err := Parse([]byte(c.input))
			var fieldErr *FieldError
			if !errors.As(err, &fieldErr) {
				t.Fatalf("policy %+v, error %v", p, err)
			}
			if fieldErr.Field != c.field || !strings.Contains(err.Error(), c.text) {
				t.Fatalf("field %q, error %v; want field %q and %q", fieldErr.Field, err, c.field, c.text)
			}
		})
	}
}
