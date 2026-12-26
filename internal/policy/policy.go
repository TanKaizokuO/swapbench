package policy

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"

	"go.yaml.in/yaml/v3"
)

// maxFile bounds the size of a policy file.
const maxFile = 64 << 10

// Policy is one key exchange policy.
type Policy struct {
	Version       int
	Groups        []string // allowed groups, most preferred first
	Forbidden     []string
	RequireHybrid bool
	MinTLS        string // "1.2" or "1.3"
}

// FieldError says which field of a policy is wrong. Field is empty when the
// file as a whole cannot be read.
type FieldError struct {
	Field string
	Msg   string
}

func (e *FieldError) Error() string {
	if e.Field == "" {
		return "policy: " + e.Msg
	}
	return "policy: " + e.Field + ": " + e.Msg
}

func fieldErrorf(field, format string, args ...any) error {
	return &FieldError{Field: field, Msg: fmt.Sprintf(format, args...)}
}

// Load reads and checks a policy file.
func Load(path string) (*Policy, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err != nil {
		return nil, err
	}
	p, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return p, nil
}

// Parse reads and checks a policy. An unknown field or a repeated key is an
// error: a policy that is silently half read is worse than none.
func Parse(data []byte) (*Policy, error) {
	if len(data) > maxFile {
		return nil, fieldErrorf("", "longer than %d bytes", maxFile)
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var doc yaml.Node
	if err := dec.Decode(&doc); errors.Is(err, io.EOF) {
		return nil, fieldErrorf("", "the file is empty")
	} else if err != nil {
		return nil, fieldErrorf("", "%v", err)
	}
	if err := dec.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		return nil, fieldErrorf("", "more than one YAML document")
	}
	if len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, fieldErrorf("", "the file must be a mapping of fields")
	}

	p := &Policy{}
	targets := map[string]any{
		"version":        &p.Version,
		"groups":         &p.Groups,
		"forbidden":      &p.Forbidden,
		"require_hybrid": &p.RequireHybrid,
		"min_tls":        &p.MinTLS,
	}
	seen := map[string]bool{}
	fields := doc.Content[0].Content // key, value, key, value, ...
	for i := 0; i+1 < len(fields); i += 2 {
		key, value := fields[i].Value, fields[i+1]
		target, known := targets[key]
		switch {
		case !known:
			return nil, fieldErrorf(key, "unknown field (line %d)", fields[i].Line)
		case seen[key]:
			return nil, fieldErrorf(key, "given twice (line %d)", fields[i].Line)
		}
		seen[key] = true
		if err := value.Decode(target); err != nil {
			return nil, fieldErrorf(key, "%v", err)
		}
	}
	for _, key := range []string{"version", "groups", "min_tls"} {
		if !seen[key] {
			return nil, fieldErrorf(key, "missing")
		}
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return p, nil
}

// HybridOnly reports whether every allowed group is hybrid.
func (p *Policy) HybridOnly() bool {
	return !slices.ContainsFunc(p.Groups, func(name string) bool {
		g, _ := Lookup(name)
		return !g.Hybrid
	})
}
