package policy

import "slices"

// Validate checks a policy. The error is a *FieldError naming the field.
func (p *Policy) Validate() error {
	if p.Version != 1 {
		return fieldErrorf("version", "%d is not supported, want 1", p.Version)
	}
	if len(p.Groups) == 0 {
		return fieldErrorf("groups", "the list is empty")
	}
	if err := checkList("groups", p.Groups); err != nil {
		return err
	}
	if err := checkList("forbidden", p.Forbidden); err != nil {
		return err
	}
	for _, name := range p.Forbidden {
		if slices.Contains(p.Groups, name) {
			return fieldErrorf("forbidden", "%s is also allowed in groups", name)
		}
	}
	if p.MinTLS != "1.2" && p.MinTLS != "1.3" {
		return fieldErrorf("min_tls", "%q is not supported, want \"1.2\" or \"1.3\"", p.MinTLS)
	}
	if !p.RequireHybrid {
		return nil
	}
	for _, name := range p.Groups {
		if g, _ := Lookup(name); !g.Hybrid {
			return fieldErrorf("require_hybrid", "%s in groups is a classical group", name)
		}
	}
	// TLS 1.2 has no hybrid groups, so allowing it would allow a classical connection.
	if p.MinTLS != "1.3" {
		return fieldErrorf("min_tls", "require_hybrid needs \"1.3\"")
	}
	return nil
}

func checkList(field string, names []string) error {
	for i, name := range names {
		if _, ok := Lookup(name); !ok {
			return fieldErrorf(field, "unknown group %q", name)
		}
		if slices.Contains(names[:i], name) {
			return fieldErrorf(field, "%s is listed twice", name)
		}
	}
	return nil
}
