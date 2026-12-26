// Package opensslnode carries the Node agent of the openssl backend inside the
// binary, so that it does not depend on where the program is started.
//
// Experimental. Not audited. Not for production use.
package opensslnode

import _ "embed"

// Agent is the source of agent.mjs.
//
//go:embed agent.mjs
var Agent string
