package backend

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"swapbench/internal/compile"
	"swapbench/internal/policy"
)

var backendNames = []string{compile.Go, compile.OpenSSL}

func newPKI(t *testing.T) *PKI {
	t.Helper()
	pki, err := NewPKI()
	if err != nil {
		t.Fatal(err)
	}
	return pki
}

func startNode(t *testing.T, pki *PKI, timeout time.Duration) *NodeBackend {
	t.Helper()
	node, err := StartNode(context.Background(), NodeOptions{Path: testNode(), PKI: pki, Timeout: timeout})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { node.Close() })
	return node
}

// newBackends gives each role its own instance, so that a node client and a node
// server are two processes.
func newBackends(t *testing.T, pki *PKI) (clients, servers map[string]Backend) {
	t.Helper()
	clients = map[string]Backend{compile.Go: NewGo(pki), compile.OpenSSL: startNode(t, pki, 0)}
	servers = map[string]Backend{compile.Go: NewGo(pki), compile.OpenSSL: startNode(t, pki, 0)}
	return clients, servers
}

func settingsFor(t *testing.T, backend string, groups ...string) compile.Settings {
	t.Helper()
	p := &policy.Policy{Version: 1, Groups: groups, MinTLS: "1.3"}
	p.RequireHybrid = p.HybridOnly()
	out, err := compile.Compile(p, backend)
	if err != nil {
		t.Fatal(err)
	}
	return out.Settings
}

func connect(t *testing.T, client, server Backend, cs, ss compile.Settings) Result {
	t.Helper()
	result, err := handshake(context.Background(), client, server, cs, ss)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func wantGroup(t *testing.T, r Result, group string) {
	t.Helper()
	if !r.OK || r.Group != group || r.TLSVersion != "TLSv1.3" || r.ErrorClass != "" || r.DurationMS <= 0 {
		t.Errorf("want %s over TLSv1.3, got %+v", group, r)
	}
}

func wantClass(t *testing.T, r Result, class string) {
	t.Helper()
	if r.OK || r.Group != "" || r.ErrorClass != class || r.Detail == "" {
		t.Errorf("want %s, got %+v", class, r)
	}
}

func TestPairs(t *testing.T) {
	clients, servers := newBackends(t, newPKI(t))
	baseline, err := policy.Load("../../policies/baseline.yaml")
	if err != nil {
		t.Fatal(err)
	}
	compiled := func(backend string) compile.Settings {
		out, err := compile.Compile(baseline, backend)
		if err != nil {
			t.Fatal(err)
		}
		return out.Settings
	}
	for _, c := range backendNames {
		for _, s := range backendNames {
			pair := "client=" + c + "/server=" + s
			t.Run(pair+"/baseline", func(t *testing.T) {
				r := connect(t, clients[c], servers[s], compiled(c), compiled(s))
				t.Logf("group=%s version=%s", r.Group, r.TLSVersion)
				wantGroup(t, r, "X25519MLKEM768")
			})
			t.Run(pair+"/hybrid-only-client-x25519-server", func(t *testing.T) {
				r := connect(t, clients[c], servers[s],
					settingsFor(t, c, "X25519MLKEM768"), settingsFor(t, s, "X25519"))
				detail, _, _ := strings.Cut(r.Detail, "\n")
				t.Logf("ok=%v error_class=%s: %s", r.OK, r.ErrorClass, detail)
				wantClass(t, r, HandshakeFailure)
			})
		}
	}
}

func TestEveryGroupAcrossStacks(t *testing.T) {
	clients, servers := newBackends(t, newPKI(t))
	for _, g := range policy.Groups() {
		for _, c := range backendNames {
			for _, s := range backendNames {
				r := connect(t, clients[c], servers[s], settingsFor(t, c, g.Name), settingsFor(t, s, g.Name))
				if !r.OK || r.Group != g.Name {
					t.Errorf("%s, client %s, server %s: %+v", g.Name, c, s, r)
				}
			}
		}
	}
}

// The compiler's note on Go says which group Go takes, whatever the list order.
func TestGoUsesItsOwnOrder(t *testing.T) {
	goBackend := NewGo(newPKI(t))
	groups := policy.Groups() // in the order the note claims
	for i, first := range groups {
		for _, second := range groups[i+1:] {
			s := settingsFor(t, compile.Go, second.Name, first.Name)
			if r := connect(t, goBackend, goBackend, s, s); r.Group != first.Name {
				t.Errorf("list %s, %s: %+v", second.Name, first.Name, r)
			}
		}
	}
}

// An OpenSSL server follows the policy order, with a client of either stack.
func TestOpenSSLServerKeepsTheOrder(t *testing.T) {
	clients, servers := newBackends(t, newPKI(t))
	node := servers[compile.OpenSSL]
	for _, c := range backendNames {
		// The classical group is preferred, although both offer a hybrid.
		r := connect(t, clients[c], node,
			settingsFor(t, c, "X25519MLKEM768", "X25519"),
			settingsFor(t, compile.OpenSSL, "X25519", "X25519MLKEM768"))
		wantGroup(t, r, "X25519")
	}
	// The hybrid is preferred, but the client's first key share is classical.
	client := settingsFor(t, compile.OpenSSL, "X25519", "SecP384r1MLKEM1024")
	server := settingsFor(t, compile.OpenSSL, "SecP384r1MLKEM1024", "X25519")
	wantGroup(t, connect(t, clients[compile.OpenSSL], node, client, server), "SecP384r1MLKEM1024")

	// Why the compiler does not write ":": the same pair then drops to X25519.
	client.ECDHCurve = "X25519:SecP384r1MLKEM1024"
	server.ECDHCurve = "SecP384r1MLKEM1024:X25519"
	wantGroup(t, connect(t, clients[compile.OpenSSL], node, client, server), "X25519")
}

// The compiler's note on min_tls 1.2: the group list does not reach static RSA.
func TestTLS12StaticRSAHasNoGroup(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "SwapBench RSA test server"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		IsCA:         true, BasicConstraintsValid: true,
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pki := &PKI{
		certPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		keyPEM:  pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
	}
	server, err := startNode(t, pki, 0).Serve(context.Background(),
		compile.Settings{ECDHCurve: "X25519MLKEM768", NodeMinVersion: "TLSv1.2"})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()

	roots := x509.NewCertPool()
	roots.AddCert(cert)
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: DefaultTimeout}, "tcp", server.Addr(), &tls.Config{
		RootCAs:      roots,
		MaxVersion:   tls.VersionTLS12,
		CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_256_GCM_SHA384},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if state := conn.ConnectionState(); state.CurveID != 0 || state.Version != tls.VersionTLS12 {
		t.Fatalf("version %x, group %v", state.Version, state.CurveID)
	}
}

func TestClientsVerifyTheServer(t *testing.T) {
	// Neither switch of the parent's environment may reach the agent.
	t.Setenv("NODE_TLS_REJECT_UNAUTHORIZED", "0")
	t.Setenv("NODE_OPTIONS", "--no-such-option")
	clients, _ := newBackends(t, newPKI(t)) // these trust another CA than the servers use
	_, servers := newBackends(t, newPKI(t))
	for _, c := range backendNames {
		for _, s := range backendNames {
			r := connect(t, clients[c], servers[s],
				settingsFor(t, c, "X25519MLKEM768"), settingsFor(t, s, "X25519MLKEM768"))
			wantClass(t, r, Other)
			if !strings.Contains(strings.ToLower(r.Detail), "certificate") {
				t.Errorf("client %s, server %s: %s", c, s, r.Detail)
			}
		}
	}
}

func TestConfigRejected(t *testing.T) {
	clients, servers := newBackends(t, newPKI(t))
	bad := map[string][]compile.Settings{
		compile.Go: {
			{MinVersion: "VersionTLS13"},
			{CurvePreferences: []string{"Kyber768"}, MinVersion: "VersionTLS13"},
			{CurvePreferences: []string{"X25519"}},
		},
		compile.OpenSSL: {
			{NodeMinVersion: "TLSv1.3"},
			{ECDHCurve: "Kyber768", NodeMinVersion: "TLSv1.3"},
			{ECDHCurve: "X25519"},
		},
	}
	for _, name := range backendNames {
		good := settingsFor(t, name, "X25519")
		server, err := servers[name].Serve(context.Background(), good)
		if err != nil {
			t.Fatal(err)
		}
		for _, settings := range bad[name] {
			var rejected *ConfigError
			if s, err := servers[name].Serve(context.Background(), settings); !errors.As(err, &rejected) {
				t.Errorf("%s serve %+v: %v %v", name, settings, s, err)
			}
			r, err := clients[name].Dial(context.Background(), server.Addr(), settings)
			if err != nil {
				t.Fatal(err)
			}
			wantClass(t, r, ConfigRejected)
		}
		// The backend still works after refusing.
		r, err := clients[name].Dial(context.Background(), server.Addr(), good)
		if err != nil || !r.OK {
			t.Errorf("%s: %+v %v", name, r, err)
		}
		if err := server.Close(); err != nil {
			t.Error(err)
		}
	}
}

func TestSilentServerIsATimeout(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0") // accepts in the kernel, never answers
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	pki := newPKI(t)
	short := NewGo(pki)
	short.Timeout = 300 * time.Millisecond
	for name, client := range map[string]Backend{
		compile.Go:      short,
		compile.OpenSSL: startNode(t, pki, 300*time.Millisecond),
	} {
		r, err := client.Dial(context.Background(), listener.Addr().String(), settingsFor(t, name, "X25519"))
		if err != nil {
			t.Fatal(err)
		}
		wantClass(t, r, Timeout)
	}
}

func TestOnlyLoopbackIsDialled(t *testing.T) {
	clients, _ := newBackends(t, newPKI(t))
	for _, name := range backendNames {
		for _, addr := range []string{"192.0.2.1:443", "localhost:443", "[::1]:443", "127.0.0.1:0", "127.0.0.1", ""} {
			r, err := clients[name].Dial(context.Background(), addr, settingsFor(t, name, "X25519"))
			if err == nil {
				t.Errorf("%s dialled %q: %+v", name, addr, r)
			}
		}
	}
}

func TestClosedServers(t *testing.T) {
	clients, servers := newBackends(t, newPKI(t))
	for _, name := range backendNames {
		settings := settingsFor(t, name, "X25519")
		server, err := servers[name].Serve(context.Background(), settings)
		if err != nil {
			t.Fatal(err)
		}
		if err := server.Close(); err != nil {
			t.Fatal(err)
		}
		r, err := clients[name].Dial(context.Background(), server.Addr(), settings)
		if err != nil {
			t.Fatal(err)
		}
		if r.OK || r.ErrorClass != Other {
			t.Errorf("%s: %+v", name, r)
		}
		if err := server.Close(); err == nil {
			t.Errorf("%s: second Close gave no error", name)
		}
	}
}
