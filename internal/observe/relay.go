// Package observe measures client and server pairings: a loopback relay counts
// the bytes of each handshake, and the repeats of a pairing become one cell.
//
// Experimental. Not audited. Not for production use.
package observe

import (
	"context"
	"fmt"
	"net"
	"sync"
	"time"
)

// Bytes are the TCP payload bytes of one handshake attempt, in each direction.
type Bytes struct {
	ClientToServer int `json:"client_to_server_bytes"`
	ServerToClient int `json:"server_to_client_bytes"`
}

// acceptGrace is the time Close still waits for a client that has connected but
// has not been accepted yet.
const acceptGrace = 100 * time.Millisecond

// Relay passes one TCP connection on to a server on 127.0.0.1 and counts it.
//
// The count ends with the client's first TLS record of type application_data,
// which in TLS 1.3 is its encrypted Finished (or its encrypted alert). What a
// server sends after that, such as session tickets and the test's "ok" line, is
// not part of the handshake. A handshake that never gets that far is counted
// whole. Both backends negotiate TLS 1.3 with each other, so TLS 1.2 framing is
// not handled.
type Relay struct {
	listener *net.TCPListener
	target   string
	timeout  time.Duration
	done     chan struct{} // closed when the connection is over

	mu      sync.Mutex
	counts  Bytes
	records records // of the client's stream
	ended   bool    // the handshake is over
}

// NewRelay listens on 127.0.0.1 for one connection to target.
func NewRelay(ctx context.Context, target string, timeout time.Duration) (*Relay, error) {
	if host, _, err := net.SplitHostPort(target); err != nil || host != "127.0.0.1" {
		return nil, fmt.Errorf("refusing to relay to %q: only 127.0.0.1 is allowed", target)
	}
	l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil, err
	}
	r := &Relay{listener: l, target: target, timeout: timeout, done: make(chan struct{})}
	go r.serve(ctx)
	return r, nil
}

// Addr is where the client connects.
func (r *Relay) Addr() string { return r.listener.Addr().String() }

// Close waits for the connection to end and returns its counts. Call it after
// the client is done; a client that never connected gives zero counts.
func (r *Relay) Close() Bytes {
	// An error here means the listener is closed already.
	_ = r.listener.SetDeadline(time.Now().Add(acceptGrace))
	<-r.done
	r.listener.Close()
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.counts
}

func (r *Relay) serve(ctx context.Context) {
	defer close(r.done)
	client, err := r.listener.AcceptTCP()
	if err != nil {
		return
	}
	defer client.Close()
	ctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", r.target)
	if err != nil {
		return
	}
	server := raw.(*net.TCPConn)
	defer server.Close()
	deadline, _ := ctx.Deadline()
	if client.SetDeadline(deadline) != nil || server.SetDeadline(deadline) != nil {
		return
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); r.forward(server, client, true) }()
	go func() { defer wg.Done(); r.forward(client, server, false) }()
	wg.Wait()
}

// forward copies one direction until it ends. It counts before it writes, so
// that nothing the server answers to the client's Finished is counted.
func (r *Relay) forward(dst, src *net.TCPConn, fromClient bool) {
	buf := make([]byte, 16<<10)
	gone := false // the other side takes no more, but what arrives still counts
	for {
		n, err := src.Read(buf)
		if n > 0 {
			r.count(buf[:n], fromClient)
			if !gone {
				_, werr := dst.Write(buf[:n])
				gone = werr != nil
			}
		}
		if err != nil {
			break
		}
	}
	_ = dst.CloseWrite() // fails only if the connection is gone already
}

func (r *Relay) count(p []byte, fromClient bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	switch {
	case r.ended:
	case fromClient:
		n, ended := r.records.take(p)
		r.counts.ClientToServer += n
		r.ended = ended
	default:
		r.counts.ServerToClient += len(p)
	}
}

const applicationData = 23 // the TLS record type

// records follows the record boundaries of a TLS stream.
type records struct {
	header [5]byte
	have   int // header bytes seen
	left   int // body bytes still to come
}

// take returns how many bytes of p belong to the handshake, and whether it ends
// within p: with the last byte of the first application_data record.
func (s *records) take(p []byte) (int, bool) {
	i := 0
	for i < len(p) {
		if s.have < len(s.header) {
			n := copy(s.header[s.have:], p[i:])
			s.have += n
			i += n
			if s.have < len(s.header) {
				break
			}
			s.left = int(s.header[3])<<8 | int(s.header[4])
		}
		n := min(s.left, len(p)-i)
		s.left -= n
		i += n
		if s.left == 0 {
			s.have = 0
			if s.header[0] == applicationData {
				return i, true
			}
		}
	}
	return i, false
}
