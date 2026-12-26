package observe

import (
	"bytes"
	"context"
	"io"
	"net"
	"testing"
	"time"
)

// record is one TLS record with a body of n bytes.
func record(kind byte, n int) []byte {
	return append([]byte{kind, 3, 3, byte(n >> 8), byte(n)}, bytes.Repeat([]byte{kind}, n)...)
}

// A scripted exchange in the shape of a handshake: the hello, the server's
// flight, then the client's CCS and first application_data record, after which
// nothing counts.
func TestRelayCountsAKnownPayload(t *testing.T) {
	hello := record(22, 1500)
	flight := append(record(22, 90), record(23, 700)...)
	finished := append(record(20, 1), record(applicationData, 53)...)
	trailing := record(21, 2)     // sent with the Finished, in the same write
	ticket := record(23, 200)     // the server's answer to the Finished
	lastWords := record(23, 4000) // the client's, after it

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	got := make(chan []byte, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		first := make([]byte, len(hello))
		if _, err := io.ReadFull(conn, first); err != nil {
			return
		}
		if _, err := conn.Write(flight); err != nil {
			return
		}
		second := make([]byte, len(finished))
		if _, err := io.ReadFull(conn, second); err != nil {
			return
		}
		if _, err := conn.Write(ticket); err != nil {
			return
		}
		rest, _ := io.ReadAll(conn)
		got <- append(append(first, second...), rest...)
	}()

	relay, err := NewRelay(context.Background(), listener.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.Dial("tcp", relay.Addr())
	if err != nil {
		t.Fatal(err)
	}
	send := func(p []byte) {
		if _, err := conn.Write(p); err != nil {
			t.Fatal(err)
		}
	}
	receive := func(want []byte) {
		p := make([]byte, len(want))
		if _, err := io.ReadFull(conn, p); err != nil || !bytes.Equal(p, want) {
			t.Fatalf("received %d bytes: %v", len(p), err)
		}
	}
	send(hello[:3]) // a record header split over two writes
	send(hello[3:])
	receive(flight)
	send(append(bytes.Clone(finished), trailing...))
	receive(ticket)
	send(lastWords)
	conn.Close()

	counted := relay.Close()
	want := Bytes{ClientToServer: len(hello) + len(finished), ServerToClient: len(flight)}
	if counted != want {
		t.Errorf("counted %+v, want %+v", counted, want)
	}
	sent := append(append(append(bytes.Clone(hello), finished...), trailing...), lastWords...)
	if arrived := <-got; !bytes.Equal(arrived, sent) {
		t.Errorf("the server got %d bytes, want %d unchanged", len(arrived), len(sent))
	}
}

func TestRecordsOneByteAtATime(t *testing.T) {
	stream := append(append(record(22, 300), record(20, 0)...), record(applicationData, 5)...)
	var s records
	total := 0
	for i, b := range append(bytes.Clone(stream), 1, 2, 3) {
		n, ended := s.take([]byte{b})
		total += n
		if ended {
			if i != len(stream)-1 || total != len(stream) {
				t.Fatalf("ended at byte %d with %d counted, want %d", i, total, len(stream))
			}
			return
		}
	}
	t.Fatal("never ended")
}

func TestRelayWithoutAConnection(t *testing.T) {
	relay, err := NewRelay(context.Background(), "127.0.0.1:1", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if counted := relay.Close(); counted != (Bytes{}) {
		t.Errorf("%+v", counted)
	}
	if _, err := NewRelay(context.Background(), "192.0.2.1:443", time.Second); err == nil {
		t.Error("relayed to an address that is not loopback")
	}
}
