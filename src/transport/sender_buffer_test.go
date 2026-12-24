package transport

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/sipcapture/heplify/src/config"
)

// appendingConn simulates bufferToFile running while drainBuffer sends: every
// write appends a new message to the buffer file.
type appendingConn struct {
	stubConn
	sender *Sender
	extra  []byte
	done   bool
}

func (c *appendingConn) Write(b []byte) (int, error) {
	if !c.done {
		c.done = true
		c.sender.bufferToFile(c.extra)
	}
	return len(b), nil
}

func framed(msgs ...[]byte) []byte {
	var out []byte
	for _, m := range msgs {
		var l [4]byte
		binary.BigEndian.PutUint32(l[:], uint32(len(m)))
		out = append(out, l[:]...)
		out = append(out, m...)
	}
	return out
}

func TestSendToAllBuffersOnlyWhenAllTransportsFail(t *testing.T) {
	down := errors.New("write failed")
	for _, tt := range []struct {
		name                 string
		first, second        error
		backup, wantBuffered bool
	}{
		{"backup succeeds", down, nil, true, false},
		{"both tiers fail", down, down, true, true},
		{"first mirror fails", down, nil, false, false},
		{"last mirror fails", nil, down, false, false},
		{"both mirrors fail", down, down, false, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := &Sender{bufferEnabled: true, bufferFile: filepath.Join(t.TempDir(), "hep-buffer.dump")}
			for i, err := range []error{tt.first, tt.second} {
				c := connectedStubClient(&stubConn{writeErr: err})
				c.reconnecting = true // No real dial attempts in this test.
				s.clients = append(s.clients, &transportClient{kind: kindHEP, hep: c, failoverOnly: tt.backup && i == 1})
			}
			msg := []byte("packet")
			s.sendToAll(msg)
			got, err := os.ReadFile(s.bufferFile)
			if err != nil && !os.IsNotExist(err) {
				t.Fatal(err)
			}
			var want []byte
			if tt.wantBuffered {
				want = framed(msg)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("spooled %q, want %q", got, want)
			}
		})
	}
}

type recordingBufferConn struct {
	stubConn
	data []byte
}

func (c *recordingBufferConn) Write(b []byte) (int, error) {
	c.data = append(c.data, framed(b)...)
	return len(b), nil
}

type failDuringReconnectConn struct {
	stubConn
	reconnect func()
}

func (c *failDuringReconnectConn) Write([]byte) (int, error) {
	c.reconnect()
	return 0, errors.New("backup failed")
}

func TestSendToAllReconnectBeforeSpool(t *testing.T) {
	s := &Sender{bufferEnabled: true, bufferFile: filepath.Join(t.TempDir(), "hep-buffer.dump")}
	primary := connectedStubClient(&stubConn{writeErr: errors.New("primary failed")})
	primary.reconnecting = true
	restored := &recordingBufferConn{}
	backup := &failDuringReconnectConn{reconnect: func() {
		// Primary has already checked the empty spool by the time backup fails.
		primary.conn = restored
		primary.state = stateConnected
		s.drainBuffer(primary)
	}}
	s.clients = []*transportClient{
		{kind: kindHEP, hep: primary},
		{kind: kindHEP, failoverOnly: true, hep: &HEPClient{conn: backup, state: stateConnected, reconnecting: true}},
	}
	msg := []byte("during reconnect")
	s.sendToAll(msg)
	s.reconnectWG.Wait()
	if !bytes.Equal(restored.data, framed(msg)) {
		t.Fatalf("reconnected primary got %q, want one packet", restored.data)
	}
	if got, err := os.ReadFile(s.bufferFile); err != nil || len(got) != 0 {
		t.Fatalf("expected empty buffer after reconnect, got %d bytes, err=%v", len(got), err)
	}
}

func TestDrainBufferLargeBacklog(t *testing.T) {
	var msgs [][]byte
	for i := 0; i < 2301; i++ {
		msgs = append(msgs, []byte(fmt.Sprintf("packet-%d", i)))
	}
	for _, tt := range []struct {
		name      string
		failAfter int
	}{
		{"one connection", 0},
		{"interrupted after 1001 messages", 1001},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := &Sender{bufferEnabled: true, bufferFile: filepath.Join(t.TempDir(), "hep-buffer.dump")}
			if err := os.WriteFile(s.bufferFile, framed(msgs...), 0o600); err != nil {
				t.Fatal(err)
			}
			if tt.failAfter > 0 {
				broken := &failAfterNConn{failAfter: int64(tt.failAfter)}
				s.drainBuffer(&HEPClient{conn: broken, reconnecting: true})
				got, err := os.ReadFile(s.bufferFile)
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(got, framed(msgs[tt.failAfter:]...)) {
					t.Fatal("buffer must retain the failed message and the unsent tail")
				}
			}
			conn := &recordingBufferConn{}
			s.drainBuffer(&HEPClient{conn: conn})
			if want := framed(msgs[tt.failAfter:]...); !bytes.Equal(conn.data, want) {
				t.Fatalf("drained %d bytes, want %d in order", len(conn.data), len(want))
			}
			got, err := os.ReadFile(s.bufferFile)
			if err != nil || len(got) != 0 {
				t.Fatalf("expected empty buffer, got %d bytes, err=%v", len(got), err)
			}
		})
	}
}

func TestDrainBufferRetainsIncompleteFrame(t *testing.T) {
	s := &Sender{bufferEnabled: true, bufferFile: filepath.Join(t.TempDir(), "hep-buffer.dump")}
	first := framed([]byte("complete"))
	tail := []byte{0xff, 0xff, 0xff, 0xff, 'x'}
	if err := os.WriteFile(s.bufferFile, append(first, tail...), 0o600); err != nil {
		t.Fatal(err)
	}
	conn := &recordingBufferConn{}
	s.drainBuffer(&HEPClient{conn: conn})
	got, err := os.ReadFile(s.bufferFile)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(conn.data, first) || !bytes.Equal(got, tail) {
		t.Fatalf("drained %q, remaining %q", conn.data, got)
	}
}

func TestDrainBufferKeepsMessagesBufferedDuringDrain(t *testing.T) {
	bufferFile := filepath.Join(t.TempDir(), "hep-buffer.dump")
	cfg := &config.Config{}
	cfg.BufferSettings.Enable = true
	cfg.BufferSettings.File = bufferFile
	sender := New(cfg)
	defer sender.Close()

	if err := os.WriteFile(bufferFile, framed([]byte("old")), 0o600); err != nil {
		t.Fatal(err)
	}
	conn := &appendingConn{sender: sender, extra: []byte("new")}
	client := &HEPClient{addr: "127.0.0.1:0", proto: "tcp", conn: conn, state: stateConnected, reconnecting: true}

	sender.drainBuffer(client)

	got, err := os.ReadFile(bufferFile)
	if err != nil {
		t.Fatal(err)
	}
	if want := framed([]byte("new")); string(got) != string(want) {
		t.Fatalf("buffer after drain = %q, want only the message appended during the drain %q", got, want)
	}
}
