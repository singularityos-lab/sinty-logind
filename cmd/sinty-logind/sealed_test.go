package main

import (
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mirkobrombin/atomloops/sealedlog"
)

type inner struct{ started, ended int }

func (i *inner) SessionStarted(string, uint32, string, int, string, int) { i.started++ }
func (i *inner) SessionEnded(string)                                     { i.ended++ }

type event struct {
	code byte
	args []uint64
}

func read(t *testing.T, conn *net.UnixConn) event {
	t.Helper()
	buf := make([]byte, 512)
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	b := buf[:n]
	if b[0] != 9 {
		t.Fatalf("component %d", b[0])
	}
	e := event{code: b[1]}
	argc := int(b[2])
	b = b[3:]
	_, k := binary.Uvarint(b)
	b = b[k:]
	for i := 0; i < argc; i++ {
		v, k := binary.Uvarint(b)
		e.args = append(e.args, v)
		b = b[k:]
	}
	return e
}

func TestSealedTrackerLogsSessions(t *testing.T) {
	dir, err := os.MkdirTemp("", "st")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	dict := filepath.Join(dir, "c")
	os.WriteFile(dict, []byte("9 logind session\n"), 0o644)
	sock := filepath.Join(dir, "s")
	conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: sock, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	w, err := sealedlog.OpenAt("logind", dict, sock)
	if err != nil {
		t.Fatal(err)
	}
	in := &inner{}
	tr := newSealedTracker(in, w)
	tr.SessionStarted("g", 990, "greeter", 1, "greeter", 1)
	tr.SessionStarted("1", 1000, "prova", 2, "user", 1)
	if e := read(t, conn); e.code != 32 || len(e.args) != 2 || e.args[0] != 1000 || e.args[1] != 1 {
		t.Fatalf("login %+v", e)
	}
	tr.AuthFailed("no-such-user-here")
	if e := read(t, conn); e.code != 33 || e.args[0] != 1<<32-1 {
		t.Fatalf("login-fail %+v", e)
	}
	tr.SessionEnded("g")
	tr.SessionEnded("1")
	if e := read(t, conn); e.code != 34 || e.args[0] != 1000 {
		t.Fatalf("logout %+v", e)
	}
	if in.started != 2 || in.ended != 2 {
		t.Fatalf("inner tracker saw %+v", in)
	}
}
