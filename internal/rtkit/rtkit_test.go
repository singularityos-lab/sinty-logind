package rtkit

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
)

type sessions map[uint32]bool

func (s sessions) HasSession(uid uint32) bool { return s[uid] }

type fakeKernel struct{ calls []string }

func (k *fakeKernel) SetRealtime(tid, prio int) error {
	k.calls = append(k.calls, fmt.Sprintf("rt %d %d", tid, prio))
	return nil
}

func (k *fakeKernel) SetNice(tid, nice int) error {
	k.calls = append(k.calls, fmt.Sprintf("nice %d %d", tid, nice))
	return nil
}

func task(t *testing.T, proc string, pid, tid int, uid uint32, rttime string) {
	t.Helper()
	dir := filepath.Join(proc, fmt.Sprint(pid), "task", fmt.Sprint(tid))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	fields := make([]string, 22)
	for i := range fields {
		fields[i] = "0"
	}
	fields[21] = "12345"
	stat := fmt.Sprintf("%d (worker thread) %s\n", tid, strings.Join(fields[2:], " "))
	if err := os.WriteFile(filepath.Join(dir, "stat"), []byte(stat), 0o644); err != nil {
		t.Fatal(err)
	}
	status := fmt.Sprintf("Name:\tworker\nUid:\t%d\t%d\t%d\t%d\n", uid, uid, uid, uid)
	if err := os.WriteFile(filepath.Join(dir, "status"), []byte(status), 0o644); err != nil {
		t.Fatal(err)
	}
	limits := "Limit                     Soft Limit           Hard Limit           Units\nMax realtime timeout      " + rttime + "               " + rttime + "               us\n"
	if err := os.WriteFile(filepath.Join(proc, fmt.Sprint(pid), "limits"), []byte(limits), 0o644); err != nil {
		t.Fatal(err)
	}
}

func service(t *testing.T, callerUID, callerPID uint32) (*Service, *fakeKernel, string) {
	proc := t.TempDir()
	k := &fakeKernel{}
	s := &Service{policy: sessions{1000: true}, kernel: k, proc: proc, bursts: map[uint32][]time.Time{}}
	s.uidOf = func(dbus.Sender) (uint32, error) { return callerUID, nil }
	s.pidOf = func(dbus.Sender) (uint32, error) { return callerPID, nil }
	return s, k, proc
}

func TestRealtimeNeedsBoundedRTTime(t *testing.T) {
	s, k, proc := service(t, 1000, 40)
	task(t, proc, 40, 41, 1000, "unlimited")
	if err := s.MakeThreadRealtime("", 41, 5); err == nil {
		t.Fatal("granted without RLIMIT_RTTIME")
	}
	task(t, proc, 40, 41, 1000, "200000")
	if err := s.MakeThreadRealtime("", 41, 5); err != nil {
		t.Fatalf("denied: %v", err)
	}
	if err := s.MakeThreadRealtime("", 41, 21); err == nil {
		t.Fatal("priority above the maximum granted")
	}
	if len(k.calls) != 1 || k.calls[0] != "rt 41 5" {
		t.Fatalf("calls %v", k.calls)
	}
}

func TestOtherUsersAndSessionlessUsersAreRefused(t *testing.T) {
	s, k, proc := service(t, 1000, 40)
	task(t, proc, 50, 50, 1001, "200000")
	if err := s.MakeThreadHighPriorityWithPID("", 50, 50, -5); err == nil {
		t.Fatal("raised another user's thread")
	}
	s.uidOf = func(dbus.Sender) (uint32, error) { return 1001, nil }
	if err := s.MakeThreadHighPriorityWithPID("", 50, 50, -5); err == nil {
		t.Fatal("raised a thread of a user without a session")
	}
	if len(k.calls) != 0 {
		t.Fatalf("calls %v", k.calls)
	}
}

func TestHighPriorityLimitsAndMainThread(t *testing.T) {
	s, k, proc := service(t, 1000, 40)
	task(t, proc, 40, 40, 1000, "unlimited")
	if err := s.MakeThreadHighPriority("", 0, -16); err == nil {
		t.Fatal("nice below the minimum granted")
	}
	if err := s.MakeThreadHighPriority("", 0, -10); err != nil {
		t.Fatalf("denied: %v", err)
	}
	if err := s.MakeThreadHighPriority("", 99, -10); err == nil {
		t.Fatal("thread outside the process granted")
	}
	if len(k.calls) != 1 || k.calls[0] != "nice 40 -10" {
		t.Fatalf("calls %v", k.calls)
	}
}

func TestBurstLimit(t *testing.T) {
	s, _, proc := service(t, 1000, 40)
	task(t, proc, 40, 40, 1000, "unlimited")
	for i := 0; i < burstMax; i++ {
		if err := s.MakeThreadHighPriority("", 0, -1); err != nil {
			t.Fatalf("request %d denied: %v", i, err)
		}
	}
	if err := s.MakeThreadHighPriority("", 0, -1); err == nil {
		t.Fatal("burst limit not enforced")
	}
}
