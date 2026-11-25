// Package rtkit serves org.freedesktop.RealtimeKit1: it raises the scheduling
// priority of threads that belong to a logged-in user, within limits that keep
// a runaway thread from taking the machine down. Real-time threads must bound
// their CPU time with RLIMIT_RTTIME and never pass the priority to children.
package rtkit

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/godbus/dbus/v5"
	"github.com/godbus/dbus/v5/introspect"
	"github.com/godbus/dbus/v5/prop"
)

const (
	BusName = "org.freedesktop.RealtimeKit1"
	Path    = dbus.ObjectPath("/org/freedesktop/RealtimeKit1")
	Iface   = "org.freedesktop.RealtimeKit1"

	MaxRealtimePriority = 20
	MinNiceLevel        = -15
	RTTimeUSecMax       = 200000

	burstWindow = 10 * time.Second
	burstMax    = 25

	schedOther  = 0
	schedRR     = 2
	resetOnFork = 0x40000000
)

// Policy decides whose threads may be raised.
type Policy interface {
	HasSession(uid uint32) bool
}

// Kernel applies scheduling changes; tests replace it.
type Kernel interface {
	SetRealtime(tid int, prio int) error
	SetNice(tid int, nice int) error
}

// Service is the exported RealtimeKit1 object.
type Service struct {
	conn   *dbus.Conn
	policy Policy
	kernel Kernel
	proc   string

	uidOf func(dbus.Sender) (uint32, error)
	pidOf func(dbus.Sender) (uint32, error)

	mu     sync.Mutex
	bursts map[uint32][]time.Time
}

// New returns a service bound to conn.
func New(conn *dbus.Conn, policy Policy) *Service {
	s := &Service{conn: conn, policy: policy, kernel: linuxKernel{}, proc: "/proc", bursts: map[uint32][]time.Time{}}
	s.uidOf = s.callerUID
	s.pidOf = s.callerPID
	return s
}

// Export publishes the object and claims the bus name.
func (s *Service) Export() error {
	if err := s.conn.Export(s, Path, Iface); err != nil {
		return err
	}
	props := prop.Map{Iface: {
		"MaxRealtimePriority": {Value: int32(MaxRealtimePriority), Emit: prop.EmitFalse},
		"MinNiceLevel":        {Value: int32(MinNiceLevel), Emit: prop.EmitFalse},
		"RTTimeUSecMax":       {Value: int64(RTTimeUSecMax), Emit: prop.EmitFalse},
	}}
	p, err := prop.Export(s.conn, Path, props)
	if err != nil {
		return err
	}
	node := &introspect.Node{Name: string(Path), Interfaces: []introspect.Interface{
		introspect.IntrospectData,
		prop.IntrospectData,
		{Name: Iface, Methods: introspect.Methods(s), Properties: p.Introspection(Iface)},
	}}
	if err := s.conn.Export(introspect.NewIntrospectable(node), Path, "org.freedesktop.DBus.Introspectable"); err != nil {
		return err
	}
	reply, err := s.conn.RequestName(BusName, dbus.NameFlagDoNotQueue)
	if err != nil {
		return err
	}
	if reply != dbus.RequestNameReplyPrimaryOwner {
		return fmt.Errorf("%s is owned by another process", BusName)
	}
	return nil
}

func (s *Service) MakeThreadRealtime(sender dbus.Sender, thread uint64, priority uint32) *dbus.Error {
	pid, err := s.pidOf(sender)
	if err != nil {
		return failed(err)
	}
	return s.realtime(sender, uint64(pid), thread, priority)
}

func (s *Service) MakeThreadRealtimeWithPID(sender dbus.Sender, process, thread uint64, priority uint32) *dbus.Error {
	return s.realtime(sender, process, thread, priority)
}

func (s *Service) MakeThreadHighPriority(sender dbus.Sender, thread uint64, priority int32) *dbus.Error {
	pid, err := s.pidOf(sender)
	if err != nil {
		return failed(err)
	}
	return s.high(sender, uint64(pid), thread, priority)
}

func (s *Service) MakeThreadHighPriorityWithPID(sender dbus.Sender, process, thread uint64, priority int32) *dbus.Error {
	return s.high(sender, process, thread, priority)
}

func (s *Service) realtime(sender dbus.Sender, process, thread uint64, priority uint32) *dbus.Error {
	if priority < 1 || priority > MaxRealtimePriority {
		return denied(fmt.Sprintf("priority %d outside 1..%d", priority, MaxRealtimePriority))
	}
	pid, tid, derr := s.check(sender, process, thread)
	if derr != nil {
		return derr
	}
	limit, err := s.rttime(pid)
	if err != nil {
		return failed(err)
	}
	if limit == 0 || limit > RTTimeUSecMax {
		return denied(fmt.Sprintf("RLIMIT_RTTIME must be set to at most %d us", RTTimeUSecMax))
	}
	if err := s.kernel.SetRealtime(tid, int(priority)); err != nil {
		return failed(err)
	}
	return nil
}

func (s *Service) high(sender dbus.Sender, process, thread uint64, nice int32) *dbus.Error {
	if nice < MinNiceLevel || nice > 19 {
		return denied(fmt.Sprintf("nice level %d outside %d..19", nice, MinNiceLevel))
	}
	_, tid, derr := s.check(sender, process, thread)
	if derr != nil {
		return derr
	}
	if err := s.kernel.SetNice(tid, int(nice)); err != nil {
		return failed(err)
	}
	return nil
}

// check verifies that the caller may change thread, which must belong to
// process, and that both run as a user with a session. Thread 0 names the
// main thread of process.
func (s *Service) check(sender dbus.Sender, process, thread uint64) (int, int, *dbus.Error) {
	callerUID, err := s.uidOf(sender)
	if err != nil {
		return 0, 0, failed(err)
	}
	pid := int(process)
	tid := int(thread)
	if tid == 0 {
		tid = pid
	}
	if pid <= 0 || tid <= 0 {
		return 0, 0, denied("invalid process or thread")
	}
	start, uid, err := s.taskInfo(pid, tid)
	if err != nil {
		return 0, 0, denied("no such thread in that process")
	}
	if callerUID != 0 && uid != callerUID {
		return 0, 0, denied("the thread belongs to another user")
	}
	if uid == 0 || !s.policy.HasSession(uid) {
		return 0, 0, denied("only threads of a logged-in user can be raised")
	}
	if !s.allow(uid) {
		return 0, 0, denied("too many requests")
	}
	if again, _, err := s.taskInfo(pid, tid); err != nil || again != start {
		return 0, 0, denied("the thread went away")
	}
	return pid, tid, nil
}

func (s *Service) allow(uid uint32) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	kept := s.bursts[uid][:0]
	for _, t := range s.bursts[uid] {
		if now.Sub(t) < burstWindow {
			kept = append(kept, t)
		}
	}
	if len(kept) >= burstMax {
		s.bursts[uid] = kept
		return false
	}
	s.bursts[uid] = append(kept, now)
	return true
}

func (s *Service) callerPID(sender dbus.Sender) (uint32, error) {
	var pid uint32
	err := s.conn.BusObject().Call("org.freedesktop.DBus.GetConnectionUnixProcessID", 0, string(sender)).Store(&pid)
	return pid, err
}

func (s *Service) callerUID(sender dbus.Sender) (uint32, error) {
	var uid uint32
	err := s.conn.BusObject().Call("org.freedesktop.DBus.GetConnectionUnixUser", 0, string(sender)).Store(&uid)
	return uid, err
}

// taskInfo returns the start time and real uid of thread tid of process pid.
func (s *Service) taskInfo(pid, tid int) (uint64, uint32, error) {
	dir := filepath.Join(s.proc, strconv.Itoa(pid), "task", strconv.Itoa(tid))
	stat, err := os.ReadFile(filepath.Join(dir, "stat"))
	if err != nil {
		return 0, 0, err
	}
	rp := strings.LastIndexByte(string(stat), ')')
	if rp < 0 {
		return 0, 0, fmt.Errorf("malformed stat")
	}
	fields := strings.Fields(string(stat[rp+1:]))
	if len(fields) < 20 {
		return 0, 0, fmt.Errorf("malformed stat")
	}
	start, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil {
		return 0, 0, err
	}
	f, err := os.Open(filepath.Join(dir, "status"))
	if err != nil {
		return 0, 0, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), "Uid:"); ok {
			parts := strings.Fields(v)
			if len(parts) == 0 {
				break
			}
			uid, err := strconv.ParseUint(parts[0], 10, 32)
			if err != nil {
				return 0, 0, err
			}
			return start, uint32(uid), nil
		}
	}
	return 0, 0, fmt.Errorf("no Uid in status")
}

// rttime returns the soft RLIMIT_RTTIME of pid in microseconds, 0 when unlimited.
func (s *Service) rttime(pid int) (uint64, error) {
	data, err := os.ReadFile(filepath.Join(s.proc, strconv.Itoa(pid), "limits"))
	if err != nil {
		return 0, err
	}
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.HasPrefix(line, "Max realtime timeout") {
			continue
		}
		fields := strings.Fields(strings.TrimPrefix(line, "Max realtime timeout"))
		if len(fields) == 0 || fields[0] == "unlimited" {
			return 0, nil
		}
		return strconv.ParseUint(fields[0], 10, 64)
	}
	return 0, fmt.Errorf("no realtime timeout in limits")
}

func denied(msg string) *dbus.Error {
	return dbus.NewError("org.freedesktop.DBus.Error.AccessDenied", []interface{}{msg})
}

func failed(err error) *dbus.Error {
	return dbus.NewError("org.freedesktop.DBus.Error.Failed", []interface{}{err.Error()})
}

type linuxKernel struct{}

func (linuxKernel) SetRealtime(tid int, prio int) error {
	p := int32(prio)
	if _, _, errno := syscall.Syscall(syscall.SYS_SCHED_SETSCHEDULER, uintptr(tid), schedRR|resetOnFork, uintptr(unsafe.Pointer(&p))); errno != 0 {
		return errno
	}
	return nil
}

func (linuxKernel) SetNice(tid int, nice int) error {
	var p int32
	if _, _, errno := syscall.Syscall(syscall.SYS_SCHED_SETSCHEDULER, uintptr(tid), schedOther|resetOnFork, uintptr(unsafe.Pointer(&p))); errno != 0 {
		return errno
	}
	return syscall.Setpriority(syscall.PRIO_PROCESS, tid, nice)
}
