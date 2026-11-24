package main

import (
	"os/user"
	"strconv"
	"sync"

	"github.com/mirkobrombin/atomloops/sealedlog"

	"github.com/singularityos-lab/sinty-logind/internal/greet"
)

type sealedTracker struct {
	greet.Tracker
	log  *sealedlog.Writer
	mu   sync.Mutex
	uids map[string]uint32
}

func newSealedTracker(inner greet.Tracker, log *sealedlog.Writer) *sealedTracker {
	return &sealedTracker{Tracker: inner, log: log, uids: map[string]uint32{}}
}

func (t *sealedTracker) SessionStarted(id string, uid uint32, name string, leader int, class string, vt int) {
	t.Tracker.SessionStarted(id, uid, name, leader, class, vt)
	if class != "user" {
		return
	}
	t.mu.Lock()
	t.uids[id] = uid
	t.mu.Unlock()
	t.log.Log("login", uint64(uid), uint64(vt))
}

func (t *sealedTracker) SessionEnded(id string) {
	t.Tracker.SessionEnded(id)
	t.mu.Lock()
	uid, ok := t.uids[id]
	delete(t.uids, id)
	t.mu.Unlock()
	if ok {
		t.log.Log("logout", uint64(uid))
	}
}

func (t *sealedTracker) AuthFailed(name string) {
	uid := uint64(1<<32 - 1)
	if u, err := user.Lookup(name); err == nil {
		if n, err := strconv.ParseUint(u.Uid, 10, 32); err == nil {
			uid = n
		}
	}
	t.log.Log("login-fail", uid)
}
