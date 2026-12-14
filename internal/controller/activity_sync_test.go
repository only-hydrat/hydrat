package controller

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/only-hydrat/hydrat/internal/wireguard"
)

type heldActivityAgent struct {
	engineAgent
	calls            int
	started, release chan struct{}
}

func (a *heldActivityAgent) Activity(ctx context.Context) ([]wireguard.PeerActivity, error) {
	a.calls++
	if a.calls == 1 {
		close(a.started)
		select {
		case <-a.release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return nil, nil
}

type waitingActivityContext struct {
	context.Context
	waiting chan struct{}
	once    sync.Once
}

func (c *waitingActivityContext) Done() <-chan struct{} {
	c.once.Do(func() { close(c.waiting) })
	return c.Context.Done()
}

func TestActivityCombinesOnlyOverlappingPolls(t *testing.T) {
	db, _ := activeMonitorStore(t)
	a := &heldActivityAgent{started: make(chan struct{}), release: make(chan struct{})}
	engine := NewEngine(db, a, nil, nil, nil)
	now := time.Now()
	results := make(chan error, 2)
	go func() { results <- engine.SyncActivity(t.Context(), now) }()
	<-a.started
	ctx := &waitingActivityContext{Context: t.Context(), waiting: make(chan struct{})}
	go func() { results <- engine.SyncActivity(ctx, now) }()
	<-ctx.waiting
	close(a.release)
	for range 2 {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	if a.calls != 1 {
		t.Fatalf("concurrent polls: %d", a.calls)
	}
	if err := engine.SyncActivity(t.Context(), now); err != nil || a.calls != 2 {
		t.Fatalf("later poll: calls=%d err=%v", a.calls, err)
	}
}
