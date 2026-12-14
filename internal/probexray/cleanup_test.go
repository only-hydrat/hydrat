package probexray

import (
	"context"
	"errors"
	"strings"
	"testing"
)

type interruptedRunner struct {
	controlRunner
	fail string
}

func (r *interruptedRunner) Run(ctx context.Context, stdin, name string, args ...string) error {
	if err := r.controlRunner.Run(ctx, stdin, name, args...); err != nil {
		return err
	}
	if args[1] == r.fail {
		r.fail = ""
		return errors.New("injected command error")
	}
	return nil
}

func TestPartialMutationIsNotForgottenByOtherSlots(t *testing.T) {
	for _, failure := range []string{"rmo", "ado", "adrules"} {
		t.Run(failure, func(t *testing.T) {
			r := new(interruptedRunner)
			c := New("xray", "local", 2, r)
			c.Reset(1)
			first, other := NewRange(c, 0, 1), NewRange(c, 1, 1)
			ctx := t.Context()
			batch := []SlotCandidate{{Config: []byte(`{"protocol":"freedom"}`)}}
			if err := first.ConfigureEpoch(ctx, 1, batch); err != nil {
				t.Fatal(err)
			}
			if len(r.commands) != 2 {
				t.Errorf("fresh slot should need only ado and adrules, got %v", r.commands)
			}
			if failure != "rmo" {
				if err := first.ClearEpoch(ctx, 1); err != nil {
					t.Fatal(err)
				}
			}
			r.fail = failure
			if failure == "rmo" {
				batch = nil
			}
			if err := first.ConfigureEpoch(ctx, 1, batch); err == nil {
				t.Fatal("mutation error was lost")
			}
			if err := other.ConfigureEpoch(ctx, 1, []SlotCandidate{{Config: []byte(`{"protocol":"freedom"}`)}}); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(r.stdin[len(r.stdin)-1], "probe-block-0") {
				t.Fatal("unconfirmed slot was routed")
			}
			before := len(r.commands)
			if err := first.ClearEpoch(ctx, 1); err != nil {
				t.Fatal(err)
			}
			if len(r.commands) <= before || !strings.Contains(r.commands[before], "probe-outbound-0") {
				t.Fatal("failed slot never cleaned")
			}
			if !strings.Contains(r.stdin[len(r.stdin)-1], "probe-route-1") {
				t.Fatal("other slot lost")
			}
		})
	}
}
