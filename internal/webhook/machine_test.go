package webhook

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"go.miloapis.com/auth-provider-zitadel/pkg/zitadel"
)

// fakeZitadelUsers answers GetUserByID from a map of user ID to IsMachine.
// IDs in fail return an error; IDs in neither map are not found.
type fakeZitadelUsers struct {
	machines map[string]bool
	fail     map[string]bool
	hang     map[string]bool
	calls    atomic.Int32
}

func (f *fakeZitadelUsers) GetUserByID(ctx context.Context, userID string) (*zitadel.User, error) {
	f.calls.Add(1)
	if f.hang[userID] {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if f.fail[userID] {
		return nil, errors.New("zitadel unavailable")
	}
	isMachine, ok := f.machines[userID]
	if !ok {
		return nil, nil
	}
	return &zitadel.User{ID: userID, IsMachine: isMachine}, nil
}

func TestMachineConfirmer(t *testing.T) {
	ctx := context.Background()

	t.Run("confirms a machine and remembers it", func(t *testing.T) {
		users := &fakeZitadelUsers{machines: map[string]bool{"sa": true}}
		m := NewMachineConfirmer(users)
		for range 2 {
			if !m.IsMachine(ctx, "sa") {
				t.Fatal("expected sa to be confirmed as a machine")
			}
		}
		if got := users.calls.Load(); got != 1 {
			t.Fatalf("expected one Zitadel read, got %d", got)
		}
	})

	t.Run("never remembers anything short of a machine", func(t *testing.T) {
		users := &fakeZitadelUsers{
			machines: map[string]bool{"human": false},
			fail:     map[string]bool{"down": true},
		}
		m := NewMachineConfirmer(users)
		for _, id := range []string{"human", "down", "missing", ""} {
			for range 2 {
				if m.IsMachine(ctx, id) {
					t.Fatalf("expected %q not to be confirmed", id)
				}
			}
		}
		if got := users.calls.Load(); got != 6 {
			t.Fatalf("expected every unconfirmed answer to be re-read, got %d reads", got)
		}
	})

	t.Run("gives up on a slow Zitadel", func(t *testing.T) {
		m := NewMachineConfirmer(&fakeZitadelUsers{hang: map[string]bool{"slow": true}})
		m.timeout = 50 * time.Millisecond
		start := time.Now()
		if m.IsMachine(ctx, "slow") {
			t.Fatal("expected a lookup that timed out not to confirm a machine")
		}
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("expected the lookup to give up after its timeout, took %s", elapsed)
		}
	})

	t.Run("nil confirms nothing", func(t *testing.T) {
		var m *MachineConfirmer
		if m.IsMachine(ctx, "sa") {
			t.Fatal("expected a nil confirmer to confirm nothing")
		}
	})
}
