package webhook

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	"go.miloapis.com/auth-provider-zitadel/pkg/zitadel"
)

// fakeZitadelUsers answers GetUserByID from a map of user ID to IsMachine.
// IDs in fail return an error; IDs in neither map are not found.
type fakeZitadelUsers struct {
	machines map[string]bool
	fail     map[string]bool
	calls    atomic.Int32
}

func (f *fakeZitadelUsers) GetUserByID(_ context.Context, userID string) (*zitadel.User, error) {
	f.calls.Add(1)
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
		if !m.IsMachine(ctx, "sa") || !m.IsMachine(ctx, "sa") {
			t.Fatal("expected sa to be confirmed as a machine")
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
			if m.IsMachine(ctx, id) || m.IsMachine(ctx, id) {
				t.Fatalf("expected %q not to be confirmed", id)
			}
		}
		if got := users.calls.Load(); got != 6 {
			t.Fatalf("expected every unconfirmed answer to be re-read, got %d reads", got)
		}
	})

	t.Run("nil confirms nothing", func(t *testing.T) {
		var m *MachineConfirmer
		if m.IsMachine(ctx, "sa") {
			t.Fatal("expected a nil confirmer to confirm nothing")
		}
	})
}
