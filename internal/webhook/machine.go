package webhook

import (
	"context"
	"sync"
	"time"

	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"go.miloapis.com/auth-provider-zitadel/pkg/zitadel"
)

const machineLookupTimeout = 2 * time.Second

// ZitadelUserReader reads one Zitadel user by ID.
type ZitadelUserReader interface {
	GetUserByID(ctx context.Context, userID string) (*zitadel.User, error)
}

// MachineConfirmer asks Zitadel whether a subject is a machine user. Anything
// short of a positive answer, including a failed or slow lookup, is "not
// confirmed". A user's type never changes, so confirmed machines are
// remembered.
type MachineConfirmer struct {
	users     ZitadelUserReader
	timeout   time.Duration
	confirmed sync.Map
}

// NewMachineConfirmer returns a MachineConfirmer reading from users.
func NewMachineConfirmer(users ZitadelUserReader) *MachineConfirmer {
	return &MachineConfirmer{users: users, timeout: machineLookupTimeout}
}

// IsMachine reports whether Zitadel holds userID as a machine user.
func (m *MachineConfirmer) IsMachine(ctx context.Context, userID string) bool {
	if m == nil || m.users == nil || userID == "" {
		return false
	}
	if _, ok := m.confirmed.Load(userID); ok {
		return true
	}
	lookupCtx, cancel := context.WithTimeout(ctx, m.timeout)
	defer cancel()
	user, err := m.users.GetUserByID(lookupCtx, userID)
	if err != nil {
		logf.FromContext(ctx).WithName("machine-confirmer").Error(err, "Could not read the account type from Zitadel; keeping the human email verdict", "sub", userID)
		return false
	}
	if user == nil || !user.IsMachine {
		return false
	}
	m.confirmed.Store(userID, struct{}{})
	return true
}
