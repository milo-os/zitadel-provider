package controller

import (
	"context"
	"testing"

	iammiloapiscomv1alpha1 "go.miloapis.com/milo/pkg/apis/iam/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"go.miloapis.com/auth-provider-zitadel/internal/zitadel"
	pkgzitadel "go.miloapis.com/auth-provider-zitadel/pkg/zitadel"
)

// stateRecordingZitadel records the activation calls the controller makes.
// Any other API call panics on the nil embedded interface.
type stateRecordingZitadel struct {
	pkgzitadel.API
	calls []string
}

func (z *stateRecordingZitadel) DeactivateUser(_ context.Context, _, _ string) error {
	z.calls = append(z.calls, "deactivate")
	return nil
}

func (z *stateRecordingZitadel) ReactivateUser(_ context.Context, _, _ string) error {
	z.calls = append(z.calls, "reactivate")
	return nil
}

func serviceAccountWith(specState, statusState string, suspended bool) *iammiloapiscomv1alpha1.ServiceAccount {
	sa := &iammiloapiscomv1alpha1.ServiceAccount{
		ObjectMeta: metav1.ObjectMeta{Name: "robot", UID: "349624629"},
		Spec:       iammiloapiscomv1alpha1.ServiceAccountSpec{State: specState},
		Status:     iammiloapiscomv1alpha1.ServiceAccountStatus{State: statusState},
	}
	if suspended {
		sa.Status.Conditions = []metav1.Condition{{
			Type:   serviceAccountSuspendedCondition,
			Status: metav1.ConditionTrue,
			Reason: "ProjectSuspended",
		}}
	}
	return sa
}

func TestEffectiveServiceAccountState(t *testing.T) {
	cases := []struct {
		name      string
		spec      string
		suspended bool
		want      string
	}{
		{"active, not suspended", activeServiceAccountState, false, activeServiceAccountState},
		{"inactive, not suspended", inactiveServiceAccountState, false, inactiveServiceAccountState},
		{"active, project suspended", activeServiceAccountState, true, inactiveServiceAccountState},
		{"inactive, project suspended", inactiveServiceAccountState, true, inactiveServiceAccountState},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := effectiveServiceAccountState(serviceAccountWith(tc.spec, "", tc.suspended))
			if got != tc.want {
				t.Errorf("effective state = %q, want %q", got, tc.want)
			}
		})
	}

	t.Run("a Suspended condition that is not True is ignored", func(t *testing.T) {
		sa := serviceAccountWith(activeServiceAccountState, "", false)
		sa.Status.Conditions = []metav1.Condition{{
			Type: serviceAccountSuspendedCondition, Status: metav1.ConditionFalse, Reason: "ProjectSuspended",
		}}
		if got := effectiveServiceAccountState(sa); got != activeServiceAccountState {
			t.Errorf("effective state = %q, want %q", got, activeServiceAccountState)
		}
	})
}

func TestUpdateServiceAccountState(t *testing.T) {
	active := string(zitadel.UserStateActive)
	inactive := string(zitadel.UserStateInactive)

	cases := []struct {
		name         string
		spec, status string
		suspended    bool
		zitadelState string
		wantCalls    []string
	}{
		{
			name: "project suspension deactivates an active account",
			spec: activeServiceAccountState, status: activeServiceAccountState, suspended: true,
			zitadelState: active, wantCalls: []string{"deactivate"},
		},
		{
			name: "lifting the suspension reactivates an account the customer left Active",
			spec: activeServiceAccountState, status: inactiveServiceAccountState,
			zitadelState: inactive, wantCalls: []string{"reactivate"},
		},
		{
			name: "a new account in a suspended project is deactivated",
			spec: activeServiceAccountState, status: "", suspended: true,
			zitadelState: "", wantCalls: []string{"deactivate"},
		},
		{
			name: "a new active account is left as Zitadel created it",
			spec: activeServiceAccountState, status: "",
			zitadelState: "", wantCalls: nil,
		},
		{
			name: "the customer deactivating an account still deactivates it",
			spec: inactiveServiceAccountState, status: activeServiceAccountState,
			zitadelState: active, wantCalls: []string{"deactivate"},
		},
		{
			name: "an account already inactive in Zitadel is not deactivated again",
			spec: activeServiceAccountState, status: activeServiceAccountState, suspended: true,
			zitadelState: inactive, wantCalls: nil,
		},
		{
			name: "an account already active in Zitadel is not reactivated again",
			spec: activeServiceAccountState, status: inactiveServiceAccountState,
			zitadelState: active, wantCalls: nil,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			api := &stateRecordingZitadel{}
			r := &ServiceAccountController{Zitadel: api}
			sa := serviceAccountWith(tc.spec, tc.status, tc.suspended)

			if err := r.updateServiceAccountState(context.Background(), "org", sa, tc.zitadelState); err != nil {
				t.Fatalf("updateServiceAccountState: %v", err)
			}
			if len(api.calls) != len(tc.wantCalls) {
				t.Fatalf("Zitadel calls = %v, want %v", api.calls, tc.wantCalls)
			}
			for i := range tc.wantCalls {
				if api.calls[i] != tc.wantCalls[i] {
					t.Fatalf("Zitadel calls = %v, want %v", api.calls, tc.wantCalls)
				}
			}
		})
	}

	t.Run("an invalid spec.state is an error", func(t *testing.T) {
		r := &ServiceAccountController{Zitadel: &stateRecordingZitadel{}}
		sa := serviceAccountWith("Paused", activeServiceAccountState, false)
		if err := r.updateServiceAccountState(context.Background(), "org", sa, active); err == nil {
			t.Fatal("expected an error for an invalid state")
		}
	})
}

// TestReadyStatusRecordsTheEffectiveState covers the step that makes lifting a
// suspension work: status.state must hold what Zitadel was moved to, so the
// next reconcile sees Inactive != Active and reactivates.
func TestReadyStatusRecordsTheEffectiveState(t *testing.T) {
	sa := serviceAccountWith(activeServiceAccountState, activeServiceAccountState, true)

	if err := setServiceAccountReadyStatus(sa, &pkgzitadel.User{ID: "349624629"}, "robot@p.example"); err != nil {
		t.Fatalf("setServiceAccountReadyStatus: %v", err)
	}
	if sa.Status.State != inactiveServiceAccountState {
		t.Errorf("status.state = %q, want %q", sa.Status.State, inactiveServiceAccountState)
	}
	if sa.Spec.State != activeServiceAccountState {
		t.Errorf("spec.state = %q, want the customer's %q untouched", sa.Spec.State, activeServiceAccountState)
	}
}
