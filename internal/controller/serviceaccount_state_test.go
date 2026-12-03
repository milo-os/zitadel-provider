package controller

import (
	"context"
	"errors"
	"testing"

	iammiloapiscomv1alpha1 "go.miloapis.com/milo/pkg/apis/iam/v1alpha1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"go.miloapis.com/auth-provider-zitadel/internal/zitadel"
	pkgzitadel "go.miloapis.com/auth-provider-zitadel/pkg/zitadel"
)

var (
	zitadelActive   = string(zitadel.UserStateActive)
	zitadelInactive = string(zitadel.UserStateInactive)
)

// fakeMachineUserZitadel holds one machine user and records the activation
// calls the controller makes. Any other API call panics on the nil embedded
// interface.
type fakeMachineUserZitadel struct {
	pkgzitadel.API
	// state is the machine user's state; empty means the user does not exist.
	state string
	// refuse makes every activation call fail, as Zitadel does when the user
	// is in a state it cannot leave that way.
	refuse error
	calls  []string
}

func (z *fakeMachineUserZitadel) GetOrganization(_ context.Context, orgID string) (*pkgzitadel.Organization, error) {
	return &pkgzitadel.Organization{ID: orgID}, nil
}

func (z *fakeMachineUserZitadel) GetUserByID(_ context.Context, userID string) (*pkgzitadel.User, error) {
	if z.state == "" {
		return nil, nil
	}
	return &pkgzitadel.User{ID: userID, State: z.state}, nil
}

func (z *fakeMachineUserZitadel) AddMachineUserInOrganization(_ context.Context, _, userID, _, _ string) (string, error) {
	z.calls = append(z.calls, "create")
	z.state = zitadelActive
	return userID, nil
}

func (z *fakeMachineUserZitadel) DeactivateUser(_ context.Context, _, _ string) error {
	z.calls = append(z.calls, "deactivate")
	if z.refuse != nil {
		return z.refuse
	}
	z.state = zitadelInactive
	return nil
}

func (z *fakeMachineUserZitadel) ReactivateUser(_ context.Context, _, _ string) error {
	z.calls = append(z.calls, "reactivate")
	if z.refuse != nil {
		return z.refuse
	}
	z.state = zitadelActive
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
			Type:               serviceAccountSuspendedCondition,
			Status:             metav1.ConditionTrue,
			Reason:             "ProjectSuspended",
			Message:            "Project is suspended.",
			LastTransitionTime: metav1.Now(),
		}}
	}
	return sa
}

func sameCalls(got, want []string) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range want {
		if got[i] != want[i] {
			return false
		}
	}
	return true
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

// TestAlignZitadelState decides from Zitadel's actual state; status.state is
// deliberately set to disagree with Zitadel in some cases to show it is not
// what the decision rests on.
func TestAlignZitadelState(t *testing.T) {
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
			zitadelState: zitadelActive, wantCalls: []string{"deactivate"},
		},
		{
			name: "lifting the suspension reactivates an account the customer left Active",
			spec: activeServiceAccountState, status: inactiveServiceAccountState,
			zitadelState: zitadelInactive, wantCalls: []string{"reactivate"},
		},
		{
			name: "the customer deactivating an account still deactivates it",
			spec: inactiveServiceAccountState, status: activeServiceAccountState,
			zitadelState: zitadelActive, wantCalls: []string{"deactivate"},
		},
		{
			name: "an account already in the effective state is left alone",
			spec: activeServiceAccountState, status: activeServiceAccountState, suspended: true,
			zitadelState: zitadelInactive, wantCalls: nil,
		},
		{
			name: "status.state saying Inactive does not stop deactivating a user active in Zitadel",
			spec: activeServiceAccountState, status: inactiveServiceAccountState, suspended: true,
			zitadelState: zitadelActive, wantCalls: []string{"deactivate"},
		},
		{
			name: "status.state saying Active does not stop reactivating a user inactive in Zitadel",
			spec: activeServiceAccountState, status: activeServiceAccountState,
			zitadelState: zitadelInactive, wantCalls: []string{"reactivate"},
		},
		{
			name: "a user in another Zitadel state is still moved to the effective state",
			spec: activeServiceAccountState, status: activeServiceAccountState, suspended: true,
			zitadelState: "USER_STATE_LOCKED", wantCalls: []string{"deactivate"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			api := &fakeMachineUserZitadel{state: tc.zitadelState}
			r := &ServiceAccountController{Zitadel: api}
			sa := serviceAccountWith(tc.spec, tc.status, tc.suspended)

			if err := r.alignZitadelState(context.Background(), "org", sa, tc.zitadelState); err != nil {
				t.Fatalf("alignZitadelState: %v", err)
			}
			if !sameCalls(api.calls, tc.wantCalls) {
				t.Fatalf("Zitadel calls = %v, want %v", api.calls, tc.wantCalls)
			}
		})
	}

	t.Run("an invalid spec.state is an error", func(t *testing.T) {
		r := &ServiceAccountController{Zitadel: &fakeMachineUserZitadel{}}
		sa := serviceAccountWith("Paused", activeServiceAccountState, false)
		if err := r.alignZitadelState(context.Background(), "org", sa, zitadelActive); err == nil {
			t.Fatal("expected an error for an invalid state")
		}
	})
}

func newServiceAccountClient(t *testing.T, sa *iammiloapiscomv1alpha1.ServiceAccount) client.Client {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := iammiloapiscomv1alpha1.AddToScheme(scheme); err != nil {
		t.Fatalf("add scheme: %v", err)
	}
	return fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(sa).
		WithStatusSubresource(&iammiloapiscomv1alpha1.ServiceAccount{}).
		Build()
}

func reconcileOnce(t *testing.T, r *ServiceAccountController, c client.Client) (*iammiloapiscomv1alpha1.ServiceAccount, error) {
	t.Helper()
	var sa iammiloapiscomv1alpha1.ServiceAccount
	if err := c.Get(context.Background(), client.ObjectKey{Name: "robot"}, &sa); err != nil {
		t.Fatalf("get service account: %v", err)
	}
	_, reconcileErr := r.reconcileServiceAccount(context.Background(), c, "project", &sa)

	var stored iammiloapiscomv1alpha1.ServiceAccount
	if err := c.Get(context.Background(), client.ObjectKey{Name: "robot"}, &stored); err != nil {
		t.Fatalf("get service account: %v", err)
	}
	return &stored, reconcileErr
}

func TestReconcileServiceAccountState(t *testing.T) {
	// The case from review: Kubernetes already records Inactive, but the
	// machine user is Active in Zitadel. Comparing with status.state would skip
	// the deactivation and still report Ready.
	t.Run("deactivates a suspended account whose status says Inactive but Zitadel holds Active", func(t *testing.T) {
		sa := serviceAccountWith(activeServiceAccountState, inactiveServiceAccountState, true)
		api := &fakeMachineUserZitadel{state: zitadelActive}
		c := newServiceAccountClient(t, sa)

		stored, err := reconcileOnce(t, &ServiceAccountController{Zitadel: api}, c)
		if err != nil {
			t.Fatalf("reconcile: %v", err)
		}
		if !sameCalls(api.calls, []string{"deactivate"}) {
			t.Fatalf("Zitadel calls = %v, want [deactivate]", api.calls)
		}
		if api.state != zitadelInactive {
			t.Errorf("Zitadel state = %q, want %q", api.state, zitadelInactive)
		}
		if stored.Status.State != inactiveServiceAccountState {
			t.Errorf("status.state = %q, want %q", stored.Status.State, inactiveServiceAccountState)
		}
		if !meta.IsStatusConditionTrue(stored.Status.Conditions, "Ready") {
			t.Errorf("Ready should be True once Zitadel holds Inactive: %+v", stored.Status.Conditions)
		}
		if stored.Spec.State != activeServiceAccountState {
			t.Errorf("spec.state = %q, want the customer's %q untouched", stored.Spec.State, activeServiceAccountState)
		}
	})

	t.Run("deactivates an account the customer set Inactive whose Zitadel user is Active", func(t *testing.T) {
		sa := serviceAccountWith(inactiveServiceAccountState, inactiveServiceAccountState, false)
		api := &fakeMachineUserZitadel{state: zitadelActive}

		stored, err := reconcileOnce(t, &ServiceAccountController{Zitadel: api}, newServiceAccountClient(t, sa))
		if err != nil {
			t.Fatalf("reconcile: %v", err)
		}
		if !sameCalls(api.calls, []string{"deactivate"}) {
			t.Fatalf("Zitadel calls = %v, want [deactivate]", api.calls)
		}
		if !meta.IsStatusConditionTrue(stored.Status.Conditions, "Ready") {
			t.Errorf("Ready should be True: %+v", stored.Status.Conditions)
		}
	})

	t.Run("is not Ready while Zitadel refuses the change", func(t *testing.T) {
		sa := serviceAccountWith(activeServiceAccountState, inactiveServiceAccountState, true)
		meta.SetStatusCondition(&sa.Status.Conditions, metav1.Condition{
			Type: "Ready", Status: metav1.ConditionTrue, Reason: "Reconciled", Message: "earlier reconcile",
		})
		api := &fakeMachineUserZitadel{state: zitadelActive, refuse: errors.New("zitadel refused")}

		stored, err := reconcileOnce(t, &ServiceAccountController{Zitadel: api}, newServiceAccountClient(t, sa))
		if err == nil {
			t.Fatal("expected the refusal to fail the reconcile")
		}
		ready := meta.FindStatusCondition(stored.Status.Conditions, "Ready")
		if ready == nil || ready.Status != metav1.ConditionFalse || ready.Reason != "StateSyncFailed" {
			t.Fatalf("Ready = %+v, want False with reason StateSyncFailed", ready)
		}
		if stored.Status.State != inactiveServiceAccountState {
			t.Errorf("status.state = %q, want it left at %q", stored.Status.State, inactiveServiceAccountState)
		}
	})

	t.Run("leaves an account whose Zitadel user already agrees alone", func(t *testing.T) {
		sa := serviceAccountWith(activeServiceAccountState, activeServiceAccountState, false)
		api := &fakeMachineUserZitadel{state: zitadelActive}

		stored, err := reconcileOnce(t, &ServiceAccountController{Zitadel: api}, newServiceAccountClient(t, sa))
		if err != nil {
			t.Fatalf("reconcile: %v", err)
		}
		if len(api.calls) != 0 {
			t.Fatalf("Zitadel calls = %v, want none", api.calls)
		}
		if !meta.IsStatusConditionTrue(stored.Status.Conditions, "Ready") {
			t.Errorf("Ready should be True: %+v", stored.Status.Conditions)
		}
	})

	t.Run("a new account is created active and not reactivated", func(t *testing.T) {
		sa := serviceAccountWith(activeServiceAccountState, "", false)
		api := &fakeMachineUserZitadel{}

		stored, err := reconcileOnce(t, &ServiceAccountController{Zitadel: api}, newServiceAccountClient(t, sa))
		if err != nil {
			t.Fatalf("reconcile: %v", err)
		}
		if !sameCalls(api.calls, []string{"create"}) {
			t.Fatalf("Zitadel calls = %v, want [create]", api.calls)
		}
		if stored.Status.State != activeServiceAccountState {
			t.Errorf("status.state = %q, want %q", stored.Status.State, activeServiceAccountState)
		}
	})

	t.Run("a new account in a suspended project is created, then deactivated", func(t *testing.T) {
		sa := serviceAccountWith(activeServiceAccountState, "", true)
		api := &fakeMachineUserZitadel{}

		stored, err := reconcileOnce(t, &ServiceAccountController{Zitadel: api}, newServiceAccountClient(t, sa))
		if err != nil {
			t.Fatalf("reconcile: %v", err)
		}
		if !sameCalls(api.calls, []string{"create", "deactivate"}) {
			t.Fatalf("Zitadel calls = %v, want [create deactivate]", api.calls)
		}
		if stored.Status.State != inactiveServiceAccountState {
			t.Errorf("status.state = %q, want %q", stored.Status.State, inactiveServiceAccountState)
		}
	})
}

// TestReadyStatusRecordsTheEffectiveState covers the step that makes lifting a
// suspension visible: status.state holds what Zitadel was moved to.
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
