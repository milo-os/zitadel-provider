package webhook

import (
	"context"
	"fmt"

	iammiloapiscomv1alpha1 "go.miloapis.com/milo/pkg/apis/iam/v1alpha1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// lookupUser returns the Milo User named after the Zitadel user ID, or nil
// when there is none.
//
// users is meant to be the manager's cached client, so a TokenReview costs a
// map lookup rather than an API call.
func lookupUser(ctx context.Context, users client.Reader, userID string) (*iammiloapiscomv1alpha1.User, error) {
	var user iammiloapiscomv1alpha1.User
	if err := users.Get(ctx, client.ObjectKey{Name: userID}, &user); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("get user %q: %w", userID, err)
	}
	return &user, nil
}

// platformAccessOf returns the platform access state the TokenReview reports.
//
// Only human Zitadel users have a Milo User; the sweeper excludes machine
// users. An identity without a User is therefore a machine, such as a
// ServiceAccount, and is Approved, whatever its token's claims say. A human
// whose User does not exist yet (right after sign-up, or until the sweeper
// repairs a failed provisioning) is Approved too: the email claim cannot tell
// them apart from a machine, because a human can get a token without it.
//
// Milo's UserController copies PlatformAccess.spec.state into
// User.status.platformAccess. Until it has, the user is Pending, which is also
// what Milo reports for a User without a PlatformAccess. Pending only stops
// writes, so the user can still sign in and read their own User.
func platformAccessOf(user *iammiloapiscomv1alpha1.User) iammiloapiscomv1alpha1.PlatformAccessState {
	if user == nil {
		return iammiloapiscomv1alpha1.PlatformAccessStateApproved
	}
	if user.Status.PlatformAccess == "" {
		return iammiloapiscomv1alpha1.PlatformAccessStatePending
	}
	return user.Status.PlatformAccess
}
