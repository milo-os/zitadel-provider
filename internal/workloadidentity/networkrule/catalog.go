package networkrule

import (
	"slices"
	"strings"

	iamv1alpha1 "go.miloapis.com/milo/pkg/apis/iam/v1alpha1"
)

// sharedIssuers lists issuers known to sign for many customers, each with the claims that carry a customer's
// immutable ID. A rule on one of them must pin such an ID with an In condition, or every customer of that platform
// could match it. It is a list of exact issuer addresses, never patterns, and every consumer that admits tokens
// holds the same list.
//
// Each entry's claims are from the issuer's published discovery document, "claims_supported". Google's account ID
// is its "sub".
var sharedIssuers = map[string][]string{
	"https://token.actions.githubusercontent.com": {"/repository_owner_id", "/repository_id", "/enterprise_id"},
	"https://accounts.google.com":                 {"/sub"},
}

// pinClaims names, for a message, the claims that can pin a customer of the shared issuer at address:
// "repository_owner_id, repository_id or enterprise_id".
func pinClaims(address string) string {
	paths := sharedIssuers[address]
	names := make([]string, len(paths))
	for i, p := range paths {
		names[i] = strings.TrimPrefix(p, "/")
	}
	if len(names) < 2 {
		return strings.Join(names, "")
	}
	return strings.Join(names[:len(names)-1], ", ") + " or " + names[len(names)-1]
}

// pinned reports whether a rule's conditions satisfy the catalog for the issuer at address. Exists never pins, nor
// an In condition with an empty value.
func pinned(address string, conditions []iamv1alpha1.ClaimCondition) bool {
	paths, shared := sharedIssuers[address]
	if !shared {
		return true
	}
	for _, c := range conditions {
		if c.Operator == iamv1alpha1.ClaimOperatorIn && len(c.Values) > 0 && !slices.Contains(c.Values, "") && slices.Contains(paths, c.Path) {
			return true
		}
	}
	return false
}
