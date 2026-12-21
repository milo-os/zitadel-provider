// Package networkrule checks WorkloadIdentityNetworkRules: whether consumers may use each, and the required claims
// a network's settings carry for an issuer once its rule is compiled.
//
// The network's gateways today enforce an issuer's required claims: exact string values of top-level claims, per
// network. So a rule is usable only when its conditions are of that form; a rule written for claim rules the
// gateways can't read yet waits, with a reason, rather than being refused.
package networkrule

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	iamv1alpha1 "go.miloapis.com/milo/pkg/apis/iam/v1alpha1"
)

const (
	// MaxRulesPerNetwork is the most Ready rules one network may have: a coarse bound, not a size bound. Each joins
	// one issuer, whose key set (at most 32 KiB inline) goes into the network's configuration, which is capped at
	// 524,288 characters on its way to a cell; 16 such key sets reach that. The renderer's byte budget bounds the
	// size.
	MaxRulesPerNetwork = 30
	// MaxRequiredClaims is the most required claims an issuer may carry, its own and a rule's together: the
	// issuer API's own bound.
	MaxRequiredClaims = 16
)

// gatewayPath is a condition's path the gateways enforce today: one top-level claim, named without escapes.
var gatewayPath = regexp.MustCompile(`^/[^/~]{1,128}$`)

// Network is a network a rule may name.
type Network struct {
	Namespace string
	Name      string
	UID       string
	// Deleting is true once the network is being deleted; it then counts as gone.
	Deleting bool
}

// Inputs is what a rule's status depends on: its project's issuers, networks and rules. Rules holds every rule in
// the project; the rule judged is taken from there by name when present.
type Inputs struct {
	Issuers  []iamv1alpha1.WorkloadIdentityIssuer
	Networks []Network
	Rules    []iamv1alpha1.WorkloadIdentityNetworkRule
}

// Result is a rule's judgement.
type Result struct {
	Ready   bool
	Reason  string
	Message string
	// Issuer is the exact iss of the issuer the rule names, when it exists.
	Issuer string
	// IssuerUID and NetworkUID are the uids status records: those it recorded before, or else those of the objects
	// the enabled rule names when first judged with them present and not being deleted, accepted or not.
	IssuerUID  string
	NetworkUID string
	// IssuerObservedGeneration is the issuer's status.observedGeneration the rule was accepted with: on acceptance,
	// the current issuer's; otherwise, what status recorded before.
	IssuerObservedGeneration int64
	// RequiredClaims is what the network's settings carry for the issuer once the rule is compiled: the issuer's
	// own required claims and the rule's conditions. Set only when Ready.
	RequiredClaims map[string]string
}

// Evaluate judges rule, which isn't being deleted (a rule being deleted keeps its status, and competes with no other).
// Its reasons follow a fixed precedence: Disabled, IssuerNotFound (missing, or being deleted), NetworkNotFound
// (likewise), ReferenceReplaced, IssuerNotReady, SharedIssuerNeedsPin, AwaitsClaimRules (conditions the gateways can't
// enforce yet), ConflictsWithIssuerClaims, TooManyClaims, IssuerJoinedByAnotherRule (a rule in use, or older, joins
// the same issuer address to the same network), LimitExceeded.
func Evaluate(rule *iamv1alpha1.WorkloadIdentityNetworkRule, in Inputs) Result {
	res := judge(rule, in)
	if !res.Ready {
		return res
	}
	// A rule that loses below isn't accepted: it keeps the uids judge recorded, and the issuer generation of its last
	// acceptance.
	lost := res
	lost.IssuerObservedGeneration = rule.Status.IssuerObservedGeneration
	rules := slices.Clone(in.Rules)
	if i := slices.IndexFunc(rules, func(r iamv1alpha1.WorkloadIdentityNetworkRule) bool { return r.Name == rule.Name }); i >= 0 {
		rules[i] = *rule
	} else {
		rules = append(rules, *rule)
	}

	// Among the rules otherwise usable, one already in use for an issuer address and network keeps it; otherwise the
	// oldest wins (precedes). The network's limit counts them in the same order.
	type candidate struct {
		rule    *iamv1alpha1.WorkloadIdentityNetworkRule
		address string
		network string
	}
	var candidates []candidate
	for i := range rules {
		r := &rules[i]
		if r.DeletionTimestamp != nil || !judge(r, in).Ready {
			continue
		}
		iss := issuerNamed(in.Issuers, r.Spec.IssuerRef.Name)
		candidates = append(candidates, candidate{rule: r, address: issuerAddress(iss), network: networkKey(r.Spec.NetworkRef)})
	}
	slices.SortFunc(candidates, func(a, b candidate) int { return precedes(a.rule, b.rule) })
	winners := map[string]int{}
	taken := map[string]string{}
	for _, c := range candidates {
		pair := c.address + "\n" + c.network
		if winner, ok := taken[pair]; ok {
			if c.rule.Name == rule.Name {
				return notReady(lost, iamv1alpha1.WorkloadIdentityNetworkRuleIssuerJoinedByAnotherRuleReason,
					// The datumctl iam plugin reads the rule's name from `rule "NAME"` (TestMessagesTheCLIReads).
					fmt.Sprintf("rule %q, in use or older, already joins this issuer to this network; the network's gateways enforce one rule per issuer until they read claim rules", winner))
			}
			continue
		}
		taken[pair] = c.rule.Name
		winners[c.network]++
		if c.rule.Name == rule.Name && winners[c.network] > MaxRulesPerNetwork {
			return notReady(lost, iamv1alpha1.WorkloadIdentityNetworkRuleLimitExceededReason,
				fmt.Sprintf("the network already has %d rules in use, the most it may have", MaxRulesPerNetwork))
		}
	}
	return res
}

// judge applies every check that concerns the rule alone, through TooManyClaims.
func judge(rule *iamv1alpha1.WorkloadIdentityNetworkRule, in Inputs) Result {
	res := Result{IssuerUID: rule.Status.IssuerUID, NetworkUID: rule.Status.NetworkUID,
		IssuerObservedGeneration: rule.Status.IssuerObservedGeneration}
	if rule.Spec.Disabled {
		return notReady(res, iamv1alpha1.WorkloadIdentityNetworkRuleDisabledReason, "spec.disabled is set")
	}
	iss := issuerNamed(in.Issuers, rule.Spec.IssuerRef.Name)
	ref := rule.Spec.NetworkRef
	network := networkNamed(in.Networks, ref)
	recordReferences(&res, iss, network)
	if iss == nil {
		return notReady(res, iamv1alpha1.WorkloadIdentityNetworkRuleIssuerNotFoundReason,
			fmt.Sprintf("no issuer %q in this project", rule.Spec.IssuerRef.Name))
	}
	if iss.DeletionTimestamp != nil {
		return notReady(res, iamv1alpha1.WorkloadIdentityNetworkRuleIssuerNotFoundReason,
			fmt.Sprintf("issuer %q is being deleted", rule.Spec.IssuerRef.Name))
	}
	res.Issuer = iss.Status.Issuer
	if res.Issuer == "" {
		res.Issuer = issuerAddress(iss)
	}
	if network == nil {
		return notReady(res, iamv1alpha1.WorkloadIdentityNetworkRuleNetworkNotFoundReason,
			fmt.Sprintf("no network %s/%s in this project", ref.Namespace, ref.Name))
	}
	if network.Deleting {
		return notReady(res, iamv1alpha1.WorkloadIdentityNetworkRuleNetworkNotFoundReason,
			fmt.Sprintf("network %s/%s is being deleted", ref.Namespace, ref.Name))
	}
	if res.IssuerUID != "" && res.IssuerUID != string(iss.UID) {
		return notReady(res, iamv1alpha1.WorkloadIdentityNetworkRuleReferenceReplacedReason,
			"the issuer was recreated after this rule first saw it; write a new rule to trust it")
	}
	if res.NetworkUID != "" && res.NetworkUID != network.UID {
		return notReady(res, iamv1alpha1.WorkloadIdentityNetworkRuleReferenceReplacedReason,
			"the network was recreated after this rule first saw it; write a new rule for it")
	}
	// The rule as accepted: Ready at its current generation, for this issuer. Only it may keep a lagging issuer; an
	// edited rule waits for the issuer's status, so an edit is never paired with constraints this controller already
	// knows the issuer has moved past. (An issuer edit not yet seen here looks like one made after the rule's.)
	accepted := currentReady(rule) != nil && res.IssuerUID == string(iss.UID)
	if ok, why := issuerUsable(iss, in.Issuers, accepted, res.IssuerObservedGeneration); !ok {
		return notReady(res, iamv1alpha1.WorkloadIdentityNetworkRuleIssuerNotReadyReason, why)
	}
	required, reason, why := compile(iss, rule.Spec.Subject.Claims)
	if reason != "" {
		return notReady(res, reason, why)
	}
	res.Ready, res.Reason = true, iamv1alpha1.WorkloadIdentityNetworkRuleAcceptedReason
	res.Message = "the rule is accepted"
	res.IssuerObservedGeneration = iss.Status.ObservedGeneration
	res.RequiredClaims = maps.Clone(required)
	return res
}

// compile returns what a network's settings carry for iss once a rule with claims is compiled: the issuer's own
// required claims merged with the rule's conditions. Otherwise it returns why not, in judge's precedence: the
// catalog's pin, stage 1's subset of conditions, a conflict with the issuer's own required claims, too many claims.
func compile(iss *iamv1alpha1.WorkloadIdentityIssuer, claims []iamv1alpha1.ClaimCondition) (map[string]string, string, string) {
	if !pinned(issuerAddress(iss), claims) {
		return nil, iamv1alpha1.WorkloadIdentityNetworkRuleSharedIssuerNeedsPinReason,
			"the issuer signs for many customers; an In condition must pin the customer's immutable ID, in " +
				pinClaims(issuerAddress(iss))
	}
	for _, c := range claims {
		if c.Operator != iamv1alpha1.ClaimOperatorIn || len(c.Values) != 1 || !gatewayPath.MatchString(c.Path) {
			return nil, iamv1alpha1.WorkloadIdentityNetworkRuleAwaitsClaimRulesReason,
				"the network's gateways enforce one exact value of a top-level claim; this rule's conditions wait until they read claim rules"
		}
	}
	own := map[string]string{}
	for _, c := range claims {
		name, value := strings.TrimPrefix(c.Path, "/"), c.Values[0]
		if have, ok := own[name]; ok && have != value {
			// Both can hold only for a list-valued claim, which the gateways match once they read claim rules.
			return nil, iamv1alpha1.WorkloadIdentityNetworkRuleAwaitsClaimRulesReason,
				fmt.Sprintf("two conditions name %q with different values; that waits until the network's gateways read claim rules", name)
		}
		own[name] = value
	}
	required := map[string]string{}
	for name, value := range iss.Status.RequiredClaims {
		required[name] = string(value)
	}
	for _, c := range claims {
		name, value := strings.TrimPrefix(c.Path, "/"), c.Values[0]
		if have, ok := required[name]; ok && have != value {
			return nil, iamv1alpha1.WorkloadIdentityNetworkRuleConflictsWithIssuerClaimsReason,
				fmt.Sprintf("the issuer itself requires %q with another value", name)
		}
		required[name] = value
	}
	if len(required) > MaxRequiredClaims {
		return nil, iamv1alpha1.WorkloadIdentityNetworkRuleTooManyClaimsReason,
			fmt.Sprintf("the issuer's required claims and this rule's conditions name %d claims, more than %d", len(required), MaxRequiredClaims)
	}
	return required, "", ""
}

// issuerUsable reports whether consumers may use iss, and why not. The datumctl iam plugin reads "behind its spec" and
// "older than" in its messages to tell lag from an issuer that isn't usable (TestMessagesTheCLIReads). A status behind its spec stops a rule's first
// acceptance and an edited rule's, but a rule accepted at its current generation for this issuer keeps it on its last
// verified status, so an issuer edit (its keys included) doesn't end its sessions while the status lags; once it
// catches up, the new settings apply. Disabling the issuer ends them at once. An
// issuer status older than the one the rule was accepted with (acceptedWith) is never used for it.
func issuerUsable(iss *iamv1alpha1.WorkloadIdentityIssuer, all []iamv1alpha1.WorkloadIdentityIssuer, accepted bool,
	acceptedWith int64) (bool, string) {
	if iss.Spec.Disabled {
		return false, "the issuer is disabled"
	}
	address := issuerAddress(iss)
	for i := range all {
		other := &all[i]
		if other.Name != iss.Name && other.DeletionTimestamp == nil && issuerAddress(other) == address && !other.Spec.Disabled &&
			issuerReady(other) {
			return false, "another issuer in this project has the same address, so consumers use neither"
		}
	}
	if iss.Status.ObservedGeneration < acceptedWith {
		return false, "the issuer's status is older than the one this rule was accepted with"
	}
	if iss.Status.ObservedGeneration != iss.Generation && !accepted {
		return false, "the issuer's status is behind its spec; a new or edited rule waits until it catches up"
	}
	if !issuerReady(iss) {
		return false, "the issuer is not Ready"
	}
	return true, ""
}

// recordReferences records, for each of the rule's references not yet recorded, the uid of the object it names, when
// that object exists and isn't being deleted. Each is recorded the first time the enabled rule is judged with it,
// accepted or not, and never changes, so no rule, waiting or in use, carries over to an object recreated under the same
// name.
func recordReferences(res *Result, iss *iamv1alpha1.WorkloadIdentityIssuer, network *Network) {
	if res.IssuerUID == "" && iss != nil && iss.DeletionTimestamp == nil {
		res.IssuerUID = string(iss.UID)
	}
	if res.NetworkUID == "" && network != nil && !network.Deleting {
		res.NetworkUID = network.UID
	}
}

func networkNamed(all []Network, ref iamv1alpha1.WorkloadIdentityNetworkReference) *Network {
	for i := range all {
		if all[i].Namespace == ref.Namespace && all[i].Name == ref.Name {
			return &all[i]
		}
	}
	return nil
}

func issuerReady(iss *iamv1alpha1.WorkloadIdentityIssuer) bool {
	return meta.IsStatusConditionTrue(iss.Status.Conditions, iamv1alpha1.WorkloadIdentityIssuerReadyCondition)
}

func issuerNamed(all []iamv1alpha1.WorkloadIdentityIssuer, name string) *iamv1alpha1.WorkloadIdentityIssuer {
	for i := range all {
		if all[i].Name == name {
			return &all[i]
		}
	}
	return nil
}

func issuerAddress(iss *iamv1alpha1.WorkloadIdentityIssuer) string {
	if iss == nil || iss.Spec.OIDC == nil {
		return ""
	}
	return iss.Spec.OIDC.IssuerURI
}

func networkKey(ref iamv1alpha1.WorkloadIdentityNetworkReference) string {
	return ref.Namespace + "/" + ref.Name
}

// precedes orders rules that compete for an issuer address and network, or for a network's limit. Rules in use (Ready
// at their current generation, inUse) come first, the longest in use first, so a rule created or re-enabled later
// never displaces one in use and ends its sessions; then the rest, by creation, then by name. A rule edited since it
// was judged isn't in use until it is judged again, so an older rule waiting for the same pair can take it.
func precedes(a, b *iamv1alpha1.WorkloadIdentityNetworkRule) int {
	inUseA, sinceA := inUse(a)
	inUseB, sinceB := inUse(b)
	switch {
	case inUseA && !inUseB:
		return -1
	case inUseB && !inUseA:
		return 1
	case inUseA && inUseB:
		if c := sinceA.Compare(sinceB); c != 0 {
			return c
		}
	}
	return older(a, b)
}

// inUse reports whether rule is in use, and since when: its Ready condition True at its current generation, as
// consumers count it. A Ready written for an earlier generation is stale (a rule disabled and enabled again before
// the controller wrote Disabled, say), and never lets the rule displace one in use.
func inUse(rule *iamv1alpha1.WorkloadIdentityNetworkRule) (bool, time.Time) {
	ready := currentReady(rule)
	if ready == nil {
		return false, time.Time{}
	}
	return true, ready.LastTransitionTime.Time
}

// currentReady returns rule's Ready condition when it is True at the rule's current generation, and nil otherwise.
func currentReady(rule *iamv1alpha1.WorkloadIdentityNetworkRule) *metav1.Condition {
	ready := meta.FindStatusCondition(rule.Status.Conditions, iamv1alpha1.WorkloadIdentityNetworkRuleReadyCondition)
	if ready == nil || ready.Status != metav1.ConditionTrue || ready.ObservedGeneration != rule.Generation {
		return nil
	}
	return ready
}

// older orders rules by creation, then by name.
func older(a, b *iamv1alpha1.WorkloadIdentityNetworkRule) int {
	if c := a.CreationTimestamp.Compare(b.CreationTimestamp.Time); c != 0 {
		return c
	}
	return strings.Compare(a.Name, b.Name)
}

func notReady(res Result, reason, message string) Result {
	res.Ready, res.Reason, res.Message, res.RequiredClaims = false, reason, message, nil
	return res
}
