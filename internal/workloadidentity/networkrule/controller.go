package networkrule

import (
	"context"
	"fmt"
	"time"

	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/cluster"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	mcbuilder "sigs.k8s.io/multicluster-runtime/pkg/builder"
	mccontroller "sigs.k8s.io/multicluster-runtime/pkg/controller"
	mcmanager "sigs.k8s.io/multicluster-runtime/pkg/manager"
	"sigs.k8s.io/multicluster-runtime/pkg/multicluster"
	mcreconcile "sigs.k8s.io/multicluster-runtime/pkg/reconcile"

	iamv1alpha1 "go.miloapis.com/milo/pkg/apis/iam/v1alpha1"
)

// recheckInterval is how often a rule is judged again with nothing changed. Networks aren't watched (their kind is
// another service's, and may not be served), so a network created or recreated is noticed within this.
const recheckInterval = time.Minute

const maxConcurrentReconciles = 4

// networkList is the network kind a rule names, read without its Go types.
var networkList = schema.GroupVersionKind{Group: "networking.datumapis.com", Version: "v1alpha", Kind: "NetworkList"}

// Controller judges every WorkloadIdentityNetworkRule in every project's control plane and publishes the result in
// its status. It writes nothing else.
type Controller struct {
	mgr mcmanager.Manager
	// clientFor returns a project's client; nil means the manager's cluster for that project.
	clientFor func(ctx context.Context, cluster multicluster.ClusterName) (ctrl.Client, error)
	// now is the clock for condition times; nil means time.Now.
	now func() time.Time
	// lag tracks issuers whose status is behind their spec; nil means the one the gauges read.
	lag *issuerLag
}

// +kubebuilder:rbac:groups=iam.miloapis.com,resources=workloadidentitynetworkrules,verbs=get;list;watch
// +kubebuilder:rbac:groups=iam.miloapis.com,resources=workloadidentitynetworkrules/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=networking.datumapis.com,resources=networks,verbs=get;list;watch

// Reconcile judges one rule against its project's issuers, networks and rules.
func (c *Controller) Reconcile(ctx context.Context, req mcreconcile.Request) (reconcile.Result, error) {
	log := logf.FromContext(ctx).WithName("workloadidentitynetworkrule")
	cl, err := c.client(ctx, req.ClusterName)
	if err != nil {
		return reconcile.Result{}, err
	}
	rule := &iamv1alpha1.WorkloadIdentityNetworkRule{}
	if err := cl.Get(ctx, req.NamespacedName, rule); err != nil {
		return reconcile.Result{}, ctrl.IgnoreNotFound(err)
	}
	if rule.DeletionTimestamp != nil {
		// A rule being deleted competes with no other (Evaluate), and its own status is left as it is: consumers
		// read its deletion, not its status.
		return reconcile.Result{}, nil
	}
	in, networksServed, err := readInputs(ctx, cl)
	if err != nil {
		return reconcile.Result{}, err
	}
	c.issuerLag().observe(string(req.ClusterName), in.Issuers, c.clock())
	if !networksServed {
		// A project that stops serving the network kind may only be between versions of it. Only the network side is
		// held: each rule in use keeps the network it was accepted for, so its sessions don't end for that, while
		// every other check (the rule's own spec, its issuer, the competition) is judged as usual, so disabling or
		// deleting the issuer still ends them. A rule not in use waits with NetworkNotFound: nothing is newly
		// accepted on a held network.
		if currentReady(rule) != nil {
			in.Networks = heldNetworks(in.Rules)
		}
	}
	before := rule.Status.DeepCopy()
	res := Evaluate(rule, in)
	setStatus(rule, res, c.clock())
	if !equality.Semantic.DeepEqual(before, &rule.Status) {
		if err := cl.Status().Update(ctx, rule); err != nil {
			if errors.IsNotFound(err) {
				return reconcile.Result{}, nil
			}
			return reconcile.Result{}, fmt.Errorf("failed to update the network rule's status: %w", err)
		}
		ready := meta.FindStatusCondition(rule.Status.Conditions, iamv1alpha1.WorkloadIdentityNetworkRuleReadyCondition)
		log.Info("network rule status updated", "cluster", req.ClusterName, "rule", rule.Name,
			"ready", ready.Status, "reason", ready.Reason)
	}
	if !networksServed && res.Ready {
		// Retried, so the rule is judged against the real network once its kind is served again.
		return reconcile.Result{}, fmt.Errorf("the network kind is not served in this project; keeping rule %s in use on the network it was accepted for", rule.Name)
	}
	return reconcile.Result{RequeueAfter: recheckInterval}, nil
}

// heldNetworks stands in for the networks while their kind isn't served: for each rule in use (Ready at its current
// generation) the network it names, with the uid it recorded. A network two such rules recorded with different uids
// is left out, so neither keeps it.
func heldNetworks(rules []iamv1alpha1.WorkloadIdentityNetworkRule) []Network {
	uids := map[string]string{}
	conflict := map[string]bool{}
	for i := range rules {
		r := &rules[i]
		if r.DeletionTimestamp != nil || r.Status.NetworkUID == "" || currentReady(r) == nil {
			continue
		}
		key := networkKey(r.Spec.NetworkRef)
		if uid, ok := uids[key]; ok && uid != r.Status.NetworkUID {
			conflict[key] = true
		}
		uids[key] = r.Status.NetworkUID
	}
	var held []Network
	for i := range rules {
		r := &rules[i]
		key := networkKey(r.Spec.NetworkRef)
		uid, ok := uids[key]
		if !ok || conflict[key] {
			continue
		}
		delete(uids, key)
		held = append(held, Network{Namespace: r.Spec.NetworkRef.Namespace, Name: r.Spec.NetworkRef.Name, UID: uid})
	}
	return held
}

// readInputs lists what a project's rules depend on, and reports whether the project serves the network kind. One
// that doesn't has no networks.
func readInputs(ctx context.Context, cl ctrl.Client) (Inputs, bool, error) {
	var in Inputs
	issuers := &iamv1alpha1.WorkloadIdentityIssuerList{}
	if err := cl.List(ctx, issuers); err != nil {
		return in, false, fmt.Errorf("failed to list issuers: %w", err)
	}
	in.Issuers = issuers.Items
	rules := &iamv1alpha1.WorkloadIdentityNetworkRuleList{}
	if err := cl.List(ctx, rules); err != nil {
		return in, false, fmt.Errorf("failed to list network rules: %w", err)
	}
	in.Rules = rules.Items
	networks := &unstructured.UnstructuredList{}
	networks.SetGroupVersionKind(networkList)
	if err := cl.List(ctx, networks); err != nil {
		if !meta.IsNoMatchError(err) && !errors.IsNotFound(err) {
			return in, false, fmt.Errorf("failed to list networks: %w", err)
		}
		return in, false, nil
	}
	for _, n := range networks.Items {
		in.Networks = append(in.Networks, Network{Namespace: n.GetNamespace(), Name: n.GetName(), UID: string(n.GetUID()),
			Deleting: n.GetDeletionTimestamp() != nil})
	}
	return in, true, nil
}

// setStatus writes a judgement into rule's status. The recorded uids, once set, are kept whatever the judgement.
func setStatus(rule *iamv1alpha1.WorkloadIdentityNetworkRule, res Result, now time.Time) {
	status := &rule.Status
	if res.Issuer != "" {
		// Kept while the issuer is missing, as the uids are.
		status.Issuer = res.Issuer
	}
	status.IssuerUID, status.NetworkUID = res.IssuerUID, res.NetworkUID
	status.IssuerObservedGeneration = res.IssuerObservedGeneration
	status.ObservedGeneration = rule.Generation
	ready := metav1.ConditionFalse
	if res.Ready {
		ready = metav1.ConditionTrue
	}
	setCondition(rule, iamv1alpha1.WorkloadIdentityNetworkRuleReadyCondition, ready, res.Reason, res.Message, now)
	if rule.Spec.Disabled {
		setCondition(rule, iamv1alpha1.WorkloadIdentityNetworkRuleDisabledCondition, metav1.ConditionTrue,
			iamv1alpha1.WorkloadIdentityNetworkRuleDisabledReason, "spec.disabled is set", now)
	} else {
		setCondition(rule, iamv1alpha1.WorkloadIdentityNetworkRuleDisabledCondition, metav1.ConditionFalse,
			"Enabled", "the rule is enabled", now)
	}
}

func setCondition(rule *iamv1alpha1.WorkloadIdentityNetworkRule, conditionType string, status metav1.ConditionStatus,
	reason, message string, now time.Time) {
	meta.SetStatusCondition(&rule.Status.Conditions, metav1.Condition{
		Type: conditionType, Status: status, Reason: reason, Message: message,
		ObservedGeneration: rule.Generation, LastTransitionTime: metav1.NewTime(now),
	})
}

func (c *Controller) client(ctx context.Context, name multicluster.ClusterName) (ctrl.Client, error) {
	if c.clientFor != nil {
		return c.clientFor(ctx, name)
	}
	cl, err := c.mgr.GetCluster(ctx, name)
	if err != nil {
		return nil, fmt.Errorf("failed to get cluster %s from manager: %w", name, err)
	}
	return cl.GetClient(), nil
}

func (c *Controller) issuerLag() *issuerLag {
	if c.lag != nil {
		return c.lag
	}
	return trackedLag
}

func (c *Controller) clock() time.Time {
	if c.now != nil {
		return c.now()
	}
	return time.Now()
}

// projectRules requeues every network rule in the project an event came from: a change to an issuer, or to a rule,
// can change which of the project's rules are usable (an older rule disabled lets a waiting one in).
func projectRules(name multicluster.ClusterName, cl cluster.Cluster) handler.TypedEventHandler[ctrl.Object, mcreconcile.Request] {
	return handler.TypedEnqueueRequestsFromMapFunc(func(ctx context.Context, _ ctrl.Object) []mcreconcile.Request {
		rules := &iamv1alpha1.WorkloadIdentityNetworkRuleList{}
		if err := cl.GetClient().List(ctx, rules); err != nil {
			logf.FromContext(ctx).Error(err, "failed to list network rules to requeue", "cluster", name)
			return nil
		}
		out := make([]mcreconcile.Request, 0, len(rules.Items))
		for _, r := range rules.Items {
			out = append(out, mcreconcile.Request{ClusterName: name,
				Request: reconcile.Request{NamespacedName: types.NamespacedName{Name: r.Name}}})
		}
		return out
	})
}

// SetupWithManager registers the controller. It watches rules and issuers in every project; networks are read on
// each pass.
func (c *Controller) SetupWithManager(mgr mcmanager.Manager) error {
	c.mgr = mgr
	return mcbuilder.ControllerManagedBy(mgr).
		For(&iamv1alpha1.WorkloadIdentityNetworkRule{}).
		Watches(&iamv1alpha1.WorkloadIdentityIssuer{}, projectRules).
		Watches(&iamv1alpha1.WorkloadIdentityNetworkRule{}, projectRules).
		Named("workloadidentitynetworkrule").
		WithOptions(mccontroller.Options{MaxConcurrentReconciles: maxConcurrentReconciles}).
		Complete(c)
}
