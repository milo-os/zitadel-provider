package networkrule

import (
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/metrics"

	iamv1alpha1 "go.miloapis.com/milo/pkg/apis/iam/v1alpha1"
)

// lagObservationTTL is how long a project's last reading of its issuers counts. Each project with network rules is
// read at least every recheckInterval, so one unread this long has no rules left, or is gone, and is dropped.
const lagObservationTTL = 5 * recheckInterval

// issuerLag tracks, for the issuers of projects with network rules, which have a status behind their spec, and since
// when this process first saw it. While an issuer lags, a rule edited meanwhile admits no one, so a lag that lasts
// needs an alert. Ages start at first sight here: a restart resets them, so they read low, never high.
type issuerLag struct {
	mu       sync.Mutex
	projects map[string]projectLag
}

type projectLag struct {
	read   time.Time
	behind map[types.UID]time.Time
}

func newIssuerLag() *issuerLag {
	return &issuerLag{projects: map[string]projectLag{}}
}

// observe records a project's issuers as just read: those behind their spec, keeping when each was first seen behind;
// an issuer caught up, deleted or being deleted is dropped.
func (l *issuerLag) observe(project string, issuers []iamv1alpha1.WorkloadIdentityIssuer, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	previous := l.projects[project].behind
	behind := map[types.UID]time.Time{}
	for i := range issuers {
		iss := &issuers[i]
		if iss.DeletionTimestamp != nil || iss.Status.ObservedGeneration >= iss.Generation {
			continue
		}
		since, seen := previous[iss.UID]
		if !seen {
			since = now
		}
		behind[iss.UID] = since
	}
	l.projects[project] = projectLag{read: now, behind: behind}
}

// summary returns how many issuers are behind their spec, and the longest any has been, counting projects read within
// lagObservationTTL and dropping the rest.
func (l *issuerLag) summary(now time.Time) (int, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	count, longest := 0, time.Duration(0)
	for project, p := range l.projects {
		if now.Sub(p.read) > lagObservationTTL {
			delete(l.projects, project)
			continue
		}
		for _, since := range p.behind {
			count++
			longest = max(longest, now.Sub(since))
		}
	}
	return count, longest
}

// trackedLag is the process's tracker, which the controller feeds and the gauges read.
var trackedLag = newIssuerLag()

func init() {
	metrics.Registry.MustRegister(
		prometheus.NewGaugeFunc(prometheus.GaugeOpts{
			Name: "zitadel_provider_workload_identity_issuers_status_behind",
			Help: "Issuers, in projects with network rules, whose status is behind their spec. A network rule edited " +
				"meanwhile admits no one until its issuer's status catches up.",
		}, func() float64 {
			count, _ := trackedLag.summary(time.Now())
			return float64(count)
		}),
		prometheus.NewGaugeFunc(prometheus.GaugeOpts{
			Name: "zitadel_provider_workload_identity_issuer_status_behind_seconds",
			Help: "The longest any such issuer's status has been behind its spec, as this process has seen it; a " +
				"restart starts the count again.",
		}, func() float64 {
			_, longest := trackedLag.summary(time.Now())
			return longest.Seconds()
		}),
	)
}
