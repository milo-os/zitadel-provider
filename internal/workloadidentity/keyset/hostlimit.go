package keyset

import (
	"net/url"
	"strings"
	"sync"
	"time"
)

// The per-host limit: how hard the controller may press one host, across every project and every URL on it. Issuers
// sharing a URL already share its fetches, but paths on one host (a cloud's cluster issuers, say) each have their
// own, so without this a burst of issuers could make the controller a load on someone else's server. A fetch over the
// limit waits, as it does for a free slot; it never fails.
const (
	// hostInFlight is the most fetches to one host at once.
	hostInFlight = 4
	// hostBurst is how many fetches one host may take in a burst, and hostRefill how often one more is allowed.
	hostBurst  = 20
	hostRefill = 2 * time.Second
	// hostIdle is how long a host's state is kept once its bucket is full and nothing is in flight.
	hostIdle = 10 * time.Minute
)

// A project's share of a host: each project also has a smaller budget of its own on each host, so one project naming
// many URLs there, or editing its issuers to name new ones, can't spend the host's budget and leave other projects'
// issuers on that host unrefreshed. Many projects together can still spend it.
const (
	// shareBurst is how many fetches one project may take from one host in a burst, and shareRefill how often one
	// more is allowed.
	shareBurst  = 5
	shareRefill = 10 * time.Second
)

// hostLimits keeps each host's fetches in flight and its token bucket. It is safe for concurrent use. It is keyed on
// the URL's host name, not on the addresses it resolves to: keying on an address would throttle unrelated issuers
// behind one shared CDN. So many host names aimed at one address each get a budget; the global slots bound that.
// The zero value applies the host limit; a project's share sets inFlight, burst and refill, and is keyed on the
// project and the host.
type hostLimits struct {
	inFlight int
	burst    float64
	refill   time.Duration

	mu    sync.Mutex
	hosts map[string]*hostBudget
}

// limits returns l's limits: its own when it sets a burst, otherwise the host limit.
func (l *hostLimits) limits() (inFlight int, burst float64, refill time.Duration) {
	if l.burst > 0 {
		return l.inFlight, l.burst, l.refill
	}
	return hostInFlight, hostBurst, hostRefill
}

type hostBudget struct {
	inFlight int
	tokens   float64
	// refilledAt is when tokens were last earned up to; usedAt is the last fetch taken.
	refilledAt time.Time
	usedAt     time.Time
}

// hostOf is the case-folded host name of rawURL, without a trailing dot, or "" when it doesn't parse; the fetcher
// refuses such a URL anyway.
func hostOf(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
}

// take reserves one fetch to host at now, or says how long to wait before asking again.
func (l *hostLimits) take(host string, now time.Time) (bool, time.Duration) {
	return l.takeSparing(host, now, 0)
}

// takeSparing is take, but succeeds only while at least spare tokens would be left after it, and, when spare is set,
// one of the host's fetches in flight: slow fetches outside the reserve can't take every place a refresh needs.
func (l *hostLimits) takeSparing(host string, now time.Time, spare float64) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	inFlight, burst, refill := l.limits()
	if spare > 0 {
		inFlight--
	}
	if l.hosts == nil {
		l.hosts = map[string]*hostBudget{}
	}
	b, ok := l.hosts[host]
	if !ok {
		b = &hostBudget{tokens: burst, refilledAt: now}
		l.hosts[host] = b
	}
	b.refill(now, burst, refill)
	if b.inFlight >= inFlight {
		return false, busyRetry
	}
	if b.tokens < 1+spare {
		// Never sooner than busyRetry: a nearly refilled bucket mustn't have every waiting issuer look again at once.
		return false, max(busyRetry, time.Duration((1+spare-b.tokens)*float64(refill)))
	}
	b.tokens--
	b.inFlight++
	b.usedAt = now
	return true, 0
}

// done releases a fetch take reserved.
func (l *hostLimits) done(host string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if b, ok := l.hosts[host]; ok && b.inFlight > 0 {
		b.inFlight--
	}
}

// giveBack undoes a take whose fetch never started, token included, so a project's share isn't spent on a fetch the
// host limit then held back.
func (l *hostLimits) giveBack(host string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	_, burst, _ := l.limits()
	if b, ok := l.hosts[host]; ok && b.inFlight > 0 {
		b.inFlight--
		b.tokens = min(burst, b.tokens+1)
	}
}

// evict drops hosts idle for hostIdle with a full bucket and nothing in flight.
func (l *hostLimits) evict(now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	_, burst, refill := l.limits()
	for host, b := range l.hosts {
		b.refill(now, burst, refill)
		if b.inFlight == 0 && b.tokens >= burst && now.Sub(b.usedAt) >= hostIdle {
			delete(l.hosts, host)
		}
	}
}

// refill adds the tokens earned since refilledAt, one each refill, up to burst.
func (b *hostBudget) refill(now time.Time, burst float64, refill time.Duration) {
	if !now.After(b.refilledAt) {
		return
	}
	b.tokens = min(burst, b.tokens+float64(now.Sub(b.refilledAt))/float64(refill))
	b.refilledAt = now
}
