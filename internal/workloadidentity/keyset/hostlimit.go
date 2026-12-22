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

// hostLimits keeps each host's fetches in flight and its token bucket. It is safe for concurrent use. It is keyed on
// the URL's host name, not on the addresses it resolves to: keying on an address would throttle unrelated issuers
// behind one shared CDN. So many host names aimed at one address each get a budget; the global slots bound that.
type hostLimits struct {
	mu    sync.Mutex
	hosts map[string]*hostBudget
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
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.hosts == nil {
		l.hosts = map[string]*hostBudget{}
	}
	b, ok := l.hosts[host]
	if !ok {
		b = &hostBudget{tokens: hostBurst, refilledAt: now}
		l.hosts[host] = b
	}
	b.refill(now)
	if b.inFlight >= hostInFlight {
		return false, busyRetry
	}
	if b.tokens < 1 {
		// Never sooner than busyRetry: a nearly refilled bucket mustn't have every waiting issuer look again at once.
		return false, max(busyRetry, time.Duration((1-b.tokens)*float64(hostRefill)))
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

// evict drops hosts idle for hostIdle with a full bucket and nothing in flight.
func (l *hostLimits) evict(now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for host, b := range l.hosts {
		b.refill(now)
		if b.inFlight == 0 && b.tokens >= hostBurst && now.Sub(b.usedAt) >= hostIdle {
			delete(l.hosts, host)
		}
	}
}

// refill adds the tokens earned since refilledAt, up to hostBurst.
func (b *hostBudget) refill(now time.Time) {
	if !now.After(b.refilledAt) {
		return
	}
	b.tokens = min(hostBurst, b.tokens+float64(now.Sub(b.refilledAt))/float64(hostRefill))
	b.refilledAt = now
}
