package browserext

import "time"

// Window allows at most N events per period D.
type Window struct {
	N int
	D time.Duration
}

// Limiter enforces several windows at once (BX-17): an event is allowed only if every window has room, and only an
// allowed event is recorded.
type Limiter struct {
	windows []Window
	times   []time.Time
}

// NewLimiter returns a limiter over the windows.
func NewLimiter(windows ...Window) *Limiter { return &Limiter{windows: windows} }

// Allow reports whether an event at now is within every window and records it if so.
func (l *Limiter) Allow(now time.Time) bool {
	if l.Full(now) {
		return false
	}
	l.Add(now)
	return true
}

// Full reports whether some window has no room at now.
func (l *Limiter) Full(now time.Time) bool {
	l.drop(now)
	for _, w := range l.windows {
		if l.count(now, w.D) >= w.N {
			return true
		}
	}
	return false
}

// Idle reports whether no window holds an event at now: the limiter is as good as new.
func (l *Limiter) Idle(now time.Time) bool {
	l.drop(now)
	return len(l.times) == 0
}

// Add records an event at now (the denials of BX-11 are recorded after the fact).
func (l *Limiter) Add(now time.Time) { l.times = append(l.times, now) }

// count returns the number of recorded events within d before now.
func (l *Limiter) count(now time.Time, d time.Duration) int {
	n := 0
	for _, t := range l.times {
		if now.Sub(t) < d {
			n++
		}
	}
	return n
}

// drop forgets events older than the longest window.
func (l *Limiter) drop(now time.Time) {
	var longest time.Duration
	for _, w := range l.windows {
		longest = max(longest, w.D)
	}
	keep := l.times[:0]
	for _, t := range l.times {
		if now.Sub(t) < longest {
			keep = append(keep, t)
		}
	}
	l.times = keep
}

// The limits of BX-11 and BX-17.
var (
	// SecretWindows bounds login and totp per pairing: 10 per minute, 60 per hour.
	SecretWindows = []Window{{10, time.Minute}, {60, time.Hour}}
	// CandidateWindows bounds candidates per pairing: 120 per minute.
	CandidateWindows = []Window{{120, time.Minute}}
	// WriteWindows bounds save and update per pairing: 20 per hour.
	WriteWindows = []Window{{20, time.Hour}}
	// DenialWindows bounds denied pairings of the app: 3 per 10 minutes.
	DenialWindows = []Window{{3, 10 * time.Minute}}
)
