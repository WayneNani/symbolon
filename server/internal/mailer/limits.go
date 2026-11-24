package mailer

import (
	"io"
	"strings"
	"time"

	"github.com/WayneNani/symbolon/core/crypto"
)

// limits are the mailer's own limits (MC-13): per address 3 mails per hour and 10 per 24 hours, globally perHour
// per hour. Addresses are counted under H(k ‖ lower-case(address)) with a random k per process, so the mailer keeps
// no address and no stable hash of one; a restart forgets the counts.
type limits struct {
	key     [32]byte
	perHour int
	global  []time.Time
	addr    map[[crypto.HashSize]byte][]time.Time
}

func newLimits(random io.Reader, perHour int) *limits {
	l := &limits{perHour: perHour, addr: map[[crypto.HashSize]byte][]time.Time{}}
	if _, err := io.ReadFull(random, l.key[:]); err != nil {
		panic("mailer: no randomness for the limit key")
	}
	return l
}

// allow reports whether a mail to address may go out at now and, if so, counts it.
func (l *limits) allow(address string, now time.Time) bool {
	l.prune(now)
	if len(l.global) >= l.perHour {
		return false
	}
	k := crypto.Hash(l.key[:], []byte(strings.ToLower(address)))
	sent := l.addr[k]
	if len(sent) >= PerAddressDay {
		return false
	}
	if countSince(sent, now.Add(-time.Hour)) >= PerAddressHour {
		return false
	}
	l.global = append(l.global, now)
	l.addr[k] = append(sent, now)
	return true
}

// prune drops global counts older than an hour and address counts older than a day.
func (l *limits) prune(now time.Time) {
	l.global = keepSince(l.global, now.Add(-time.Hour))
	for k, sent := range l.addr {
		kept := keepSince(sent, now.Add(-24*time.Hour))
		if len(kept) == 0 {
			delete(l.addr, k)
			continue
		}
		l.addr[k] = kept
	}
}

// keepSince returns the times after t (the slices are in order).
func keepSince(times []time.Time, t time.Time) []time.Time {
	for i, x := range times {
		if x.After(t) {
			return times[i:]
		}
	}
	return nil
}

func countSince(times []time.Time, t time.Time) int { return len(keepSince(times, t)) }
