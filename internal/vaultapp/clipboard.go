package vaultapp

import (
	stdsync "sync"
	"time"
)

// clipper writes values to the clipboard and clears them after a timeout (konzept 12.3) or at the lock. It clears
// only while the clipboard still holds the copied value, so that it never deletes what the user copied since.
type clipper struct {
	mu    stdsync.Mutex
	cb    Clipboard
	clock Clock
	after time.Duration
	value string
	set   bool
	timer Timer
}

// setAfter changes the clearing time of later copies.
func (c *clipper) setAfter(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.after = d
}

// copy writes v and schedules the clearing after the returned time.
func (c *clipper) copy(v string) (time.Duration, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.stop()
	if err := c.cb.SetText(v); err != nil {
		return 0, err
	}
	c.value, c.set = v, true
	c.timer = c.clock.AfterFunc(c.after, c.clear)
	return c.after, nil
}

// clear empties the clipboard if it still holds the copied value and forgets the value.
func (c *clipper) clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.stop()
	if !c.set {
		return
	}
	value := c.value
	c.value, c.set = "", false
	cur, err := c.cb.GetText()
	if err != nil {
		return // a clipboard that cannot be read cannot be cleared safely either
	}
	if cur == value {
		_ = c.cb.SetText("") // best effort: a failing clipboard cannot be cleared by retrying either
	}
}

func (c *clipper) stop() {
	if c.timer != nil {
		c.timer.Stop()
		c.timer = nil
	}
}
