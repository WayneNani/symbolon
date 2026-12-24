package main

import "testing"

// TestEnv: the service gets the Postgres driver and the machine dialer.
func TestEnv(t *testing.T) {
	e := env()
	if e.DB == nil || e.Dial == nil || e.Now == nil {
		t.Fatal(e)
	}
}
