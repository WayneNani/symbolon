//go:build !symbolon_testgen

package crypto

// extraSuites is empty in every build without the tag symbolon_testgen, release builds included: they implement
// generation 1 only (01 §1.1, 28 CM-17).
var extraSuites []*suite
