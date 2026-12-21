//go:build !symbolon_testgen

package crypto

// wantGenerations is what a build without the tag symbolon_testgen implements: generation 1 alone (28 CM-17).
var wantGenerations = []uint64{Generation}
