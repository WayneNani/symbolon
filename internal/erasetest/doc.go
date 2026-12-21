// Package erasetest holds the test that crypto.Erase erases the stack it used when the binary is built with
// GOEXPERIMENT=runtimesecret (spec/01 §14, MH-1). The test reads stack memory through unsafe, which core/ never
// imports (docs/engineering.md), so it lives here; the package has no code of its own.
package erasetest
