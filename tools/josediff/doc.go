// Package josediff compares Symbolon's own verification of OIDC ID tokens (core/crypto jose.go, core/oidc and the
// broker's verifier in internal/broker, spec/24 IP-10 and spec/22 BR-15…BR-21) with github.com/coreos/go-oidc/v3
// and github.com/go-jose/go-jose/v4 (docs/engineering.md "Dependencies are a trade-off"): valid tokens of every key
// size, kid and audience form at the time boundaries must be accepted by both sides with the same claims, and a
// catalogue of attacks, JWK set variants and a fuzz target (FuzzVerify) check that Symbolon never accepts what the
// libraries reject. Symbolon may be stricter; every such case is listed with its reason in the tables of the tests.
//
// It is its own module so that the libraries never enter the go.mod of a Symbolon binary. Run it with
// make josediff; nightly.yml runs it with a longer fuzzing time.
package josediff
