package crypto

import (
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/base64"
	"strconv"
)

// SCRAM-SHA-256 password verifiers for PostgreSQL (RFC 5802, RFC 7677; spec/22-broker.md BR-24). The broker sends
// the verifier instead of the password in CREATE ROLE, so the plaintext never reaches the database's statement log.
// The format is PostgreSQL's: SCRAM-SHA-256$<iterations>:<salt>$<StoredKey>:<ServerKey> (standard base64).

// Bounds of SCRAMSHA256.
const (
	// MinSCRAMIterations is PostgreSQL's default iteration count (scram_iterations).
	MinSCRAMIterations = 4096
	// MaxSCRAMIterations bounds the work of one verifier.
	MaxSCRAMIterations = 1 << 20
	// MinSCRAMSalt is the shortest salt (PostgreSQL uses 16 bytes).
	MinSCRAMSalt = 16
	// MaxSCRAMSalt bounds the salt.
	MaxSCRAMSalt = 64
)

// SCRAMSHA256 returns the PostgreSQL SCRAM-SHA-256 verifier of password with the given salt and iteration count.
// The password must already be in the form the client sends (the broker's passwords are ASCII, which SASLprep
// leaves unchanged). Iterations outside [MinSCRAMIterations, MaxSCRAMIterations] and salts outside
// [MinSCRAMSalt, MaxSCRAMSalt] are ErrLength.
func SCRAMSHA256(password string, salt []byte, iterations int) (string, error) {
	if iterations < MinSCRAMIterations {
		return "", ErrLength
	}
	if iterations > MaxSCRAMIterations {
		return "", ErrLength
	}
	if len(salt) < MinSCRAMSalt {
		return "", ErrLength
	}
	if len(salt) > MaxSCRAMSalt {
		return "", ErrLength
	}
	salted := must(pbkdf2.Key(sha256.New, password, salt, iterations, sha256.Size))
	clientKey := scramHMAC(salted, "Client Key")
	stored := sha256.Sum256(clientKey)
	serverKey := scramHMAC(salted, "Server Key")
	b64 := base64.StdEncoding.EncodeToString
	return "SCRAM-SHA-256$" + strconv.Itoa(iterations) + ":" + b64(salt) + "$" + b64(stored[:]) + ":" +
		b64(serverKey), nil
}

func scramHMAC(key []byte, msg string) []byte {
	m := hmac.New(sha256.New, key)
	_, _ = m.Write([]byte(msg))
	return m.Sum(nil)
}
