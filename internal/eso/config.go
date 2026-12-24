package eso

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/machine"
)

// Limits of the configuration (KE-13).
const (
	MaxConfig  = 256 << 10
	MaxClients = 32
	MaxRules   = 256
)

// Token length bounds (KE-6).
const (
	MinToken = 43
	MaxToken = 256
)

// Grammars of the configuration and of the tokens (KE-6, KE-13).
var (
	clientName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	tokenHash  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	token      = regexp.MustCompile(fmt.Sprintf(`^[A-Za-z0-9+/=_-]{%d,%d}$`, MinToken, MaxToken))
)

// Config is the parsed configuration: the clients that may call the webhook.
type Config struct {
	Clients []Client
}

// Client is one caller (one ESO store) with the SHA-256 of its token and its allow-list (KE-6, KE-8). It prints
// without the hash.
type Client struct {
	Name        string
	Rules       []Rule
	PrivateKeys bool
	hash        [crypto.HashSize]byte
}

// String returns the client's name.
func (c Client) String() string { return c.Name }

// GoString returns the client's name.
func (c Client) GoString() string { return c.Name }

// Allows reports whether one of the client's rules allows the reference.
func (c *Client) Allows(r machine.Ref) bool {
	for _, u := range c.Rules {
		if u.Allows(r) {
			return true
		}
	}
	return false
}

type fileConfig struct {
	Clients []fileClient `json:"clients"`
}

type fileClient struct {
	Name        string   `json:"name"`
	TokenSHA256 string   `json:"token_sha256"`
	Allow       []string `json:"allow"`
	PrivateKeys bool     `json:"private_keys"`
}

// ParseConfig decodes a configuration file strictly (KE-13): one JSON object, no unknown keys, no trailing data,
// 1…MaxClients clients with unique names ([a-z0-9][a-z0-9-]{0,62}) and unique token hashes (64 lowercase hex
// digits), each with 1…MaxRules valid rules. Errors wrap ErrConfig and name the client and rule, never a hash.
func ParseConfig(b []byte) (*Config, error) {
	if len(b) > MaxConfig {
		return nil, fmt.Errorf("%w: larger than %d bytes", ErrConfig, MaxConfig)
	}
	var f fileConfig
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrConfig, err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: data after the object", ErrConfig)
	}
	if len(f.Clients) == 0 {
		return nil, fmt.Errorf("%w: no clients", ErrConfig)
	}
	if len(f.Clients) > MaxClients {
		return nil, fmt.Errorf("%w: more than %d clients", ErrConfig, MaxClients)
	}
	c := &Config{}
	names := map[string]bool{}
	hashes := map[[crypto.HashSize]byte]bool{}
	for i, fc := range f.Clients {
		cl, err := parseClient(fc)
		if err != nil {
			return nil, fmt.Errorf("%w: client %d: %w", ErrConfig, i, err)
		}
		if names[cl.Name] {
			return nil, fmt.Errorf("%w: client %d: duplicate name", ErrConfig, i)
		}
		if hashes[cl.hash] {
			return nil, fmt.Errorf("%w: client %d: duplicate token hash", ErrConfig, i)
		}
		names[cl.Name], hashes[cl.hash] = true, true
		c.Clients = append(c.Clients, cl)
	}
	return c, nil
}

// errClient describes an invalid client entry.
var errClient = errors.New("invalid name, token_sha256 or allow-list size")

func parseClient(fc fileClient) (Client, error) {
	if !clientName.MatchString(fc.Name) {
		return Client{}, errClient
	}
	if !tokenHash.MatchString(fc.TokenSHA256) {
		return Client{}, errClient
	}
	h, _ := hex.DecodeString(fc.TokenSHA256) // 64 lowercase hex digits always decode
	if len(fc.Allow) == 0 {
		return Client{}, errClient
	}
	if len(fc.Allow) > MaxRules {
		return Client{}, errClient
	}
	cl := Client{Name: fc.Name, PrivateKeys: fc.PrivateKeys}
	copy(cl.hash[:], h)
	for j, s := range fc.Allow {
		u, err := ParseRule(s)
		if err != nil {
			return Client{}, fmt.Errorf("rule %d: %w", j, err)
		}
		cl.Rules = append(cl.Rules, u)
	}
	return cl, nil
}

// CheckToken checks the grammar of a token (KE-6): MinToken…MaxToken characters of A-Z a-z 0-9 + / = _ -.
func CheckToken(t string) error {
	if !token.MatchString(t) {
		return ErrToken
	}
	return nil
}

// TokenHash returns the lowercase hex SHA-256 of a token, as the configuration stores it.
func TokenHash(t string) string {
	h := crypto.Hash([]byte(t))
	return hex.EncodeToString(h[:])
}

// Authenticate returns the client whose token hash equals the hash of t, comparing with every client in constant
// time (KE-6); nil for a token outside the grammar or without a client.
func (c *Config) Authenticate(t string) *Client {
	if CheckToken(t) != nil {
		return nil
	}
	h := crypto.Hash([]byte(t))
	var found *Client
	for i := range c.Clients {
		if crypto.EqualMAC(h[:], c.Clients[i].hash[:]) == nil {
			found = &c.Clients[i]
		}
	}
	return found
}
