package eso

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

// Test tokens (not secrets; generated for these tests only).
var (
	tokenA = strings.Repeat("A", 22) + strings.Repeat("b", 21) + "="
	tokenB = strings.Repeat("Q", 64)
)

func configJSON(clients ...string) string {
	return `{"clients":[` + strings.Join(clients, ",") + `]}`
}

func clientJSON(name, token string, privateKeys bool, rules ...string) string {
	return fmt.Sprintf(`{"name":%q,"token_sha256":%q,"allow":["%s"],"private_keys":%v}`, name, TokenHash(token),
		strings.Join(rules, `","`), privateKeys)
}

func mustConfig(t testing.TB, s string) *Config {
	t.Helper()
	c, err := ParseConfig([]byte(s))
	ok(t, err)
	return c
}

func TestParseConfig(t *testing.T) {
	c := mustConfig(t, configJSON(clientJSON("eso", tokenA, false, "symbolon://prod/*"),
		clientJSON("team-b", tokenB, true, "symbolon://stage/DB", "symbolon://stage/API/key")))
	if len(c.Clients) != 2 || c.Clients[0].Name != "eso" || len(c.Clients[1].Rules) != 2 || !c.Clients[1].PrivateKeys {
		t.Fatalf("parsed %v", c.Clients)
	}
	if s := fmt.Sprintf("%v %#v %s", c.Clients[0], c.Clients[0], c.Clients[0]); s != "eso eso eso" {
		t.Fatal("client prints its hash")
	}
	good := clientJSON("eso", tokenA, false, "symbolon://prod/*")
	upper := strings.Replace(good, TokenHash(tokenA), strings.ToUpper(TokenHash(tokenA)), 1)
	many := make([]string, MaxClients+1)
	for i := range many {
		many[i] = clientJSON(fmt.Sprintf("c%d", i), fmt.Sprintf("%s%04d", tokenB, i), false, "symbolon://prod/*")
	}
	rules := make([]string, MaxRules+1)
	for i := range rules {
		rules[i] = "symbolon://prod/*"
	}
	for name, in := range map[string]string{
		"not json":           "{",
		"unknown key":        `{"clients":[],"x":1}`,
		"unknown client key": strings.Replace(configJSON(good), `"name"`, `"x":1,"name"`, 1),
		"trailing":           configJSON(good) + "{}",
		"no clients":         configJSON(),
		"too many clients":   configJSON(many...),
		"duplicate name":     configJSON(good, clientJSON("eso", tokenB, false, "symbolon://prod/*")),
		"duplicate hash":     configJSON(good, clientJSON("other", tokenA, false, "symbolon://prod/*")),
		"empty name":         configJSON(clientJSON("", tokenA, false, "symbolon://prod/*")),
		"upper name":         configJSON(clientJSON("Eso", tokenA, false, "symbolon://prod/*")),
		"dash first":         configJSON(clientJSON("-eso", tokenA, false, "symbolon://prod/*")),
		"bad name char":      configJSON(clientJSON("e_so", tokenA, false, "symbolon://prod/*")),
		"plus in name":       configJSON(clientJSON("a+b", tokenA, false, "symbolon://prod/*")),
		"comma in name":      configJSON(clientJSON("a,b", tokenA, false, "symbolon://prod/*")),
		"brace in name":      configJSON(clientJSON("e{so", tokenA, false, "symbolon://prod/*")),
		"long name":          configJSON(clientJSON(strings.Repeat("a", maxClient+1), tokenA, false, "symbolon://prod/*")),
		"hash not hex":       strings.Replace(configJSON(good), TokenHash(tokenA), strings.Repeat("z", 64), 1),
		"hash short":         strings.Replace(configJSON(good), TokenHash(tokenA), "abcd", 1),
		"hash long":          strings.Replace(configJSON(good), TokenHash(tokenA), TokenHash(tokenA)+"ab", 1),
		"hash upper":         configJSON(upper),
		"no rules":           configJSON(strings.Replace(good, `["symbolon://prod/*"]`, `[]`, 1)),
		"too many rules":     configJSON(clientJSON("eso", tokenA, false, rules...)),
		"bad rule":           configJSON(clientJSON("eso", tokenA, false, "symbolon://prod/*/x")),
		"too large":          configJSON(good) + strings.Repeat(" ", MaxConfig),
	} {
		if _, err := ParseConfig([]byte(in)); !errors.Is(err, ErrConfig) {
			t.Fatalf("%s: got %v", name, err)
		}
	}
	// The limits themselves are fine: MaxClients clients, MaxRules rules, a file of exactly MaxConfig bytes.
	at := configJSON(many[:MaxClients]...)
	mustConfig(t, at)
	mustConfig(t, configJSON(clientJSON("eso", tokenA, false, rules[:MaxRules]...)))
	mustConfig(t, at+strings.Repeat(" ", MaxConfig-len(at)))
	// Names with the first and last characters of each range.
	mustConfig(t, configJSON(clientJSON("a0-z9", tokenA, false, "symbolon://prod/*")))
	// A long name of exactly maxClient characters and digits first are fine.
	mustConfig(t, configJSON(clientJSON("9"+strings.Repeat("a-", (maxClient-1)/2), tokenA, false, "symbolon://prod/*")))
}

func TestCheckToken(t *testing.T) {
	for _, tok := range []string{tokenA, tokenB, strings.Repeat("x", MinToken), strings.Repeat("9", MaxToken),
		strings.Repeat("+/=_-", 9)} {
		ok(t, CheckToken(tok))
	}
	for _, tok := range []string{"", strings.Repeat("x", MinToken-1), strings.Repeat("x", MaxToken+1),
		strings.Repeat("x", MinToken) + " ", strings.Repeat("x", MinToken) + "\n", strings.Repeat("é", MinToken),
		strings.Repeat("x", MinToken) + "."} {
		want(t, CheckToken(tok), ErrToken)
	}
}

func TestAuthenticate(t *testing.T) {
	c := mustConfig(t, configJSON(clientJSON("a", tokenA, false, "symbolon://prod/*"),
		clientJSON("b", tokenB, false, "symbolon://prod/*")))
	if got := c.Authenticate(tokenA); got == nil || got.Name != "a" {
		t.Fatalf("token A: %v", got)
	}
	if got := c.Authenticate(tokenB); got == nil || got.Name != "b" {
		t.Fatalf("token B: %v", got)
	}
	// A token outside the grammar never authenticates, even if an operator configured its hash.
	short := mustConfig(t, configJSON(clientJSON("s", "short", false, "symbolon://prod/*")))
	if short.Authenticate("short") != nil {
		t.Fatal("short token authenticated")
	}
	if ErrRef.Error() != "eso: invalid reference" {
		t.Fatal(ErrRef.Error())
	}
	for _, tok := range []string{"", "short", strings.Repeat("Z", 64), TokenHash(tokenA), tokenA + "x"} {
		if got := c.Authenticate(tok); got != nil {
			t.Fatalf("%q authenticated as %v", tok, got)
		}
	}
}

// FuzzParseConfig: ParseConfig never panics and every error wraps ErrConfig.
func FuzzParseConfig(f *testing.F) {
	f.Add([]byte(configJSON(clientJSON("eso", tokenA, false, "symbolon://prod/*"))))
	f.Add([]byte(`{"clients":null}`))
	f.Add([]byte(`[]`))
	f.Fuzz(func(t *testing.T, b []byte) {
		c, err := ParseConfig(b)
		if err != nil {
			if !errors.Is(err, ErrConfig) {
				t.Fatalf("error %v", err)
			}
			return
		}
		if len(c.Clients) == 0 {
			t.Fatal("no clients accepted")
		}
	})
}
