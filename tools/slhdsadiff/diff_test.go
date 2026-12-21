package slhdsadiff

import (
	"bytes"
	"crypto/rand"
	"testing"

	circl "github.com/cloudflare/circl/sign/slhdsa"

	"github.com/WayneNani/symbolon/core/crypto/slhdsa"
)

// circlKey derives circl's key pair from the same 48-byte seed: GenerateKey reads SK.seed, SK.prf and PK.seed in
// this order (FIPS 205 Algorithm 21).
func circlKey(t testing.TB, seed []byte) (circl.PublicKey, circl.PrivateKey) {
	t.Helper()
	pub, priv, err := circl.GenerateKey(bytes.NewReader(seed), circl.SHAKE_128s)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func marshal(t testing.TB, m interface{ MarshalBinary() ([]byte, error) }) []byte {
	t.Helper()
	b, err := m.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func random(t testing.TB, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

func TestKeyGen(t *testing.T) {
	for range 8 {
		seed := random(t, slhdsa.SeedSize)
		pub, priv, err := slhdsa.NewKeyFromSeed(seed)
		if err != nil {
			t.Fatal(err)
		}
		cpub, cpriv := circlKey(t, seed)
		if !bytes.Equal(pub, marshal(t, cpub)) || !bytes.Equal(priv, marshal(t, cpriv)) {
			t.Fatalf("key of seed %x differs", seed)
		}
	}
}

func TestSign(t *testing.T) {
	for i := range 3 {
		seed := random(t, slhdsa.SeedSize)
		_, priv, err := slhdsa.NewKeyFromSeed(seed)
		if err != nil {
			t.Fatal(err)
		}
		cpub, cpriv := circlKey(t, seed)
		msg, ctx := random(t, 1+i*500), random(t, []int{0, 12, 255}[i])
		sig, err := slhdsa.Sign(priv, msg, ctx)
		if err != nil {
			t.Fatal(err)
		}
		want, err := circl.SignDeterministic(&cpriv, circl.NewMessage(msg), ctx)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(sig, want) {
			t.Fatalf("signature of seed %x differs", seed)
		}
		if !circl.Verify(&cpub, circl.NewMessage(msg), sig, ctx) {
			t.Fatal("circl refuses the signature")
		}
	}
}

// fixture is one key and one signature shared by the mutation test and the fuzz target (signing takes a second).
type fixture struct {
	pub, msg, ctx, sig []byte
	cpub               circl.PublicKey
}

func newFixture(t testing.TB) *fixture {
	t.Helper()
	seed := bytes.Repeat([]byte{0x42}, slhdsa.SeedSize)
	pub, priv, err := slhdsa.NewKeyFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	cpub, _ := circlKey(t, seed)
	f := &fixture{pub: pub, msg: []byte("SHA256SUMS"), ctx: []byte("symbolon-release"), cpub: cpub}
	f.sig, err = slhdsa.Sign(priv, f.msg, f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// verdicts verifies with both implementations; a mutated public key goes to circl through UnmarshalBinary.
func (f *fixture) verdicts(t testing.TB, pub, msg, ctx, sig []byte) (bool, bool) {
	t.Helper()
	cpub := f.cpub
	if !bytes.Equal(pub, f.pub) {
		cpub = circl.PublicKey{ID: circl.SHAKE_128s}
		if cpub.UnmarshalBinary(pub) != nil {
			return slhdsa.Verify(pub, msg, ctx, sig), false
		}
	}
	return slhdsa.Verify(pub, msg, ctx, sig), circl.Verify(&cpub, circl.NewMessage(msg), sig, ctx)
}

func (f *fixture) check(t testing.TB, pos int, xor byte, cut int, msg, ctx []byte, keyPos int) {
	t.Helper()
	sig := bytes.Clone(f.sig)
	if xor != 0 {
		sig[pos%len(sig)] ^= xor
	}
	if cut > 0 {
		sig = sig[:len(sig)-cut%len(sig)]
	}
	pub := bytes.Clone(f.pub)
	if keyPos >= 0 {
		pub[keyPos%len(pub)] ^= 1
	}
	ours, theirs := f.verdicts(t, pub, msg, ctx, sig)
	if ours != theirs {
		t.Fatalf("verdicts differ (pos %d xor %x cut %d key %d): ours %v, circl %v", pos, xor, cut, keyPos, ours, theirs)
	}
}

func TestVerifyMutations(t *testing.T) {
	f := newFixture(t)
	f.check(t, 0, 0, 0, f.msg, f.ctx, -1)
	for pos := 0; pos < len(f.sig); pos += 61 {
		f.check(t, pos, 1<<(pos%8), 0, f.msg, f.ctx, -1)
	}
	for _, cut := range []int{1, 16, len(f.sig) - 1} {
		f.check(t, 0, 0, cut, f.msg, f.ctx, -1)
	}
	for k := range len(f.pub) {
		f.check(t, 0, 0, 0, f.msg, f.ctx, k)
	}
	f.check(t, 0, 0, 0, []byte("SHA256SUMT"), f.ctx, -1)
	f.check(t, 0, 0, 0, f.msg, []byte("symbolon-tuf"), -1)
	f.check(t, 0, 0, 0, f.msg, nil, -1)
}

func FuzzVerify(f *testing.F) {
	fx := newFixture(f)
	f.Add(uint16(0), byte(0), uint16(0), []byte("SHA256SUMS"), []byte("symbolon-release"), int16(-1))
	f.Add(uint16(100), byte(1), uint16(0), []byte("SHA256SUMS"), []byte("symbolon-release"), int16(-1))
	f.Add(uint16(0), byte(0), uint16(5), []byte("x"), []byte(""), int16(3))
	f.Fuzz(func(t *testing.T, pos uint16, xor byte, cut uint16, msg, ctx []byte, keyPos int16) {
		if len(ctx) > slhdsa.MaxContextSize {
			ctx = ctx[:slhdsa.MaxContextSize]
		}
		fx.check(t, int(pos), xor, int(cut), msg, ctx, int(keyPos))
	})
}
