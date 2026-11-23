package crypto

import (
	"bytes"
	"encoding/hex"
	"testing"

	"golang.org/x/crypto/argon2"
)

// RFC 9106 §5 test vectors (with secret and associated data) and the vectors of golang.org/x/crypto/argon2
// (generated with the reference implementation).
var (
	katPassword = bytes.Repeat([]byte{0x01}, 32)
	katSalt     = bytes.Repeat([]byte{0x02}, 16)
	katSecret   = bytes.Repeat([]byte{0x03}, 8)
	katAD       = bytes.Repeat([]byte{0x04}, 12)
)

func TestArgon2RFC9106(t *testing.T) {
	cases := []struct {
		v    Argon2Variant
		want string
	}{
		{Argon2d, "512b391b6f1162975371d30919734294f868e3be3984f3c1a13a4db9fabe4acb"},
		{Argon2i, "c814d9d1dc7f37aa13f0d77f2494bda1c8de6b016dd388d29952a4c4672b6ce8"},
		{Argon2id, "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"},
	}
	for _, c := range cases {
		p := Argon2Params{Variant: c.v, Memory: 32, Iterations: 3, Parallelism: 4, Salt: katSalt, Secret: katSecret,
			AD: katAD}
		got, err := Argon2(p, katPassword, 32)
		if err != nil {
			t.Fatal(err)
		}
		if hex.EncodeToString(got) != c.want {
			t.Fatalf("variant %d: got %x", c.v, []byte(got))
		}
	}
}

func TestArgon2Vectors(t *testing.T) {
	vectors := []struct {
		v                   Argon2Variant
		time, memory, lanes uint32
		hash                string
	}{
		{Argon2i, 1, 64, 1, "b9c401d1844a67d50eae3967dc28870b22e508092e861a37"},
		{Argon2d, 1, 64, 1, "8727405fd07c32c78d64f547f24150d3f2e703a89f981a19"},
		{Argon2id, 1, 64, 1, "655ad15eac652dc59f7170a7332bf49b8469be1fdb9c28bb"},
		{Argon2i, 2, 64, 1, "8cf3d8f76a6617afe35fac48eb0b7433a9a670ca4a07ed64"},
		{Argon2d, 2, 64, 1, "3be9ec79a69b75d3752acb59a1fbb8b295a46529c48fbb75"},
		{Argon2id, 2, 64, 1, "068d62b26455936aa6ebe60060b0a65870dbfa3ddf8d41f7"},
		{Argon2i, 2, 64, 2, "2089f3e78a799720f80af806553128f29b132cafe40d059f"},
		{Argon2d, 2, 64, 2, "68e2462c98b8bc6bb60ec68db418ae2c9ed24fc6748a40e9"},
		{Argon2id, 2, 64, 2, "350ac37222f436ccb5c0972f1ebd3bf6b958bf2071841362"},
		{Argon2i, 3, 256, 2, "f5bbf5d4c3836af13193053155b73ec7476a6a2eb93fd5e6"},
		{Argon2d, 3, 256, 2, "f4f0669218eaf3641f39cc97efb915721102f4b128211ef2"},
		{Argon2id, 3, 256, 2, "4668d30ac4187e6878eedeacf0fd83c5a0a30db2cc16ef0b"},
		{Argon2i, 4, 4096, 4, "a11f7b7f3f93f02ad4bddb59ab62d121e278369288a0d0e7"},
		{Argon2d, 4, 4096, 4, "935598181aa8dc2b720914aa6435ac8d3e3a4210c5b0fb2d"},
		{Argon2id, 4, 4096, 4, "145db9733a9f4ee43edf33c509be96b934d505a4efb33c5a"},
		{Argon2i, 4, 1024, 8, "0cdd3956aa35e6b475a7b0c63488822f774f15b43f6e6e17"},
		{Argon2d, 4, 1024, 8, "83604fc2ad0589b9d055578f4d3cc55bc616df3578a896e9"},
		{Argon2id, 4, 1024, 8, "8dafa8e004f8ea96bf7c0f93eecf67a6047476143d15577f"},
		{Argon2i, 2, 64, 3, "5cab452fe6b8479c8661def8cd703b611a3905a6d5477fe6"},
		{Argon2d, 2, 64, 3, "22474a423bda2ccd36ec9afd5119e5c8949798cadf659f51"},
		{Argon2id, 2, 64, 3, "4a15b31aec7c2590b87d1f520be7d96f56658172deaa3079"},
		{Argon2i, 3, 1024, 6, "d236b29c2b2a09babee842b0dec6aa1e83ccbdea8023dced"},
		{Argon2d, 3, 1024, 6, "a3351b0319a53229152023d9206902f4ef59661cdca89481"},
		{Argon2id, 3, 1024, 6, "1640b932f4b60e272f5d2207b9a9c626ffa1bd88d2349016"},
	}
	for i, v := range vectors {
		want := unhex(t, v.hash)
		p := Argon2Params{Variant: v.v, Memory: v.memory, Iterations: v.time, Parallelism: v.lanes,
			Salt: []byte("somesalt")}
		got, err := Argon2(p, []byte("password"), len(want))
		if err != nil {
			t.Fatal(i, err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("vector %d: got %x", i, []byte(got))
		}
	}
}

// TestArgon2MatchesXCrypto compares Argon2i and Argon2id with golang.org/x/crypto/argon2 for output lengths below,
// at and above the BLAKE2b size (H' with one, two and several blocks) and for more than 128 blocks per segment (a
// second address block).
func TestArgon2MatchesXCrypto(t *testing.T) {
	salt := []byte("0123456789abcdef")
	for _, keyLen := range []int{4, 32, 64, 65, 80, 128, 200, 1024} {
		for _, mem := range []uint32{16, 1024} {
			p := Argon2Params{Variant: Argon2id, Memory: mem, Iterations: 2, Parallelism: 2, Salt: salt}
			got, err := Argon2(p, []byte("pw"), keyLen)
			if err != nil {
				t.Fatal(err)
			}
			want := argon2.IDKey([]byte("pw"), salt, 2, mem, 2, uint32(keyLen)) //nolint:gosec // G115: test sizes
			if !bytes.Equal(got, want) {
				t.Fatalf("argon2id keyLen %d memory %d differs", keyLen, mem)
			}
			p.Variant = Argon2i
			got, _ = Argon2(p, []byte("pw"), keyLen)
			want = argon2.Key([]byte("pw"), salt, 2, mem, 2, uint32(keyLen)) //nolint:gosec // G115: test sizes
			if !bytes.Equal(got, want) {
				t.Fatalf("argon2i keyLen %d memory %d differs", keyLen, mem)
			}
		}
	}
}

func TestArgon2Limits(t *testing.T) {
	ok := Argon2Params{Variant: Argon2id, Memory: 16, Iterations: 1, Parallelism: 2, Salt: make([]byte, 8)}
	cases := []struct {
		name string
		edit func(p *Argon2Params)
		want error
	}{
		{"variant", func(p *Argon2Params) { p.Variant = 3 }, ErrKDFParams},
		{"no iterations", func(p *Argon2Params) { p.Iterations = 0 }, ErrKDFParams},
		{"iterations", func(p *Argon2Params) { p.Iterations = MaxArgon2Iterations + 1 }, ErrKDFLimit},
		{"no lanes", func(p *Argon2Params) { p.Parallelism = 0 }, ErrKDFParams},
		{"lanes", func(p *Argon2Params) { p.Parallelism = MaxArgon2Parallelism + 1; p.Memory = 1 << 20 }, ErrKDFLimit},
		{"memory below 8 per lane", func(p *Argon2Params) { p.Memory = 15 }, ErrKDFParams},
		{"memory", func(p *Argon2Params) { p.Memory = MaxArgon2Memory + 1 }, ErrKDFLimit},
		{"short salt", func(p *Argon2Params) { p.Salt = make([]byte, MinArgon2Salt-1) }, ErrKDFParams},
		{"long salt", func(p *Argon2Params) { p.Salt = make([]byte, MaxArgon2Salt+1) }, ErrKDFLimit},
		{"secret", func(p *Argon2Params) { p.Secret = make([]byte, MaxArgon2Input+1) }, ErrKDFLimit},
		{"ad", func(p *Argon2Params) { p.AD = make([]byte, MaxArgon2Input+1) }, ErrKDFLimit},
	}
	for _, c := range cases {
		p := ok
		c.edit(&p)
		_, err := Argon2(p, nil, 32)
		wantErr(t, err, c.want)
	}
	// exactly at the limits (memory is not allocated here: only Check runs)
	edge := Argon2Params{Variant: Argon2d, Memory: MaxArgon2Memory, Iterations: MaxArgon2Iterations,
		Parallelism: MaxArgon2Parallelism, Salt: make([]byte, MaxArgon2Salt), Secret: make([]byte, MaxArgon2Input),
		AD: make([]byte, MaxArgon2Input)}
	if err := edge.Check(); err != nil {
		t.Fatal(err)
	}
	edge.Memory = 8 * MaxArgon2Parallelism
	if err := edge.Check(); err != nil {
		t.Fatal(err)
	}
	edge.Salt = make([]byte, MinArgon2Salt)
	if err := edge.Check(); err != nil {
		t.Fatal(err)
	}
	_, err := Argon2(ok, make([]byte, MaxArgon2Input+1), 32)
	wantErr(t, err, ErrKDFLimit)
	_, err = Argon2(ok, make([]byte, MaxArgon2Input), MinArgon2Key-1)
	wantErr(t, err, ErrLength)
	_, err = Argon2(ok, nil, MaxArgon2Key+1)
	wantErr(t, err, ErrLength)
	k, err := Argon2(ok, nil, MaxArgon2Key)
	if err != nil || len(k) != MaxArgon2Key {
		t.Fatal(err)
	}
	k, err = Argon2(ok, nil, MinArgon2Key)
	if err != nil || len(k) != MinArgon2Key {
		t.Fatal(err)
	}
}
