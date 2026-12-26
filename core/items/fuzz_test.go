package items

import (
	"bytes"
	"errors"
	"testing"
)

// knownError reports whether err is one of the errors a decoder of untrusted input may return.
func knownError(err error) bool {
	for _, e := range []error{ErrIntegrity, ErrUnknownFormat, ErrEpoch, ErrMissing, ErrInvalid, errFakeLog,
		errFakeNoWrite, errFakeNoKey} {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}

func FuzzDecodeBlob(f *testing.F) {
	fx := newFixture(f)
	s := fx.seal(f, ID{1}, 0, fullLoginNoAtt())
	f.Add(s.Bytes)
	f.Add(mutateBlob(f, s.Bytes, func(w *blobWire) { w.Header.V = 2 }))
	f.Add([]byte{0xa0})
	f.Fuzz(func(t *testing.T, b []byte) {
		blob, err := DecodeBlob(b)
		if err != nil {
			if !knownError(err) {
				t.Fatalf("unexpected error type %v", err)
			}
			return
		}
		if blob.Hash != hash(b) {
			t.Fatal("blob hash")
		}
		re := encode(t, blobWire{Header: blob.Header, WrappedIK: blob.wrappedIK, Body: blob.body, Sig: toSigWire(blob.sig)})
		if !bytes.Equal(re, b) {
			t.Fatal("accepted blob does not re-encode identically")
		}
	})
}

func FuzzOpen(f *testing.F) {
	fx := newFixture(f)
	s := fx.seal(f, ID{1}, 0, fullLoginNoAtt())
	f.Add(s.Bytes)
	f.Add(mutateBlob(f, s.Bytes, func(w *blobWire) { w.Body[90] ^= 4 }))
	f.Fuzz(func(t *testing.T, b []byte) {
		rev, err := openBlob(fx.reader, fx.vault, b)
		if err != nil {
			if !knownError(err) {
				t.Fatalf("unexpected error type %v", err)
			}
			return
		}
		if !bytes.Equal(b, s.Bytes) {
			t.Fatal("a blob other than the sealed one opened")
		}
		_, _ = rev.Plain()
	})
}

func FuzzDecodeHeader(f *testing.F) {
	fx := newFixture(f)
	s := fx.seal(f, ID{1}, 0, login("a"))
	f.Add(encode(f, s.Header))
	f.Add([]byte{0xa1, 0x61, 0x76, 0x02})
	f.Fuzz(func(t *testing.T, b []byte) {
		h, err := DecodeHeader(b)
		if err != nil {
			if !knownError(err) {
				t.Fatalf("unexpected error type %v", err)
			}
			return
		}
		if h.V != 1 || !bytes.Equal(encode(t, h), b) {
			t.Fatal("accepted header is not canonical v1")
		}
	})
}

func FuzzDecodeSignedHead(f *testing.F) {
	c := newChain(f)
	f.Add(c.genesisStep(f).Head)
	f.Add(c.next(f, c.idA, c.log1, c.authorA).Head)
	f.Fuzz(func(t *testing.T, b []byte) {
		sh, err := DecodeSignedHead(b)
		if err != nil {
			if !knownError(err) {
				t.Fatalf("unexpected error type %v", err)
			}
			return
		}
		if (sh.Head.Seq == 0) != (sh.Head.Prev == nil) {
			t.Fatal("HD-1 shape violated")
		}
		if err := sh.Verify(c.auth); err == nil {
			_, _ = NewVaultState(c.vault).AcceptChain(c.reader, []Step{{Head: b}}, c.blobs)
		}
	})
}

func FuzzOpenChunk(f *testing.F) {
	fx := newFixture(f)
	rev, ref, chunks := fx.attachment(f, []byte("attachment data"))
	f.Add(chunks[0])
	f.Add(make([]byte, 100))
	f.Fuzz(func(t *testing.T, ct []byte) {
		r := *ref
		r.Hashes = []Hash{hash(ct)} // get past the hash check to reach the decryption and padding checks
		pt, err := rev.OpenChunk(&r, 0, ct)
		if err != nil {
			if !knownError(err) {
				t.Fatalf("unexpected error type %v", err)
			}
			return
		}
		if uint64(len(pt)) != ref.Length {
			t.Fatal("chunk length")
		}
	})
}

func FuzzParsePlain(f *testing.F) {
	enc, _ := fullLoginNoAtt().encode()
	f.Add(enc)
	f.Add(encode(f, &Plain{Type: "future"}))
	f.Fuzz(func(t *testing.T, b []byte) {
		p, err := ParsePlain(b)
		if err != nil {
			if !errors.Is(err, ErrUnknownFormat) {
				t.Fatalf("unexpected error %v", err)
			}
			return
		}
		if !p.validate() {
			t.Fatal("accepted plaintext fails the schema")
		}
		if !p.Supported() && (p.Title != "" || p.NetworkURLs() != nil) {
			t.Fatal("unsupported item interpreted")
		}
	})
}

func FuzzUnpad(f *testing.F) {
	p, _ := Pad([]byte("x"))
	f.Add(p)
	f.Add(make([]byte, 256))
	f.Fuzz(func(t *testing.T, b []byte) {
		u, err := Unpad(b)
		if err != nil {
			return
		}
		if !bytes.Equal(padTo(u, len(b)), b) {
			t.Fatal("unpad accepted something pad does not produce")
		}
	})
}

func fullLoginNoAtt() *Plain {
	p := fullLogin()
	p.Attachments = nil
	return p
}
