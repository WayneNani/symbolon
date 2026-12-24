package tlog

import (
	"errors"
	"slices"
	"testing"

	"github.com/WayneNani/symbolon/core/crypto"
)

func vkey(t testing.TB, name string, typ crypto.NoteKeyType, seed byte) string {
	t.Helper()
	return NewVerifierKey(signerOf(t, name, typ, seed).Key()).String()
}

// witness returns the co-signer of a name with an Ed25519 key (seed) and, if pq, an ML-DSA-44 key (seed + 100).
func witness(t testing.TB, name string, seed byte, pq bool) Cosigner {
	t.Helper()
	keys := []string{vkey(t, name, crypto.NoteCosignEd25519, seed)}
	if pq {
		keys = append(keys, vkey(t, name, crypto.NoteCosignMLDSA44, seed+100))
	}
	c, err := NewCosigner(name, keys)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestNewCosigner(t *testing.T) {
	const w = "witness.example/w1"
	ed, ml := vkey(t, w, crypto.NoteCosignEd25519, 2), vkey(t, w, crypto.NoteCosignMLDSA44, 3)
	for name, tc := range map[string]struct {
		keys []string
		ok   bool
		pq   bool
	}{
		"Ed25519":        {[]string{ed}, true, false},
		"ML-DSA-44":      {[]string{ml}, true, true},
		"both":           {[]string{ed, ml}, true, true},
		"both, reversed": {[]string{ml, ed}, true, true},
		"none":           {nil, false, false},
		"same key twice": {[]string{ed, ed}, false, false},
		"two Ed25519":    {[]string{ed, vkey(t, w, crypto.NoteCosignEd25519, 4)}, false, false},
		"two ML-DSA-44":  {[]string{ml, vkey(t, w, crypto.NoteCosignMLDSA44, 4)}, false, false},
		"log key":        {[]string{vkey(t, w, crypto.NoteEd25519, 2)}, false, false},
		"other name":     {[]string{ed, vkey(t, "witness.example/w2", crypto.NoteCosignMLDSA44, 3)}, false, false},
		"earlier name":   {[]string{vkey(t, "a", crypto.NoteCosignEd25519, 3)}, false, false},
		"log key, name":  {[]string{vkey(t, "witness.example/w2", crypto.NoteEd25519, 2)}, false, false},
		"no key":         {[]string{ed, "x"}, false, false},
	} {
		c, err := NewCosigner(w, tc.keys)
		if (err == nil) != tc.ok || (!tc.ok && !errors.Is(err, ErrMalformed)) {
			t.Errorf("%s: %v", name, err)
		}
		if err != nil {
			continue
		}
		if c.PostQuantum() != tc.pq {
			t.Errorf("%s: PostQuantum %v", name, c.PostQuantum())
		}
		if c.Name() != w || !slices.Equal(c.Keys(), tc.keys) {
			t.Errorf("%s: %+v", name, c)
		}
	}
}

func TestCheckCosigners(t *testing.T) {
	var eight []Cosigner
	for i := range byte(8) {
		eight = append(eight, witness(t, "w"+string('0'+rune(i)), 10+i, i%2 == 0))
	}
	if err := CheckCosigners(nil); err != nil {
		t.Error(err)
	}
	if err := CheckCosigners(eight); err != nil {
		t.Errorf("eight: %v", err)
	}
	slices.Reverse(eight)
	if err := CheckCosigners(eight); err != nil {
		t.Errorf("eight, reversed: %v", err)
	}
	slices.Reverse(eight)
	nine := append(slices.Clone(eight), witness(t, "w8", 18, false))
	sameML, err := NewCosigner("other", []string{vkey(t, "other", crypto.NoteCosignEd25519, 50),
		vkey(t, "other", crypto.NoteCosignMLDSA44, 110)})
	if err != nil {
		t.Fatal(err)
	}
	for name, cs := range map[string][]Cosigner{
		"nine":                {nine[0], nine[1], nine[2], nine[3], nine[4], nine[5], nine[6], nine[7], nine[8]},
		"same name":           {eight[0], eight[1], witness(t, "w0", 60, false)},
		"same Ed25519 key":    {eight[0], eight[1], witness(t, "other", 11, false)},
		"same ML-DSA-44 key":  {eight[0], eight[1], sameML},
		"the same co-signer":  {eight[0], eight[0]},
		"last two, same name": {eight[1], eight[0], witness(t, "w0", 60, false)},
	} {
		if err := CheckCosigners(cs); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// cosignedNote returns a note with the lines of witness w1 (seeds 2 and 102) at two times; a negative time leaves the
// line out.
func cosignedNote(t testing.TB, ed, ml int64) Note {
	t.Helper()
	n := Note{Checkpoint: testCheckpoint()}
	if ed >= 0 {
		n.Lines = append(n.Lines, signLine(t, signerOf(t, "w1", crypto.NoteCosignEd25519, 2), n.Checkpoint, uint64(ed)))
	}
	if ml >= 0 {
		n.Lines = append(n.Lines, signLine(t, signerOf(t, "w1", crypto.NoteCosignMLDSA44, 102), n.Checkpoint, uint64(ml)))
	}
	return n
}

func TestCosigned(t *testing.T) {
	both, edOnly := witness(t, "w1", 2, true), witness(t, "w1", 2, false)
	const now = 10_000
	for name, tc := range map[string]struct {
		c      Cosigner
		ed, ml int64
		time   uint64
		want   error
	}{
		"both lines, smaller Ed25519 time":   {both, 9_000, 9_100, 9_000, nil},
		"both lines, smaller ML-DSA-44 time": {both, 9_100, 9_000, 9_000, nil},
		"Ed25519 only, one key":              {edOnly, 9_000, -1, 9_000, nil},
		"Ed25519 only, foreign ML-DSA line":  {edOnly, 9_000, 1, 9_000, nil},
		"ML-DSA-44 line dropped (CO-1)":      {both, 9_000, -1, 0, ErrUncosigned},
		"Ed25519 line dropped":               {both, -1, 9_000, 0, ErrUncosigned},
		"no line":                            {both, -1, -1, 0, ErrUncosigned},
		"300 s apart":                        {both, 9_000, 9_300, 9_000, nil},
		"301 s apart":                        {both, 9_000, 9_301, 0, ErrSpread},
		"301 s apart, reversed":              {both, 9_301, 9_000, 0, ErrSpread},
		"600 s ahead":                        {both, now, now + 300, now, nil},
		"both 600 s ahead":                   {both, now + 600, now + 600, now + 600, nil},
		"one line 601 s ahead":               {both, now + 500, now + 601, 0, ErrAhead},
		"one line 601 s ahead, reversed":     {both, now + 601, now + 500, 0, ErrAhead},
		"ahead and apart":                    {both, 0, now + 601, 0, ErrAhead},
		"time 0":                             {both, 0, 0, 0, nil},
		"largest time":                       {edOnly, 1<<63 - 1, -1, 0, ErrAhead},
		"no key (zero value)":                {Cosigner{}, 9_000, 9_000, 0, ErrUncosigned},
		"another co-signer":                  {witness(t, "w2", 2, false), 9_000, 9_000, 0, ErrUncosigned},
		"same name, other key":               {witness(t, "w1", 7, false), 9_000, 9_000, 0, ErrUncosigned},
	} {
		time, err := cosignedNote(t, tc.ed, tc.ml).Cosigned(tc.c, now)
		if !errors.Is(err, tc.want) || time != tc.time {
			t.Errorf("%s: %d, %v", name, time, err)
		}
	}
}

// An invalid line makes its co-signer not count, whichever of its lines it is and whether or not the other one is there;
// other co-signers of the note still count (CO-4).
func TestCosignedInvalidLine(t *testing.T) {
	both := witness(t, "w1", 2, true)
	w2 := signerOf(t, "w2", crypto.NoteCosignEd25519, 4)
	for i := range 2 {
		n := cosignedNote(t, 9_000, 9_000)
		n.Lines[i].Sig[20] ^= 1
		n.Lines = append(n.Lines, signLine(t, w2, n.Checkpoint, 9_001))
		p, err := ParseNote(n.Encode(), testOrigin)
		if err != nil {
			t.Fatal(err)
		}
		if time, err := p.Cosigned(both, 10_000); !errors.Is(err, ErrSignature) || time != 0 {
			t.Errorf("line %d: %d, %v", i, time, err)
		}
		if time, err := p.Cosigned(witness(t, "w2", 4, false), 10_000); err != nil || time != 9_001 {
			t.Errorf("other co-signer: %d, %v", time, err)
		}
		p.Lines = p.Lines[i : i+1]
		if _, err := p.Cosigned(both, 10_000); !errors.Is(err, ErrSignature) {
			t.Errorf("only the invalid line %d: %v", i, err)
		}
	}
	// The lines are valid for exactly this checkpoint.
	n := cosignedNote(t, 9_000, 9_000)
	n.Size++
	if _, err := n.Cosigned(both, 10_000); !errors.Is(err, ErrSignature) {
		t.Errorf("another size: %v", err)
	}
}

// TestRecord (TL-14): only the lines of the log key and of the co-signer's own keys stay.
func TestRecord(t *testing.T) {
	n := cosignedNote(t, 1, 2)
	log := signerOf(t, n.Origin, crypto.NoteEd25519, 1)
	logLine := signLine(t, log, n.Checkpoint, 0)
	own := n.Lines
	n.Lines = append(n.Lines, logLine,
		signLine(t, signerOf(t, "w2", crypto.NoteCosignEd25519, 7), n.Checkpoint, 1),
		Line{Name: "w1", KeyID: KeyID{1}, Sig: []byte{1}}, Line{Name: "w0", KeyID: own[0].KeyID, Sig: []byte{1}}, Line{Name: "w3", KeyID: own[0].KeyID, Sig: []byte{1}})
	key := NewVerifierKey(log.Key())
	for name, tc := range map[string]struct {
		c    Cosigner
		want []Line
	}{
		"both keys":  {witness(t, "w1", 2, true), []Line{own[0], own[1], logLine}},
		"one key":    {witness(t, "w1", 2, false), []Line{own[0], logLine}},
		"not a line": {witness(t, "w4", 9, false), []Line{logLine}},
	} {
		want := Note{Checkpoint: n.Checkpoint, Lines: tc.want}
		if got := n.Record(key, tc.c); string(got.Encode()) != string(want.Encode()) {
			t.Errorf("%s: %s", name, got.Encode())
		}
	}
}

func TestQuorumCheck(t *testing.T) {
	a, b, c := witness(t, "a", 1, false), witness(t, "b", 2, true), witness(t, "c", 3, true)
	for _, tc := range []struct {
		cs    []Cosigner
		def   uint64
		k, pq uint64
		ok    bool
	}{
		{nil, 0, 0, 0, true},
		{nil, 0, 1, 0, false},
		{nil, 0, 0, 1, false},
		{[]Cosigner{a}, 0, 0, 0, false},
		{[]Cosigner{a}, 0, 1, 0, true},
		{[]Cosigner{a}, 0, 1, 1, false}, // no post-quantum capable co-signer
		{[]Cosigner{a}, 0, 2, 0, false},
		{[]Cosigner{a, b, c}, 1, 3, 2, true},
		{[]Cosigner{a, b, c}, 1, 3, 3, false},
		{[]Cosigner{a, b, c}, 1, 4, 1, false},
		{[]Cosigner{a, b, c}, 1, 4, 4, false},
		{[]Cosigner{a, b, c}, 1, 1, 1, true},
		{[]Cosigner{a, b, c}, 1, 1, 2, false}, // pq_min above k
		{[]Cosigner{a, b, c}, 1, 1, 0, true},  // the user's choice below the default
		{[]Cosigner{a, b, b}, 1, 1, 1, false}, // no valid configuration
	} {
		if got := DefaultPQ(tc.cs); got != tc.def {
			t.Errorf("%d co-signers: default pq_min %d", len(tc.cs), got)
		}
		err := Quorum{tc.k, tc.pq}.Check(tc.cs)
		if (err == nil) != tc.ok || (!tc.ok && !errors.Is(err, ErrMalformed)) {
			t.Errorf("%d co-signers, k %d, pq %d: %v", len(tc.cs), tc.k, tc.pq, err)
		}
	}
}

func TestQuorumWitnessed(t *testing.T) {
	cl := func(s uint64) CosignedSize { return CosignedSize{Size: s} }
	pq := func(s uint64) CosignedSize { return CosignedSize{Size: s, PostQuantum: true} }
	for _, tc := range []struct {
		q     Quorum
		sizes []CosignedSize
		want  uint64
	}{
		{Quorum{0, 0}, nil, 0},
		{Quorum{0, 0}, []CosignedSize{cl(5)}, 0},
		{Quorum{1, 0}, []CosignedSize{cl(9), pq(5)}, 9},
		{Quorum{1, 1}, []CosignedSize{cl(9), pq(5)}, 5}, // the classical one alone does not carry the larger size
		{Quorum{2, 1}, []CosignedSize{cl(9), pq(5)}, 5},
		{Quorum{2, 1}, []CosignedSize{cl(5), pq(9)}, 5},
		{Quorum{2, 1}, []CosignedSize{cl(9), cl(8), pq(0)}, 0}, // the post-quantum one never co-signed
		{Quorum{2, 0}, []CosignedSize{cl(9), cl(8), pq(0)}, 8},
		{Quorum{2, 2}, []CosignedSize{cl(9), pq(7), pq(6)}, 6},
		{Quorum{3, 1}, []CosignedSize{pq(9), pq(7)}, 0},
		{Quorum{2, 2}, []CosignedSize{cl(9), pq(7)}, 0},
	} {
		if got := tc.q.Witnessed(tc.sizes); got != tc.want {
			t.Errorf("%+v over %v: %d, want %d", tc.q, tc.sizes, got, tc.want)
		}
	}
}

// TestAdvance is the witness's decision on checkpoints (WI-2, WI-3).
func TestAdvance(t *testing.T) {
	lh := leafHashes(inputs(13))
	at := func(size uint64) Checkpoint { return Checkpoint{Origin: testOrigin, Size: size, Root: Root(lh[:size])} }
	signed := func(c Checkpoint) Note { return Note{c, []Line{signLine(t, logSigner(t), c, 0)}} }
	key := NewVerifierKey(logSigner(t).Key())
	proof := func(from, to uint64) []Hash {
		p, err := ConsistencyProof(lh[:to], from)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	forked := at(13)
	forked.Root[0] ^= 1
	sameSize := at(5)
	sameSize.Root[0] ^= 1
	otherOrigin := at(5)
	otherOrigin.Origin = "vault.example.org/symbolon-tlog/2"
	earlierOrigin := at(5)
	earlierOrigin.Origin = "a"
	invalid := signed(at(13))
	invalid.Lines[0].Sig[0] ^= 1
	for name, tc := range map[string]struct {
		last  Checkpoint
		n     Note
		key   VerifierKey
		proof []Hash
		want  error
	}{
		"first checkpoint":      {at(0), signed(at(5)), key, nil, nil},
		"extension":             {at(5), signed(at(13)), key, proof(5, 13), nil},
		"refresh":               {at(5), signed(at(5)), key, nil, nil},
		"empty tree":            {at(0), signed(at(0)), key, nil, nil},
		"no log line":           {at(5), Note{Checkpoint: at(13)}, key, proof(5, 13), ErrSignature},
		"invalid log line":      {at(5), invalid, key, proof(5, 13), ErrMalformed},
		"another log's key":     {otherOrigin, signed(at(13)), NewVerifierKey(signerOf(t, otherOrigin.Origin, crypto.NoteEd25519, 1).Key()), proof(5, 13), ErrMalformed},
		"another origin":        {otherOrigin, signed(at(13)), key, proof(5, 13), ErrOrigin},
		"an earlier origin":     {earlierOrigin, signed(at(13)), key, proof(5, 13), ErrOrigin},
		"rollback":              {at(13), signed(at(5)), key, nil, ErrRollback},
		"rollback to empty":     {at(1), signed(at(0)), key, nil, ErrRollback},
		"same size, other root": {sameSize, signed(at(5)), key, nil, ErrSplit},
		"fork":                  {at(5), signed(forked), key, proof(5, 13), ErrSplit},
		"no proof":              {at(5), signed(at(13)), key, nil, ErrSplit},
		"proof of another size": {at(5), signed(at(13)), key, proof(4, 13), ErrSplit},
		"proof for the first":   {at(0), signed(at(5)), key, proof(4, 5), ErrSplit},
	} {
		got, err := Advance(tc.last, tc.n, tc.key, tc.proof)
		want := tc.last
		if tc.want == nil {
			want = tc.n.Checkpoint
		}
		if !errors.Is(err, tc.want) || got != want {
			t.Errorf("%s: size %d, %v", name, got.Size, err)
		}
	}
}
