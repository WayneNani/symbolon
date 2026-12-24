package tlog

// Served is a tree head as a server serves it, with the records it relays (TL-12): nothing in it is trusted.
type Served struct {
	Size       uint64
	Root       Hash
	Records    []Record // the newest record of each co-signer
	Checkpoint []byte   // the newest checkpoint of the log key as a note, empty before the first one (WI-2)
	LogKey     string   // the verifier key of the log key, for information (LK-4)
}

// Record is a co-signer's record (TL-14): the note holds the checkpoint, the line of the log key and every line
// of the co-signer. It is parsed with ParseNote and counts by Note.Cosigned.
type Record struct {
	Name string
	Note []byte
}
