package devicelayer

import (
	"encoding/json"
	"io"
	"slices"

	"github.com/WayneNani/symbolon/core/sync"
)

// WriteEvidence writes the evidence of a transparency alarm for third parties as JSON (20 CL-5).
func WriteEvidence(w io.Writer, v *sync.Evidence) error {
	proof := [][]byte{}
	for _, h := range v.Proof {
		proof = append(proof, slices.Clone(h[:]))
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(struct {
		LogKey string   `json:"log_key"`       // the verifier key of both checkpoints
		Small  string   `json:"small"`         // the smaller checkpoint
		Large  string   `json:"large"`         // the larger one (or of the same size)
		Root   []byte   `json:"root_in_large"` // what the larger tree has at the smaller size, unlike the smaller one
		Proof  [][]byte `json:"consistency_proof"`
	}{v.LogKey, string(v.Small), string(v.Large), v.Root[:], proof})
}
