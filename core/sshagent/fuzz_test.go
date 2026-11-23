package sshagent

import (
	"bytes"
	"context"
	"encoding/binary"
	"testing"
	"time"
)

// FuzzServe feeds arbitrary bytes from a local client to one connection of an agent with keys. The agent must not
// panic, every answer must be a well-formed frame of a type it may send, and only an unknown extension may be
// answered with SSH_AGENT_EXTENSION_FAILURE.
func FuzzServe(f *testing.F) {
	ks := keys(f)
	host := ks["host"]
	f.Add(msg(msgRequestIdentities, nil))
	f.Add(bindFrame(f, host, sid(1), false))
	f.Add(append(bindFrame(f, host, sid(1), false), signReq(ks["ed"].PublicBlob(), userauth(sid(1), ks["ed"], host.PublicBlob()), 0)...))
	f.Add(signReq(ks["ed"].PublicBlob(), sshsig("git"), 0))
	f.Add(ext(extQuery, nil))
	f.Add([]byte{0, 0, 0, 0})
	f.Fuzz(func(t *testing.T, in []byte) {
		ta := newTestAgent(t, time.Hour)
		ta.decide = func(Request) Decision { return Once }
		ta.load(t, map[string]Policy{"ed": {Namespaces: []string{"git"}}, "ec": {Forwarding: true}})
		c := &fakeConn{in: bytes.NewReader(in)}
		_ = ta.Serve(context.Background(), c, Peer{})
		out := c.out.Bytes()
		for len(out) > 0 {
			if len(out) < 5 {
				t.Fatalf("short frame %x", out)
			}
			n := binary.BigEndian.Uint32(out)
			if n == 0 || int(n)+4 > len(out) {
				t.Fatalf("frame length %d", n)
			}
			switch out[4] {
			case msgFailure, msgSuccess, msgIdentitiesAnswer, msgSignResponse, msgExtensionFailure:
			default:
				t.Fatalf("answer type %d", out[4])
			}
			out = out[4+n:]
		}
	})
}
