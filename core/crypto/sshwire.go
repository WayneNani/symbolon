package crypto

import "encoding/binary"

// sshReader reads the SSH wire encoding (RFC 4251 §5): uint32, byte, string. A read past the end marks the reader
// as failed and returns zero values; callers check ok (or done) once after a sequence of reads.
type sshReader struct {
	b  []byte
	ok bool
}

func newSSHReader(b []byte) *sshReader { return &sshReader{b: b, ok: true} }

// u32 reads a big-endian uint32.
func (r *sshReader) u32() uint32 {
	if len(r.b) < 4 {
		r.fail()
		return 0
	}
	v := binary.BigEndian.Uint32(r.b)
	r.b = r.b[4:]
	return v
}

// byte1 reads one byte.
func (r *sshReader) byte1() byte {
	if len(r.b) < 1 {
		r.fail()
		return 0
	}
	v := r.b[0]
	r.b = r.b[1:]
	return v
}

// str reads a length-prefixed string. The length is checked against the remaining input before any slicing.
func (r *sshReader) str() []byte {
	n := r.u32()
	if uint64(n) > uint64(len(r.b)) {
		r.fail()
		return nil
	}
	v := r.b[:n:n]
	r.b = r.b[n:]
	return v
}

// fail marks the reader as failed and drops the rest of the input.
func (r *sshReader) fail() {
	r.ok = false
	r.b = nil
}

// done reports whether every read succeeded and the input is consumed exactly.
func (r *sshReader) done() bool {
	if !r.ok {
		return false
	}
	return len(r.b) == 0
}

// sshString appends the SSH string encoding of v to b.
func sshString(b, v []byte) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(v))) //nolint:gosec // G115: lengths here are below 64 KiB
	return append(b, v...)
}
