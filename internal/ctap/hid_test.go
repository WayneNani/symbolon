package ctap

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"testing"
	"time"
)

// script is a scripted HID device: it records written packets and answers reads from a queue. reply, when set, is
// called for every written packet and may queue answers.
type script struct {
	written  [][]byte
	queue    [][]byte
	writeErr error
	readErr  error
	reply    func(s *script, p []byte)
	closed   bool
	eof      bool // an empty queue is io.EOF instead of a wait
}

func (s *script) WriteReport(p []byte) error {
	if s.writeErr != nil {
		return s.writeErr
	}
	s.written = append(s.written, bytes.Clone(p))
	if s.reply != nil {
		s.reply(s, p)
	}
	return nil
}

func (s *script) ReadReport(ctx context.Context) ([]byte, error) {
	if s.readErr != nil {
		return nil, s.readErr
	}
	if len(s.queue) == 0 {
		if s.eof {
			return nil, io.EOF
		}
		<-ctx.Done()
		return nil, ctx.Err()
	}
	p := s.queue[0]
	s.queue = s.queue[1:]
	return p, nil
}

func (s *script) Close() error {
	s.closed = true
	return nil
}

// packets frames a message as the device would.
func packets(cid uint32, cmd byte, data []byte) [][]byte {
	var out [][]byte
	p := make([]byte, ReportSize)
	binary.BigEndian.PutUint32(p, cid)
	p[4] = cmd
	binary.BigEndian.PutUint16(p[5:], uint16(len(data)))
	n := copy(p[7:], data)
	out = append(out, p)
	for seq := byte(0); n < len(data); seq++ {
		p = make([]byte, ReportSize)
		binary.BigEndian.PutUint32(p, cid)
		p[4] = seq
		n += copy(p[5:], data[n:])
		out = append(out, p)
	}
	return out
}

// initReply answers CTAPHID_INIT with channel cid.
func initReply(cid uint32) func(s *script, p []byte) {
	return func(s *script, p []byte) {
		if p[4] != cmdInit {
			return
		}
		nonce := p[7 : 7+nonceSize]
		resp := append(bytes.Clone(nonce), 0, 0, 0, 0, 2, 5, 4, 0, 5)
		binary.BigEndian.PutUint32(resp[nonceSize:], cid)
		s.queue = append(s.queue, packets(cidBroadcast, cmdInit, resp)...)
	}
}

func TestOpenChannel(t *testing.T) {
	ctx := context.Background()
	s := &script{reply: initReply(0x11223344)}
	ch, err := openChannel(ctx, s)
	if err != nil || ch.cid != 0x11223344 {
		t.Fatalf("channel %v, %v", ch, err)
	}
	if len(s.written) != 1 || binary.BigEndian.Uint32(s.written[0]) != cidBroadcast || s.written[0][4] != cmdInit {
		t.Fatal("INIT not sent on the broadcast channel")
	}
	for _, c := range []struct {
		name  string
		reply func(s *script, p []byte)
		want  error
	}{
		{"broadcast cid", initReply(cidBroadcast), ErrResponse},
		{"zero cid", initReply(0), ErrResponse},
		{"short answer", func(s *script, p []byte) {
			s.queue = append(s.queue, packets(cidBroadcast, cmdInit, p[7:7+nonceSize])...)
		}, ErrResponse},
		{"only strays", func(s *script, _ []byte) {
			for range maxStray {
				s.queue = append(s.queue, packets(cidBroadcast, cmdInit, bytes.Repeat([]byte{7}, initResp))...)
			}
		}, ErrResponse},
	} {
		if _, err := openChannel(ctx, &script{reply: c.reply}); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
	}
	// Answers of other clients and other commands are skipped.
	stray := func(s *script, p []byte) {
		s.queue = append(s.queue, packets(cidBroadcast, cmdKeepalive, []byte{1})...)
		s.queue = append(s.queue, packets(cidBroadcast, cmdInit, bytes.Repeat([]byte{7}, initResp))...)
		initReply(5)(s, p)
	}
	if ch, err := openChannel(ctx, &script{reply: stray}); err != nil || ch.cid != 5 {
		t.Fatalf("with strays: %v", err)
	}
	if _, err := openChannel(ctx, &script{writeErr: errors.New("gone")}); err == nil {
		t.Fatal("write error ignored")
	}
	if _, err := openChannel(ctx, &script{readErr: errors.New("gone")}); err == nil {
		t.Fatal("read error ignored")
	}
}

func TestCall(t *testing.T) {
	ctx := context.Background()
	long := append([]byte{cmdGetAssertion}, bytes.Repeat([]byte{0x5a}, 299)...)
	echo := func(s *script, p []byte) {
		if p[4] == cmdCBOR {
			s.queue = append(s.queue, packets(0x0badcafe, cmdCBOR, []byte{1})...) // another channel
			s.queue = append(s.queue, packets(7, cmdKeepalive, []byte{1})...)
			s.queue = append(s.queue, packets(7, cmdKeepalive, []byte{statusUPNeeded})...)
			s.queue = append(s.queue, packets(7, cmdKeepalive, []byte{statusUPNeeded})...)
			s.queue = append(s.queue, packets(7, cmdKeepalive, nil)...)
			s.queue = append(s.queue, packets(7, cmdCBOR, long)...)
		}
	}
	s := &script{reply: echo}
	ch := &channel{c: s, cid: 7, idle: time.Minute}
	touched := 0
	got, err := ch.call(ctx, long, func() { touched++ })
	if err != nil || !bytes.Equal(got, long) {
		t.Fatalf("call: %v", err)
	}
	if touched != 1 {
		t.Fatalf("touch called %d times", touched)
	}
	if len(s.written) != 6 { // 57 + 5·59 ≥ 300
		t.Fatalf("%d packets written", len(s.written))
	}
	for i, p := range s.written[1:] {
		if p[4] != byte(i) {
			t.Fatalf("continuation %d has seq %d", i, p[4])
		}
	}
	answer := func(cmd byte, data []byte) func(s *script, p []byte) {
		return func(s *script, p []byte) { s.queue = append(s.queue, packets(7, cmd, data)...) }
	}
	for _, c := range []struct {
		name  string
		reply func(s *script, p []byte)
		want  error
	}{
		{"error packet", answer(cmdError, []byte{0x06}), CTAPHIDError(0x06)},
		{"empty error packet", answer(cmdError, nil), ErrResponse},
		{"another command", answer(0x83, []byte{0}), ErrResponse},
		{"oversized message", func(s *script, p []byte) {
			q := packets(7, cmdCBOR, nil)[0]
			binary.BigEndian.PutUint16(q[5:], MaxMessage+1)
			s.queue = append(s.queue, q)
		}, ErrResponse},
		{"wrong sequence", func(s *script, p []byte) {
			q := packets(7, cmdCBOR, long)
			q[1][4] = 3
			s.queue = append(s.queue, q...)
		}, ErrResponse},
		{"new message inside a message", func(s *script, p []byte) {
			q := packets(7, cmdCBOR, long)
			s.queue = append(s.queue, q[0], q[0])
		}, ErrResponse},
		{"short report", func(s *script, p []byte) { s.queue = append(s.queue, []byte{0, 0, 0, 7}) }, ErrResponse},
		{"continuations of other channels only", func(s *script, p []byte) {
			q := packets(7, cmdCBOR, long)
			s.queue = append(s.queue, q[0])
			for range maxStray {
				s.queue = append(s.queue, packets(8, cmdCBOR, nil)[0])
			}
		}, ErrResponse},
		{"stray continuations only", func(s *script, p []byte) {
			for range maxStray {
				s.queue = append(s.queue, packets(7, cmdCBOR, long)[1])
			}
		}, ErrResponse},
	} {
		ch := &channel{c: &script{reply: c.reply}, cid: 7, idle: time.Minute}
		if _, err := ch.call(ctx, []byte{cmdGetAssertion}, func() {}); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
	}
	oversized := make([]byte, MaxMessage+1)
	oversized[0] = cmdGetAssertion
	if _, err := ch.call(ctx, oversized, func() {}); !errors.Is(err, ErrResponse) {
		t.Fatalf("oversized request: %v", err)
	}
	broken := &channel{c: &script{reply: answer(cmdCBOR, long), readErr: errors.New("unplugged")}, cid: 7, idle: time.Minute}
	if _, err := broken.call(ctx, []byte{cmdGetAssertion}, func() {}); err == nil || errors.Is(err, ErrTimeout) {
		t.Fatalf("read error: %v", err)
	}
	cut := &channel{c: &script{reply: func(s *script, p []byte) {
		s.queue = append(s.queue, packets(7, cmdCBOR, long)[0])
		s.eof = true
	}}, cid: 7, idle: time.Minute}
	if _, err := cut.call(ctx, []byte{cmdGetAssertion}, nil); !errors.Is(err, io.EOF) {
		t.Fatalf("unplugged inside a message: %v", err)
	}
	failing := &channel{c: &script{writeErr: errors.New("unplugged")}, cid: 7, idle: time.Minute}
	if _, err := failing.call(ctx, long, func() {}); err == nil {
		t.Fatal("write error ignored")
	}
	second := 0
	half := &channel{c: &script{reply: func(s *script, p []byte) {
		second++
		if second == 2 {
			s.writeErr = errors.New("unplugged")
		}
	}}, cid: 7, idle: time.Minute}
	if _, err := half.call(ctx, long, func() {}); err == nil {
		t.Fatal("continuation write error ignored")
	}
}

// TestCallCancelAndTimeout: a cancellation sends CTAPHID_CANCEL, returns the context's error and ends the ceremony; a key that
// stays silent for the idle time is ErrTimeout, after a cancel as well.
func TestCallCancelAndTimeout(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	s := &script{reply: func(*script, []byte) { cancel() }}
	ch := &channel{c: s, cid: 9, idle: time.Hour}
	if _, err := ch.call(ctx, []byte{cmdGetAssertion}, func() {}); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled: %v", err)
	}
	if last := s.written[len(s.written)-1]; last[4] != cmdCancel || binary.BigEndian.Uint32(last) != 9 {
		t.Fatal("no CTAPHID_CANCEL on the channel")
	}
	// Cancelled before the command: the key gets nothing.
	n := len(s.written)
	if _, err := ch.call(ctx, []byte{cmdGetAssertion}, func() {}); !errors.Is(err, context.Canceled) || len(s.written) != n {
		t.Fatalf("a command after the cancellation: %v, %d reports", err, len(s.written)-n)
	}
	s = &script{}
	ch = &channel{c: s, cid: 9, idle: time.Nanosecond}
	if _, err := ch.call(context.Background(), []byte{cmdGetAssertion}, func() {}); !errors.Is(err, ErrTimeout) {
		t.Fatalf("idle: %v", err)
	}
	if s.written[len(s.written)-1][4] != cmdCancel {
		t.Fatal("no CTAPHID_CANCEL after the timeout")
	}
}

// FuzzChannel feeds arbitrary reports as the device's answer to one call: it never panics, and a successful answer
// fits MaxMessage.
func FuzzChannel(f *testing.F) {
	for _, q := range [][]byte{packets(7, cmdCBOR, bytes.Repeat([]byte{1}, 100))[0], packets(7, cmdError, []byte{1})[0],
		packets(7, cmdKeepalive, []byte{2})[0]} {
		f.Add(q, []byte{})
	}
	f.Fuzz(func(t *testing.T, a, b []byte) {
		s := &script{eof: true}
		for _, raw := range [][]byte{a, b} {
			p := make([]byte, ReportSize)
			copy(p, raw)
			binary.BigEndian.PutUint32(p, 7)
			s.queue = append(s.queue, p)
		}
		ch := &channel{c: s, cid: 7, idle: time.Minute}
		out, err := ch.call(context.Background(), []byte{cmdGetAssertion}, func() {})
		if err == nil && len(out) > MaxMessage {
			t.Fatalf("answer of %d bytes", len(out))
		}
	})
}
