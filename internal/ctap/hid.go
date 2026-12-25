package ctap

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"time"
)

// ReportSize is the size of a CTAPHID packet: the input and output report of a FIDO HID device, without report id.
const ReportSize = 64

// Conn is a raw HID connection to one authenticator (hidraw on Linux, the software authenticator in tests).
type Conn interface {
	// WriteReport sends one output report of ReportSize bytes.
	WriteReport(p []byte) error
	// ReadReport returns the next input report of ReportSize bytes. It returns ctx.Err() when ctx ends first.
	ReadReport(ctx context.Context) ([]byte, error)
	// Close releases the device.
	Close() error
}

// CTAPHID commands (CTAP 2.1 §11.2.9), with the initialisation bit set.
const (
	cmdInit      = 0x86
	cmdCBOR      = 0x90
	cmdCancel    = 0x91
	cmdKeepalive = 0xbb
	cmdError     = 0xbf
)

const (
	cidBroadcast = 0xffffffff
	initPayload  = ReportSize - 7 // CID(4) CMD(1) BCNT(2)
	contPayload  = ReportSize - 5 // CID(4) SEQ(1)
	maxSeq       = 0x80
	// MaxMessage is the largest CTAPHID message: one initialisation and 128 continuation packets (SK-2).
	MaxMessage = initPayload + maxSeq*contPayload
	nonceSize  = 8
	initResp   = 17 // nonce(8) CID(4) version(1) major minor build(3) capabilities(1)
	// statusUPNeeded is the keepalive status "waiting for user presence".
	statusUPNeeded = 2
	// maxStray bounds the packets of other channels and stale responses skipped while waiting for one message.
	maxStray = 1024
)

// idleTimeout is how long a channel waits for any packet (a keepalive counts) before it gives up (SK-2).
var idleTimeout = 60 * time.Second

// channel is a CTAPHID channel to one authenticator.
type channel struct {
	c    Conn
	cid  uint32
	idle time.Duration
}

// openChannel allocates a channel with CTAPHID_INIT and a random nonce on the broadcast channel. Answers with
// another nonce or on another channel are skipped (they belong to another client of the device).
func openChannel(ctx context.Context, c Conn) (*channel, error) {
	nonce := make([]byte, nonceSize)
	_, _ = rand.Read(nonce) // crypto/rand never fails (Go >= 1.24)
	b := &channel{c: c, cid: cidBroadcast, idle: idleTimeout}
	if err := b.send(cmdInit, nonce); err != nil {
		return nil, err
	}
	for range maxStray {
		cmd, data, err := b.receive(ctx)
		if err != nil {
			return nil, err
		}
		if cmd != cmdInit {
			continue
		}
		if len(data) < initResp {
			return nil, ErrResponse
		}
		if !bytes.Equal(data[:nonceSize], nonce) {
			continue
		}
		cid := binary.BigEndian.Uint32(data[nonceSize:])
		if cid == cidBroadcast {
			return nil, ErrResponse
		}
		if cid == 0 {
			return nil, ErrResponse
		}
		return &channel{c: c, cid: cid, idle: idleTimeout}, nil
	}
	return nil, ErrResponse
}

// call sends one CTAPHID_CBOR message and returns the CBOR answer. touch (if not nil) is called once when the
// authenticator reports that it waits for user presence. When ctx ends the channel sends CTAPHID_CANCEL and returns ctx.Err().
func (b *channel) call(ctx context.Context, data []byte, touch func()) ([]byte, error) {
	if err := allowedCBOR(data); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err // cancelled while the previous answer arrived: the ceremony ends here
	}
	if err := b.send(cmdCBOR, data); err != nil {
		return nil, err
	}
	told := false
	for {
		rctx, cancel := context.WithTimeout(ctx, b.idle)
		got, resp, err := b.receive(rctx)
		cancel()
		if err != nil {
			return nil, b.abort(ctx, err)
		}
		switch got {
		case cmdKeepalive:
			if told {
				continue
			}
			if !upNeeded(resp) {
				continue
			}
			told = true
			if touch != nil {
				touch()
			}
		case cmdError:
			if len(resp) == 0 {
				return nil, ErrResponse
			}
			return nil, CTAPHIDError(resp[0])
		case cmdCBOR:
			return resp, nil
		default:
			return nil, ErrResponse
		}
	}
}

func upNeeded(keepalive []byte) bool {
	if len(keepalive) == 0 {
		return false
	}
	return keepalive[0] == statusUPNeeded
}

// abort turns a failed wait into the caller's error: the user's cancellation (CTAPHID_CANCEL is sent so that the
// key stops waiting for a touch), the idle timeout, or the transport error.
func (b *channel) abort(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		_ = b.send(cmdCancel, nil)
		return ctx.Err()
	}
	if errors.Is(err, context.DeadlineExceeded) {
		_ = b.send(cmdCancel, nil)
		return ErrTimeout
	}
	return err
}

// send writes one message as an initialisation packet and continuation packets.
func (b *channel) send(cmd byte, data []byte) error {
	if !allowedHID(cmd) {
		return ErrCommand
	}
	if len(data) > MaxMessage {
		return ErrResponse
	}
	p := make([]byte, ReportSize)
	binary.BigEndian.PutUint32(p, b.cid)
	p[4] = cmd
	binary.BigEndian.PutUint16(p[5:], uint16(len(data))) //nolint:gosec // G115: at most MaxMessage
	n := copy(p[7:], data)
	if err := b.c.WriteReport(p); err != nil {
		return err
	}
	for seq := byte(0); n < len(data); seq++ {
		p = make([]byte, ReportSize)
		binary.BigEndian.PutUint32(p, b.cid)
		p[4] = seq
		n += copy(p[5:], data[n:])
		if err := b.c.WriteReport(p); err != nil {
			return err
		}
	}
	return nil
}

// receive reads the next message of this channel: an initialisation packet and its continuation packets in
// sequence. Packets of other channels and continuation packets without a start are skipped (at most maxStray).
func (b *channel) receive(ctx context.Context) (byte, []byte, error) {
	for range maxStray {
		p, err := b.read(ctx)
		if err != nil {
			return 0, nil, err
		}
		if binary.BigEndian.Uint32(p) != b.cid {
			continue
		}
		if p[4]&0x80 == 0 {
			continue
		}
		return b.assemble(ctx, p)
	}
	return 0, nil, ErrResponse
}

// assemble collects the continuation packets of the message that the initialisation packet p starts.
func (b *channel) assemble(ctx context.Context, p []byte) (byte, []byte, error) {
	size := int(binary.BigEndian.Uint16(p[5:]))
	if size > MaxMessage {
		return 0, nil, ErrResponse
	}
	data := make([]byte, 0, size)
	data = append(data, p[7:7+min(size, initPayload)]...)
	for seq := byte(0); len(data) < size; seq++ {
		c, err := b.nextOwn(ctx)
		if err != nil {
			return 0, nil, err
		}
		if c[4] != seq {
			return 0, nil, ErrResponse
		}
		data = append(data, c[5:5+min(size-len(data), contPayload)]...)
	}
	return p[4], data, nil
}

// nextOwn returns the next packet of this channel, skipping other channels.
func (b *channel) nextOwn(ctx context.Context) ([]byte, error) {
	for range maxStray {
		p, err := b.read(ctx)
		if err != nil {
			return nil, err
		}
		if binary.BigEndian.Uint32(p) == b.cid {
			return p, nil
		}
	}
	return nil, ErrResponse
}

// read returns one report of exactly ReportSize bytes.
func (b *channel) read(ctx context.Context) ([]byte, error) {
	p, err := b.c.ReadReport(ctx)
	if err != nil {
		return nil, err
	}
	if len(p) != ReportSize {
		return nil, ErrResponse
	}
	return p, nil
}
