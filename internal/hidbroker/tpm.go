package hidbroker

import (
	"errors"
	"io"

	"github.com/godbus/dbus/v5"

	"github.com/WayneNani/symbolon/internal/tpm2"
	"github.com/WayneNani/symbolon/internal/tpm2/relay"
)

// tpmDevice is an open TPM.
type tpmDevice interface {
	tpm2.Transport
	io.Closer
}

// openTPM opens the TPM (a variable for the tests).
var openTPM = func() (tpmDevice, error) {
	d, err := tpm2.OpenDevice(tpm2.DevicePath)
	if err != nil {
		return nil, err
	}
	return d, nil
}

// pair connects the relay and the app (a variable for the tests).
var pair = relay.Pair

// relayTPM is OpenTPM (27 HB-11): it opens the TPM for this caller alone, relays the caller's commands to it
// (relay.Serve) and returns the caller's end. calls counts the relay until it ends.
func (s *service) relayTPM(calls *gate) (dbus.UnixFD, *dbus.Error) {
	if !calls.enter() {
		return 0, dbus.NewError(errExiting, nil)
	}
	fd, err := s.startRelay(calls)
	if err != nil {
		calls.leave()
		s.log.Info("TPM refused", "reason", err)
		switch {
		case errors.Is(err, tpm2.ErrNoDevice):
			return 0, dbus.NewError(errNoTPM, nil)
		case errors.Is(err, tpm2.ErrPermission):
			return 0, dbus.NewError(errTPMAccess, nil)
		}
		return 0, dbus.NewError(errRefused, nil)
	}
	return fd, nil
}

var errTooMany = errors.New("too many TPM relays or descriptors handed over")

func (s *service) startRelay(calls *gate) (_ dbus.UnixFD, err error) {
	s.touch()
	if !s.countRelay(1) {
		return 0, errTooMany
	}
	defer func() {
		if err != nil {
			s.countRelay(-1)
		}
	}()
	tpm, err := openTPM()
	if err != nil {
		return 0, err
	}
	ours, theirs, err := pair()
	if err != nil {
		_ = tpm.Close()
		return 0, err
	}
	fd := dbus.UnixFD(theirs.Fd()) //nolint:gosec // G115: a descriptor
	// Read the number before: hand closes the file later.
	if !s.hand(theirs) {
		_, _, _ = tpm.Close(), ours.Close(), theirs.Close()
		return 0, errTooMany
	}
	go func() {
		defer calls.leave()
		defer s.countRelay(-1)
		if err := relay.Serve(ours, tpm); !errors.Is(err, io.EOF) {
			s.log.Info("TPM relay ended", "reason", err)
		}
		_, _ = ours.Close(), tpm.Close()
	}()
	return fd, nil
}

// countRelay adds n to the running relays unless they are too many then.
func (s *service) countRelay(n int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.relays+n > maxRelays {
		return false
	}
	s.relays += n
	return true
}
