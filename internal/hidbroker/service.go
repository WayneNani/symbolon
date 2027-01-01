package hidbroker

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"strings"
	"sync"
	"syscall"
	"unicode"
	"unicode/utf8"

	"github.com/godbus/dbus/v5"
	"golang.org/x/text/unicode/norm"

	"github.com/WayneNani/symbolon/internal/ctap/hidraw"
)

// Devices finds and opens FIDO hidraw nodes (hidraw.Scanner on Linux; tests replace it).
type Devices interface {
	// Nodes returns the nodes that pass 27 HB-2 1 and 2 and the reasons of the refused ones.
	Nodes() ([]hidraw.Node, []error)
	// Open opens a node and runs HB-2 3 on the open descriptor.
	Open(hidraw.Node) (*os.File, error)
	// Product returns the product name of an open node.
	Product(*os.File) (string, error)
}

// service answers the two methods of 27 HB-1. It keeps no state but the id map.
type service struct {
	dev Devices
	log *slog.Logger
	// touch is called on every call (idle timer); hand takes a descriptor that was handed over and closes it after
	// the reply is sent, or reports false when it holds too many.
	touch func()
	hand  func(*os.File) bool

	mu     sync.Mutex
	ids    map[string]string // id → sysfs path
	byPath map[string]string // sysfs path → id
	relays int               // running TPM relays
}

func newService(dev Devices, log *slog.Logger, touch func(), hand func(*os.File) bool) *service {
	return &service{dev: dev, log: log, touch: touch, hand: hand, ids: map[string]string{}, byPath: map[string]string{}}
}

// nodes returns the qualifying nodes and logs the refused ones.
func (s *service) nodes() []hidraw.Node {
	nodes, refusals := s.dev.Nodes()
	for _, err := range refusals {
		s.log.Info("device skipped", "reason", err)
	}
	return nodes
}

// list is ListFIDODevices: every node that passes all checks of HB-2, opened and closed again, at most MaxDevices.
func (s *service) list() ([]Device, *dbus.Error) {
	s.touch()
	out := []Device{}
	for _, n := range s.nodes() {
		if len(out) == MaxDevices {
			break
		}
		f, err := s.dev.Open(n)
		if err != nil {
			s.log.Info("device skipped", "node", n.Name, "reason", err)
			continue
		}
		name, err := s.dev.Product(f)
		_ = f.Close()
		if err != nil {
			name = ""
		}
		out = append(out, Device{ID: s.id(n.Path), Name: productName(name)})
	}
	return out, nil
}

// open is OpenFIDODevice: the node of the device with that id, checked again after the open.
func (s *service) open(id string) (dbus.UnixFD, *dbus.Error) {
	s.touch()
	s.mu.Lock()
	path, ok := s.ids[id]
	s.mu.Unlock()
	if !ok {
		return 0, dbus.NewError(errUnknownDevice, nil)
	}
	for _, n := range s.nodes() {
		if n.Path != path {
			continue
		}
		f, err := s.dev.Open(n)
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENODEV) {
			return 0, dbus.NewError(errUnknownDevice, nil) // unplugged since the scan
		}
		if err != nil {
			s.log.Info("device refused", "node", n.Name, "reason", err)
			return 0, dbus.NewError(errRefused, nil)
		}
		fd := dbus.UnixFD(f.Fd()) //nolint:gosec // G115: a descriptor
		// Read the number before: hand closes the file later.
		if !s.hand(f) {
			_ = f.Close()
			s.log.Info("device refused", "node", n.Name, "reason", "too many descriptors handed over")
			return 0, dbus.NewError(errRefused, nil)
		}
		return fd, nil
	}
	return 0, dbus.NewError(errUnknownDevice, nil)
}

// id returns the id of a device, the same for the broker's lifetime.
func (s *service) id(path string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if id, ok := s.byPath[path]; ok {
		return id
	}
	b := make([]byte, 16)
	_, _ = rand.Read(b) // never fails (crypto/rand)
	id := hex.EncodeToString(b)
	s.ids[id] = path
	s.byPath[path] = id
	return id
}

// productName makes the product name a short hint (27 HB-1): valid UTF-8 (strings.Map turns invalid bytes into
// U+FFFD) without control, format, line or paragraph separator and private-use characters (no bidi overrides), NFC,
// at most 128 bytes cut at a character boundary.
func productName(name string) string {
	name = strings.Map(func(r rune) rune {
		if unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp, unicode.Co) {
			return -1
		}
		return r
	}, name)
	name = norm.NFC.String(name)
	if len(name) <= maxProductName {
		return name
	}
	cut := maxProductName
	for !utf8.RuneStart(name[cut]) {
		cut--
	}
	return name[:cut]
}
