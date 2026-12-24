package machinehost

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	gosync "sync"
	"time"

	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/machine"
	"github.com/WayneNani/symbolon/core/sync"
)

// PlatformFile is the platform secret in a CLI data directory and in a seed (21 KE-2).
const PlatformFile = "platform-secret"

const (
	dirMachine = "machine"
	maxCA      = 1 << 20
)

// ReadFile reads a file of 1…limit bytes; the size is bounded before reading.
func ReadFile(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // G304: a path of the operator
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("%s is larger than %d bytes", filepath.Base(path), limit)
	}
	if len(b) == 0 {
		return nil, fmt.Errorf("%s is empty", filepath.Base(path))
	}
	return b, nil
}

// ReadPlatform reads the platform secret in dir.
func ReadPlatform(dir string) (crypto.Secret, error) {
	b, err := ReadFile(filepath.Join(dir, PlatformFile), crypto.KeySize)
	if err != nil {
		return nil, err
	}
	if len(b) != crypto.KeySize {
		return nil, fmt.Errorf("%s is not %d bytes", PlatformFile, crypto.KeySize)
	}
	return b, nil
}

// OpenMachine opens the machine of the CLI data directory home: the platform secret and machine/ (docs/cli.md).
func OpenMachine(home string, now func() time.Time) (*machine.Machine, error) {
	ps, err := ReadPlatform(home)
	if err != nil {
		return nil, fmt.Errorf("platform secret: %w", err)
	}
	m, err := machine.Open(sync.FileStore{Dir: filepath.Join(home, dirMachine)}, ps, UnixClock(now))
	if err != nil {
		return nil, fmt.Errorf("the machine does not open: %w", err)
	}
	return m, nil
}

// UnixClock is now in unix seconds, the clock of a machine.
func UnixClock(now func() time.Time) func() uint64 {
	return func() uint64 { return uint64(max(now().Unix(), 0)) }
}

// Roots loads a PEM file of CA certificates; "" means the system roots (nil).
func Roots(path string) (*x509.CertPool, error) {
	if path == "" {
		return nil, nil
	}
	b, err := ReadFile(path, maxCA)
	if err != nil {
		return nil, err
	}
	p := x509.NewCertPool()
	if !p.AppendCertsFromPEM(b) {
		return nil, errors.New(filepath.Base(path) + " holds no PEM certificate")
	}
	return p, nil
}

// Loopback reports whether addr is host:port with a loopback IP address.
func Loopback(addr string) bool {
	host, _, _ := net.SplitHostPort(addr) // no host on an error; a nil IP is not loopback
	return net.ParseIP(host).IsLoopback()
}

// ServerTLS is the TLS 1.3 configuration of a listener whose certificate comes from files. They are read now and again
// whenever one of them changed (21 KE-6, 22 BR-32); while they do not load, handshakes fail.
func ServerTLS(cert, key string) (*tls.Config, error) {
	f := &certFiles{cert: cert, key: key}
	if _, err := f.get(nil); err != nil {
		return nil, err
	}
	return &tls.Config{MinVersion: tls.VersionTLS13, GetCertificate: f.get}, nil
}

type certFiles struct {
	cert, key string
	mu        gosync.Mutex
	stamp     [2]fileStamp
	c         *tls.Certificate
}

// fileStamp identifies the contents of a file by size and modification time.
type fileStamp struct{ size, mod int64 }

func (f *certFiles) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var stamp [2]fileStamp
	for i, p := range []string{f.cert, f.key} {
		fi, err := os.Stat(p)
		if err != nil {
			return nil, err
		}
		stamp[i] = fileStamp{size: fi.Size(), mod: fi.ModTime().UnixNano()}
	}
	if stamp == f.stamp {
		return f.c, nil
	}
	c, err := tls.LoadX509KeyPair(f.cert, f.key)
	if err != nil {
		return nil, err
	}
	f.stamp, f.c = stamp, &c
	return f.c, nil
}
