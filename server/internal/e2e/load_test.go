package e2e_test

import (
	"crypto/x509"
	"fmt"
	"maps"
	"net/http"
	"os"
	"path"
	"slices"
	"strings"
	stdsync "sync"
	"testing"
	"time"

	"github.com/WayneNani/symbolon/core/client"
	"github.com/WayneNani/symbolon/core/crypto"
	"github.com/WayneNani/symbolon/core/items"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
)

// The load test (make load-test, docs/betrieb.md "Lasttest"): devices with the real client work against the API server
// of newWorld and Postgres. The work arrives at a fixed rate, whether the server keeps up or not, and an operation's
// time counts from its planned start: a slow server shows as waiting time instead of slowing the test down. The rate
// doubles from step to step until 95 % of the operations of a kind no longer end within its limit.
//
// The environment variable holds the number of accounts and of items per account, "100 200". Without it the test skips.
const loadEnv = "SYMBOLON_LOAD"

const (
	loadStep  = 10 * time.Second
	loadFirst = 40  // operations per second in the first step, which has to hold
	loadLast  = 640 // beyond it the devices need more of the computer than the server
)

// loadDevice is an account with one device, a connection of its own and the keys to sign in again.
type loadDevice struct {
	*dev
	signer *crypto.AuthorityKeys
}

// loadOps are the operations with their share of the work in percent and their limit.
var loadOps = []struct {
	name  string
	share int
	limit time.Duration
	run   func(x loadDevice) error
}{
	{"Sync ohne Neues", 70, 250 * time.Millisecond, func(x loadDevice) error {
		_, err := x.e.Sync(x.w.ctx)
		return err
	}},
	{"Eintrag speichern", 20, 500 * time.Millisecond, func(x loadDevice) error {
		return x.put(x.vault, loadItems(1))
	}},
	{"Anmelden", 5, 500 * time.Millisecond, func(x loadDevice) error {
		_, err := x.w.cl.SignIn(x.w.ctx, x.d.Log().Account(), x.d.Authority(), x.signer)
		return err
	}},
	{"Erster Sync", 5, 3 * time.Second, func(x loadDevice) error {
		fresh := x.w.device(x.d, x.s, sync.JoinedGenesis, sync.StatusConfirmed)
		if _, err := fresh.e.LoadKeyring(x.w.ctx, x.d); err != nil {
			return err
		}
		_, err := fresh.e.Sync(x.w.ctx)
		return err
	}},
}

func loadItems(n int) map[logs.ID]*items.Plain {
	out := map[logs.ID]*items.Plain{}
	for range n {
		out[logs.NewID()] = &items.Plain{Type: items.TypeLogin, Title: "Beispiel", URLs: []string{"https://example.org"}}
	}
	return out
}

func TestLoad(t *testing.T) {
	var accounts, perAccount int
	if os.Getenv(loadEnv) == "" {
		t.Skip("only by hand (make load-test)")
	}
	_, err := fmt.Sscan(os.Getenv(loadEnv), &accounts, &perAccount)
	ok(t, err)
	w := newWorld(t)
	server := &timings{}
	next := w.srv.Config.Handler
	w.srv.Config.Handler = http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		start := time.Now()
		next.ServeHTTP(rw, r)
		server.add(path.Base(r.URL.Path), time.Since(start))
	})
	devices := make([]loadDevice, accounts)
	var wg stdsync.WaitGroup
	for i := range devices {
		wg.Go(func() { devices[i] = w.loadDevice(fmt.Sprintf("konto-%d", i), perAccount) })
	}
	wg.Wait()
	if t.Failed() {
		return
	}

	fmt.Printf("%d Konten mit je %d Einträgen\n", accounts, perAccount)
	var held map[string][]time.Duration
	for rate := loadFirst; rate <= loadLast; rate *= 2 {
		server.take()
		ops := &timings{}
		took := runStep(devices, rate, ops)
		if t.Failed() {
			return
		}
		done := ops.take()
		fmt.Printf("\n%d Vorgänge/s geplant, %.0f/s erledigt\n", rate, float64(rate)*loadStep.Seconds()/took.Seconds())
		report(done)
		if slow := overLimit(done); slow != "" {
			fmt.Printf("  über der Grenze: %s\n", slow)
			break
		}
		held = server.take()
	}
	if held == nil {
		t.Fatalf("the server does not hold %d operations per second", loadFirst)
	}
	fmt.Print("\nAnfragen im Server in der letzten Stufe innerhalb der Grenze\n")
	report(held)
}

// overLimit returns the operations of which more than 5 % took longer than their limit.
func overLimit(done map[string][]time.Duration) string {
	var slow []string
	for _, op := range loadOps {
		if d := done[op.name]; len(d) > 0 && quantile(d, 95) > op.limit {
			slow = append(slow, fmt.Sprintf("%s (95 %% in %v)", op.name, op.limit))
		}
	}
	return strings.Join(slow, ", ")
}

// loadDevice creates an account with n items over a connection of its own.
func (w *world) loadDevice(handle string, n int) loadDevice {
	pool := x509.NewCertPool()
	pool.AddCert(w.srv.Certificate())
	cl, err := client.New(client.Config{Server: w.url, RootCAs: pool})
	ok(w.t, err)
	own := *w
	own.cl = cl
	x := own.newAccount(handle)
	_, err = x.e.Sync(w.ctx)
	ok(w.t, err)
	ok(w.t, x.put(x.vault, loadItems(n)))
	return loadDevice{x, keys(w.t, x.d)}
}

// runStep plans rate operations per second for loadStep, spread over the devices, and waits until all are done. A
// device works on one operation at a time, as an app does. Every run has the same plan: the operations by their shares,
// in a mixed order that shifts against the devices.
func runStep(devices []loadDevice, rate int, ops *timings) time.Duration {
	type job struct {
		at time.Duration
		op int
	}
	plan := make([][]job, len(devices))
	for i := range rate * int(loadStep/time.Second) {
		op, p := 0, (37*i+i/100)%100
		for p >= loadOps[op].share {
			p -= loadOps[op].share
			op++
		}
		d := i % len(devices)
		plan[d] = append(plan[d], job{time.Duration(i) * time.Second / time.Duration(rate), op})
	}
	start := time.Now()
	var wg stdsync.WaitGroup
	for d, x := range devices {
		wg.Go(func() {
			for _, j := range plan[d] {
				time.Sleep(time.Until(start.Add(j.at)))
				ok(x.w.t, loadOps[j.op].run(x))
				ops.add(loadOps[j.op].name, time.Since(start.Add(j.at)))
			}
		})
	}
	wg.Wait()
	return time.Since(start)
}

// timings collects durations by name.
type timings struct {
	mu stdsync.Mutex
	by map[string][]time.Duration
}

func (m *timings) add(name string, d time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.by == nil {
		m.by = map[string][]time.Duration{}
	}
	m.by[name] = append(m.by[name], d)
}

// take returns what was collected and starts anew.
func (m *timings) take() map[string][]time.Duration {
	m.mu.Lock()
	defer m.mu.Unlock()
	by := m.by
	m.by = nil
	return by
}

func quantile(d []time.Duration, percent int) time.Duration {
	slices.Sort(d)
	return d[(len(d)*percent+99)/100-1]
}

func report(by map[string][]time.Duration) {
	ms := func(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }
	fmt.Printf("  %-26s %7s %9s %9s %9s ms\n", "", "Anzahl", "50 %", "95 %", "99 %")
	for _, name := range slices.Sorted(maps.Keys(by)) {
		d := by[name]
		fmt.Printf("  %-26s %7d %9.1f %9.1f %9.1f\n", name, len(d), ms(quantile(d, 50)), ms(quantile(d, 95)), ms(quantile(d, 99)))
	}
}
