package sync

import (
	"errors"
	"testing"

	"github.com/WayneNani/symbolon/core/logs"
)

// TestPolicyAllowsUnknownHolder (13 PO-6): with device_storage "hardware", a holder that is no authority of the
// account (a machine) is refused.
func TestPolicyAllowsUnknownHolder(t *testing.T) {
	e := &Engine{cfg: Config{Account: NewLogReplica(ID{1}), Holder: ID{2}}}
	p := logs.DefaultPolicy()
	if err := e.policyAllows(p); err != nil {
		t.Fatal(err)
	}
	p.DeviceStorage = logs.StorageHardware
	if err := e.policyAllows(p); !errors.Is(err, logs.ErrPolicy) {
		t.Fatal(err)
	}
}
