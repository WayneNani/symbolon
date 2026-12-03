package vaultapp

import (
	"errors"
	"reflect"
	"testing"
	"time"
)

// TestBindingsWaitForFilter (spec/26 WV-3, OI-78): no binding answers before the host installed the IPC filter of
// its webview. While Ready stays open every exported method of Bindings returns "unavailable" (so nothing reaches
// the page and nothing happens); once it is closed they answer.
func TestBindingsWaitForFilter(t *testing.T) {
	defer func(d time.Duration) { readyWait = d }(readyWait)
	readyWait = time.Millisecond
	ready := make(chan struct{})
	b := NewBindings(New(Config{Dir: t.TempDir(), Platform: "linux", Ready: ready}))
	v := reflect.ValueOf(b)
	for i := range v.NumMethod() {
		name := v.Type().Method(i).Name
		m := v.Method(i)
		args := make([]reflect.Value, m.Type().NumIn())
		for j := range args {
			args[j] = reflect.Zero(m.Type().In(j))
		}
		out := m.Call(args)
		err, _ := out[len(out)-1].Interface().(error)
		if !errors.Is(err, CodeUnavailable) {
			t.Errorf("%s answered before the filter: %v", name, err)
		}
	}
	close(ready)
	info, err := b.GetAppInfo()
	if err != nil || info.Platform != "linux" {
		t.Fatalf("after the filter: %+v %v", info, err)
	}
	r, err := b.GetBrowserPairing()
	if err != nil || r != nil {
		t.Fatalf("browser pairing %+v %v", r, err)
	}
}
