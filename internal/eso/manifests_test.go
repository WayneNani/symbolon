package eso

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/machine"
	"github.com/WayneNani/symbolon/internal/machinehost"
)

const kube = "../../packaging/kubernetes"

func readFile(t *testing.T, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(kube, rel))
	ok(t, err)
	return string(b)
}

// TestManifests: the shipped manifests agree with the code (no schema validator is pinned; docs/kubernetes.md).
// The configuration of the ConfigMap refuses to start until its placeholder is replaced and is valid afterwards;
// the store calls the only endpoint with the reference unescaped; the probes, mounts and port are the defaults.
func TestManifests(t *testing.T) {
	cm := readFile(t, "manifests/configmap.yaml")
	_, block, found := strings.Cut(cm, "config.json: |\n")
	if !found {
		t.Fatal("no config.json in the ConfigMap")
	}
	var lines []string
	for _, l := range strings.Split(block, "\n") {
		lines = append(lines, strings.TrimPrefix(l, "    "))
	}
	cfg := strings.Join(lines, "\n")
	if _, err := ParseConfig([]byte(cfg)); !errors.Is(err, ErrConfig) {
		t.Fatalf("placeholder accepted: %v", err)
	}
	filled := strings.Replace(cfg, "REPLACE_WITH_THE_OUTPUT_OF_symbolon-eso_hash-token", TokenHash(tokenA), 1)
	if _, err := ParseConfig([]byte(filled)); err != nil {
		t.Fatalf("filled configuration: %v", err)
	}
	store := readFile(t, "examples/clustersecretstore.yaml")
	if !strings.Contains(store, `url: "https://symbolon-eso.symbolon-eso.svc:8443`+Path+`?ref={{ .remoteRef.key }}"`) ||
		!strings.Contains(store, `jsonPath: "$.value"`) || !strings.Contains(store, `Authorization: "Bearer {{ print .auth.token }}"`) {
		t.Fatal("store does not call the endpoint as specified")
	}
	es := readFile(t, "examples/externalsecret.yaml")
	for _, l := range strings.Split(es, "\n") {
		if key, isKey := strings.CutPrefix(strings.TrimSpace(l), "key: "); isKey {
			if _, err := machine.ParseRef(key); err != nil {
				t.Fatalf("example reference %q: %v", key, err)
			}
		}
	}
	dep := readFile(t, "manifests/deployment.yaml")
	for _, want := range []string{"mountPath: " + DefaultSeed, "mountPath: " + filepath.Dir(DefaultConfig),
		"mountPath: " + filepath.Dir(DefaultCert), "mountPath: " + DefaultState, `value: "` + DefaultListen + `"`,
		`value: "` + machinehost.DefaultHealth + `"`, `"healthcheck", "live"`, `"healthcheck", "ready"`, "containerPort: 8443",
		"readOnlyRootFilesystem: true", "automountServiceAccountToken: false", "allowPrivilegeEscalation: false"} {
		if !strings.Contains(dep, want) {
			t.Fatalf("deployment lacks %q", want)
		}
	}
	for _, f := range []string{SeedPlatform, SeedIdentity, SeedState} {
		if !strings.Contains(readFile(t, "../../docs/kubernetes.md"), "--from-file="+f+"=") {
			t.Fatalf("docs/kubernetes.md does not create the seed file %s", f)
		}
	}
}
