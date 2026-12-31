package nminstall

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// manifest reads a manifest: the host it names and who may start it.
func manifest(t *testing.T, path string) (host string, allowed []string) {
	t.Helper()
	raw, err := os.ReadFile(path)
	must(t, err)
	var m struct {
		Name, Type, Path  string
		AllowedOrigins    []string `json:"allowed_origins"`
		AllowedExtensions []string `json:"allowed_extensions"`
	}
	must(t, json.Unmarshal(raw, &m))
	if m.Name != "space.symbolon.nm" || m.Type != "stdio" {
		t.Errorf("%s: name %q, type %q", path, m.Name, m.Type)
	}
	return m.Path, append(m.AllowedOrigins, m.AllowedExtensions...)
}

// installer has a Flatpak with the applications installed; calls gets the other calls of flatpak.
func installer(t *testing.T, goos string, installed ...string) (i Installer, calls *[]string, out *bytes.Buffer) {
	t.Helper()
	calls, out = &[]string{}, &bytes.Buffer{}
	home := t.TempDir()
	host := filepath.Join(home, "host")
	must(t, os.WriteFile(host, []byte("program"), 0o600))
	return Installer{GOOS: goos, Home: home, Host: host, Out: out, Flatpak: func(args ...string) error {
		if args[0] != "info" {
			*calls = append(*calls, strings.Join(args, " "))
			return nil
		}
		if !slices.Contains(installed, args[1]) {
			return errors.New("not installed")
		}
		return nil
	}}, calls, out
}

func TestInstall(t *testing.T) {
	i, calls, out := installer(t, "linux", "org.chromium.Chromium", "org.mozilla.firefox")
	must(t, i.Install())
	check := func(path, host, allowed string) {
		t.Helper()
		if h, a := manifest(t, filepath.Join(i.Home, path)); h != host || !slices.Equal(a, []string{allowed}) {
			t.Errorf("%s: host %s, allowed %v", path, h, a)
		}
	}
	check(".config/chromium/NativeMessagingHosts/space.symbolon.nm.json", i.Host, chromiumOrigin)
	check(".mozilla/native-messaging-hosts/space.symbolon.nm.json", i.Host, firefoxID)
	for app, dir := range map[string]string{"org.chromium.Chromium": "config/chromium/NativeMessagingHosts",
		"org.mozilla.firefox": ".mozilla/native-messaging-hosts"} {
		own := filepath.Join(".var/app", app)
		host := filepath.Join(i.Home, own, "data/symbolon/symbolon-nm")
		allowed := chromiumOrigin
		if app == "org.mozilla.firefox" {
			allowed = firefoxID
		}
		check(filepath.Join(own, dir, "space.symbolon.nm.json"), host, allowed)
		if fi, err := os.Stat(host); err != nil || fi.Mode().Perm() != 0o755 {
			t.Errorf("copy of the host: %v, %v", fi, err)
		}
	}
	const dirs = "--filesystem=xdg-run/symbolon-browser:create --filesystem=xdg-run/app/space.symbolon.Desktop/symbolon-browser:create "
	if want := []string{"override --user " + dirs + "org.chromium.Chromium", "override --user " + dirs + "org.mozilla.firefox"}; !slices.Equal(*calls, want) {
		t.Errorf("flatpak calls %q", *calls)
	}
	if _, err := os.Stat(filepath.Join(i.Home, ".var/app/com.google.Chrome")); !errors.Is(err, os.ErrNotExist) {
		t.Error("a Flatpak that is not installed got files")
	}
	if s := out.String(); !strings.Contains(s, "Chromium (Flatpak): connected") || strings.Contains(s, "Edge (Flatpak)") {
		t.Errorf("output %q", s)
	}

	*calls = nil
	must(t, i.Uninstall())
	must(t, i.Uninstall()) // nothing left is no error
	must(t, filepath.WalkDir(i.Home, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() && p != i.Host {
			t.Errorf("left: %s", p)
		}
		return err
	}))
	if len(*calls) != 4 || strings.Contains((*calls)[0], "--filesystem") || !strings.HasSuffix((*calls)[0], "/symbolon-browser org.chromium.Chromium") {
		t.Errorf("flatpak calls %q", *calls)
	}
}

func TestInstallMac(t *testing.T) {
	i, _, out := installer(t, "darwin", "org.chromium.Chromium")
	must(t, i.Install())
	if h, _ := manifest(t, filepath.Join(i.Home, "Library/Application Support/Mozilla/NativeMessagingHosts/space.symbolon.nm.json")); h != i.Host {
		t.Errorf("host %s", h)
	}
	if strings.Contains(out.String(), "Flatpak") {
		t.Errorf("output %q", out)
	}
}

// TestFailures: a browser that cannot be connected does not stop the others, and the error names it.
func TestFailures(t *testing.T) {
	file := func(path string) func(*Installer) {
		return func(i *Installer) {
			must(t, os.MkdirAll(filepath.Dir(filepath.Join(i.Home, path)), 0o700))
			must(t, os.WriteFile(filepath.Join(i.Home, path), nil, 0o600))
		}
	}
	dir := func(path string) func(*Installer) {
		return func(i *Installer) { must(t, os.MkdirAll(filepath.Join(i.Home, path, "x"), 0o700)) }
	}
	const app = ".var/app/org.chromium.Chromium"
	for name, c := range map[string]struct {
		breakIt func(*Installer)
		run     func(Installer) error
		browser string
	}{
		"manifest directory": {file(".config/google-chrome"), Installer.Install, "Google Chrome: "},
		"no host":            {func(i *Installer) { i.Host += "x" }, Installer.Install, "Chromium (Flatpak): "},
		"copy of the host":   {file(app + "/data"), Installer.Install, "Chromium (Flatpak): "},
		"access": {func(i *Installer) {
			old := i.Flatpak
			i.Flatpak = func(args ...string) error {
				if args[0] == "override" {
					return errors.New("refused")
				}
				return old(args...)
			}
		}, Installer.Install, "Chromium (Flatpak): refused"},
		"manifest stays": {dir(".config/google-chrome/NativeMessagingHosts/space.symbolon.nm.json"), Installer.Uninstall, "Google Chrome: "},
		"copy stays":     {dir(app + "/data/symbolon/symbolon-nm"), Installer.Uninstall, "Chromium (Flatpak): "},
	} {
		i, _, out := installer(t, "linux", "org.chromium.Chromium")
		c.breakIt(&i)
		if err := c.run(i); err == nil || !strings.HasPrefix(err.Error(), c.browser) {
			t.Errorf("%s: %v", name, err)
		}
		if !strings.Contains(out.String(), "\nFirefox: ") {
			t.Errorf("%s: the other browsers were left out: %q", name, out)
		}
	}
}

// TestExtensionID: the origin is that of the key in the extension's manifest.
func TestExtensionID(t *testing.T) {
	raw, err := os.ReadFile("../../extension/manifest.browsers.json")
	must(t, err)
	var m struct{ Chromium struct{ Key string } }
	must(t, json.Unmarshal(raw, &m))
	key, err := base64.StdEncoding.DecodeString(m.Chromium.Key)
	must(t, err)
	sum := sha256.Sum256(key)
	id := []byte("chrome-extension://")
	for _, b := range sum[:16] {
		id = append(id, 'a'+b>>4, 'a'+b&15)
	}
	if string(id)+"/" != chromiumOrigin {
		t.Errorf("the key gives %s/", id)
	}
}

func TestInFlatpak(t *testing.T) {
	const root = "/home/alice/.local/share/flatpak/app/space.symbolon.Desktop/"
	for info, want := range map[string]string{
		"[Instance]\napp-path=" + root + "x86_64/master/0a1b/files\nx=y\n": root + "current/active/files/bin/symbolon-nm",
		"[Instance]\napp-path=/elsewhere/files\n":                          "",
		"": "",
	} {
		if got := InFlatpak(info); got != want {
			t.Errorf("%q: %q", info, got)
		}
	}
}

func TestCommand(t *testing.T) {
	for host, want := range map[string]string{
		"/usr/bin/symbolon-nm":          "/usr/bin/symbolon-nm install",
		"/home/al ice/x":                "'/home/al ice/x' install",
		"/home/o'neil/x86_64/Az.9/$(a)": `'/home/o'\''neil/x86_64/Az.9/$(a)' install`,
	} {
		if got := Command(host); got != want {
			t.Errorf("%s: %s", host, got)
		}
	}
}
