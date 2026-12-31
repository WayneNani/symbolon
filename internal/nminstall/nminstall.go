// Package nminstall connects the browsers of the computer to the desktop app (spec/14 §8): it writes the native-messaging
// manifests of cmd/symbolon-nm for the user. A browser from Flatpak cannot start a program outside its sandbox: it gets a
// copy of the host in its own data directory and access to the directory of the app's socket (BX-32).
package nminstall

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/WayneNani/symbolon/internal/agentsock"
	"github.com/WayneNani/symbolon/internal/atomicfile"
)

// The extensions that may start the host (BX-30). The Chromium id follows from the key in extension/manifest.browsers.json.
const (
	chromiumOrigin = "chrome-extension://mpanpliepjglkolancbemoohelmlmlgp/"
	firefoxID      = "symbolon@symbolon.space"
)

const (
	hostName     = "space.symbolon.nm"
	manifestFile = hostName + ".json"
)

// Installer writes or removes the manifests of one user.
type Installer struct {
	GOOS string
	Home string
	// Host is the absolute path of symbolon-nm.
	Host string
	// Flatpak runs the flatpak program.
	Flatpak func(args ...string) error
	Out     io.Writer
}

// browser is a browser, with its directory of manifests relative to the home directory (for a Flatpak: to its own).
type browser struct {
	name, dir string
	firefox   bool
	flatpak   string // the application id, "" for a browser outside a sandbox
}

const nmHosts = "/NativeMessagingHosts"

var linuxBrowsers = []browser{
	{name: "Google Chrome", dir: ".config/google-chrome" + nmHosts},
	{name: "Chromium", dir: ".config/chromium" + nmHosts},
	{name: "Microsoft Edge", dir: ".config/microsoft-edge" + nmHosts},
	{name: "Brave", dir: ".config/BraveSoftware/Brave-Browser" + nmHosts},
	{name: "Firefox", dir: ".mozilla/native-messaging-hosts", firefox: true},
	{name: "Google Chrome", dir: "config/google-chrome" + nmHosts, flatpak: "com.google.Chrome"},
	{name: "Chromium", dir: "config/chromium" + nmHosts, flatpak: "org.chromium.Chromium"},
	{name: "Microsoft Edge", dir: "config/microsoft-edge" + nmHosts, flatpak: "com.microsoft.Edge"},
	{name: "Brave", dir: "config/BraveSoftware/Brave-Browser" + nmHosts, flatpak: "com.brave.Browser"},
	{name: "Firefox", dir: ".mozilla/native-messaging-hosts", firefox: true, flatpak: "org.mozilla.firefox"},
}

const macSupport = "Library/Application Support/"

var macBrowsers = []browser{
	{name: "Google Chrome", dir: macSupport + "Google/Chrome" + nmHosts},
	{name: "Chromium", dir: macSupport + "Chromium" + nmHosts},
	{name: "Microsoft Edge", dir: macSupport + "Microsoft Edge" + nmHosts},
	{name: "Brave", dir: macSupport + "BraveSoftware/Brave-Browser" + nmHosts},
	{name: "Firefox", dir: macSupport + "Mozilla" + nmHosts, firefox: true},
}

func (i Installer) browsers() []browser {
	if i.GOOS == "darwin" {
		return macBrowsers
	}
	return linuxBrowsers
}

// Install connects every browser: those outside a sandbox whether they are there or not (a manifest alone does nothing), and
// the Flatpaks that are installed.
func (i Installer) Install() error {
	return i.each("connected", i.connect)
}

// Uninstall takes the manifests, the copies of the host and the access to the socket away.
func (i Installer) Uninstall() error {
	return i.each("disconnected", i.disconnect)
}

func (i Installer) each(done string, do func(browser) error) error {
	var errs []error
	for _, b := range i.browsers() {
		name := b.name
		if b.flatpak != "" {
			if i.Flatpak("info", b.flatpak) != nil {
				continue // not installed, or no Flatpak here
			}
			name += " (Flatpak)"
		}
		if err := do(b); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", name, err))
			continue
		}
		_, _ = fmt.Fprintf(i.Out, "%s: %s\n", name, done)
	}
	_, _ = fmt.Fprintln(i.Out, "Restart browsers that are open.")
	return errors.Join(errs...)
}

// places returns the paths of the manifest and of the host that it names.
func (i Installer) places(b browser) (manifest, host string) {
	if b.flatpak == "" {
		return filepath.Join(i.Home, b.dir, manifestFile), i.Host
	}
	own := filepath.Join(i.Home, ".var", "app", b.flatpak)
	return filepath.Join(own, b.dir, manifestFile), filepath.Join(own, "data", "symbolon", "symbolon-nm")
}

func (i Installer) connect(b browser) error {
	manifest, host := i.places(b)
	if b.flatpak != "" {
		program, err := os.ReadFile(i.Host)
		if err != nil {
			return err
		}
		if err := write(host, program, 0o755); err != nil {
			return err
		}
		if err := i.Flatpak(access("--filesystem=", ":create", b)...); err != nil {
			return err
		}
	}
	m := map[string]any{"name": hostName, "description": "Symbolon: Verbindung der Browser-Erweiterung zur Desktop-App",
		"path": host, "type": "stdio"}
	if b.firefox {
		m["allowed_extensions"] = []string{firefoxID}
	} else {
		m["allowed_origins"] = []string{chromiumOrigin}
	}
	raw, _ := json.MarshalIndent(m, "", "  ") // strings always encode
	return write(manifest, append(raw, '\n'), 0o644)
}

func (i Installer) disconnect(b browser) error {
	manifest, host := i.places(b)
	if err := remove(manifest); err != nil {
		return err
	}
	if b.flatpak == "" {
		return nil // the host belongs to the app
	}
	if err := remove(host); err != nil {
		return err
	}
	return i.Flatpak(access("--nofilesystem=", "", b)...)
}

// access are the arguments that give a browser the directories of the app's socket (agentsock.BrowserPath: the app as a
// package and as a Flatpak), or take them. ":create": a browser that starts before the app sees the directory as well.
func access(option, mode string, b browser) []string {
	return []string{"override", "--user", option + "xdg-run/" + agentsock.BrowserDir + mode,
		option + "xdg-run/app/" + agentsock.FlatpakApp + "/" + agentsock.BrowserDir + mode, b.flatpak}
}

func write(path string, data []byte, perm os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil { //nolint:gosec // G301: as the browsers make them
		return err
	}
	return atomicfile.Write(path, data, perm)
}

func remove(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// InFlatpak returns the path of the host in the app's Flatpak as the computer sees it, from the sandbox's /.flatpak-info: the
// path of the current version, which stays valid after an update. "" for an info without the app's path.
func InFlatpak(info string) string {
	for line := range strings.Lines(info) {
		path, ok := strings.CutPrefix(strings.TrimSpace(line), "app-path=")
		if !ok {
			continue
		}
		app := "/app/" + agentsock.FlatpakApp + "/"
		if root, _, ok := strings.Cut(path, app); ok {
			return root + app + "current/active/files/bin/symbolon-nm"
		}
	}
	return ""
}

// Command is the shell command that connects the browsers with the host at path.
func Command(host string) string {
	plain := func(r rune) bool {
		return r == '/' || r == '.' || r == '_' || r == '-' || '0' <= r && r <= '9' || 'A' <= r && r <= 'Z' || 'a' <= r && r <= 'z'
	}
	if strings.ContainsFunc(host, func(r rune) bool { return !plain(r) }) {
		host = "'" + strings.ReplaceAll(host, "'", `'\''`) + "'"
	}
	return host + " install"
}
