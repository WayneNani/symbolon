package shell

import (
	"errors"
	"net/url"
	"strings"
)

// ErrURL reports a URL the shell does not hand to the system browser (spec/26 WV-4).
var ErrURL = errors.New("shell: only absolute http and https URLs with a host are opened")

// CheckURL is the shell's own check before a URL goes to the system browser (spec/26 WV-4), behind the checks of
// vaultapp (04 IT-8 for the URLs of an item, spec/24 for the authorization URL of an IdP): an absolute http or https
// URL with a host and without spaces or control characters. The webview itself can open no URL: the Wails runtime's
// "BO:" message is blocked by the IPC filter (AllowMessage), so this is the only way to the browser.
func CheckURL(raw string) error {
	if strings.ContainsFunc(raw, func(r rune) bool { return r <= ' ' || r == 0x7f }) {
		return ErrURL
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ErrURL
	}
	switch u.Scheme {
	case "http", "https":
	default:
		return ErrURL
	}
	if u.Host == "" {
		return ErrURL
	}
	return nil
}
