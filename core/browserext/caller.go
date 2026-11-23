package browserext

import "strings"

// Browser kinds of a caller (BX-3, BX-13).
const (
	BrowserChromium = "chromium"
	BrowserFirefox  = "firefox"
)

const (
	chromiumPrefix = "chrome-extension://"
	chromiumIDLen  = 32
	chromiumChars  = "abcdefghijklmnop"
	maxFirefoxID   = 80
	firefoxChars   = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._@-{}"
)

// BrowserOf returns the browser kind of a caller string: "chrome-extension://<32 letters a–p>/" is Chromium, an
// add-on id of 1–80 bytes of A-Z a-z 0-9 . _ @ - { } is Firefox (BX-3). Anything else is ErrCaller.
func BrowserOf(caller string) (string, error) {
	if rest, ok := strings.CutPrefix(caller, chromiumPrefix); ok {
		return chromium(rest)
	}
	if caller == "" {
		return "", ErrCaller
	}
	if len(caller) > maxFirefoxID {
		return "", ErrCaller
	}
	if strings.Trim(caller, firefoxChars) != "" {
		return "", ErrCaller
	}
	return BrowserFirefox, nil
}

func chromium(rest string) (string, error) {
	id, ok := strings.CutSuffix(rest, "/")
	if !ok {
		return "", ErrCaller
	}
	if len(id) != chromiumIDLen {
		return "", ErrCaller
	}
	if strings.Trim(id, chromiumChars) != "" {
		return "", ErrCaller
	}
	return BrowserChromium, nil
}

// CallerFromArgs returns the caller from the host's command-line arguments (without the program name): Chromium
// passes the extension origin first (and on Windows a --parent-window flag after it), Firefox passes the path of
// the host manifest and then the add-on id (BX-3).
func CallerFromArgs(args []string) (string, error) {
	if len(args) == 0 {
		return "", ErrCaller
	}
	if strings.HasPrefix(args[0], chromiumPrefix) {
		return chromiumCaller(args)
	}
	if len(args) != 2 {
		return "", ErrCaller
	}
	if b, _ := BrowserOf(args[1]); b != BrowserFirefox {
		return "", ErrCaller
	}
	return args[1], nil
}

func chromiumCaller(args []string) (string, error) {
	if len(args) > 2 {
		return "", ErrCaller
	}
	for _, a := range args[1:] {
		if !strings.HasPrefix(a, "--parent-window=") {
			return "", ErrCaller
		}
	}
	if _, err := BrowserOf(args[0]); err != nil {
		return "", err
	}
	return args[0], nil
}
