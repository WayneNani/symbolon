package main

import "context"

// sandboxDialog: there is no Flatpak on macOS.
func sandboxDialog(context.Context, string, bool, string) (string, bool, error) {
	return "", false, nil
}
