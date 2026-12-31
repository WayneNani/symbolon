package portal

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"

	"github.com/godbus/dbus/v5"

	"github.com/WayneNani/symbolon/core/autotype"
)

const ifFile = "org.freedesktop.portal.FileChooser"

// OpenFile asks the user for a file in the dialog of the desktop, "" when they cancelled. The Flatpak sees no file of the
// user (OI-161); the portal gives it the chosen one, and only that, at a path of its own.
func (c *Client) OpenFile(ctx context.Context, title string) (string, error) {
	return c.chooseFile(ctx, "OpenFile", title, map[string]dbus.Variant{})
}

// SaveFile asks for the place of a file to write and proposes name, "" when the user cancelled.
func (c *Client) SaveFile(ctx context.Context, title, name string) (string, error) {
	return c.chooseFile(ctx, "SaveFile", title, map[string]dbus.Variant{"current_name": dbus.MakeVariant(name)})
}

func (c *Client) chooseFile(ctx context.Context, method, title string, opts map[string]dbus.Variant) (string, error) {
	owner, err := c.ownerOf(ctx)
	if err != nil {
		return "", fmt.Errorf("portal: no desktop portal: %w", err)
	}
	res, err := c.request(ctx, owner, ifFile, method, opts, "", title)
	if errors.Is(err, autotype.ErrDenied) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	uris, _ := res["uris"].Value().([]string)
	if len(uris) != 1 {
		return "", errAnswer
	}
	return filePath(uris[0])
}

// filePath is the path of a file URI of this computer.
func filePath(uri string) (string, error) {
	u, err := url.Parse(uri)
	if err != nil {
		return "", errAnswer
	}
	if u.Scheme != "file" || u.Host != "" {
		return "", errAnswer
	}
	if !filepath.IsAbs(u.Path) {
		return "", errAnswer
	}
	return u.Path, nil
}
