// Package dbusapi connects the desktop app to the Linux desktop over D-Bus (godbus/dbus/v5, which Wails v2 already
// brings in): the Secret Service for the platform secret (keystore.SecretAPI, spec/07 §2.4) and logind for the lock
// triggers (screen lock, suspend).
package dbusapi

import (
	"context"
	"fmt"

	"github.com/godbus/dbus/v5"

	"github.com/WayneNani/symbolon/internal/keystore"
)

// Names of the Secret Service API (freedesktop.org Secret Service API 0.2).
const (
	secretsName     = "org.freedesktop.secrets"
	secretsPath     = dbus.ObjectPath("/org/freedesktop/secrets")
	ifService       = "org.freedesktop.Secret.Service"
	ifCollection    = "org.freedesktop.Secret.Collection"
	ifItem          = "org.freedesktop.Secret.Item"
	ifPrompt        = "org.freedesktop.Secret.Prompt"
	ifSession       = "org.freedesktop.Secret.Session"
	propCollections = ifService + ".Collections"
	propLabel       = ifCollection + ".Label"
	propItemLabel   = ifItem + ".Label"
	propItemAttrs   = ifItem + ".Attributes"
	noPrompt        = dbus.ObjectPath("/")
)

// secret is the Secret struct of the API: (session, parameters, value, content type).
type secret struct {
	Session     dbus.ObjectPath
	Parameters  []byte
	Value       []byte
	ContentType string
}

// SecretService implements keystore.SecretAPI on a session bus connection.
type SecretService struct {
	Conn *dbus.Conn
}

var _ keystore.SecretAPI = SecretService{}

// NewSecretService connects to the session bus. A missing bus or a bus without a Secret Service (none running and
// none activatable) is keystore.ErrUnavailable.
func NewSecretService() (SecretService, error) {
	c, err := dbus.ConnectSessionBus()
	if err != nil {
		return SecretService{}, fmt.Errorf("%w: %w", keystore.ErrUnavailable, err)
	}
	s := SecretService{Conn: c}
	if _, err := s.Collections(context.Background()); err != nil {
		_ = c.Close()
		return SecretService{}, err
	}
	return s, nil
}

func (s SecretService) obj(p dbus.ObjectPath) dbus.BusObject { return s.Conn.Object(secretsName, p) }

// call runs a method. Errors of the service keep their D-Bus name in the message, never a secret.
func (s SecretService) call(ctx context.Context, p dbus.ObjectPath, method string, out []any, args ...any) error {
	return s.obj(p).CallWithContext(ctx, method, 0, args...).Store(out...)
}

// Collections lists the collections with their labels. A service that cannot be reached is
// keystore.ErrUnavailable.
func (s SecretService) Collections(context.Context) ([]keystore.Collection, error) {
	v, err := s.obj(secretsPath).GetProperty(propCollections)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", keystore.ErrUnavailable, err)
	}
	paths, ok := v.Value().([]dbus.ObjectPath)
	if !ok {
		return nil, fmt.Errorf("dbusapi: unexpected Collections property %s", v.Signature())
	}
	out := make([]keystore.Collection, 0, len(paths))
	for _, p := range paths {
		l, err := s.obj(p).GetProperty(propLabel)
		if err != nil {
			return nil, err
		}
		label, _ := l.Value().(string)
		out = append(out, keystore.Collection{Path: string(p), Label: label})
	}
	return out, nil
}

// CreateCollection creates a collection; the daemon asks the user for its password.
func (s SecretService) CreateCollection(ctx context.Context, label string) (string, error) {
	var col, prompt dbus.ObjectPath
	props := map[string]dbus.Variant{propLabel: dbus.MakeVariant(label)}
	if err := s.call(ctx, secretsPath, ifService+".CreateCollection", []any{&col, &prompt}, props, ""); err != nil {
		return "", err
	}
	result, err := s.prompt(ctx, prompt)
	if err != nil {
		return "", err
	}
	// Without a prompt the collection path is the reply; after a prompt it is the prompt's result.
	if p, ok := result.Value().(dbus.ObjectPath); ok {
		col = p
	}
	return string(col), nil
}

// Unlock unlocks a collection, through the daemon's prompt if it is locked.
func (s SecretService) Unlock(ctx context.Context, collection string) error {
	var unlocked []dbus.ObjectPath
	var prompt dbus.ObjectPath
	err := s.call(ctx, secretsPath, ifService+".Unlock", []any{&unlocked, &prompt}, []dbus.ObjectPath{dbus.ObjectPath(collection)})
	if err != nil {
		return err
	}
	_, err = s.prompt(ctx, prompt)
	return err
}

// Lock locks a collection. A lock that needs a prompt (unusual) is run as well.
func (s SecretService) Lock(ctx context.Context, collection string) error {
	var locked []dbus.ObjectPath
	var prompt dbus.ObjectPath
	err := s.call(ctx, secretsPath, ifService+".Lock", []any{&locked, &prompt}, []dbus.ObjectPath{dbus.ObjectPath(collection)})
	if err != nil {
		return err
	}
	_, err = s.prompt(ctx, prompt)
	return err
}

// prompt runs a prompt object and waits for its Completed signal; "/" means no prompt is needed. A dismissed prompt
// is keystore.ErrCancelled.
func (s SecretService) prompt(ctx context.Context, p dbus.ObjectPath) (dbus.Variant, error) {
	if p == noPrompt {
		return dbus.Variant{}, nil
	}
	ch := make(chan *dbus.Signal, 4)
	s.Conn.Signal(ch)
	defer s.Conn.RemoveSignal(ch)
	match := []dbus.MatchOption{dbus.WithMatchObjectPath(p), dbus.WithMatchInterface(ifPrompt), dbus.WithMatchMember("Completed")}
	if err := s.Conn.AddMatchSignalContext(ctx, match...); err != nil {
		return dbus.Variant{}, err
	}
	defer func() { _ = s.Conn.RemoveMatchSignalContext(context.WithoutCancel(ctx), match...) }()
	if err := s.call(ctx, p, ifPrompt+".Prompt", nil, ""); err != nil {
		return dbus.Variant{}, err
	}
	for {
		select {
		case <-ctx.Done():
			_ = s.obj(p).CallWithContext(context.WithoutCancel(ctx), ifPrompt+".Dismiss", 0).Err
			return dbus.Variant{}, ctx.Err()
		case sig := <-ch:
			if done, result, err := completed(sig, p); done {
				return result, err
			}
		}
	}
}

// completed reports whether sig is the Completed signal of prompt p, with its result.
func completed(sig *dbus.Signal, p dbus.ObjectPath) (bool, dbus.Variant, error) {
	if sig.Path != p {
		return false, dbus.Variant{}, nil
	}
	if sig.Name != ifPrompt+".Completed" {
		return false, dbus.Variant{}, nil
	}
	if len(sig.Body) != 2 {
		return false, dbus.Variant{}, nil
	}
	if dismissed, _ := sig.Body[0].(bool); dismissed {
		return true, dbus.Variant{}, keystore.ErrCancelled
	}
	result, _ := sig.Body[1].(dbus.Variant)
	return true, result, nil
}

// session opens a session with the "plain" algorithm (07 KS-3) and returns it with its closer.
func (s SecretService) session(ctx context.Context) (dbus.ObjectPath, func(), error) {
	var output dbus.Variant
	var path dbus.ObjectPath
	if err := s.call(ctx, secretsPath, ifService+".OpenSession", []any{&output, &path}, "plain", dbus.MakeVariant("")); err != nil {
		return "", nil, err
	}
	return path, func() { _ = s.obj(path).CallWithContext(context.WithoutCancel(ctx), ifSession+".Close", 0).Err }, nil
}

// SearchItems returns the items of a collection whose attributes include attrs.
func (s SecretService) SearchItems(ctx context.Context, collection string, attrs map[string]string) ([]string, error) {
	var found []dbus.ObjectPath
	if err := s.call(ctx, dbus.ObjectPath(collection), ifCollection+".SearchItems", []any{&found}, attrs); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(found))
	for _, p := range found {
		out = append(out, string(p))
	}
	return out, nil
}

// CreateItem stores a secret in an unlocked collection, replacing an item with the same attributes.
func (s SecretService) CreateItem(ctx context.Context, collection, label string, attrs map[string]string, value []byte) error {
	sess, closeSession, err := s.session(ctx)
	if err != nil {
		return err
	}
	defer closeSession()
	props := map[string]dbus.Variant{propItemLabel: dbus.MakeVariant(label), propItemAttrs: dbus.MakeVariant(attrs)}
	sec := secret{Session: sess, Parameters: []byte{}, Value: value, ContentType: "application/octet-stream"}
	var item, prompt dbus.ObjectPath
	if err := s.call(ctx, dbus.ObjectPath(collection), ifCollection+".CreateItem", []any{&item, &prompt}, props, sec, true); err != nil {
		return err
	}
	_, err = s.prompt(ctx, prompt)
	return err
}

// GetSecret returns the secret value of an item of an unlocked collection.
func (s SecretService) GetSecret(ctx context.Context, item string) ([]byte, error) {
	sess, closeSession, err := s.session(ctx)
	if err != nil {
		return nil, err
	}
	defer closeSession()
	var sec secret
	if err := s.call(ctx, dbus.ObjectPath(item), ifItem+".GetSecret", []any{&sec}, sess); err != nil {
		return nil, err
	}
	return sec.Value, nil
}

// DeleteItem deletes an item.
func (s SecretService) DeleteItem(ctx context.Context, item string) error {
	var prompt dbus.ObjectPath
	if err := s.call(ctx, dbus.ObjectPath(item), ifItem+".Delete", []any{&prompt}); err != nil {
		return err
	}
	_, err := s.prompt(ctx, prompt)
	return err
}
