package keystore

import (
	"context"
	"errors"

	"github.com/WayneNani/symbolon/core/crypto"
)

// SecretAPI is the part of the Secret Service API (org.freedesktop.Secret.*) that SecretService uses. Object
// paths are strings. Implementations open a session with the "plain" algorithm for the calls that move a secret
// (07 KS-3), run the daemon's prompts and map a dismissed prompt to ErrCancelled and a missing service to
// ErrUnavailable.
type SecretAPI interface {
	// Collections lists the collections of the service.
	Collections(ctx context.Context) ([]Collection, error)
	// CreateCollection creates a collection with a label (the daemon asks for its password) and returns its path.
	CreateCollection(ctx context.Context, label string) (string, error)
	// Unlock unlocks a collection; a locked one through the daemon's prompt.
	Unlock(ctx context.Context, collection string) error
	// Lock locks a collection.
	Lock(ctx context.Context, collection string) error
	// SearchItems returns the items of a collection whose attributes include attrs.
	SearchItems(ctx context.Context, collection string, attrs map[string]string) ([]string, error)
	// CreateItem stores secret as an item of an unlocked collection, replacing an item with the same attributes.
	CreateItem(ctx context.Context, collection, label string, attrs map[string]string, secret []byte) error
	// GetSecret returns the secret of an item of an unlocked collection.
	GetSecret(ctx context.Context, item string) ([]byte, error)
	// DeleteItem deletes an item of an unlocked collection.
	DeleteItem(ctx context.Context, item string) error
}

// Collection is a collection of the Secret Service.
type Collection struct {
	Path  string
	Label string
}

// Item attributes of a platform secret (07 KS-1).
const (
	attrApplication = "application"
	attrStore       = "store"
	attrSchema      = "xdg:schema"
	application     = "tools.symbolon.desktop"
	schema          = "tools.symbolon.desktop.PlatformSecret"
	// CollectionLabel is the label of the dedicated collection.
	CollectionLabel = "Symbolon"
	itemLabel       = "Symbolon platform secret"
)

// SecretService keeps platform secrets in a dedicated collection of the Secret Service that stays locked except
// while one secret is written or read (07 KS-1, KS-2).
type SecretService struct {
	API SecretAPI
}

var _ Store = SecretService{}

// Kind returns KindSecretService.
func (SecretService) Kind() string { return KindSecretService }

func attrs(id string) map[string]string {
	return map[string]string{attrApplication: application, attrStore: id, attrSchema: schema}
}

// collection returns the path of the dedicated collection; create makes it if it is missing.
func (s SecretService) collection(ctx context.Context, create bool) (string, error) {
	cs, err := s.API.Collections(ctx)
	if err != nil {
		return "", err
	}
	for _, c := range cs {
		if c.Label == CollectionLabel {
			return c.Path, nil
		}
	}
	if !create {
		return "", ErrNotFound
	}
	return s.API.CreateCollection(ctx, CollectionLabel)
}

// unlocked runs fn while the collection is unlocked and locks it afterwards in every case (KS-2), also when the
// unlock failed (a collection the daemon has just created is unlocked already). A failure to lock is reported: the
// caller must not treat the collection as protected.
func (s SecretService) unlocked(ctx context.Context, col string, fn func() error) error {
	err := s.API.Unlock(ctx, col)
	if err == nil {
		err = fn()
	}
	if lerr := s.API.Lock(context.WithoutCancel(ctx), col); lerr != nil {
		return errors.Join(err, lerr)
	}
	return err
}

// Create stores a new platform secret under id, creating the collection on first use.
func (s SecretService) Create(ctx context.Context, id string) (crypto.Secret, error) {
	if err := checkID(id); err != nil {
		return nil, err
	}
	col, err := s.collection(ctx, true)
	if err != nil {
		return nil, err
	}
	sec := newSecret()
	err = s.unlocked(ctx, col, func() error {
		return s.API.CreateItem(ctx, col, itemLabel, attrs(id), sec)
	})
	if err != nil {
		sec.Wipe()
		return nil, err
	}
	return sec, nil
}

// Load unlocks the collection (prompt), reads the secret of id and locks the collection again.
func (s SecretService) Load(ctx context.Context, id string) (crypto.Secret, error) {
	if err := checkID(id); err != nil {
		return nil, err
	}
	col, err := s.collection(ctx, false)
	if err != nil {
		return nil, err
	}
	var sec crypto.Secret
	err = s.unlocked(ctx, col, func() error {
		found, err := s.API.SearchItems(ctx, col, attrs(id))
		if err != nil {
			return err
		}
		if len(found) == 0 {
			return ErrNotFound
		}
		if len(found) > 1 {
			return ErrCorrupt
		}
		b, err := s.API.GetSecret(ctx, found[0])
		if err != nil {
			return err
		}
		sec = crypto.Secret(b)
		return nil
	})
	if err != nil {
		sec.Wipe()
		return nil, err
	}
	if len(sec) != SecretSize {
		sec.Wipe()
		return nil, ErrCorrupt
	}
	return sec, nil
}

// Delete removes every item of id; a missing collection or item is no error.
func (s SecretService) Delete(ctx context.Context, id string) error {
	if err := checkID(id); err != nil {
		return err
	}
	col, err := s.collection(ctx, false)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	return s.unlocked(ctx, col, func() error {
		found, err := s.API.SearchItems(ctx, col, attrs(id))
		if err != nil {
			return err
		}
		for _, it := range found {
			if err := s.API.DeleteItem(ctx, it); err != nil {
				return err
			}
		}
		return nil
	})
}
