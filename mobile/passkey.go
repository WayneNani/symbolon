package mobile

import (
	"context"

	"github.com/WayneNani/symbolon/internal/vaultapp"
)

// Passkeys of websites (spec/29) for the system's credential provider. The app names the browser's request as it checked it
// (PA-8): the options of the page, the https origin that the system reported, and the hash of the client data that the browser
// built. Both platforms ask for the user through the KeyStore, each time (PA-5).

// passkeyRequest refuses a request without a hash: only a browser gives one, and without it the core would build client data of
// its own.
func passkeyRequest(options, origin string, clientDataHash []byte) (vaultapp.PasskeyRequest, error) {
	if len(clientDataHash) == 0 {
		return vaultapp.PasskeyRequest{}, vaultapp.CodeInvalid
	}
	return vaultapp.PasskeyRequest{Options: []byte(options), Origin: origin, ClientDataHash: clientDataHash}, nil
}

// FindPasskeys returns the passkeys that answer a sign-in, or null if there is none or the request is not for this app; that one
// is told apart also while locked (CodeLocked: it may be).
func (x *App) FindPasskeys(options, origin string, clientDataHash []byte) (string, error) {
	r, err := passkeyRequest(options, origin, clientDataHash)
	if err != nil {
		return "", err
	}
	return asJSON(x.pk.Find(r))
}

// SignInWithPasskey asks for the user and returns the AuthenticationResponseJSON for the passkey that they picked.
// CodeNotFound: it changed since FindPasskeys.
func (x *App) SignInWithPasskey(options, origin string, clientDataHash []byte, itemID, credentialID string) (string, error) {
	r, err := passkeyRequest(options, origin, clientDataHash)
	if err != nil {
		return "", err
	}
	return x.pk.SignIn(context.Background(), r, itemID, credentialID, "")
}

// PasskeyCreation is the question about a new passkey.
type PasskeyCreation struct{ c *vaultapp.PasskeyCreation }

// BeginPasskey returns the question for the options of a registration, or nil if the request is not for this app, with CodeLocked as
// in FindPasskeys.
func (x *App) BeginPasskey(options, origin string, clientDataHash []byte) (*PasskeyCreation, error) {
	r, err := passkeyRequest(options, origin, clientDataHash)
	if err != nil {
		return nil, err
	}
	c, err := x.pk.Begin(r)
	if c == nil {
		return nil, err
	}
	return &PasskeyCreation{c}, nil
}

// Offer is what the question shows.
func (p *PasskeyCreation) Offer() (string, error) { return asJSON(p.c.Offer, nil) }

// Save asks for the user, stores a new passkey in target, an item or a vault of the offer, and returns the
// RegistrationResponseJSON once the server has it (PA-9). It may be called again after an error.
func (p *PasskeyCreation) Save(target string) (string, error) {
	s, err := p.c.Save(context.Background(), target, "")
	return s.Response, err
}

// Close ends the question.
func (p *PasskeyCreation) Close() { p.c.Close() }
