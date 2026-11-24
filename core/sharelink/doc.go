// Package sharelink implements external share links (spec/08-share-links.md, AP 2.7): the link format with the
// whole link secret in the URL fragment (SL-5), the key schedule with the optional password bound to the link key
// (SL-6, SL-7), the meta that is the associated data of the ciphertext and the content format (SL-8, SL-9), and the
// sender (Create) and recipient (Opener) sides, including the modes with email confirmation (spec 18 §10: the
// third HKDF output K_mail and the sealed address, core/mailconfirm). The recipient page symbolon-share implements
// the same recipient side in TypeScript with WebCrypto; both pass spec/test-vectors/share-link.json.
//
// The server is an adversary. It stores the meta, the ciphertext and the verifier V = H(LABEL("share-access") ‖ A),
// never the link key, the content key, the access secret A or the password. Every decoder here (ParseFragment,
// ParseMeta, the content decoder inside Opener.Open) is strict: exact lengths, canonical CBOR without unknown keys,
// size limits before decoding, NFC text, and it never panics. Expiry, view limits and revocation are enforced by the
// server only (SL-3); this package only carries the sender's values in the authenticated meta.
//
// Errors: ErrLink (a fragment that does not parse), ErrPassword (a missing, superfluous or oversized password),
// ErrMeta (a meta that does not decode or does not match the link, or options outside the limits), ErrContent (content
// outside the limits or not decodable), ErrIntegrity (the ciphertext does not open: changed by the server, another
// link's content, or the wrong password); Create returns mailconfirm.ErrAddress for an invalid email address.
package sharelink
