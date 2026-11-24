// Package requestlink implements request links (spec/18-request-links.md, AP 3.9): the link format with the whole
// link secret and the pin in the URL fragment (RL-1, RL-5), the key schedule with the optional password bound to the
// link key (RL-6, RL-7), the terms that are the associated data of the sealed form (RL-8, RL-9), the requester's
// state wrapped under the account key (RL-2), the submitter side (Submitter: open the form, check the pin, seal the
// values with HPKE suite 1), the requester's inbox (Inbox: open the state and the submissions, RL-11) and the modes
// with email confirmation (18 §10: the third HKDF output K_mail and the sealed address, core/mailconfirm). The
// submitter page symbolon-request implements the submitter side in TypeScript with WebCrypto; both pass
// spec/test-vectors/request-link.json.
//
// The server is an adversary. It stores the terms, the sealed form, the verifier V = H(LABEL("request-access") ‖ A),
// the wrapped state and the submissions; it never sees the link key, the form key, A before a fetch, the password,
// the request's public or private key or the target vault. Every decoder here (ParseFragment, ParseTerms, the form,
// state and payload decoders) is strict: exact lengths, canonical CBOR without unknown keys, size limits before
// decoding, NFC text, and it never panics. Expiry, the submission limit and revocation are enforced by the server
// only (RL-12). Submissions are not authenticated (RL-3): anyone with the link can submit.
//
// Errors: ErrLink (a fragment that does not parse), ErrPassword (a missing, superfluous or oversized password),
// ErrTerms (terms that do not decode or do not match the link, or options outside the limits), ErrForm (a form
// outside the limits or not decodable), ErrIntegrity (the form does not open: changed by the server, another link's
// form, or the wrong password), ErrPin (terms and form do not hash to the link's pin), ErrPayload (values that do not
// fit the form), ErrState (a stored state that does not open or does not match the request), ErrSubmission (a
// submission that does not open or decode); Create returns mailconfirm.ErrAddress for an invalid email address.
package requestlink
