// Package mailconfirm implements the parts of the optional email confirmation of share and request links
// (spec/18-request-links.md §10, MC-1…MC-16) that clients, the API server and the mailer share: the address rule
// (CheckAddress, NormalizeAddress, MC-3), the sealed address of fixed length under the link's address key (Seal,
// Open, MC-4) and the one-time codes (NewCode, CheckCode, CodeHash, MC-5, MC-6). It does no I/O.
//
// The server is an adversary. It stores the sealed address and receives the address key only with a code request;
// the honest server never opens it, the mailer does. Open is strict: exact length, the label and the associated data
// (link kind and id) bound by CAEAD-GCM, a length byte within the limits, zero padding and an address that passes
// CheckAddress, so that a sealed value from the server cannot smuggle header text into a mail.
//
// Errors: ErrAddress (an address outside MC-3), ErrKind (a link kind other than KindShare and KindRequest), ErrSealed
// (a sealed address that does not open or does not decode), ErrCode (a code that is not exactly six ASCII digits).
package mailconfirm
