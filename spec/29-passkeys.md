# 29 Passkeys for websites

Symbolon as the authenticator of other relying parties: a login item holds the WebAuthn credential of a website
(`passkey`, 04 §1.1), and the app creates it and signs in with it. The passkeys that open the Symbolon account itself
are another matter (02 §3.2, 05 §2.1).

`core/webauthn` reads the options of a page (the JSON forms of WebAuthn Level 3, at most 16 KiB, strict JSON), checks the
RP ID and builds the responses; `core/crypto` holds the keys; `internal/vaultapp` finds, confirms, verifies and stores.

## Rules

- PA-1 (scope): Symbolon creates and uses discoverable WebAuthn credentials that are stored as `passkey` of a login
  item (04 §1.1). It never creates, offers or uses one whose RP ID is the RP ID of the account (02 RI-1).
- PA-2 (creation): a new credential is an ES256 key on P-256 with a credential id of 32 random bytes. A request whose
  non-empty `pubKeyCredParams` lacks −7, that asks for `prf` or a required `largeBlob`, or whose first known hint
  (without hints: whose attachment) names another authenticator is not handled; the hints also apply to assertions. A
  stored key is used only if it is P-256 (ES256) or Ed25519 (EdDSA).
- PA-3 (key handling): keys are generated and used only in `core/crypto` within `Erase` (01 MH-1); no interface, log,
  message or error contains a private key.
- PA-4 (authenticator data): UP is set only after the user confirmed this request in the app; the AAGUID is zero; the
  attestation is `none`. BE and BS are set, unless the passkey has `device_bound`: then both are clear. Only an import
  sets `device_bound`: from a KeePassXC entry whose flag is absent or not 1 (11 IE-13), or from Symbolon's own backup
  that holds it. Every other writer carries it over unchanged.
- PA-5 (user verification): UV is set only if the key store or security key that was actually used verified the user
  with a PIN, biometrics or the device credential for this request, after the request was shown. Unlocking the app, the
  file store, the Secret Service and a touch-only unlock (07 KS-16) never count. If the request requires verification
  and the device cannot verify, no response is made.
- PA-6 (counter): the counter is 0 for a passkey stored with counter 0; otherwise it is the larger of the stored counter
  and the current Unix time in seconds, at most 2³² − 1. Using a passkey never writes a revision. Two uses in one second,
  a clock set back or a stored counter ahead of the clock repeat or lower the value; the relying party decides.
- PA-7 (RP ID): where the app builds the client data, the RP ID passes `rpid.Check` and equals the host of the origin, or
  is a suffix of it at a label boundary that is longer than the public suffix of the host: neither that suffix nor a
  domain above it (HTML, "is a registrable domain suffix of or is equal to"). An absent RP ID is the host. The origin is
  `https` and comes from the browser or the operating system, never from the page.
- PA-8 (Android callers): a passkey is offered and used only for a browser of the pinned list (04 AF-2) whose signature
  matched, whose `https` origin the system reported and which gave the hash of its client data. All of it is checked again
  before signing; only then the app signs that hash. Every other caller gets nothing, not even a reason or the unlock. The
  app does not compare the RP ID with the origin: the browser has done it, and only the browser knows the related origins
  of a site (WebAuthn Level 3, §5.11), whose RP ID is another domain; PA-7 would refuse them. The app shows the host;
  where the RP ID is neither that host nor a domain above it, it names the RP ID too, before a sign-in as in PA-11.
- PA-9 (order): a registration response is released only after the server accepted the signed revision that holds the
  key, also if the device has not read it back yet. A retry keeps the key, first syncs, and never stores a credential id
  twice. A new passkey never replaces one. Where the app learns that the requester is gone after the save, it says so and
  offers to remove the passkey. On Android it does not: no signal is documented for it.
- PA-10 (no silent answers): that a credential is excluded or that the user declined is reported only after a user
  action in the app. A request that the app does not serve gets no reason.
- PA-11 (shared vaults): saving into a vault with other members says that every reader can sign in with the passkey.
  A place in such a vault is never preselected. Using a passkey from a vault that others can write, or from an item that
  another account wrote last, says that it may belong to someone else's account. The second part also covers a writer that
  has lost its access, but only until the user changes the item: the app does not search the older revisions. The app says
  so in a window of its own and signs only after a confirmation there, which a tap meant for an earlier window cannot give;
  the prompt of the operating system is not enough, because it may leave the text out (Android 17 with the device PIN).
- PA-12 (choice): with more than one match the user picks; each choice names account, item and vault, those without
  the note of PA-11 come first, and nothing is preselected.

Before it answers, the app looks again: the item is live, in a vault that is not stopped (04 HD-11) and has the same
passkey; an item that gets a new one has none yet. Other changes of the item do not matter. Without the server the app
signs in with what the device holds, but creates nothing.

## What a passkey in the vault means

- A passkey is as safe as the vault it is in. Whoever can read the item can sign in with it, also members of a shared
  vault, and a removed member keeps what it has read: the website has to drop the credential.
- BE and BS say that the credential is synchronised. A website that accepts only device-bound keys refuses it.
- The user name is stored in NFC, cut to 256 bytes at a character boundary; the display name and the name of the
  relying party are neither stored nor shown, because the page chooses them freely.
- The credentials are classical (ES256, EdDSA): the algorithms are the website's, not part of a generation (28 §2).
