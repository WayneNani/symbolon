// Package mobile is the gomobile surface of the core for the mobile apps (AP 3.1, docs/android.md). It is a thin
// layer over internal/vaultapp, the logic the desktop app uses: one device per installation, pairing with the
// 130-bit code, unlock through the platform key store, sync, the narrow item calls and the two-step autofill
// surface (spec 04 §1.2). It adds only what gomobile needs: methods with types that gobind can translate (strings,
// booleans, integers, byte slices, pointers to the structs of this package and its interfaces). A structure or list crosses
// as one JSON document: a result is the value of internal/vaultapp as the desktop UI gets it, a draft is decoded strictly
// (json.go). Every call is a method of its own here: what only the desktop may do is not reachable.
//
// Rules of the surface (golden test: testdata/api.golden, checked for bindable types by api_test.go; the
// JSON documents: testdata/samples.json, which the tests of the app decode too):
//   - Errors leave Go only as a fixed code: the message of every returned error is a vaultapp.Code. The
//     message of an error of the core never crosses the bridge.
//   - No call returns more than one secret value: concealed field values leave only through RevealField (one
//     field), the clipboard (CopyField) or AutofillLogin (one login the user picked, checked again against the
//     target). Lists and details carry no concealed values, TOTP seeds and passkey keys never. No result in JSON holds
//     a secret; of the drafts only an item draft does: the values that the user saves.
//   - The platform secret comes from the app's KeyStore (Android Keystore with user authentication, 07 §2.5); Go
//     never stores it and drops it with every other key when the app locks.
//   - Calls that may wait (Unlock, StartPairing, AwaitPairing, SyncNow and the KeyStore prompts behind them) must
//     not run on the platform's main thread.
package mobile
