// Package mobile is the gomobile surface of the core for the mobile apps (AP 3.1, docs/android.md). It is a thin
// layer over internal/vaultapp, the logic the desktop app uses: one device per installation, pairing with the
// 130-bit code, unlock through the platform key store, sync, the narrow item calls and the two-step autofill
// surface (spec 04 §1.2). It adds only what gomobile needs: types that gobind can translate (strings, booleans,
// integers, byte slices, pointers to the structs of this package and its interfaces) and list types with Len and
// Get instead of slices.
//
// Rules of the surface (golden test: testdata/api.golden, checked for bindable types by api_test.go):
//   - Errors leave Go only as a fixed code: the message of every returned error is one of the Code* constants. The
//     message of an error of the core never crosses the bridge.
//   - No call returns more than one secret value: concealed field values leave only through RevealField (one
//     field), the clipboard (CopyField) or AutofillLogin (one login the user picked, checked again against the
//     target). Lists and details carry no concealed values, TOTP seeds and passkey keys never.
//   - The platform secret comes from the app's KeyStore (Android Keystore with user authentication, 07 §2.5); Go
//     never stores it and drops it with every other key when the app locks.
//   - Calls that may wait (Unlock, StartPairing, AwaitPairing, SyncNow and the KeyStore prompts behind them) must
//     not run on the platform's main thread.
package mobile
