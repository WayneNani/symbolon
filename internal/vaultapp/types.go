package vaultapp

// The JSON shapes of the binding surface. They mirror ui/src/backend/types.ts field by field (the golden test
// bindings_test.go pins them); nullable TypeScript fields are pointers or nil slices encoded as null only where the
// contract says "| null".

// AppInfo is getAppInfo.
type AppInfo struct {
	Platform     string `json:"platform"`
	UnlockMethod string `json:"unlockMethod"`
	Preview      bool   `json:"preview"`
}

// Setup is getSetup: whether this installation holds a device and which key store it uses.
type Setup struct {
	// Kind is "ready" (a device exists; the lock state applies), "new" (no device yet) or "pairing" (a pairing
	// was started and waits for the other device).
	Kind string `json:"kind"`
	// KeyStore is the key store of the device or the one a new device would use ("secret-service", "file"); null
	// when no usable key store exists (setup is refused, 07 KS-6).
	KeyStore *string `json:"keyStore"`
	// Code is the pairing code while Kind is "pairing", else null.
	Code *string `json:"code"`
	// Accounts are the accounts of this installation if there are several (OpenEmergency), else empty.
	Accounts []AccountChoice `json:"accounts"`
}

// PairingRequest is the input of startPairing.
type PairingRequest struct {
	Server     string `json:"server"`
	Handle     string `json:"handle"`
	DeviceName string `json:"deviceName"`
	// RPID is the account's RP ID; only a pairing with security keys reads it (BeginKeyPairing: the keys are
	// anchored before the device joins, 05 §1.1), "" is rpid.Default. Otherwise the handover brings it (07 RI-7).
	RPID string `json:"rpId"`
	// TPMPIN is the new PIN if the TPM is to seal the device key (07 KS-25), null for the system's key store.
	TPMPIN *string `json:"tpmPin"`
}

// PairingCode is the result of startPairing: the code the user types on a device of the account (05 §3).
type PairingCode struct {
	Code string `json:"code"`
}

// SyncStatus is getSyncStatus and syncNow.
type SyncStatus struct {
	// State is "ok", "offline" (the server could not be reached) or "error" (a sync was refused, see Problem).
	State string `json:"state"`
	// LastSync is the ISO 8601 time of the last complete sync, null before the first.
	LastSync *string `json:"lastSync"`
	// Problem is the error code of the last failed sync, null after success.
	Problem *string `json:"problem"`
	// Device is "confirmed" or "unconfirmed" (07 UC-1; an unconfirmed device reads only).
	Device string `json:"device"`
	// Vaults lists vaults that could not be synced (their ids); the others are usable.
	FailedVaults []string `json:"failedVaults"`
	// MaintenancePending is set when the account needs a step that this device cannot do now (a pending rotation,
	// AL-5, on an unconfirmed, forked or offline device): another device or a later sync completes it.
	MaintenancePending bool `json:"maintenancePending"`
	// LocalCopy is set while the app reads this device's own validated copy because the server was unreachable or
	// served a fork at unlock (07 CS-18): nothing is written; every sync tries the server again.
	LocalCopy bool `json:"localCopy"`
}

// VaultSummary is one vault of the overview.
type VaultSummary struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Section   string `json:"section"`
	Color     string `json:"color"`
	ItemCount int    `json:"itemCount"`
	Writable  bool   `json:"writable"`
}

// Overview is getOverview.
type Overview struct {
	Vaults            []VaultSummary `json:"vaults"`
	AllCount          int            `json:"allCount"`
	FavoriteCount     int            `json:"favoriteCount"`
	SecurityAttention int            `json:"securityAttention"`
	TrashCount        int            `json:"trashCount"`
	// Alerts counts the entries of the notification area; Alarm is true while one of them is an alarm (a transparency
	// alarm, an open break-glass or emergency request).
	Alerts int  `json:"alerts"`
	Alarm  bool `json:"alarm"`
	// Waiting counts the vaults that wait for the acceptance of their owner and are not used (05 SH-11), as the last
	// sync found them; MoreWaiting is true when there may be more than counted.
	Waiting     int  `json:"waiting"`
	MoreWaiting bool `json:"moreWaiting"`
	// Tags are the tags in use, the most used first.
	Tags []TagCount `json:"tags"`
	// Places are the places of the ways to sign in, by name.
	Places []string `json:"places"`
}

// ItemSummary is one row of listItems.
type ItemSummary struct {
	ID          string   `json:"id"`
	VaultID     string   `json:"vaultId"`
	Type        *string  `json:"type"`
	Title       string   `json:"title"`
	Subtitle    string   `json:"subtitle"`
	Badges      []string `json:"badges"`
	Favorite    bool     `json:"favorite"`
	CopyFieldID *string  `json:"copyFieldId"`
}

// ListScope is the scope of a ListQuery: "all", "favorites", "recent", "vault" or "tag".
type ListScope struct {
	Kind    string `json:"kind"`
	VaultID string `json:"vaultId,omitempty"`
	Tag     string `json:"tag,omitempty"`
}

// ListQuery is the input of listItems.
type ListQuery struct {
	Scope  ListScope `json:"scope"`
	Text   string    `json:"text"`
	Filter string    `json:"filter"`
}

// FieldView is a field of ItemDetail; Value is null if and only if the field is concealed.
type FieldView struct {
	ID        string  `json:"id"`
	Kind      string  `json:"kind"`
	Label     *string `json:"label"`
	Concealed bool    `json:"concealed"`
	Value     *string `json:"value"`
}

// TotpView describes a TOTP configuration without its secret.
type TotpView struct {
	Issuer  *string `json:"issuer"`
	Account *string `json:"account"`
}

// PasskeyView describes a stored passkey without its key.
type PasskeyView struct {
	RPID     string  `json:"rpId"`
	UserName *string `json:"userName"`
	LastUsed *string `json:"lastUsed"`
}

// AttachmentView describes an attachment (display data only).
type AttachmentView struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	MediaType string `json:"mediaType"`
	Size      uint64 `json:"size"`
}

// SharingState is the sharing state of an item's vault.
type SharingState struct {
	Kind    string `json:"kind"`
	Members *int   `json:"members,omitempty"`
}

// Modification names the author of the current revision.
type Modification struct {
	By     string  `json:"by"`
	Device string  `json:"device"`
	At     *string `json:"at"`
}

// ItemDetail is getItem: a verified, decrypted item without concealed values.
type ItemDetail struct {
	ID           string           `json:"id"`
	VaultID      string           `json:"vaultId"`
	Type         *string          `json:"type"`
	Title        string           `json:"title"`
	URLs         []string         `json:"urls"`
	Fields       []FieldView      `json:"fields"`
	Notes        *string          `json:"notes"`
	Tags         []string         `json:"tags"`
	TOTP         *TotpView        `json:"totp"`
	Passkey      *PasskeyView     `json:"passkey"`
	SignIn       []SignInWay      `json:"signIn"`
	Attachments  []AttachmentView `json:"attachments"`
	Favorite     bool             `json:"favorite"`
	Sharing      SharingState     `json:"sharing"`
	Versions     uint64           `json:"versions"`
	LastModified Modification     `json:"lastModified"`
}

// TrashedItem is one row of listTrash.
type TrashedItem struct {
	ID        string  `json:"id"`
	VaultID   string  `json:"vaultId"`
	Type      *string `json:"type"`
	Title     string  `json:"title"`
	TrashedAt string  `json:"trashedAt"`
	PurgeAt   string  `json:"purgeAt"` // empty: no client purges it by itself, or the time has passed
	Writable  bool    `json:"writable"`
}

// VersionSummary is one version of getHistory.
type VersionSummary struct {
	Rev          uint64   `json:"rev"`
	By           string   `json:"by"`
	Change       string   `json:"change"`
	ChangedPaths []string `json:"changedPaths"`
	Current      bool     `json:"current"`
}

// ItemHistory is getHistory.
type ItemHistory struct {
	Versions []VersionSummary `json:"versions"`
	Withheld bool             `json:"withheld"`
}

// DiffEntry is one change of getDiff; secret entries carry no values.
type DiffEntry struct {
	ID        string  `json:"id"`
	Path      string  `json:"path"`
	FieldKind *string `json:"fieldKind"`
	Label     *string `json:"label"`
	Kind      string  `json:"kind"`
	Secret    bool    `json:"secret"`
	Old       *string `json:"old"`
	New       *string `json:"new"`
}

// DiffValues is revealDiffValue.
type DiffValues struct {
	Old *string `json:"old"`
	New *string `json:"new"`
}

// TotpCode is getTotpCode.
type TotpCode struct {
	Code       string `json:"code"`
	Period     uint64 `json:"period"`
	ValidUntil int64  `json:"validUntil"`
}

// CopyResult is copyField and copyTotpCode.
type CopyResult struct {
	ClearsAfterSeconds int `json:"clearsAfterSeconds"`
}

// DraftField is a field of an ItemDraft. Value nil keeps the stored value of an existing concealed field.
type DraftField struct {
	ID    *string `json:"id"`
	Kind  string  `json:"kind"`
	Label *string `json:"label"`
	Value *string `json:"value"`
}

// ItemDraft is the input of createItem and updateItem. TotpSecret nil keeps the stored secret (or none).
type ItemDraft struct {
	Type       string       `json:"type"`
	Title      string       `json:"title"`
	URLs       []string     `json:"urls"`
	Fields     []DraftField `json:"fields"`
	Notes      string       `json:"notes"`
	Tags       []string     `json:"tags"`
	SignIn     []SignInWay  `json:"signIn"`
	TotpSecret *string      `json:"totpSecret"`
	// Versions is ItemDetail.Versions of what the editor showed: then the user checked title and values (04 IT-18). 0 in a draft
	// that no editor made.
	Versions uint64 `json:"versions"`
}

// SecurityFinding is one finding of the security report.
type SecurityFinding struct {
	ItemID   string `json:"itemId"`
	VaultID  string `json:"vaultId"`
	Title    string `json:"title"`
	Category string `json:"category"`
	Detail   uint64 `json:"detail"`
}

// BreachCheck is the state of the breach check.
type BreachCheck struct {
	Status  string `json:"status"`
	Checked int    `json:"checked"`
	Total   int    `json:"total"`
}

// RecoveryCodes counts the recovery codes.
type RecoveryCodes struct {
	Remaining int `json:"remaining"`
	Total     int `json:"total"`
}

// DeviceView is one authority of the account.
type DeviceView struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// Registered is the name in the account log when the user gave the device another one since, else "" (05 SH-8a).
	Registered string `json:"registered"`
	// Kind is "device", "security-key" or "synced-passkey"; KeyStorage is "software" or "hardware" for a device,
	// "prf-device-bound" or "prf-synced" for a passkey. The log records no more (spec/02 DV-2): neither whether a
	// device is a phone or a computer, nor in which hardware its key is.
	Kind       string  `json:"kind"`
	KeyStorage string  `json:"keyStorage"`
	Current    bool    `json:"current"`
	LastSeen   *string `json:"lastSeen"`
	Status     string  `json:"status"`
}

// SecurityEvent is an entry of the security history: a change of the account log (AL-11).
type SecurityEvent struct {
	ID string `json:"id"`
	// Kind is the entry type ("add-authority", "remove-authority", "rotate", "add-credential", "set-min-version",
	// "resolve-fork").
	Kind string `json:"kind"`
	// AuthorityKind is the kind of the authority an entry adds or removes, "" for other entries.
	AuthorityKind string `json:"authorityKind"`
	// Subject names that authority, or the signers of other entries.
	Subject string `json:"subject"`
	At      string `json:"at"`
	// IsNew: the change waits for an acknowledgement in the notification area.
	IsNew bool `json:"isNew"`
}

// SecurityReport is getSecurityReport.
type SecurityReport struct {
	Exposed        int               `json:"exposed"`
	Reused         int               `json:"reused"`
	Weak           int               `json:"weak"`
	Old            int               `json:"old"`
	TotpCapable    int               `json:"totpCapable"`
	PasskeyCapable int               `json:"passkeyCapable"`
	OneWay         int               `json:"oneWay"`
	WeakWay        int               `json:"weakWay"`
	BreachCheck    BreachCheck       `json:"breachCheck"`
	RecoveryCodes  RecoveryCodes     `json:"recoveryCodes"`
	Findings       []SecurityFinding `json:"findings"`
	Devices        []DeviceView      `json:"devices"`
	Events         []SecurityEvent   `json:"events"`
}

// SSHAgentStatus is getSshAgent: the app's SSH agent (spec/09, AP 2.12).
type SSHAgentStatus struct {
	// Available is false where the app runs no agent (no socket path, other platforms).
	Available bool `json:"available"`
	// Enabled is the user's switch; keys set to load stay set while it is off.
	Enabled bool `json:"enabled"`
	// Running reports an open socket.
	Running bool `json:"running"`
	// Socket is the path for SSH_AUTH_SOCK and IdentityAgent, null where the app runs no agent.
	Socket *string `json:"socket"`
	// Problem is "busy" (another agent serves the socket), "unavailable" (the socket could not be created) or
	// "integrity" (the settings do not open, or a sync failed with an attack or revocation), else null.
	Problem *string `json:"problem"`
	// LoadedKeys is the number of keys in the agent.
	LoadedKeys int `json:"loadedKeys"`
}

// SSHKeyInfo is getSshKey: the public side of an ssh-key item and how this device loads it.
type SSHKeyInfo struct {
	// KeyType is the SSH key type (ssh-ed25519, ecdsa-sha2-nistp256, ssh-rsa); empty when Problem is "invalid".
	KeyType     string `json:"keyType"`
	Fingerprint string `json:"fingerprint"`
	// PublicKey is the authorized_keys line.
	PublicKey string `json:"publicKey"`
	Comment   string `json:"comment"`
	// Problem is "invalid" (the item holds no loadable key), "key-changed" (the key differs from the one enabled on
	// this device; it is not loaded until enabled again) or null.
	Problem *string `json:"problem"`
	// Available is false where the app runs no agent.
	Available bool `json:"available"`
	// Load is "off", "always" or "once" (until the app locks).
	Load string `json:"load"`
	// LifetimeMinutes drops the key this long after it was loaded; 0 keeps it until the app locks.
	LifetimeMinutes int `json:"lifetimeMinutes"`
	// OnDemand keeps the key listed while the app is locked; a signature request unlocks the app.
	OnDemand bool `json:"onDemand"`
	// Loaded reports whether the key is in the agent now.
	Loaded bool `json:"loaded"`
	// Confirm reports whether every signature asks first (always in the app; the item can require it too).
	Confirm bool `json:"confirm"`
	// GitSigning reports whether this device lets the key sign Git commits.
	GitSigning bool `json:"gitSigning"`
	// GitSetup are the commands that make Git sign with the key.
	GitSetup string `json:"gitSetup"`
}

// SSHKeySettings is the input of setSshKey.
type SSHKeySettings struct {
	Load            string `json:"load"`
	LifetimeMinutes int    `json:"lifetimeMinutes"`
	OnDemand        bool   `json:"onDemand"`
}

// SSHLogEntry is one entry of getSshLog (SA-20).
type SSHLogEntry struct {
	At          string `json:"at"`
	Fingerprint string `json:"fingerprint"`
	// Title is the title of the item of a loaded key, null for other keys.
	Title *string `json:"title"`
	// Kind is "login", "signature" or "unknown" (the data was not recognised).
	Kind        string `json:"kind"`
	User        string `json:"user"`
	Namespace   string `json:"namespace"`
	Destination string `json:"destination"`
	Forwarded   bool   `json:"forwarded"`
	Program     string `json:"program"`
	Allowed     bool   `json:"allowed"`
	Reason      string `json:"reason"`
}

// SSHConfirmation is the open confirmation dialog of getSshConfirmation (SA-18). Kind, destination and namespace
// come from the agent's own parse of the signed data (S16); the program is best effort and display only.
type SSHConfirmation struct {
	ID          string `json:"id"`
	Title       string `json:"title"`
	Comment     string `json:"comment"`
	Fingerprint string `json:"fingerprint"`
	// Kind is "login" or "signature".
	Kind      string `json:"kind"`
	User      string `json:"user"`
	Namespace string `json:"namespace"`
	// Destination is the fingerprint of the destination host key, empty without a session binding.
	Destination string `json:"destination"`
	Forwarded   bool   `json:"forwarded"`
	Unbound     bool   `json:"unbound"`
	Program     string `json:"program"`
	// ExpiresAt is the ISO 8601 time at which the dialog counts as denied.
	ExpiresAt string `json:"expiresAt"`
}
