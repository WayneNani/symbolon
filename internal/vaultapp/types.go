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
}

// PairingRequest is the input of startPairing.
type PairingRequest struct {
	Server     string `json:"server"`
	Handle     string `json:"handle"`
	DeviceName string `json:"deviceName"`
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
	// MaintenancePending is set when the account needs a step that this app leaves to the CLI (a pending
	// rotation, OI-73).
	MaintenancePending bool `json:"maintenancePending"`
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

// ListScope is the scope of a ListQuery.
type ListScope struct {
	Kind    string `json:"kind"`
	VaultID string `json:"vaultId,omitempty"`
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
	PurgeAt   string  `json:"purgeAt"`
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
	TotpSecret *string      `json:"totpSecret"`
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

// SecurityAlert is an alert that waits for a decision.
type SecurityAlert struct {
	ID   string `json:"id"`
	Kind string `json:"kind"`
	Name string `json:"name"`
	At   string `json:"at"`
}

// DeviceView is one authority of the account.
type DeviceView struct {
	ID         string  `json:"id"`
	Name       string  `json:"name"`
	Kind       string  `json:"kind"`
	KeyStorage string  `json:"keyStorage"`
	Current    bool    `json:"current"`
	LastSeen   *string `json:"lastSeen"`
	Status     string  `json:"status"`
}

// SecurityEvent is an entry of the security history.
type SecurityEvent struct {
	ID      string `json:"id"`
	Kind    string `json:"kind"`
	Subject string `json:"subject"`
	At      string `json:"at"`
	IsNew   bool   `json:"isNew"`
}

// SecurityReport is getSecurityReport.
type SecurityReport struct {
	Exposed        int               `json:"exposed"`
	Reused         int               `json:"reused"`
	Weak           int               `json:"weak"`
	Old            int               `json:"old"`
	TotpCapable    int               `json:"totpCapable"`
	PasskeyCapable int               `json:"passkeyCapable"`
	BreachCheck    BreachCheck       `json:"breachCheck"`
	RecoveryCodes  RecoveryCodes     `json:"recoveryCodes"`
	Alerts         []SecurityAlert   `json:"alerts"`
	Findings       []SecurityFinding `json:"findings"`
	Devices        []DeviceView      `json:"devices"`
	Events         []SecurityEvent   `json:"events"`
}
