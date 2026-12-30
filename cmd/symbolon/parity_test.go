package main

import (
	"encoding/json"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// Why a command has no way in an app.
const (
	forScripts = "for scripts and services"
	onMachine  = "runs on the machine that asks"
	ownWay     = "each client has its own"
	noPhone    = "work for a computer"
	ownDevice  = "in an app the device that stopped resolves the fork itself"
)

// parity names the way of every CLI command in the desktop app (the method of its bindings) and in the Android app (the
// method of the mobile core), or why there is none (owner, 2026-12-26): the desktop app does everything but what is for
// scripts and machines, the Android app what someone needs who has only a phone.
var parity = map[string][2]string{
	"init":                    {"StartAccount", "StartAccount"},
	"pair":                    {"StartPairing", "StartPairing"},
	"confirm":                 {"StartConfirmation", "StartConfirmation"},
	"recover":                 {"StartRecovery", "StartRecovery"},
	"unlock":                  {"BeginKeySignIn", "StartKeySignIn"},
	"passkey add":             {"EnrollSecurityKey", "AddSecurityKey"},
	"passkey keys":            {"GetSecurityKey", "SecurityReport"},
	"devices list":            {"GetAccount", "SecurityReport"},
	"devices rename":          {"RenameDevice", "RenameDevice"},
	"devices rm":              {"RemoveDevice", "RemoveDevice"},
	"devices revoke":          {"ResolveAlert", "ResolveAlert"},
	"recovery-codes":          {"NewRecoveryCodes", "NewRecoveryCodes"},
	"status":                  {"SyncNow", "SyncNow"},
	"fork show":               {"GetAccountFork", "AccountFork"},
	"fork accept":             {"AcceptAccountFork", "AcceptAccountFork"},
	"fork resolve":            {"ResolveAccountFork", "ResolveAccountFork"},
	"fork export":             {ownDevice, ownDevice},
	"reupload":                {"Reupload", "Reupload"},
	"transparency status":     {"GetTransparency", "Transparency"},
	"transparency verify":     {"SyncNow", "SyncNow"},
	"transparency accept":     {"ResolveAlert", "ResolveAlert"},
	"transparency evidence":   {"SaveTransparencyEvidence", noPhone},
	"transparency generation": {"ConfirmGeneration", "ConfirmGeneration"},
	"transparency witness":    {"SetWitnesses", "SetWitnesses"},
	"emergency setup":         {"SetupEmergency", "SetupEmergency"},
	"emergency status":        {"GetEmergency", "Emergency"},
	"emergency revoke":        {"RevokeEmergency", "RevokeEmergency"},
	"emergency veto":          {"ResolveAlert", "ResolveAlert"},
	"emergency request":       {"RequestEmergency", "RequestEmergency"},
	"emergency approve":       {"ApproveEmergency", "ApproveEmergency"},
	"emergency combine":       {"OpenEmergency", noPhone},
	"account export":          {"ExportData", "Backup"},
	"account delete":          {"DeleteAccount", "DeleteAccount"},
	"item add":                {"CreateItem", "CreateItem"},
	"item get":                {"GetItem", "Item"},
	"item list":               {"ListItems", "ListItems"},
	"item edit":               {"UpdateItem", "UpdateItem"},
	"item rm":                 {"MoveToTrash", "MoveToTrash"},
	"item attach":             {"AddAttachment", "AddAttachment"},
	"item detach":             {"RemoveAttachment", "RemoveAttachment"},
	"item attachments":        {"GetItem", "Item"},
	"item download":           {"SaveAttachment", "SaveAttachment"},
	"item history":            {"GetHistory", "History"},
	"item diff":               {"GetDiff", "Diff"},
	"item restore":            {"RestoreVersion", "RestoreVersion"},
	"trash list":              {"ListTrash", "ListTrash"},
	"trash restore":           {"RestoreItem", "RestoreItem"},
	"trash purge":             {"PurgeItem", "PurgeItem"},
	"totp":                    {"GetTotpCode", "TotpCode"},
	"health":                  {"GetSecurityReport", "SecurityReport"},
	"import":                  {"ImportPreview", noPhone},
	"export":                  {"ExportData", noPhone},
	"vault create":            {"CreateVault", "CreateVault"},
	"vault list":              {"GetOverview", "Overview"},
	"vault audit":             {"GetVaultReads", "VaultReads"},
	"vault accept":            {"AcceptVaultOwner", "AcceptVaultOwner"},
	"vault grant":             {"ShareVault", "ShareVault"},
	"vault request":           {"RequestAccess", "RequestAccess"},
	"vault requests":          {"GetAlerts", "Alerts"},
	"vault approve":           {"GrantRequest", "GrantRequest"},
	"vault deny":              {"DenyRequest", "DenyRequest"},
	"vault release":           {"ReleaseVault", "ReleaseVault"},
	"vault rekey":             {"SyncNow", "SyncNow"}, // a sync finishes a rotation that is owed
	"vault fork":              {"GetLogFork", "LogFork"},
	"contact add":             {"AddContact", "AddContact"},
	"contact verify":          {"VerifyContact", "VerifyContact"},
	"contact list":            {"ListContacts", "Contacts"},
	"contact fork":            {"AcceptContactResolution", "AcceptContactResolution"},
	"share":                   {"ShareVault", "ShareVault"},
	"unshare":                 {"UnshareVault", "UnshareVault"},
	"org create":              {"CreateOrg", "CreateOrg"},
	"org invite":              {"InviteMember", "InviteMember"},
	"org join":                {"JoinOrg", "JoinOrg"},
	"org admit":               {"AdmitMember", "AdmitMember"},
	"org members":             {"GetOrgAdmin", "OrgDetails"},
	"org remove":              {"RemoveMember", "RemoveMember"},
	"org role":                {"SetMemberRole", "SetMemberRole"},
	"org propose":             {"ProposeOrgPolicy", noPhone},
	"org proposals":           {"GetOrgAdmin", "OrgDetails"},
	"org approve":             {"ApproveProposal", "ApproveProposal"},
	"org withdraw":            {"WithdrawProposal", "WithdrawProposal"},
	"org policy":              {"GetOrgAdmin", noPhone},
	"org invitations":         {"GetOrgAdmin", "OrgDetails"},
	"org access":              {"GetOrgAdmin", noPhone},
	"org reconcile":           {"GrantVaultAdmins", noPhone},
	"org offboard":            {"OffboardMember", noPhone},
	"org release":             {"ReleaseOrg", "ReleaseOrg"},
	"org fork":                {"GetLogFork", "LogFork"},
	"org idp":                 {"IdPLogin", "StartIdPLogin"},
	"org directory":           {"CompareDirectory", noPhone},
	"group":                   {"SetOrgGroup", "SetOrgGroup"},
	"breakglass setup":        {"SetUpBreakGlass", noPhone},
	"breakglass request":      {"RequestAccess", "RequestAccess"},
	"breakglass status":       {"GetVaultAccess", "Alerts"},
	"breakglass veto":         {"EndBreakGlass", "EndBreakGlass"},
	"share-link create":       {"CreateShareLink", "CreateShareLink"},
	"share-link list":         {"ListShareLinks", "ShareLinks"},
	"share-link revoke":       {"RevokeShareLink", "RevokeShareLink"},
	"request-link create":     {"CreateRequestLink", "CreateRequestLink"},
	"request-link list":       {"ListRequestLinks", "RequestLinks"},
	"request-link revoke":     {"RevokeRequestLink", "RevokeRequestLink"},
	"request-link inbox":      {"GetRequestInbox", "RequestInbox"},
	"request-link accept":     {"AcceptSubmission", "AcceptSubmission"},
	"request-link discard":    {"DiscardSubmission", "DiscardSubmission"},
	"run":                     {forScripts, forScripts},
	"read":                    {forScripts, forScripts},
	"inject":                  {forScripts, forScripts},
	"machine init":            {onMachine, onMachine},
	"machine approve":         {forScripts, forScripts},
	"machine accept":          {onMachine, onMachine},
	"machine status":          {onMachine, onMachine},
	"broker run":              {forScripts, forScripts},
	"broker export":           {forScripts, forScripts},
	"agent register":          {"SaveAgent", noPhone},
	"agent list":              {"GetAgents", "Agents"},
	"agent approve":           {"AnswerAgentRequest", "DecideAgent"},
	"agent deny":              {"AnswerAgentRequest", "DecideAgent"},
	"agent revoke":            {"RevokeAgent", "RevokeAgent"},
	"agent request":           {onMachine, onMachine},
	"ssh-key generate":        {"GenerateSshKey", "GenerateSSHKey"},
	"ssh-key import":          {"ImportPreview", noPhone},
	"ssh-key export":          {"SaveSshKey", noPhone},
	"ssh-key public":          {"CopySshPublicKey", "CopyField"},
	"ssh-key list":            {"ListItems", "ListItems"},
	"ssh-key load":            {"SetSshKey", noPhone},
	"ssh-key unload":          {"SetSshKey", noPhone},
	"ssh-key log":             {"GetSshLog", noPhone},
	"ssh-agent":               {"SetSshAgentEnabled", noPhone},
	"ssh":                     {"SetUpSshGitSigning", noPhone},
	"update check":            {ownWay, ownWay},
	"update apply":            {ownWay, ownWay},
	"version":                 {"GetAppInfo", ownWay},
	"import-worker":           {ownWay, ownWay},
}

// subcommands returns the subcommands that the help of a command names ("a|b|c: …"), none for a command without.
func subcommands(c command) []string {
	list, _, _ := strings.Cut(strings.TrimPrefix(c.brief, c.name+" "), ":")
	if inner, ok := strings.CutPrefix(list, "["); ok {
		list = strings.TrimSuffix(inner, "]")
	}
	for _, args := range []string{`<[^>]*>|\([^)]*\)`, `\[[^\]]*\]`, `--\S+ \S+`} {
		list = regexp.MustCompile(args).ReplaceAllString(list, "")
	}
	if !strings.Contains(list, "|") {
		return nil
	}
	var out []string
	for part := range strings.SplitSeq(list, "|") {
		if f := strings.Fields(part); len(f) > 0 && !slices.Contains(out, f[0]) {
			out = append(out, f[0])
		}
	}
	return out
}

// TestParity: a new command names its way in the apps or says why it has none, and every way exists.
func TestParity(t *testing.T) {
	b, err := os.ReadFile("../../ui/src/backend/desktop-methods.json")
	if err != nil {
		t.Fatal(err)
	}
	var desktop []string
	if err := json.Unmarshal(b, &desktop); err != nil {
		t.Fatal(err)
	}
	api, err := os.ReadFile("../../mobile/testdata/api.golden")
	if err != nil {
		t.Fatal(err)
	}
	reasons := []string{forScripts, onMachine, ownWay, noPhone, ownDevice}
	known := map[string]bool{}
	for _, c := range commands() {
		names := []string{c.name}
		if subs := subcommands(c); subs != nil {
			names = nil
			for _, s := range subs {
				names = append(names, c.name+" "+s)
			}
		}
		for _, n := range names {
			known[n] = true
			way, ok := parity[n]
			if !ok {
				t.Errorf("%q: how do the apps do it?", n)
				continue
			}
			if !slices.Contains(reasons, way[0]) && !slices.Contains(desktop, way[0]) {
				t.Errorf("%q: the desktop app has no %s", n, way[0])
			}
			if !slices.Contains(reasons, way[1]) && !strings.Contains(string(api), "func (*App)."+way[1]+"(") {
				t.Errorf("%q: the Android app has no %s", n, way[1])
			}
		}
	}
	for n := range parity {
		if !known[n] {
			t.Errorf("%q is no command", n)
		}
	}
}
