package space.symbolon.android.core

import kotlinx.coroutines.flow.StateFlow

/**
 * The app's view of the core (AP 3.1): the calls of the gomobile surface `space.symbolon.mobile.App` with Kotlin
 * types. [GoBackend] is the only implementation that touches the generated bindings; view models and the autofill
 * code use this interface, so that the JVM unit tests run without the native library.
 *
 * Every call may block (the core serialises calls, and unlock, pairing and sync talk to the server): callers run
 * them off the main thread. Failures are [BackendException] with a fixed [ErrorCode].
 */
interface VaultBackend {
    /** The lock state as the core reports it, including the idle lock. */
    val lockState: StateFlow<LockState>

    /**
     * How often the core locked since the app started. [lockState] skips a lock that is followed by an unlock before
     * its reader runs, this number does not: it differs after every lock.
     */
    val locks: StateFlow<Long>

    /**
     * Counts the ends of an unlock's first sync, until which the items come from this phone's own copy; with the error code for
     * which the core locked again, "" when it stays open.
     */
    val synced: StateFlow<Pair<Long, String>>

    /** Grows whenever a question about damaged changes opens or closes; [brokenChain] is the open one. */
    val questions: StateFlow<Long>

    fun setup(): Setup
    fun unlock()
    fun lock()
    fun startPairing(server: String, handle: String, deviceName: String): String
    fun awaitPairing()
    fun cancelPairing()

    // The account on this phone alone (spec/05 §1, §4): one step at a time, and none is kept on disk.

    /** Prepares a new account and returns its codes; [rpId] "" is the default domain of the passkeys. */
    fun startAccount(server: String, handle: String, deviceName: String, rpId: String, invite: String): RecoverySheet

    /** Creates the account after one code was typed back, and unlocks. Any failure drops what was prepared. */
    fun confirmAccount(code: String): CodeCheck

    /** Looks the account up and returns its fingerprint, which the user compares with the sheet. */
    fun startRecovery(server: String, handle: String, deviceName: String, rpId: String): String

    /** Joins with a recovery code and unlocks; [ErrorCode.INVALID] for a code that does not fit, which can be tried again. */
    fun finishRecovery(code: String)

    /** Looks the account up for a sign-in with a security key, which [finishKeySignIn] does. */
    fun startKeySignIn(server: String, handle: String, deviceName: String, rpId: String)

    /** Joins with the connected key (one touch) and unlocks; [pin] is "" until it fails with [ErrorCode.PIN_REQUIRED]. */
    fun finishKeySignIn(pin: String)

    /** Drops what was started, also while [finishKeySignIn] waits for the key. */
    fun cancelSetup()

    /** Looks for a security key on the USB port; blocks while the system asks the user for it. Before each use of a key. */
    fun prepareSecurityKey(): KeyAccess

    /**
     * Registers the connected key as a passkey of the account (two touches); [pin] as in [finishKeySignIn]. Only with [anyway]
     * also one that fails with [ErrorCode.KEY_UNCONFIRMED] otherwise.
     */
    fun addSecurityKey(pin: String, name: String, anyway: Boolean)

    /** Ends [prepareSecurityKey] and [addSecurityKey]. */
    fun cancelSecurityKey()
    fun syncStatus(): SyncStatus
    fun syncNow(): SyncStatus

    /**
     * The items that match [text], all or only those of [vaultId] or with [tag]; [ErrorCode.NOT_FOUND]: the account does not hold
     * the vault.
     */
    fun listItems(text: String, vaultId: String = "", tag: String = ""): List<ItemSummary>
    fun item(id: String): ItemDetail
    fun revealField(itemId: String, fieldId: String): String
    fun copyField(itemId: String, fieldId: String): Int
    fun totpCode(itemId: String): TotpCode
    fun copyTotpCode(itemId: String): Int
    fun openUrl(itemId: String, index: Int)
    fun autofillCandidates(target: AutofillTarget): List<Candidate>
    fun autofillLogin(itemId: String, target: AutofillTarget): Login

    /** Notifications (spec/17): the server's configuration and this device's subscription. */
    fun pushConfig(): PushConfig
    fun registerPush(endpoint: String, p256dh: ByteArray, auth: ByteArray)
    fun unregisterPush()

    /** A checked ping arrived: the normal sync; [ErrorCode.LOCKED] while locked (NT-12, NT-13). */
    fun pushReceived()

    /** Counts, vaults and the state of the notification area. */
    fun overview(): Overview

    /** The notification area (OI-203), alarms first. */
    fun alerts(): List<Alert>

    /**
     * "acknowledge" an event, "accept" a transparency alarm after its evidence was shown (spec/20 TL-7), "end" a
     * sign-in at the server (spec/05 RV-8) or "veto" an emergency request (spec/12 EA-21), both after a question.
     * "complete" changes the key that a damaged vault still owes; it asks through [brokenChain].
     */
    fun resolveAlert(id: String, decision: String)

    /**
     * Answers the request of an alert with an access: [role] "read" or "write", [until] an RFC 3339 time or "" for no end.
     * [ErrorCode.CHANGED] if the request is not the one with [hash] any more.
     */
    fun grantRequest(vaultId: String, requestId: String, hash: String, role: String, until: String)
    fun denyRequest(vaultId: String, requestId: String)

    /** Objects to an emergency request, for good; returns the items the account could read if it had the access already. */
    fun endBreakGlass(vaultId: String, accountId: String): List<ExposedItem>

    /** Asks for access to a vault of an org; in an [emergency] as somebody whom its admins named for that. */
    fun requestAccess(vaultId: String, role: String, until: String, reason: String, emergency: Boolean)

    /** The own requests that are open, as the server states them. */
    fun ownAccessRequests(): List<OwnAccessRequest>

    /** What the release of the vault of an alert "vault-waits" accepts. */
    fun vaultRelease(alertId: String): VaultRelease

    /** Releases what [vaultRelease] returned last; [ErrorCode.CHANGED] if something came after that. */
    fun releaseVault(alertId: String)

    // The server shows something else than this device knows (spec/03 FR-4…FR-8, spec/28 W-B). A decision counts for what the
    // comparison returned last; CHANGED if the server shows something else by now.

    /** Compares both versions of the account; NOT_FOUND if they are the same again, [ErrorCode.NO_COPY] if this device cannot. */
    fun accountFork(): AccountFork

    /** Follows the server's version, which another device resolved. */
    fun acceptAccountFork()

    /** Cleans the server's version up with a recovery code and removes [signerIds]; [ErrorCode.INVALID] for a wrong code. */
    fun resolveAccountFork(code: String, signerIds: List<String>)

    /** Compares both versions of the vault or org of an alert "log-fork"; fails like [accountFork]. */
    fun logFork(alertId: String): LogFork

    /** Follows the server's version, which an admin resolved. */
    fun acceptLogFork(alertId: String)

    /** Keeps the server's version with the restrictions of this device's; an org may need more approvals. */
    fun resolveLogFork(alertId: String): Approval

    /** Uploads what the server lost with an older backup, and syncs. */
    fun reupload(): Reuploaded

    /** The question a running operation waits for (spec/04 HD-12); null without one. */
    fun brokenChain(): BrokenChain?

    /** Answers it; [ErrorCode.NOT_FOUND] when it is closed already, for example by a lock. */
    fun answerBrokenChain(id: String, confirmed: Boolean)

    /** Scans the transparency log and returns its status (spec/20 §5). */
    fun transparency(): Transparency

    /** The witnesses' verifier keys (white space between) and how many must co-sign; "" and 0 switch them off. */
    fun setWitnesses(keys: String, threshold: Int)

    /** Takes a new generation of the tree that the operator announced on another channel (spec/20 CL-1). */
    fun confirmGeneration(generation: Int)

    // Vaults of accounts the user did not accept (spec/05 SH-11): in no list, no search and no autofill.

    /** One page of the vaults that wait; [after] "" starts, then [WaitingPage.next]. */
    fun waitingVaults(after: String): WaitingPage

    /**
     * Accepts the owner of a listed vault as a contact under [name] (unused for a contact); all its vaults are used from
     * then on. [ErrorCode.INVALID]: the name; [ErrorCode.KEY_CHANGED]: the server shows another key now.
     */
    fun acceptVaultOwner(vaultId: String, name: String)

    // A device whose client state is gone (spec/07 CS-23) and the confirmation it needs then (spec/05 §3.1).

    /** Gives up the missing state after [ErrorCode.STATE_MISSING] and the user's yes; the next [unlock] starts anew. */
    fun startNewState()

    /** The code to type on a confirmed device of the account. */
    fun startConfirmation(): String

    /** Waits for the other device (ten minutes at most), then syncs. */
    fun awaitConfirmation()
    fun cancelConfirmation()

    /** Everything that ever had access to the account, for the confirmation without another device (spec/05 CF-5). */
    fun accountHistory(): AccountHistory

    /** Confirms this device; [ErrorCode.CHANGED] if the history is not the one with this head and verdict any more. */
    fun confirmByHistory(head: String, own: String)

    /** The account of this device. */
    fun account(): Account

    /** The codes of a new set; nothing changes before [confirmRecoveryCodes], and a lock drops them. */
    fun newRecoveryCodes(): RecoverySheet

    /** Replaces the old codes after one of the new ones was typed back. */
    fun confirmRecoveryCodes(code: String): CodeCheck
    fun discardRecoveryCodes()

    /** What [removeDevice] does to [deviceId], a device or passkey of [SecurityReport.devices]. */
    fun previewDeviceRemoval(deviceId: String): DeviceRemoval
    fun removeDevice(deviceId: String)

    /** Names a device or security key of [SecurityReport.devices] for all own devices (spec/05 SH-8a). */
    fun renameDevice(deviceId: String, name: String)

    /** Deletes the account for good, with its name typed by the user. Afterwards the core is locked and has no account. */
    fun deleteAccount(handle: String): Deletion

    fun generatePassword(): String
    fun createItem(vaultId: String, draft: ItemDraft): String

    /** Creates an item with a new key of [kind] and returns its id; [ErrorCode.INVALID]: the comment does not work. */
    fun generateSshKey(vaultId: String, title: String, comment: String, kind: String): String
    fun updateItem(itemId: String, draft: ItemDraft)

    /**
     * Saves a draft that a vault no longer takes ([ErrorCode.WRITE_LOST]) as a new item of the personal vault, only on the
     * user's explicit choice. [itemId] is the item the draft changes, "" for a new one; attachments are not copied.
     */
    fun saveToPersonal(itemId: String, draft: ItemDraft): String
    fun moveToTrash(itemId: String)
    fun restoreItem(itemId: String)
    fun purgeItem(itemId: String)
    fun listTrash(): List<TrashedItem>
    fun history(itemId: String): History
    fun diff(itemId: String, fromRev: Long, toRev: Long): List<DiffEntry>

    /** One value of a secret change: the newer one when [newer], else the older one. */
    fun revealDiffValue(itemId: String, fromRev: Long, toRev: Long, entryId: String, newer: Boolean): String
    fun restoreVersion(itemId: String, rev: Long)
    fun settings(): Settings
    fun setSettings(idleLockMinutes: Int, clipboardSeconds: Int)
    fun securityReport(): SecurityReport

    /** Saves a login typed into another app or a page (autofill save request) for [target]; returns its id. */
    fun autofillSave(vaultId: String, target: AutofillTarget, title: String, username: String, password: String): String

    /** Replaces the password of a login that matches [target] (checked again in the core, AF-6). */
    fun autofillUpdate(itemId: String, target: AutofillTarget, password: String)

    // Attachments (OI-89): [fd] is a descriptor the app detached from the document the user picked or created; the
    // core takes it over and closes it. File contents never pass through Kotlin.

    /** Attaches the document open as [fd] (read) under the base name of [name]. */
    fun addAttachment(itemId: String, fd: Int, name: String): AttachmentInfo

    /** Writes an attachment into the document open as [fd] (write) after every chunk verified (AT-10). */
    fun saveAttachment(itemId: String, attachmentId: String, fd: Int)
    fun removeAttachment(itemId: String, attachmentId: String)

    // Share links (spec/08): the new link goes to the clipboard inside the core and never reaches the app.

    fun createShareLink(itemId: String, draft: ShareDraft): CreatedLink
    fun shareLinks(): List<ShareLinkInfo>
    fun revokeShareLink(id: String)

    // Request links (spec/18): somebody without an account sends values, which wait in the inbox.

    /** Creates a request and puts its link on the clipboard. */
    fun createRequestLink(draft: RequestDraft): CreatedLink
    fun requestLinks(): List<RequestLinkInfo>

    /** Ends a request; what waits in the inbox stays there (spec/18 RL-14). */
    fun revokeRequestLink(id: String)
    fun requestInbox(): List<Submission>
    fun revealSubmissionValue(requestId: String, seq: Int, index: Int): String

    /** Saves an answer as a login in the vault of its request, titled [title] or "" for its purpose. */
    fun acceptSubmission(requestId: String, seq: Int, title: String): String
    fun discardSubmission(requestId: String, seq: Int)

    // Pairing a new device from this one (spec/05 PR-9, PR-10).

    /** The QR payload of this device's pairing code (shown while it waits to be added). */
    fun pairingQr(code: String): String

    /**
     * Opens the account's pairing window at the server for 10 minutes (spec/05 PR-11): only then does the server accept
     * the new device's request. Called when "Gerät hinzufügen" opens.
     */
    fun expectPairing()

    /** Fetches and verifies the request of a typed code; kept in the core until approved or declined. */
    fun receivePairing(code: String): PairingRequestInfo

    /** The same for a scanned QR payload; only the exact payload a device shows is accepted. */
    fun receivePairingQr(payload: String): PairingRequestInfo
    fun approvePairing(authorityId: String)
    fun declinePairing()

    // The IdP login of an org (spec/24 IP-8b, OI-250).

    fun idpOrgs(): List<IdpOrg>

    /** Prepares the login with the app's redirect URI and returns the authorization URL to open in the browser. */
    fun startIdpLogin(orgId: String, redirectUri: String): String

    /** Hands the redirect Android passed to the app to the core, which checks it before anything else. */
    fun finishIdpLogin(callback: String): IdpLoginResult
    fun cancelIdpLogin()

    // AI agents (spec/23 §5, AG-10): approval of an agent's request on this device. The core checks each request
    // (AG-9) and releases value, grant or one-time code itself; the app never sees one.

    /** The open agent requests this device checked and did not decide yet, oldest first; not user activity. */
    fun agentRequests(): AgentRequests

    /**
     * Approves or denies the request shown, named by [id] and [hash]. [ErrorCode.CHANGED]: another request under the
     * id (nothing decided; show it anew); [ErrorCode.NOT_FOUND]: no longer open.
     */
    fun decideAgent(id: String, hash: String, approve: Boolean)

    /** The account's agents by name (spec/23 AG-5). */
    fun agents(): List<AgentInfo>

    /** Revokes an agent of [agents] at the server and moves its record to the trash. */
    fun revokeAgent(agentId: String)

    /** What an agent may be allowed to ask for in a vault, by title; never a value. */
    fun agentChoices(vaultId: String): List<AgentChoice>

    /**
     * Lets an agent ask for [secret] in place of its secret with the [handle], "" for a new one. Like the next two it
     * changes the record at [revision], the one shown: [ErrorCode.CHANGED] if there is another one by now.
     */
    fun setAgentSecret(agentId: String, revision: String, handle: String, secret: AgentSecretInfo)

    /** Takes a secret from an agent; the last one stays ([ErrorCode.INVALID]). */
    fun removeAgentSecret(agentId: String, revision: String, handle: String)

    /** Ends an agent after so many days, 0 never. */
    fun setAgentExpiry(agentId: String, revision: String, days: Int)

    // Vaults, contacts and sharing (spec/05 §8, §9).

    /** The accounts this device pinned, by name. */
    fun contacts(): List<Contact>

    /**
     * Makes the account with this name at the own server a contact. [ErrorCode.NOT_FOUND] or [ErrorCode.INVALID]: the
     * server shows no such account to this one; [ErrorCode.NAME_TAKEN]: the server names another account for the name of
     * a contact; [ErrorCode.KEY_CHANGED]: the account has another key.
     */
    fun addContact(handle: String): Contact

    /** Marks a contact compared; [ErrorCode.INVALID] if [number], as the contact read it out, is another one. */
    fun verifyContact(accountId: String, number: String)

    /** Asks the server for the contact's log and compares it with the pin (spec/13 AV-7b). */
    fun checkContact(accountId: String): ContactCheck

    /** Pins the key the server shows, as [verifyContact] with [ContactCheck.servedNumber] (spec/02 PN-3). */
    fun acceptKeyChange(accountId: String, number: String)

    /** Moves the pin to the [ContactCheck.resolution] that was shown (spec/03 FR-12). */
    fun acceptContactResolution(accountId: String, resolution: String)

    /** Creates a vault, [kind] "shared" or "secrets", and returns its id; [ErrorCode.NAME_TAKEN]: the name does not work. */
    fun createVault(name: String, kind: String): String

    /** Who holds a vault and who can be added. */
    fun vaultAccess(vaultId: String): VaultAccess

    /** [ErrorCode.CHANGED]: the account holds the vault already. */
    fun shareVault(vaultId: String, accountId: String, role: String, until: String)

    /**
     * Grants the vault to the members of a group who do not hold it yet. [shown] are the ids of all members the user saw;
     * [ErrorCode.CHANGED]: the group has another one by now.
     */
    fun shareVaultWithGroup(vaultId: String, orgId: String, groupId: String, shown: List<String>, role: String)

    /** What the removal of these accounts accepts beside it (spec/05 RV-9). */
    fun previewUnshare(vaultId: String, accountIds: List<String>): RemovalPreview

    /** Removes accounts from a vault, changes its key and returns the items they could read. */
    fun unshareVault(vaultId: String, accountIds: List<String>): List<ExposedItem>

    /** The server's newest access records of a vault, newest first; only for its admins. */
    fun vaultReads(vaultId: String): List<VaultRead>

    // Families and organisations (spec/05 §8, spec/13 §4).

    /** The orgs of the account, also those that did not admit it yet. */
    fun orgs(): List<Org>

    /**
     * An org that admitted the account. Changes of the org, [approveProposal] and [releaseOrg] apply to what the last answer
     * of this call held; [ErrorCode.CHANGED]: the org is another one by now.
     */
    fun org(id: String): OrgView

    /** Founds an org and returns its id; [ErrorCode.NAME_TAKEN]: the name does not work. */
    fun createOrg(name: String): String

    /**
     * Redeems an invitation; [name] is the local name of the org. [ErrorCode.INVALID]: no invitation;
     * [ErrorCode.NOT_FOUND]: used or over; [ErrorCode.NAME_TAKEN]: the name does not work.
     */
    fun joinOrg(invitation: String, name: String): OrgJoined

    /** Creates an invitation, valid once and for 7 days. */
    fun inviteMember(orgId: String): String

    /** Copies an invitation (marked sensitive) and returns the seconds after which it is cleared. */
    fun copyInvitation(invitation: String): Int

    /** Pins an applicant, so that the safety number can be compared; [ErrorCode.KEY_CHANGED]: known with another key. */
    fun meetApplicant(orgId: String, accountId: String): Contact

    /**
     * Admits an applicant with the [number] this person read out ([ErrorCode.INVALID] if it differs), "" for a verified
     * contact; [name] is the contact name of an account that has none.
     */
    fun admitMember(orgId: String, accountId: String, name: String, number: String)

    /** Gives a member the role "owner", "admin" or "member"; [ErrorCode.TOO_FEW_ADMINS] if too few would be left. */
    fun setMemberRole(orgId: String, accountId: String, role: String): Approval

    /** Removes a member from the org alone: the vaults this account holds stay with it (spec/05 OL-5). */
    fun removeMember(orgId: String, accountId: String): Approval

    /**
     * Sets the members and managers (account ids) of a group; [groupId] is "" for a new one. [name] counts for a group that
     * has none on this account's devices.
     */
    fun setOrgGroup(orgId: String, groupId: String, name: String, members: List<String>, managers: List<String>)

    /** Signs a proposal (spec/13 QR-5). */
    fun approveProposal(orgId: String, proposalId: String): Approval

    /** Deletes a proposal at the server; with [cancel] no signature for it can be used later (spec/13 QR-7). */
    fun withdrawProposal(orgId: String, proposalId: String, cancel: Boolean)

    /** Releases the accounts that [OrgView.stuck] named (spec/03 AN-4). */
    fun releaseOrg(orgId: String)

    // Emergency access (spec/12).

    /** The emergency access of the account and the requests; only a request of the last answer can be approved. */
    fun emergency(): EmergencyView

    /** Gives the accounts, compared contacts, a share each: [threshold] of them open this account after [days]. */
    fun setupEmergency(accountIds: List<String>, threshold: Int, days: Int)

    /** Uploads the shares of a setup that broke off. */
    fun finishEmergency()

    /** Ends the own emergency access and refuses the open requests; the account keys change. */
    fun revokeEmergency()
    fun requestEmergency(ownerId: String)

    /** Releases the own share; [ErrorCode.CHANGED]: another request under this id by now. */
    fun approveEmergency(requestId: String, hash: String)

    /**
     * Writes the encrypted backup of all vaults into the document open as [fd] (write) after asking for the user (spec/05
     * EX-3). On an error the document may hold a part.
     */
    fun backup(fd: Int): Backup

    /** The table that opens the hints of pings while the app is locked (AG-30). It holds keys: stored encrypted only. */
    fun agentHints(): ByteArray

    /** The agent request in the [slot] of a checked ping, null for any other slot. Works while the app is locked. */
    fun openAgentHint(table: ByteArray, slot: ByteArray): AgentHint?
}

/**
 * What a notification says about an agent request (spec/23 AG-30): from a hint, [secret] is the handle and all but
 * [agent] is the agent's own statement; from a request the unlocked app checked, only [purpose] is.
 */
data class AgentHint(val agent: String, val secret: String, val destination: String, val purpose: String)

/** An agent of the account: [state] is "active", "expired" or "revoked" (the server refuses it), [expiresAt] "" without an end. */
data class AgentInfo(
    val id: String,
    val name: String,
    val fingerprint: String,
    val vault: String,
    val state: String,
    val expiresAt: String,
    val secrets: List<AgentSecretInfo>,
    val vaultId: String,
    val revision: String,
)

/**
 * A secret an agent may ask for: [secret] is "" for an item that is gone; [plain]: the agent may get the value itself. It
 * is [field] ("" for the value) of [itemId], or its one-time code ([totp]); a secret of a [broker] has no item.
 */
data class AgentSecretInfo(
    val handle: String,
    val secret: String,
    val hosts: List<String>,
    val plain: Boolean,
    val windowSeconds: Int,
    val itemId: String = "",
    val field: String = "",
    val totp: Boolean = false,
    val broker: Boolean = false,
    val allow: List<AgentRule> = emptyList(),
)

/** An item an agent may be allowed to ask for. [foreign]: somebody else changed it last, so no agent gets it (AG-9). */
data class AgentChoice(val itemId: String, val title: String, val fields: List<AgentField>, val totp: Boolean, val foreign: Boolean)

/** A field of an [AgentChoice], "" for the value of the item. [short]: only the agent itself can get it (PX-12). */
data class AgentField(val name: String, val short: Boolean)

/** An allow rule of an agent's secret (spec/23 AG-16): methods and a path pattern. */
data class AgentRule(val methods: List<String>, val path: String)

/** The open agent requests: [open] may be decided, [refused] only shown (spec/23 AG-31). */
data class AgentRequests(val open: List<AgentRequest>, val refused: List<AgentRefusal> = emptyList())

/**
 * An open request the agent's record does not allow. [secret] is "" for a [handle] the record does not have. [reason] is what
 * it lacks: "secret", "host" or "plain". What the agent asked for and its [purpose] are its own statement.
 */
data class AgentRefusal(
    val agentId: String,
    val agent: String,
    val handle: String,
    val secret: String,
    val destination: String,
    val reason: String,
    val purpose: String,
)

/**
 * An open agent request as this device checked it (spec/23 AG-10). Everything but [purpose] is authenticated by the
 * agent record and the request's signature; [purpose] is the agent's own claim. [hash] keys the screen: a request
 * swapped under the same [id] has another hash and another [confirm] code (AG-27).
 */
data class AgentRequest(
    val id: String,
    val hash: String,
    val confirm: String,
    val agent: String,
    val agentFingerprint: String,
    /** The item's title; for a broker secret the broker role (AG-17). */
    val secret: String,
    val field: String,
    val handle: String,
    val destination: String,
    /** "proxy" (symbolon-proxy injects the value) or "plain" (the agent process gets it). */
    val mode: String,
    val windowSeconds: Int,
    val allow: List<AgentRule>,
    /** The broker's machine id (hex) of a broker secret, "" otherwise. */
    val broker: String,
    /** The SHA256 fingerprint of the key a broker certifies (AG-20), "" otherwise. */
    val sshKey: String,
    /** A one-time code of the item's TOTP configuration (AG-23); the TOTP key stays on the device. */
    val totp: Boolean,
    val purpose: String,
    val requestedAt: String,
)

data class AttachmentInfo(val id: String, val name: String, val mediaType: String, val size: Long)

/**
 * What a share link carries (like the desktop dialog): fields by id, the URLs, the notes, lifetime and views. With [email]
 * the recipient confirms that address with a mailed code (spec/18 §10); [ErrorCode.MAIL_ADDRESS] refuses it,
 * [ErrorCode.NO_MAIL] the server.
 */
class ShareDraft(
    val fieldIds: List<String>,
    val urls: Boolean,
    val notes: Boolean,
    val expiresHours: Int,
    val maxViews: Int,
    val password: String,
    val allowPrivateKey: Boolean,
    val email: String = "",
) {
    override fun toString(): String = "ShareDraft(${fieldIds.size} fields, redacted)"
}

data class CreatedLink(val id: String, val expiresAt: String, val clearsAfterSeconds: Int)

/** The codes a link with an address sent, and how many were typed wrong. The address is stored nowhere readable. */
data class LinkMail(val codesSent: Int, val codeFailures: Int)

data class ShareLinkInfo(
    val id: String,
    val state: String,
    val createdAt: String,
    val expiresAt: String,
    val maxViews: Int,
    val views: Int,
    val lastViewAt: String,
    /** null: a link without an address. */
    val mail: LinkMail? = null,
)

/** A new request: what for ([purpose], which the sender sees), the fields by name (true: concealed) and the limits; [email] as in [ShareDraft]. */
class RequestDraft(
    val vaultId: String,
    val purpose: String,
    val fields: List<Pair<String, Boolean>>,
    val expiresHours: Int,
    val maxSubmissions: Int,
    val password: String,
    val email: String = "",
) {
    override fun toString(): String = "RequestDraft(${fields.size} fields, redacted)"
}

/** A request of the account; [purpose] and [vaultName] are "" when this device cannot read them. */
data class RequestLinkInfo(
    val id: String,
    val state: String,
    val purpose: String,
    val vaultName: String,
    val expiresAt: String,
    val maxSubmissions: Int,
    val submissions: Int,
    /** null: a link without an address. */
    val mail: LinkMail? = null,
)

/**
 * An answer that waits; nobody confirmed who sent it (spec/18 RL-3). [writable]: this device may take it. [repeated] marks
 * a copy of an earlier answer, [damaged] one that does not open.
 */
data class Submission(
    val requestId: String,
    val seq: Int,
    val purpose: String,
    val vaultName: String,
    val writable: Boolean,
    val receivedAt: String,
    val repeated: Boolean,
    val damaged: Boolean,
    val fields: List<SubmissionField>,
)

/** A field of an answer; [value] is "" for a concealed one. */
data class SubmissionField(val name: String, val concealed: Boolean, val value: String)

/** A verified pairing request: the new device's name, key storage and authority id. */
data class PairingRequestInfo(val authorityId: String, val name: String, val storage: String)

data class IdpOrg(val orgId: String, val name: String, val issuer: String, val validUntil: String, val valid: Boolean)

data class IdpLoginResult(val validUntil: String, val enforced: Boolean, val subjectChanged: Boolean)

data class Vault(
    val id: String,
    val name: String,
    val section: String,
    val writable: Boolean,
)

/**
 * A vault whose owner the user did not accept (spec/05 SH-11). [kind]: "account" (shared by an account), "org" (of an
 * org this device did not join, a claim of the server) or "problem" (not checked, see [problem]).
 */
data class WaitingVault(
    val id: String,
    val kind: String,
    val ownerId: String,
    /** The contact's name, "" for an account that is no contact. */
    val ownerName: String,
    val safetyNumber: String,
    val role: String,
    /** An error code, "" without one. */
    val problem: String,
)

/** A page of waiting vaults; [next] "" at the end. */
data class WaitingPage(val vaults: List<WaitingVault>, val next: String)

/**
 * An account this device pinned (spec/02 PN-1): [pin] is "verified", "tofu" or "seen", [verifiedAt] "" without a
 * comparison; [safetyNumber] has 12 groups of 5 digits.
 */
data class Contact(val id: String, val name: String, val pin: String, val verifiedAt: String, val safetyNumber: String)

/**
 * What the server shows for a contact: [status] is "current", "key-changed", "forked" or "uncomparable". [servedNumber]
 * is the safety number of another key, "" without one; [resolution] the hash of the entry that resolves a fork, "" without.
 */
data class ContactCheck(
    val status: String,
    val servedNumber: String = "",
    val forkSeq: Long = 0,
    val resolution: String = "",
    val resolutionSeq: Long = 0,
)

/**
 * Names an account or a group. A bare id must not: an org's admins choose the id of a group, so it can equal that of an
 * account or of a group in another org.
 */
sealed interface HolderKey {
    data class Person(val accountId: String) : HolderKey
    data class Group(val orgId: String, val groupId: String) : HolderKey
}

/** Who can get or lose a vault. */
sealed interface Holder {
    val key: HolderKey
}

/** Another account that holds a vault, or one that can be added ([role] "" then); [until] "" for a permanent grant. */
data class VaultMember(
    val id: String,
    val name: String,
    val pin: String,
    val role: String = "",
    val until: String = "",
) : Holder {
    override val key get() = HolderKey.Person(id)
}

/** A group of an org: [people] are its accounts without the own one, [holding] the ids of those with access. */
data class VaultGroup(
    val orgId: String,
    val id: String,
    val name: String,
    val org: String,
    val people: List<VaultMember>,
    val holding: List<String>,
) : Holder {
    override val key get() = HolderKey.Group(orgId, id)
}

/**
 * Who holds the vault [id]. [owner] is "" for a vault of the own account; [manage]: this account may change the access;
 * while [machines] read the vault no account can be added.
 */
data class VaultAccess(
    val id: String,
    val name: String,
    val owner: String,
    val manage: Boolean,
    val role: String,
    val machines: Int,
    val members: List<VaultMember>,
    val candidates: List<VaultMember>,
    val groups: List<VaultGroup>,
    /** An org owns the vault: its members ask for access with the id. */
    val ofOrg: Boolean = false,
) {
    val canAdd: Boolean get() = manage && machines == 0

    /** The accounts that can be added, and the groups with members who do not hold the vault yet. */
    val addable: List<Holder> get() = candidates + groups.filter { it.holding.size < it.people.size }
}

/** Changes of removed accounts that wait for a confirmation; [unknown]: whether there are any could not be checked. */
data class RemovalPreview(val changes: List<WaitingChange>, val unknown: Boolean)

/**
 * An item that a removed account could read; for an SSH key [line] is what to remove from every authorized_keys, and
 * [keyType] "" if the key could not be read.
 */
data class ExposedItem(
    val title: String,
    val type: String,
    val keyType: String = "",
    val fingerprint: String = "",
    val line: String = "",
)

/** A change of [account] number [seq]; [type] is the kind of a change to who holds the vault, "" for one to its items. */
data class WaitingChange(val seq: Long, val account: String, val type: String = "")

/** What the release of a waiting vault accepts: [new] of the [changes] were never seen here. Not [allowed]: another admin must. */
data class VaultRelease(
    val accounts: List<String>,
    val entries: List<WaitingChange>,
    val changes: List<WaitingChange>,
    val new: Long,
    val allowed: Boolean,
)

/** A change of one version of the account with the names of who signed it. */
data class ForkChange(val change: AccountChange, val signers: String)

/** An authority that a resolution can remove; [kind] is "device", "passkey", "recovery" or "emergency". */
data class ForkSigner(val id: String, val name: String, val kind: String)

/**
 * The two versions of the account since they part. [resolved]: another device cleaned the server's up. [resolvable]: this one can,
 * and remove [signers].
 */
data class AccountFork(
    val since: String,
    val own: List<ForkChange>,
    val served: List<ForkChange>,
    val resolved: Boolean,
    val resolvable: Boolean,
    val signers: List<ForkSigner>,
)

/** An entry of the log of a vault or an org; [subject] is whose access it changes, "" for other entries. */
data class LogChange(val type: String, val subject: String, val signers: String, val at: String)

/**
 * A difference in rights: "role", "emergency", "only-own", "group", "manager", "threshold", "policy" or "underquorum"; for a group
 * [detail] is its name, for a policy the setting, whose new value is [name] in [LogFork.carried].
 */
data class ForkFact(val kind: String, val name: String, val detail: String)

/**
 * The two versions of a vault or an org; [served] is null if the server's ends before. [forged] entries count with the server's
 * version although a removed device may have made them, [suspect] changes of items do not. [incomplete]: more may be missing here.
 */
data class LogFork(
    val org: Boolean,
    /** The last entry of both versions, to compare with other members. */
    val ownHead: String,
    val servedHead: String,
    val own: List<LogChange>,
    val served: LogChange?,
    val lost: List<ForkFact>,
    val carried: List<ForkFact>,
    val readmitted: List<WaitingChange>,
    val forged: Int,
    val suspect: Int,
    val incomplete: Boolean,
    /** An admin resolved it: [resolvedBy]. */
    val resolved: Boolean,
    val resolvedBy: String,
    /** The own account may resolve it, also after somebody did. */
    val resolvable: Boolean,
    val threshold: Long,
) {
    /** This device is to resolve it. */
    val open: Boolean get() = resolvable && !resolved

    /** Others have to approve: this device only proposes it and takes over nothing. */
    val proposes: Boolean get() = open && threshold > 1
}

/** What came of an upload; [problem] is the code of the sync after it. */
data class Reuploaded(val uploaded: Int, val failed: List<ReuploadFailure>, val problem: String)

/** What the server did not take: a vault or org, "" for the account, and why. */
data class ReuploadFailure(val name: String, val code: String)

/**
 * The open request of an alert; [hash] names exactly what the alert showed. [until] is the end that was asked for, or that a
 * yes to an emergency request gives. [unmatched]: an emergency request without a setup, by which nobody gets in.
 */
data class AccessRequest(
    val vaultId: String,
    val requestId: String,
    val hash: String,
    val accountId: String,
    val role: String,
    val until: String,
    val unmatched: Boolean = false,
)

/** An open request of the own account. */
data class OwnAccessRequest(
    val vaultId: String,
    val emergency: Boolean,
    val role: String,
    val until: String,
    val reason: String,
)

/** An access record of the server; [who] is an account, or a machine by its short id. */
data class VaultRead(val at: String, val who: String, val machine: Boolean, val kind: String, val title: String)

/** An org of the account; [role] is "owner", "admin", "member" or "waiting" (for the admission). */
data class Org(val id: String, val name: String, val role: String)

/** A member of an org, or an applicant ([role] and [pin] "" then). [pin] is "me" for the own account. */
data class OrgMember(val id: String, val name: String, val role: String = "", val pin: String = "", val devices: Int = 0)

/** A group of an org; [members] and [managers] are account ids. */
data class OrgGroup(val id: String, val name: String, val members: List<String>, val managers: List<String>) {
    /** False for a group that another admin made: the start of its id stands for a name here. */
    val named: Boolean get() = !id.startsWith(name)
}

/** A setting of the policy that a proposal changes; a value is "" where it is not set. */
data class PolicyChange(val key: String, val old: String, val new: String)

/**
 * A change of an org that needs more signatures (spec/13 QR-4). [status] is "open", "stale", "expired" or "invalid"; [kind]
 * names the change, whose fields are set, "other" one that the core cannot show and "" an unreadable one. [keyState] is
 * "pinned", "differs" or "unpinned"; [forged] counts the signatures that do not hold.
 */
data class Proposal(
    val id: String,
    val status: String,
    val kind: String,
    val member: String = "",
    val accountId: String = "",
    val key: String = "",
    val keyState: String = "",
    val oldRole: String = "",
    val role: String = "",
    val oldThreshold: Long = 0,
    val threshold: Long = 0,
    val settings: List<PolicyChange> = emptyList(),
    val seq: Long = 0,
    val hash: String = "",
    val type: String = "",
    val approvers: List<String> = emptyList(),
    val needed: Long = 0,
    val forged: Int = 0,
    val expiresAt: String = "",
    val approvedByMe: Boolean = false,
) {
    /** Only a change that this app shows in full may be signed (spec/03 QU-4). */
    val approvable: Boolean get() = status == "open" && !approvedByMe && kind in SHOWN

    private companion object {
        val SHOWN = setOf("set-role", "remove-member", "add-member", "set-threshold", "set-policy", "resolve-fork")
    }
}

/**
 * An org that admitted the account. [applicants] redeemed an invitation and wait, [invited] counts the invitations nobody
 * used. While [stuck] names accounts whose changes nobody can confirm (spec/03 AN-4), the org cannot be changed.
 */
data class OrgView(
    val id: String,
    val name: String,
    val role: String,
    val members: List<OrgMember>,
    val groups: List<OrgGroup> = emptyList(),
    val applicants: List<OrgMember> = emptyList(),
    val invited: Int = 0,
    val proposals: List<Proposal> = emptyList(),
    val stuck: List<String> = emptyList(),
) {
    /** This account may change the org now. */
    val manage: Boolean get() = role in setOf("owner", "admin") && stuck.isEmpty()

    fun mayEdit(g: OrgGroup): Boolean =
        manage || (stuck.isEmpty() && members.any { it.pin == "me" && it.id in g.managers })
}

/** The outcome of a change that may need several signatures: [done], or [approvals] of [needed] (spec/13 QR-6). */
data class Approval(val done: Boolean, val approvals: Int, val needed: Long)

/** An org after its invitation was redeemed; [owner] is the account to compare, null for an org known from before. */
data class OrgJoined(val orgId: String, val name: String, val owner: Contact?)

/**
 * The emergency access (spec/12): the own one, null without; the accounts that chose this one as a trustee; and the open
 * requests. [incomplete]: the server lists more than the core reads.
 */
data class EmergencyView(
    val setup: EmergencySetup? = null,
    val trusts: List<EmergencyTrust> = emptyList(),
    val requests: List<EmergencyRequest> = emptyList(),
    val incomplete: Boolean = false,
)

/** [threshold] of the [trustees] (names) open the account together after [waitDays], once they hold their shares ([ready]). */
data class EmergencySetup(val trustees: List<String>, val threshold: Int, val waitDays: Int, val ready: Boolean)

/** An account whose trustee this one is; [threshold] is 0 if its terms could not be checked. */
data class EmergencyTrust(val id: String, val name: String, val threshold: Int, val waitDays: Int)

/**
 * A request; [state] is "own" (against this account), "mine" (made by it), "waiting" (until [releaseAt]), "ready" (to
 * approve), "released", "unchecked" or "invalid". [shares] of the [needed] ones are there for "mine", [needed] is 0 if
 * unknown.
 */
data class EmergencyRequest(
    val id: String,
    /** Names the request behind the id for [Backend.approveEmergency]. */
    val hash: String,
    val state: String,
    val ownerId: String,
    val owner: String,
    val requester: String,
    val seen: String = "",
    val releaseAt: String = "",
    val shares: Int = 0,
    val needed: Int = 0,
)

/** A written backup: the [code] that opens it, stored nowhere, and the names of the vaults [left] out. */
data class Backup(val code: String, val left: List<String>) {
    override fun toString(): String = "Backup(redacted)"
}

/** The sheet of a new set of recovery codes, shown once; [replaces] is the number of codes that stop working. */
data class RecoverySheet(
    val codes: List<String>,
    val server: String,
    val handle: String,
    val fingerprint: String,
    val rpId: String,
    val replaces: Int,
) {
    override fun toString(): String = "RecoverySheet(redacted)"
}

/** The answer to a code typed back: [stored], or the tries left (0: the set was dropped). */
data class CodeCheck(val stored: Boolean, val attemptsLeft: Int)

/** [head] and [own] name the history shown; own is "exact", "unwitnessed", "contradicted" or "unknown". */
data class AccountHistory(val head: String, val own: String, val entries: List<PastAuthority>)

/**
 * A device, passkey or set of [count] recovery codes that has access, or had it until [removedAt] ("" if it still has).
 * [kind] is "device", "passkey", "recovery" or "emergency"; [addedBy] is "" for the first device.
 */
data class PastAuthority(
    val name: String,
    val kind: String,
    val count: Int,
    val addedAt: String,
    val addedBy: String,
    val removedAt: String,
    val current: Boolean,
)

/** What removing a device does: the vaults [rotated] get new keys, and it could read [items]. */
data class DeviceRemoval(val rotated: List<String>, val items: Int, val registered: String = "")

data class Account(val handle: String, val server: String, val device: String)

/**
 * The answer to a deletion. Not [deleted]: [blockers] name the vaults and orgs to hand over first, [allowedFrom] the time from
 * which this device may ("" if that is not the reason). [localRemoved] is false if data stayed on the phone.
 */
data class Deletion(val deleted: Boolean, val blockers: List<String>, val allowedFrom: String, val localRemoved: Boolean)

data class Overview(
    val allCount: Int,
    val trashCount: Int,
    val securityAttention: Int,
    val vaults: List<Vault>,
    /** Entries of the notification area; [alarm] while a transparency alarm or a break-glass request stands. */
    val alerts: Int,
    val alarm: Boolean,
    /** Vaults that wait for the acceptance of their owner; [moreWaiting]: there are more. */
    val waiting: Int = 0,
    val moreWaiting: Boolean = false,
    /** The tags in use with the number of their items, the most used first. */
    val tags: List<Pair<String, Int>> = emptyList(),
    /** The places of the ways to sign in, by name. */
    val places: List<String> = emptyList(),
)

/** An entry of an account change: type, the kind of authority it adds or removes, and its name. */
data class AccountChange(val type: String, val kind: String, val subject: String)

/**
 * May the new key of [vault] name the end of changes that do not validate? [change] and [hash] are that end as the server
 * states it, [reason] is "malformed" (something that is no change) or "invalid" (a change that does not fit).
 */
data class BrokenChain(val id: String, val vault: String, val change: Long, val hash: String, val reason: String)

/**
 * An entry of the notification area; [decision] is "accept", "acknowledge", "end", "veto", "complete" or "" for a
 * condition.
 */
data class Alert(
    val id: String,
    val kind: String,
    val severity: String,
    val name: String,
    val vault: String,
    val detail: String,
    val changes: List<AccountChange>,
    val at: String,
    val until: String,
    val decision: String,
    /** For a contradicting vault: the last change this device accepted and the one its log names; "" for none. */
    val own: String = "",
    val named: String = "",
    /** The titles of the items in doubt. */
    val entries: List<String> = emptyList(),
    val request: AccessRequest? = null,
)

/** A co-signer (spec/20 CO-1): [keys] one per line; [invalid]: its relayed co-signature does not count (CO-4). */
data class Witness(
    val name: String,
    val keys: String,
    val postQuantum: Boolean,
    val invalid: Boolean,
    val size: Long,
    val at: String,
    val stale: Boolean,
)

data class Transparency(
    val on: Boolean,
    val size: Long,
    val witnessed: Long,
    val threshold: Int,
    val witnesses: List<Witness>,
    val stale: Int,
    /** The alarm kind ("rollback", "split", "conflict", "unlogged", "mismatch"), "" without one. */
    val alarm: String,
    val alarmAccount: String,
    val alarmSize: Long,
    val alarmOther: Long,
    /** Conflicts not acknowledged yet, and all conflicts kept as evidence. */
    val conflicts: Int,
    val allConflicts: Int,
    val ownStale: Boolean,
    /** The verdict on the own account log: "exact", "unwitnessed", "contradicted" or "unknown". */
    val own: String,
    val problem: String,
    val generation: Long = 1,
    /** Fewer witnesses must be post-quantum capable than by default (spec/20 CO-6). */
    val pqLow: Boolean = false,
)

/** A field of a draft: [value] null keeps the stored value of the existing field [id] (it never reaches the app). */
class DraftField(val id: String?, val kind: String, val label: String, val value: String?) {
    override fun toString(): String = "DraftField($kind, redacted)"
}

/** The input of create and update; [totpSecret] null keeps the stored secret, "" removes it. */
class ItemDraft(
    val type: String,
    val title: String,
    val notes: String,
    val urls: List<String>,
    val tags: List<String>,
    val fields: List<DraftField>,
    val totpSecret: String?,
    val signIn: List<SignInWay> = emptyList(),
) {
    override fun toString(): String = "ItemDraft($type, redacted)"
}

data class TrashedItem(
    val id: String,
    val title: String,
    val type: String,
    val trashedAt: String,
    val purgeAt: String,
    val writable: Boolean,
)

data class Version(val rev: Long, val by: String, val change: String, val changedPaths: List<String>, val current: Boolean)

data class History(val versions: List<Version>, val withheld: Boolean)

/** A change between two versions; a [secret] one has no values. */
data class DiffEntry(
    val id: String,
    val path: String,
    val fieldKind: String,
    val label: String,
    val kind: String,
    val secret: Boolean,
    val old: String,
    val new: String,
)

data class Settings(val idleLockMinutes: Int, val clipboardSeconds: Int)

data class Finding(val itemId: String, val title: String, val category: String, val detail: Long)

/** [registered] is the name in the account log when the user gave the device another one since, "" otherwise. */
data class DeviceInfo(
    val id: String, val name: String, val kind: String, val keyStorage: String, val current: Boolean, val registered: String = "",
)

data class SecurityReport(
    val exposed: Int,
    val reused: Int,
    val weak: Int,
    val old: Int,
    val totpCapable: Int,
    val passkeyCapable: Int,
    val recoveryRemaining: Int,
    val recoveryTotal: Int,
    val findings: List<Finding>,
    val devices: List<DeviceInfo>,
    val oneWay: Int = 0,
    val weakWay: Int = 0,
    /** Where the documented ways to sign in are, by name. */
    val places: List<Place> = emptyList(),
)

/** What the server reports about notifications (a claim, shown only). */
data class PushConfig(val enabled: Boolean, val origins: List<String>, val subscribed: Boolean)

enum class LockState { LOCKED, UNLOCKED }

/** What [VaultBackend.prepareSecurityKey] found: a key to use, none, or only ones the user did not allow. */
enum class KeyAccess { READY, MISSING, DENIED }

/** The error codes of the surface (vaultapp.Code); the message of a core error never reaches the app. */
enum class ErrorCode(val code: String) {
    LOCKED("locked"),
    NOT_FOUND("not-found"),
    INTEGRITY("integrity"),
    INVALID("invalid"),
    UNAVAILABLE("unavailable"),
    CANCELLED("cancelled"),
    UNLOCK_FAILED("unlock-failed"),
    WITHHELD("withheld"),
    QUOTA("quota"),
    UPDATE("update"),

    /** Not what was shown any more: an agent request (spec/23 AG-10), who holds a vault, or an org; nothing was done. */
    CHANGED("changed"),

    /** No device of the account opened a pairing window; start "Gerät hinzufügen" there first (spec/05 PR-11). */
    NO_PAIRING_WINDOW("no-pairing-window"),

    /** The client state of this device is gone; nothing was changed (spec/07 CS-23). */
    STATE_MISSING("state-missing"),

    /** Another process changed the client state; nothing was done and the call works again (spec/07 CS-4a). */
    STATE_CHANGED("state-changed"),

    /** The storage quota at the server is used up. */
    STORAGE_FULL("storage-full"),

    /** The server acknowledged a change and then did not serve it: the change is not in effect (spec/04 SY-9). */
    NOT_STORED("not-stored"),

    /** The server runs a generation of the transparency log that the user has not confirmed (spec/20 CL-1). */
    TREE_GENERATION("tree-generation"),

    /** Another member's device kept changing the vault meanwhile; the call may be repeated (spec/05 RV-9). */
    CONTESTED("contested"),

    /** The item changes that the server serves for the vault do not validate (spec/04 HD-12). */
    BROKEN_HEADS("broken-heads"),

    /** The own copy does not reach back far enough to compare it with the server (spec/03 FR-4). */
    NO_COPY("no-copy"),

    /** The account may not write in the vault any more; nothing was saved. The editor offers [Backend.saveToPersonal]. */
    WRITE_LOST("write-lost"),

    /** The new vault key after a removal has not arrived yet; nothing was saved, try again. */
    KEY_PENDING("key-pending"),

    /** Other devices changed the vault during every attempt; nothing was saved, try again. */
    VAULT_BUSY("vault-busy"),

    /** The policy of the vault's org allows no copies into another vault. */
    NO_COPIES("no-copies"),

    /** The change is saved, but the server did not serve it back yet: nothing is to be saved again. */
    SAVED_UNREAD("saved-unread"),

    /** The vault contradicts its log, so nothing is released from it (spec/04 HD-11). */
    VAULT_STOPPED("vault-stopped"),

    /** A new vault or contact cannot have this name: another one has it, or it is not allowed. */
    NAME_TAKEN("name-taken"),

    /** The server shows another key for a contact than the pinned one; nothing was done (spec/02 PN-3). */
    KEY_CHANGED("key-changed"),

    /** Too few owners and admins would be left to change the org later; nothing was changed (spec/03 OL-2). */
    TOO_FEW_ADMINS("too-few-admins"),

    /** The server uses another domain for passkeys than the one given (spec/02 RI-8). */
    RP_MISMATCH("rp-mismatch"),

    /** The security key wants its PIN; the call works again with it. */
    PIN_REQUIRED("pin-required"),
    PIN_INVALID("pin-invalid"),

    /** No key, several, no touch, or a key that refused or is blocked. */
    SECURITY_KEY("security-key"),
    KEY_UNSUITABLE("security-key-unsuitable"),

    /** Nobody vouches for the origin of the key (spec/05 SK-4a); nothing was added. */
    KEY_UNCONFIRMED("security-key-unconfirmed"),

    /** The key is a passkey of the account already. */
    KEY_ENROLLED("security-key-enrolled"),

    /** The key is no passkey of the account. */
    KEY_UNKNOWN("security-key-unknown"),
    KEY_BUSY("security-key-busy"),

    /** The account has no security key to sign in with (spec/05 SK-7). */
    NO_ACCOUNT_KEY("no-account-key"),

    /** The server does not offer what was asked for, such as links (spec/08 §7, spec/18 §7). */
    NOT_OFFERED("not-offered"),

    /** The address of a link is none that the server would mail to (spec/18 MC-3). */
    MAIL_ADDRESS("mail-address"),

    /** The server mails no codes, so it takes no link with an address (spec/18 MC-16). */
    NO_MAIL("no-mail"),

    /** The org wants a login at its identity provider first (spec/24 IP-8b). */
    IDP_LOGIN("idp-login"),
    UNKNOWN("unknown");

    companion object {
        private val CODE = Regex("(?:^|: )([a-z]+(?:-[a-z]+)*)$")
        private const val MAX_CODE = 40

        /** The code at the end of the message of an exception from the bindings, "" if it does not end with one. */
        fun raw(message: String?): String =
            CODE.find(message.orEmpty())?.groupValues?.get(1)?.takeIf { it.length <= MAX_CODE }.orEmpty()

        /** Maps the message of an exception from the bindings (the code, possibly after a class-name prefix). */
        fun of(message: String?): ErrorCode {
            if (message == null) return UNKNOWN
            return entries.firstOrNull { message == it.code || message.endsWith(": " + it.code) } ?: UNKNOWN
        }
    }
}

/** A failed call; [raw] is the code as the core gave it, which tells more when this app does not know it (UNKNOWN). */
class BackendException(val code: ErrorCode, val raw: String = code.code) : Exception(code.code)

/** Whether this installation holds a device ("ready"), none yet ("new") or a pairing waits ("pairing"). */
data class Setup(val kind: String, val keyStore: String, val code: String)

data class SyncStatus(
    val state: String,
    val lastSync: String,
    val problem: String,
    val device: String,
    val failedVaults: Int,
    val maintenancePending: Boolean,
    /** The app reads its own validated copy (server unreachable or forked at unlock, spec/07 CS-19): read-only. */
    val localCopy: Boolean = false,
)

data class ItemSummary(
    val id: String,
    val title: String,
    val subtitle: String,
    val type: String,
    val badges: List<String>,
    val copyFieldId: String,
)

data class FieldView(
    val id: String,
    val kind: String,
    val label: String,
    val concealed: Boolean,
    val value: String,
)

/** A way to sign in outside the item (spec/04 IT-16); [where] is the user's name of the place, "" without one. */
data class SignInWay(val kind: String, val where: String)

/** A place of ways to sign in, such as a security key, with the logins that have one there. */
data class Place(val name: String, val logins: List<PlacedLogin>)

/** [only]: the login has no way elsewhere. */
data class PlacedLogin(val itemId: String, val title: String, val kinds: List<String>, val only: Boolean)

data class ItemDetail(
    val id: String,
    val title: String,
    val type: String,
    val urls: List<String>,
    val fields: List<FieldView>,
    val notes: String,
    val tags: List<String>,
    val hasTotp: Boolean,
    val passkeyRpId: String,
    val vaultId: String = "",
    val attachments: List<AttachmentInfo> = emptyList(),
    val signIn: List<SignInWay> = emptyList(),
)

data class TotpCode(val code: String, val period: Long, val validUntilMillis: Long)

/** The target of an autofill request (spec/04 AF-1): a web origin vouched for by a trusted browser, or an app. */
sealed class AutofillTarget {
    data class Web(val origin: String) : AutofillTarget()
    data class App(val packageName: String) : AutofillTarget()
}

/** A login that matches an autofill target: no secret (AF-6). */
data class Candidate(val itemId: String, val title: String, val username: String)

/** The credential of the login the user picked. */
class Login(val username: String, val password: String) {
    override fun toString(): String = "Login(redacted)"
}
