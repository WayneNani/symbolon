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

    /** Grows whenever a question about damaged changes opens or closes; [brokenChain] is the open one. */
    val questions: StateFlow<Long>

    fun setup(): Setup
    fun unlock()
    fun lock()
    fun startPairing(server: String, handle: String, deviceName: String): String
    fun awaitPairing()
    fun cancelPairing()
    fun syncStatus(): SyncStatus
    fun syncNow(): SyncStatus
    fun listItems(text: String): List<ItemSummary>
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
     * then on. [ErrorCode.INVALID]: the name; [ErrorCode.INTEGRITY]: the server shows another key now.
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

    fun generatePassword(): String
    fun createItem(vaultId: String, draft: ItemDraft): String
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
    fun agentRequests(): List<AgentRequest>

    /**
     * Approves or denies the request shown, named by [id] and [hash]. [ErrorCode.CHANGED]: another request under the
     * id (nothing decided; show it anew); [ErrorCode.NOT_FOUND]: no longer open.
     */
    fun decideAgent(id: String, hash: String, approve: Boolean)

    /** The account's agents by name (spec/23 AG-5). */
    fun agents(): List<AgentInfo>

    /** Revokes an agent of [agents] at the server and moves its record to the trash. */
    fun revokeAgent(agentId: String)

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
)

/** A secret an agent may ask for: [secret] is "" for an item that is gone; [plain]: the agent may get the value itself. */
data class AgentSecretInfo(
    val handle: String,
    val secret: String,
    val destination: String,
    val plain: Boolean,
    val windowSeconds: Int,
)

/** An allow rule of an agent's secret (spec/23 AG-16): methods and a path pattern. */
data class AgentRule(val methods: List<String>, val path: String)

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

/** What a share link carries (like the desktop dialog): fields by id, the URLs, the notes, lifetime and views. */
class ShareDraft(
    val fieldIds: List<String>,
    val urls: Boolean,
    val notes: Boolean,
    val expiresHours: Int,
    val maxViews: Int,
    val password: String,
    val allowPrivateKey: Boolean,
) {
    override fun toString(): String = "ShareDraft(${fieldIds.size} fields, redacted)"
}

data class CreatedLink(val id: String, val expiresAt: String, val clearsAfterSeconds: Int)

data class ShareLinkInfo(
    val id: String,
    val state: String,
    val createdAt: String,
    val expiresAt: String,
    val maxViews: Int,
    val views: Int,
    val lastViewAt: String,
)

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

data class DeviceInfo(val name: String, val kind: String, val keyStorage: String, val current: Boolean)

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
)

/** What the server reports about notifications (a claim, shown only). */
data class PushConfig(val enabled: Boolean, val origins: List<String>, val subscribed: Boolean)

enum class LockState { LOCKED, UNLOCKED }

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

    /** The agent request under the id is not the one shown; nothing was decided (spec/23 AG-10). */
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
