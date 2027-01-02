package space.symbolon.android.core

import kotlinx.serialization.Serializable

/* Moving and copying items to another vault and to the trash, several at once (spec/04 §5.1; internal/vaultapp/transfer.go). */

/** A selected item that stays: [reason] is "there", "read-only", "no-copies", "stopped" or "unsupported". */
@Serializable
data class StayingItem(val id: String, val title: String, val reason: String)

/** A vault with the number of items that leave it. */
@Serializable
data class SourceVault(val vaultId: String, val name: String, val count: Int)

@Serializable
data class VaultReader(val id: String, val name: String)

/** What a move breaks and the user sets up again: [kind] is "agent", "ssh-key", "auto-type" or "machines". */
@Serializable
data class SetupAgain(val kind: String, val name: String)

/** What a transfer to one vault would do. */
@Serializable
data class TransferTarget(
    val vaultId: String,
    val name: String,
    /** Name of the org ([ofOrg]) or the other account that owns the vault, "" for the own account. */
    val owner: String,
    val ofOrg: Boolean,
    /** Why nothing can go there, a [StayingItem.reason]; "" if something can. */
    val blocked: String,
    /** The calls of [VaultBackend.transferItems], one after the other, each with its items. */
    val steps: List<List<String>> = emptyList(),
    /** Goes back with every step: if anybody else reads the vault by then, nothing is written ([ErrorCode.CHANGED]). */
    val shown: List<String> = emptyList(),
    /** The accounts that read the vault besides the own one, and the number of machines. */
    val readers: List<VaultReader> = emptyList(),
    val machines: Int,
    /** Names of those who can let themselves in, in an emergency (spec/15 BG-1). */
    val emergency: List<String> = emptyList(),
    /** When the own access ends, "" for never. */
    val until: String = "",
    /** The org lets nothing out of the vault. */
    val noReturn: Boolean,
    val setup: List<SetupAgain> = emptyList(),
    val stays: List<StayingItem> = emptyList(),
    val sources: List<SourceVault> = emptyList(),
    /** Names of the accounts that do not have the items afterwards. */
    val losers: List<String> = emptyList(),
)

/** [readOnly]: the items can only be copied, which the plan is then for. [targets] has every other vault. */
@Serializable
data class TransferPlan(val readOnly: Boolean, val targets: List<TransferTarget> = emptyList())

/**
 * Where an item is after a step: [place] is "target" (done), "source", "both", "newer" (in both, the newer one at the old place),
 * "unknown" (at the old place and probably in the target) or "gone" (not at the old place any more). [open]: the same step again
 * brings it to its end.
 */
@Serializable
data class TransferredItem(val id: String, val place: String, val open: Boolean = false)

/** [items] has every item of the step; [code] is what broke it off, or "". */
@Serializable
data class TransferResult(val items: List<TransferredItem> = emptyList(), val code: String, val retry: Boolean)

/** What the trash takes away. */
@Serializable
data class TrashPlan(
    val items: List<String> = emptyList(),
    val stays: List<StayingItem> = emptyList(),
    val sources: List<SourceVault> = emptyList(),
    val losers: List<String> = emptyList(),
)

/** An item that could not go to the trash, with the error code. */
@Serializable
data class KeptItem(val id: String, val title: String, val code: String)

@Serializable
data class TrashResult(val kept: List<KeptItem> = emptyList())
