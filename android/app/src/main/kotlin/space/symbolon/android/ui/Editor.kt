package space.symbolon.android.ui

import space.symbolon.android.core.DraftField
import space.symbolon.android.core.ItemDetail
import space.symbolon.android.core.ItemDraft
import space.symbolon.android.core.SignInWay

/** What the editor offers per item type; mirrors ui/src/backend/schema.ts (and typeSpecs in core/items). */
data class ItemSchema(val kinds: List<String>, val defaults: List<String>, val urls: Boolean, val totp: Totp) {
    enum class Totp { NONE, OPTIONAL, REQUIRED }
}

object Schemas {
    private val common = listOf("text", "hidden", "email", "phone", "date")

    /** The types the app creates and edits, in the order of the type menu (no files: they need attachments). */
    val types: Map<String, ItemSchema> = linkedMapOf(
        "login" to ItemSchema(listOf("username", "password", "pin") + common, listOf("username", "password"), true,
            ItemSchema.Totp.OPTIONAL),
        "note" to ItemSchema(common, emptyList(), false, ItemSchema.Totp.NONE),
        "totp" to ItemSchema(emptyList(), emptyList(), true, ItemSchema.Totp.REQUIRED),
        "card" to ItemSchema(listOf("card-holder", "card-number", "card-expiry", "card-cvv", "pin") + common,
            listOf("card-holder", "card-number", "card-expiry", "card-cvv"), false, ItemSchema.Totp.NONE),
        "identity" to ItemSchema(listOf("given-name", "family-name", "address", "company", "username") + common,
            listOf("given-name", "family-name", "email", "phone", "address"), false, ItemSchema.Totp.NONE),
        "ssh-key" to ItemSchema(listOf("ssh-private-key", "ssh-public-key", "passphrase") + common,
            listOf("ssh-public-key", "ssh-private-key", "passphrase"), false, ItemSchema.Totp.NONE),
        "api-key" to ItemSchema(listOf("api-key", "api-secret", "username") + common, listOf("api-key", "api-secret"),
            true, ItemSchema.Totp.NONE),
    )

    private val concealed = setOf("hidden", "password", "pin", "card-number", "card-cvv", "ssh-private-key",
        "passphrase", "api-key", "api-secret")

    /** Kinds whose values are concealed by default (the core decides per stored field). */
    fun concealed(kind: String) = kind in concealed

    /** Kinds edited over several lines. */
    fun multiline(kind: String) = kind == "ssh-private-key" || kind == "ssh-public-key" || kind == "address"
}

/**
 * A field in the editor. For an existing concealed field [value] is what the user typed: "" keeps the stored value,
 * which the editor never loads (like the desktop editor).
 */
class EditField(
    val key: Int,
    val id: String?,
    val kind: String,
    val label: String,
    val concealed: Boolean,
    val existing: Boolean,
    val value: String,
) {
    fun withValue(v: String) = EditField(key, id, kind, label, concealed, existing, v)
    fun withLabel(l: String) = EditField(key, id, kind, l, concealed, existing, value)

    /** Unchanged: the stored value stays in the core. */
    val keeps: Boolean get() = existing && concealed && value.isEmpty()

    override fun toString(): String = "EditField($key, $kind, redacted)"
    override fun equals(other: Any?): Boolean = other is EditField && other.key == key && other.id == id &&
        other.kind == kind && other.label == label && other.concealed == concealed && other.existing == existing &&
        other.value == value
    override fun hashCode(): Int = key
}

/** A key that the core makes for a new ssh-key item. */
data class NewSshKey(val kind: String = "ed25519", val comment: String = "")

/**
 * The state of the item editor: create (no [itemId]) or edit. Lists are typed as text (one URL per line, tags with
 * commas). [totp] is a new secret; for an item with a stored one, "" keeps it and [removeTotp] removes it.
 */
data class EditorState(
    val itemId: String?,
    val type: String,
    val vaultId: String,
    val title: String = "",
    val urls: String = "",
    val notes: String = "",
    val tags: String = "",
    /** The ways to sign in of a login; a note or another type has none. */
    val signIn: List<SignInWay> = emptyList(),
    val fields: List<EditField> = emptyList(),
    val totp: String = "",
    val totpStored: Boolean = false,
    val removeTotp: Boolean = false,
    val nextKey: Int = 100,
    /** The key to make; the item then has no fields of the user. Null for a pasted key and every other type. */
    val newKey: NewSshKey? = null,
    /** Why the draft cannot be saved yet, null when it can. */
    val problem: String? = null,
    /** The vault takes no changes from this account any more: the screen offers the personal vault. */
    val lost: Boolean = false,
    /** The item as it is stored, null for a new one: what the user did not change is written back exactly so. */
    val stored: ItemDetail? = null,
) {
    val schema: ItemSchema get() = Schemas.types[type] ?: ItemSchema(Schemas.types.getValue("note").kinds,
        emptyList(), false, ItemSchema.Totp.NONE)

    /** Another type for a new item: its default fields replace the current ones. */
    fun withType(t: String): EditorState {
        if (itemId != null || t !in Schemas.types) return this
        val defaults = Schemas.types.getValue(t).defaults
        return copy(type = t, fields = defaults.mapIndexed { i, k -> newField(k, nextKey + i) },
            nextKey = nextKey + defaults.size, newKey = if (t == "ssh-key") NewSshKey() else null, problem = null)
    }

    fun addField(kind: String) = copy(fields = fields + newField(kind, nextKey), nextKey = nextKey + 1)
    fun removeField(key: Int) = copy(fields = fields.filter { it.key != key })
    fun setField(key: Int, value: String) = copy(fields = fields.map { if (it.key == key) it.withValue(value) else it })
    fun setLabel(key: Int, label: String) = copy(fields = fields.map { if (it.key == key) it.withLabel(label) else it })

    fun addWay() = copy(signIn = signIn + SignInWay("security-key", ""))
    fun removeWay(i: Int) = copy(signIn = signIn.filterIndexed { j, _ -> j != i })
    fun setWay(i: Int, way: SignInWay) = copy(signIn = signIn.mapIndexed { j, w -> if (j == i) way else w })

    /** The tags of [known] that the field does not name; one with a comma would become two in it. */
    fun unusedTags(known: List<String>) = known.filter { ',' !in it } - parseTags(tags, emptyList()).toSet()
    fun addTag(tag: String) = copy(tags = (parseTags(tags, emptyList()) + tag).joinToString(", "))

    /** The draft to write, or the reason it cannot be written (German, shown in the editor). */
    fun draft(): Result {
        if (title.isBlank()) return Result.Problem("Bitte einen Titel eingeben.")
        val s = schema
        val secret: String? = when {
            s.totp == ItemSchema.Totp.NONE -> null
            removeTotp && s.totp == ItemSchema.Totp.OPTIONAL -> ""
            totp.isNotBlank() -> totp.trim()
            s.totp == ItemSchema.Totp.REQUIRED && !totpStored ->
                return Result.Problem("Bitte den Einmalcode-Schlüssel eingeben.")
            else -> null
        }
        val draftFields = fields.map {
            if (it.keeps) DraftField(it.id, it.kind, it.label, null) else DraftField(null, it.kind, it.label, it.value)
        }
        val urlList = when {
            stored != null && urls == urlText(stored.urls) -> stored.urls
            s.urls -> urls.lines().map { it.trim() }.filter { it.isNotEmpty() }
            else -> emptyList()
        }
        val name = if (title == stored?.title) title else title.trim()
        return Result.Ok(ItemDraft(type, name, notes, urlList, parseTags(tags, stored?.tags.orEmpty()), draftFields,
            secret, if (type == "login") signIn else emptyList(), stored?.versions ?: 0L))
    }

    sealed interface Result {
        class Ok(val draft: ItemDraft) : Result
        data class Problem(val text: String) : Result
    }

    override fun toString(): String = "EditorState($itemId, $type, redacted)"

    companion object {
        fun newField(kind: String, key: Int) = EditField(key, null, kind, "", Schemas.concealed(kind), false, "")

        /** A new item of type login in [vaultId]. */
        fun create(vaultId: String) = EditorState(null, "login", vaultId).withType("login")

        /** The editor of an existing item: concealed values stay empty (kept unless the user types a new one). */
        fun edit(item: ItemDetail) = EditorState(
            itemId = item.id, type = item.type, vaultId = item.vaultId, title = item.title,
            urls = urlText(item.urls), notes = item.notes, tags = tagText(item.tags),
            signIn = item.signIn,
            fields = item.fields.mapIndexed { i, f ->
                EditField(i, f.id, f.kind, f.label, f.concealed, true, if (f.concealed) "" else f.value)
            },
            totpStored = item.totp != null, stored = item,
        )

        private fun urlText(urls: List<String>) = urls.joinToString("\n")
        private fun tagText(tags: List<String>) = tags.joinToString(", ")

        /**
         * The tags in [text], separated by commas. A [stored] tag may contain a comma itself (an import, another
         * client): it stays one tag as long as its text is still there as a whole.
         */
        fun parseTags(text: String, stored: List<String>): List<String> {
            if (text == tagText(stored)) return stored
            val parts = splitTags(text)
            val whole = stored.filter { ',' in it }.sortedByDescending { it.length }.toMutableList()
            val tags = mutableListOf<String>()
            var i = 0
            while (i < parts.size) {
                val tag = whole.firstOrNull { splitTags(it) == parts.drop(i).take(splitTags(it).size) }
                if (tag != null) {
                    whole -= tag
                    tags += tag
                    i += splitTags(tag).size
                } else {
                    if (parts[i].isNotEmpty()) tags += parts[i]
                    i++
                }
            }
            return tags
        }

        private fun splitTags(text: String) = text.split(',').map { it.trim() }
    }
}
