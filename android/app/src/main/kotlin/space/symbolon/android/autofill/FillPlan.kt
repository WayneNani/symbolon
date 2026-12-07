package space.symbolon.android.autofill

import space.symbolon.android.core.Candidate

/**
 * What a keyboard offers for inline suggestions (Android 11+, `FillRequest.getInlineSuggestionsRequest`): it shows
 * at most [maxCount] suggestions, the i-th suggestion takes the i-th presentation spec and every further one the last
 * spec; [usable] says per spec, in the request's order, whether its style supports the inline UI version the app
 * draws with.
 */
data class InlineOffer(val maxCount: Int, val usable: List<Boolean>)

/**
 * One entry of a fill response (spec/04 AF-6, AF-7, AF-9): its text ([title] and, after the unlock, the user name as
 * [subtitle]), the login it stands for ([itemId], null for the unlock entry) and the index of the keyboard's
 * presentation spec it is shown inline with (null: dropdown only). An entry carries no secret; each one is behind
 * its own pick in [AutofillAuthActivity].
 */
data class FillEntry(val title: String, val subtitle: String?, val itemId: String?, val inlineSpec: Int?) {
    /** The single line of the dropdown: the title and, if there is one, the user name. */
    val label: String get() = if (subtitle == null) title else "$title · $subtitle"
}

/** Decides the entries of a fill response and where they are shown (spec/04 AF-9); no Android types, unit-tested. */
object FillPlan {
    /** The response of a locked app: one entry without any item's data (AF-7). */
    fun unlock(title: String, offer: InlineOffer?): FillEntry =
        FillEntry(title, null, null, inlineSlots(1, offer)?.single())

    /** One entry per candidate, in the core's order, with title and user name only (AF-6). */
    fun candidates(candidates: List<Candidate>, offer: InlineOffer?): List<FillEntry> {
        val slots = inlineSlots(candidates.size, offer)
        return candidates.mapIndexed { i, c ->
            FillEntry(c.title, c.username.ifEmpty { null }, c.itemId, slots?.get(i))
        }
    }

    /**
     * The presentation spec of each of [count] entries, or null when none of them is shown inline: without an inline
     * request, with more entries than the keyboard shows (the dropdown then lists them all, so no match becomes
     * unreachable: the platform shows no dropdown once one entry is inline), or when a spec an entry would take does
     * not support the inline UI.
     */
    fun inlineSlots(count: Int, offer: InlineOffer?): List<Int>? {
        if (offer == null || offer.usable.isEmpty() || count > offer.maxCount) return null
        val slots = List(count) { minOf(it, offer.usable.lastIndex) }
        return if (slots.all { offer.usable[it] }) slots else null
    }
}
