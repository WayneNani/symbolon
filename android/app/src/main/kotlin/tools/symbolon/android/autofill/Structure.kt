package tools.symbolon.android.autofill

import android.app.assist.AssistStructure
import android.view.View
import android.view.autofill.AutofillId

/**
 * Flattens an AssistStructure into [FormNode]s in document order. The web domain and scheme of a node are those
 * of the nearest node above it that has one (browsers set them on the web view or frame, not on each input).
 */
object Structure {
    fun nodes(structure: AssistStructure): List<FormNode<AutofillId>> {
        val out = mutableListOf<FormNode<AutofillId>>()
        for (i in 0 until structure.windowNodeCount) {
            walk(structure.getWindowNodeAt(i).rootViewNode, null, null, out)
        }
        return out
    }

    /** The text values of the nodes [ids] (what the user typed, for a save request); absent ids are missing. */
    fun values(structure: AssistStructure, ids: Set<AutofillId>): Map<AutofillId, String> {
        val out = mutableMapOf<AutofillId, String>()
        fun visit(n: AssistStructure.ViewNode) {
            val id = n.autofillId
            if (id != null && id in ids) n.autofillValue?.takeIf { it.isText }?.let { out[id] = it.textValue.toString() }
            for (i in 0 until n.childCount) visit(n.getChildAt(i))
        }
        for (i in 0 until structure.windowNodeCount) visit(structure.getWindowNodeAt(i).rootViewNode)
        return out
    }

    private fun walk(
        n: AssistStructure.ViewNode,
        domain: String?,
        scheme: String?,
        out: MutableList<FormNode<AutofillId>>,
    ) {
        val d = n.webDomain?.takeIf { it.isNotEmpty() } ?: domain
        val s = if (n.webDomain.isNullOrEmpty()) scheme else n.webScheme
        val id = n.autofillId
        if (id != null && n.autofillType == View.AUTOFILL_TYPE_TEXT) {
            val html = n.htmlInfo
            val attrs = html?.attributes.orEmpty().associate { it.first.lowercase() to it.second }
            out += FormNode(
                id = id,
                autofillHints = n.autofillHints?.toList().orEmpty(),
                inputType = n.inputType,
                htmlTag = html?.tag,
                htmlType = attrs["type"],
                htmlAutocomplete = attrs["autocomplete"],
                idEntry = n.idEntry,
                hint = n.hint,
                webDomain = d,
                webScheme = s,
                isTextField = html == null || html.tag.equals("input", ignoreCase = true),
            )
        }
        for (i in 0 until n.childCount) walk(n.getChildAt(i), d, s, out)
    }
}
