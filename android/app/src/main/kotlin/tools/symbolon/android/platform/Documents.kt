package tools.symbolon.android.platform

import android.content.ContentResolver
import android.net.Uri
import android.provider.DocumentsContract
import android.provider.OpenableColumns

/**
 * Documents of the Storage Access Framework for attachments (OI-89): the user picks a document to attach or
 * creates one to save into; the app holds no storage permission. The core gets the opened document as a file
 * descriptor ([open]) and closes it; the contents never pass through Kotlin.
 */
class Documents(private val resolver: ContentResolver) {
    /** Opens [uri] ("r" or "w") and detaches its descriptor for the core; -1 when it cannot be opened. */
    fun open(uri: Uri, mode: String): Int =
        try {
            resolver.openFileDescriptor(uri, mode)?.detachFd() ?: -1
        } catch (_: Exception) {
            -1
        }

    /** The display name of [uri], "" without one (the core keeps only the base name). */
    fun name(uri: Uri): String =
        try {
            resolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
                if (c.moveToFirst()) c.getString(0).orEmpty() else ""
            }.orEmpty()
        } catch (_: Exception) {
            ""
        }

    /** Deletes a document the app created (a save that failed leaves no partial file). */
    fun delete(uri: Uri) {
        try {
            DocumentsContract.deleteDocument(resolver, uri)
        } catch (_: Exception) {
            // The provider refuses: the partial document stays; the message says the save failed.
        }
    }
}
