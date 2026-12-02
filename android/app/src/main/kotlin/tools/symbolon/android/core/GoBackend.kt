package tools.symbolon.android.core

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import tools.symbolon.mobile.App
import tools.symbolon.mobile.Clipboard
import tools.symbolon.mobile.KeyStore
import tools.symbolon.mobile.LockListener
import tools.symbolon.mobile.Mobile
import tools.symbolon.mobile.URLOpener

/** [VaultBackend] over the gomobile bindings of the core (`make android-aar`). */
class GoBackend(dir: String, keys: KeyStore, clipboard: Clipboard, urls: URLOpener) : VaultBackend {
    private val state = MutableStateFlow(LockState.LOCKED)
    override val lockState: StateFlow<LockState> = state.asStateFlow()

    private val app: App = call {
        Mobile.open(dir, keys, clipboard, urls, LockListener { s ->
            state.value = if (s == Mobile.StateUnlocked) LockState.UNLOCKED else LockState.LOCKED
        })
    }

    override fun setup(): Setup = call {
        val s = app.setup()
        Setup(s.kind, s.keyStore, s.code)
    }

    override fun unlock() = call { app.unlock() }

    override fun lock() = app.lock()

    override fun startPairing(server: String, handle: String, deviceName: String): String =
        call { app.startPairing(server, handle, deviceName) }

    override fun awaitPairing() = call { app.awaitPairing() }

    override fun cancelPairing() = call { app.cancelPairing() }

    override fun syncStatus(): SyncStatus = call { sync(app.syncStatus()) }

    override fun syncNow(): SyncStatus = call { sync(app.syncNow()) }

    private fun sync(s: tools.symbolon.mobile.SyncStatus) =
        SyncStatus(s.state, s.lastSync, s.problem, s.device, s.failedVaults.toInt(), s.maintenancePending, s.localCopy)

    override fun listItems(text: String): List<ItemSummary> = call {
        val l = app.listItems("all", "", text, "")
        (0 until l.len().toInt()).map { i ->
            val s = l.get(i.toLong())
            ItemSummary(s.id, s.title, s.subtitle, s.type, strings(s.badges), s.copyFieldID)
        }
    }

    override fun item(id: String): ItemDetail = call {
        val d = app.item(id)
        val fs = d.fields
        ItemDetail(
            id = d.id, title = d.title, type = d.type, urls = strings(d.urLs),
            fields = (0 until fs.len().toInt()).map { i ->
                val f = fs.get(i.toLong())
                FieldView(f.id, f.kind, f.label, f.concealed, f.value)
            },
            notes = d.notes, tags = strings(d.tags), hasTotp = d.hasTotp, passkeyRpId = d.passkeyRPID,
        )
    }

    override fun revealField(itemId: String, fieldId: String): String = call { app.revealField(itemId, fieldId) }

    override fun copyField(itemId: String, fieldId: String): Int = call { app.copyField(itemId, fieldId).toInt() }

    override fun totpCode(itemId: String): TotpCode = call {
        val c = app.totpCode(itemId)
        TotpCode(c.code, c.period, c.validUntil)
    }

    override fun copyTotpCode(itemId: String): Int = call { app.copyTotpCode(itemId).toInt() }

    override fun openUrl(itemId: String, index: Int) = call { app.openURL(itemId, index.toLong()) }

    override fun autofillCandidates(target: AutofillTarget): List<Candidate> = call {
        val (web, pkg) = parts(target)
        val l = app.autofillCandidates(web, pkg)
        (0 until l.len().toInt()).map { i ->
            val c = l.get(i.toLong())
            Candidate(c.itemID, c.title, c.username)
        }
    }

    override fun autofillLogin(itemId: String, target: AutofillTarget): Login = call {
        val (web, pkg) = parts(target)
        val l = app.autofillLogin(itemId, web, pkg)
        Login(l.username, l.password)
    }

    override fun pushConfig(): PushConfig = call {
        val c = app.pushConfig()
        PushConfig(c.enabled, c.origins.split(' ').filter { it.isNotEmpty() }, c.subscribed)
    }

    override fun registerPush(endpoint: String, p256dh: ByteArray, auth: ByteArray) =
        call { app.registerPush(endpoint, p256dh, auth) }

    override fun unregisterPush() = call { app.unregisterPush() }

    override fun pushReceived() = call { app.pushReceived() }

    private fun parts(t: AutofillTarget): Pair<String, String> = when (t) {
        is AutofillTarget.Web -> Pair(t.origin, "")
        is AutofillTarget.App -> Pair("", t.packageName)
    }

    private fun strings(l: tools.symbolon.mobile.StringList): List<String> =
        (0 until l.len().toInt()).map { l.get(it.toLong()) }

    /** Runs a call of the bindings and turns its exception into a [BackendException] with the code only. */
    private inline fun <T> call(f: () -> T): T =
        try {
            f()
        } catch (e: BackendException) {
            throw e
        } catch (e: Exception) {
            throw BackendException(ErrorCode.of(e.message))
        }
}
