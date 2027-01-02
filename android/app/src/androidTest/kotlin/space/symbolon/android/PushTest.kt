package space.symbolon.android

import android.app.Notification
import android.app.NotificationManager
import android.app.job.JobScheduler
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.util.Base64
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import space.symbolon.android.core.AgentHint
import space.symbolon.android.core.AgentRequest
import space.symbolon.android.core.LockState
import space.symbolon.android.core.VaultBackend
import space.symbolon.android.push.AgentNotification
import space.symbolon.android.push.PingVector
import space.symbolon.android.push.PushHandler
import space.symbolon.android.push.PushProblem
import space.symbolon.android.push.PushStatus
import space.symbolon.android.push.UnifiedPushActions
import space.symbolon.android.ui.FakeBackend
import space.symbolon.android.ui.MainActivity
import space.symbolon.android.ui.Texts

/**
 * The UnifiedPush connector (spec/17 §5, NT-22) against a distributor that is another app (FakeDistributor of the
 * test APK): real broadcasts in both directions, the real job scheduler and notifications, the app's own store.
 */
@RunWith(AndroidJUnit4::class)
class PushTest {
    private val app = Device.app
    private val store = app.pushStore
    private val jobs = app.getSystemService(JobScheduler::class.java)
    private val notifications = app.getSystemService(NotificationManager::class.java)
    private val fake = FakeBackend()
    private lateinit var core: VaultBackend

    /** What the distributor received from the app, in order. */
    private val seen = LinkedBlockingQueue<Intent>()
    private val receiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            seen += intent
        }
    }

    @Before
    fun setUp() {
        core = Device.replaceBackend(fake)
        app.registerReceiver(receiver, IntentFilter("space.symbolon.testapp.SEEN"), Context.RECEIVER_EXPORTED)
        // A freshly installed app gets no broadcasts until it ran once.
        Device.shell("cmd package unstop ${Device.TEST_APP}")
        assertEquals(PushStatus.WAITING, app.pushController.enable())
        val registration = next(UnifiedPushActions.REGISTER)
        assertEquals(store.token, registration.getStringExtra("token"))
        assertEquals("the app's identity", app.packageName, registration.getStringExtra("from"))
    }

    @After
    fun tearDown() {
        val registered = store.token
        app.pushController.disable()
        try {
            if (registered != null) assertEquals(registered, next(UnifiedPushActions.UNREGISTER).getStringExtra("token"))
            // A sync still under way would post its notification into the next test.
            Device.awaitTrue("the sync jobs end") { jobs.allPendingJobs.all { it.minLatencyMillis > 0 } }
        } finally {
            cleanUp()
        }
    }

    private fun cleanUp() {
        app.unregisterReceiver(receiver)
        jobs.cancelAll()
        notifications.cancelAll()
        Device.replaceBackend(core)
    }

    private fun next(action: String): Intent {
        val i = seen.poll(20, TimeUnit.SECONDS) ?: throw AssertionError("the distributor got no $action")
        assertEquals(action, i.getStringExtra("action"))
        return i
    }

    /** The distributor sends the app [action] with [extras] and [token]. */
    private fun send(action: String, vararg extras: Pair<String, String?>, token: String? = store.token,
        message: ByteArray? = null) {
        val i = Intent("space.symbolon.testapp.RELAY").setPackage(Device.TEST_APP)
            .putExtra("relay", action).putExtra("token", token).putExtra("bytesMessage", message)
        extras.forEach { (k, v) -> i.putExtra(k, v) }
        app.sendBroadcast(i)
    }

    /** A valid endpoint with an id: its ACK proves that the app has handled every broadcast before it. */
    private fun endpointAcknowledged(id: String) {
        send(UnifiedPushActions.NEW_ENDPOINT, "endpoint" to ENDPOINT, "id" to id)
        val ack = next(UnifiedPushActions.MESSAGE_ACK)
        assertEquals(id, ack.getStringExtra("id"))
        assertEquals(store.token, ack.getStringExtra("token"))
        assertEquals(ENDPOINT, store.endpoint)
        assertEquals(PushStatus.ACTIVE, app.pushController.status())
    }

    @Test
    fun anEndpointSurvivesLateFailuresAndForeignBroadcasts() {
        endpointAcknowledged("1")
        val token = store.token
        send(UnifiedPushActions.REGISTRATION_FAILED, "reason" to "NETWORK")
        send(UnifiedPushActions.TEMP_UNAVAILABLE, "useDistributor" to "org.example.other")
        send(UnifiedPushActions.UNREGISTERED, token = "foreign")
        send(UnifiedPushActions.NEW_ENDPOINT, "endpoint" to "https://foreign.example.org", "id" to "2", token = "foreign")
        // Beyond the limits of the app (1000 characters, 4096 bytes), but both together well within the buffer Android has
        // for the broadcasts of a process (about 500 KB): beyond that it kills the app instead of delivering them.
        send(UnifiedPushActions.NEW_ENDPOINT, "endpoint" to "https://" + "x".repeat(20_000), "id" to "3")
        send(UnifiedPushActions.MESSAGE, "id" to "4", message = ByteArray(20_000))
        endpointAcknowledged("5")
        assertEquals("a failure that counted would have changed the token", token, store.token)
    }

    @Test
    fun aFailedRegistrationTakesANewTokenAndRetriesWithBackoff() {
        for ((reason, problem) in listOf("VAPID_REQUIRED" to PushProblem.VAPID_REQUIRED,
            "ACTION_REQUIRED" to PushProblem.ACTION_REQUIRED, "NETWORK" to PushProblem.RETRY,
            "INTERNAL_ERROR" to PushProblem.RETRY, null to PushProblem.RETRY)) {
            val spent = store.token
            val attempts = store.attempts
            send(UnifiedPushActions.REGISTRATION_FAILED, "reason" to reason)
            Device.awaitTrue("new token after $reason") { store.token != spent }
            Device.awaitTrue("$problem after $reason") { store.problem == problem }
            if (problem == PushProblem.RETRY) {
                val delay = PushHandler.backoff(attempts + 1)
                Device.awaitTrue("retry in $delay ms") { jobs.allPendingJobs.singleOrNull()?.minLatencyMillis == delay }
            } else {
                assertEquals(emptyList<Any>(), jobs.allPendingJobs)
            }
        }
        // The backoff is over: the job registers the new token, and only that.
        store.retryAt = 0
        Device.shell("cmd jobscheduler run -f ${app.packageName} ${jobs.allPendingJobs.single().id}")
        assertEquals(store.token, next(UnifiedPushActions.REGISTER).getStringExtra("token"))
        endpointAcknowledged("1")
    }

    /** The distributor ends the registration and names another one (the test APK): the app does not go there (NT-6a). */
    @Test
    fun anUnregisteredAppDoesNotFollowToAnotherDistributor() {
        endpointAcknowledged("1")
        store.distributor = "org.example.gone"
        send(UnifiedPushActions.UNREGISTERED, "useDistributor" to Device.TEST_APP)
        Device.awaitTrue("UNREGISTERED") { store.problem == PushProblem.UNREGISTERED }
        assertNull(store.token)
        assertNull(store.endpoint)
        InstrumentationRegistry.getInstrumentation().waitForIdleSync() // the receiver has returned
        app.distributor.acknowledge(Device.TEST_APP, "none", "last")
        assertEquals("last", next(UnifiedPushActions.MESSAGE_ACK).getStringExtra("id"))
    }

    /** From the encrypted ping to the notification: locked nothing but "something new", unlocked the agent's request. */
    @Test
    fun aPingSyncsAndNotifies() {
        val assets = InstrumentationRegistry.getInstrumentation().context.assets
        val ping = PingVector(assets.open("webpush.json").reader().readText())
        store.keys = ping.keys

        // Waits for the text, not for any notification: a sync job of the test before may still post one.
        fun pinged(id: String, text: String) {
            send(UnifiedPushActions.MESSAGE, "id" to id, message = ping.body)
            assertEquals(id, next(UnifiedPushActions.MESSAGE_ACK).getStringExtra("id"))
            Device.awaitTrue("notification “$text”") {
                notifications.activeNotifications.any { it.notification.extras.getString("android.text") == text }
            }
        }

        fake.agents = listOf(FakeBackend.proxyRequest)
        pinged("1", "Es gibt Neues. Zum Abgleichen entsperren.")
        assertEquals("synced while locked", 0, fake.pushes)
        fake.lockState.value = LockState.UNLOCKED
        pinged("2", Texts.agentNotificationText(AgentHint("claude-ci", "Forgejo token", "api.forgejo.example.org",
            "Release-Tag v1.4.0 pushen", "K7F3-QX9M")))
        val n = notifications.activeNotifications.first { it.id == 2 }.notification
        assertEquals(Notification.VISIBILITY_PRIVATE, n.visibility)
        assertEquals(Texts.AGENT_NOTIFICATION, n.publicVersion.extras.getString("android.text"))
        assertFalse(n.publicVersion.extras.toString().contains("K7F3-QX9M"))
        assertEquals("a tap leaves it until the app took it over", 0, n.flags and Notification.FLAG_AUTO_CANCEL)
        assertEquals("K7F3-QX9M", AgentNotification.confirm(app))
        AgentNotification.cancel(app, "R2D2-C3P0")
        assertEquals("the notification of another request stays", "K7F3-QX9M", AgentNotification.confirm(app))
        AgentNotification.cancel(app, "K7F3-QX9M")
        Device.awaitTrue("no notification, no code") { AgentNotification.confirm(app) == null }
    }

    /** Two open requests: a tap shows the one of the notification; reading another notification changes nothing. */
    @Test
    fun theTapShowsTheRequestOfTheNotification() {
        fun notified(r: AgentRequest) = AgentHint(r.agent, r.handle, r.destination, r.purpose, r.confirm).also {
            AgentNotification.show(app, it)
            Device.awaitTrue("notification") { AgentNotification.confirm(app) == r.confirm }
            Device.shell("cmd statusbar expand-notifications")
            Device.awaitText(Texts.agentNotificationTitle(it))
        }
        fake.agents = listOf(FakeBackend.proxyRequest, FakeBackend.totpRequest)
        ActivityScenario.launch(MainActivity::class.java).use {
            Device.awaitText("Symbolon ist gesperrt")
            val first = notified(FakeBackend.totpRequest)
            Device.tap(Texts.agentNotificationTitle(first))
            Device.awaitTrue("closed shade") { Device.find(Texts.agentNotificationTitle(first)) == null }
            Device.tap("Entsperren")
            Device.awaitText(FakeBackend.totpRequest.confirm)
            Device.awaitTrue("taken over") { AgentNotification.confirm(app) == null }
            val other = notified(FakeBackend.proxyRequest)
            Device.shell("cmd statusbar collapse")
            Device.awaitTrue("closed shade") { Device.find(Texts.agentNotificationTitle(other)) == null }
            Device.awaitText(FakeBackend.totpRequest.confirm)
            notified(FakeBackend.proxyRequest)
            Device.tap(Texts.agentNotificationTitle(other))
            Device.awaitText(FakeBackend.proxyRequest.confirm)
        }
    }

    /** The hint table is kept encrypted under a Keystore key and read back; garbage and no table are none. */
    @Test
    fun theHintTableIsStoredEncrypted() {
        val table = "claude-ci".toByteArray()
        store.hints = table
        assertArrayEquals(table, store.hints)
        val prefs = app.getSharedPreferences("push", Context.MODE_PRIVATE)
        val stored = Base64.decode(prefs.getString("hints", null), Base64.NO_WRAP)
        assertFalse(String(stored, Charsets.ISO_8859_1).contains("claude-ci"))
        prefs.edit().putString("hints", Base64.encodeToString(ByteArray(40), Base64.NO_WRAP)).commit()
        assertNull(store.hints)
        store.hints = null
        assertNull(store.hints)
    }

    private companion object {
        const val ENDPOINT = "https://push.example.org/UP?token=1"
    }
}
