package space.symbolon.android.push

import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Bundle
import kotlin.concurrent.thread
import space.symbolon.android.SymbolonApp
import space.symbolon.android.core.AgentHint
import space.symbolon.android.core.BackendException
import space.symbolon.android.core.ErrorCode
import space.symbolon.android.core.VaultBackend
import space.symbolon.android.ui.MainActivity
import space.symbolon.android.ui.Texts

/**
 * What the job of a ping found (spec/17 NT-12, NT-13, NT-24; spec/23 §5): the agent request to notify about, if any.
 * While [locked] nothing was synced and [request] is from the ping's hint, else it is one this device checked.
 */
data class PushOutcome(val locked: Boolean, val request: AgentHint?)

/**
 * The reaction to a checked ping: the normal sync, nothing else (NT-12); afterwards the app asks the core for the open
 * agent requests it checked (spec/23 AG-9). While the app is locked, only the hint in the ping can name one (AG-30).
 */
object PushSync {
    fun run(backend: VaultBackend, store: PushStore): PushOutcome {
        try {
            backend.pushReceived()
        } catch (e: BackendException) {
            if (e.code == ErrorCode.LOCKED) return PushOutcome(true, hinted(backend, store))
        }
        val open = try {
            backend.agentRequests().open.firstOrNull()
        } catch (_: BackendException) {
            null
        }
        return PushOutcome(false, open?.let { AgentHint(it.agent, it.secret, it.destination, it.purpose, it.confirm) })
    }

    private fun hinted(backend: VaultBackend, store: PushStore): AgentHint? {
        val slot = store.slot ?: return null
        return backend.openAgentHint(store.hints ?: return null, slot)
    }
}

/** Whether the sync of a ping runs: a ping meanwhile may have come too late for it and needs one more (NT-14). */
class SyncRun {
    private var running = false
    private var again = false

    @Synchronized
    fun begin() {
        running = true
        again = false
    }

    /** True if a sync runs; it is then followed by another one. */
    @Synchronized
    fun follow(): Boolean {
        again = running
        return running
    }

    /** Ends the run and says whether another one must follow. */
    @Synchronized
    fun end(): Boolean {
        running = false
        return again
    }
}

/**
 * The job a ping schedules (NT-14): one job with a fixed id that needs a network, so any number of pings before it
 * runs is one sync. It syncs, then brings the subscription up to date; while the app is locked it shows the one
 * content-free notification of NT-13 instead. For an agent request (spec/23 §5), found by the sync or named by the hint
 * in the ping (NT-24), it shows the agent notification. JobScheduler is part of the platform: no WorkManager.
 * The same service runs the retry of a failed registration (spec/17 NT-22) under its own job id: it only asks the
 * distributor again, it does not sync.
 */
class PushSyncService : JobService() {
    override fun onStartJob(params: JobParameters): Boolean {
        val app = application as SymbolonApp
        if (params.jobId == RETRY_JOB_ID) {
            thread(name = "symbolon-push-retry") {
                app.pushController.retry()
                jobFinished(params, false)
            }
            return true
        }
        run.begin()
        thread(name = "symbolon-push-sync") {
            val (locked, request) = PushSync.run(app.backend, app.pushStore)
            when {
                request != null -> AgentNotification.show(this, request)
                locked -> LockedNotification.show(this)
                else -> AgentNotification.cancel(this)
            }
            if (!locked) app.pushController.refresh()
            jobFinished(params, false)
            if (run.end()) schedule(this)
        }
        return true
    }

    override fun onStopJob(params: JobParameters): Boolean = false

    companion object {
        private const val JOB_ID = 0x5359 // "SY"
        private const val RETRY_JOB_ID = 0x5352 // "SR"
        private val run = SyncRun()

        /**
         * Schedules the retry of a failed registration after [delayMs] once a network is there (NT-22); a newer
         * schedule replaces a pending one.
         */
        fun scheduleRetry(context: Context, delayMs: Long) {
            val js = context.getSystemService(JobScheduler::class.java) ?: return
            js.schedule(JobInfo.Builder(RETRY_JOB_ID, ComponentName(context, PushSyncService::class.java))
                .setMinimumLatency(delayMs)
                .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
                .build())
        }

        /** Schedules the sync, in place of a pending one; while one runs, it follows that one. */
        fun schedule(context: Context) {
            if (run.follow()) return
            val js = context.getSystemService(JobScheduler::class.java) ?: return
            js.schedule(JobInfo.Builder(JOB_ID, ComponentName(context, PushSyncService::class.java))
                .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
                .build())
        }
    }
}

/** The one notification of a locked app (NT-13): fixed text, fixed id, no content, no count. */
object LockedNotification {
    private const val CHANNEL = "sync"
    private const val ID = 1

    fun show(context: Context) {
        val nm = context.getSystemService(NotificationManager::class.java) ?: return
        if (context.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) return
        if (!nm.areNotificationsEnabled()) return
        nm.createNotificationChannel(NotificationChannel(CHANNEL, "Neues im Tresor", NotificationManager.IMPORTANCE_LOW))
        val open = PendingIntent.getActivity(context, 0, Intent(context, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE)
        val n = Notification.Builder(context, CHANNEL)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle("Symbolon")
            .setContentText("Es gibt Neues. Zum Abgleichen entsperren.")
            .setVisibility(Notification.VISIBILITY_PUBLIC)
            .setContentIntent(open)
            .setAutoCancel(true)
            .build()
        nm.notify(ID, n)
    }

    fun cancel(context: Context) {
        context.getSystemService(NotificationManager::class.java)?.cancel(ID)
    }
}

/**
 * The notification of an agent request (spec/23 §5, spec/17 NT-24): which agent asks for what and why. A lock screen
 * that hides sensitive content shows a fixed text without any of it. Fixed id, no action: tapping opens the app at the
 * approval screen (after unlocking). The app reads the code back ([confirm]) to show that request first, so the
 * notification stays until the approval screen took it over, also after a tap, or until the request has expired.
 */
object AgentNotification {
    private const val CHANNEL = "agents"
    private const val CONFIRM = "space.symbolon.android.confirm"
    private const val ID = 2
    private const val LIFETIME_MS = 10L * 60 * 1000 // the server keeps a request that long (AG-8)

    fun show(context: Context, request: AgentHint) {
        val nm = context.getSystemService(NotificationManager::class.java) ?: return
        if (context.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) return
        if (!nm.areNotificationsEnabled()) return
        nm.createNotificationChannel(
            NotificationChannel(CHANNEL, "Anfragen von Agenten", NotificationManager.IMPORTANCE_DEFAULT))
        val open = PendingIntent.getActivity(context, 1,
            Intent(context, MainActivity::class.java).setAction(MainActivity.ACTION_AGENTS), PendingIntent.FLAG_IMMUTABLE)
        fun builder(title: String, text: String) = Notification.Builder(context, CHANNEL)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle(title)
            .setContentText(text)
            .setContentIntent(open)
        val text = Texts.agentNotificationText(request)
        val n = builder(Texts.agentNotificationTitle(request), text)
            .setStyle(Notification.BigTextStyle().bigText(text))
            .setVisibility(Notification.VISIBILITY_PRIVATE)
            .setPublicVersion(builder("Symbolon", Texts.AGENT_NOTIFICATION).build())
            .setTimeoutAfter(LIFETIME_MS)
            .addExtras(Bundle().apply { putString(CONFIRM, request.confirm) })
            .build()
        nm.notify(ID, n)
    }

    /** The confirmation code in the notification on display, null without one. Only this app can post it. */
    fun confirm(context: Context): String? = context.getSystemService(NotificationManager::class.java)
        ?.activeNotifications?.firstOrNull { it.id == ID }?.notification?.extras?.getString(CONFIRM)

    fun cancel(context: Context) {
        context.getSystemService(NotificationManager::class.java)?.cancel(ID)
    }

    /** Takes the notification back if it still names the request with this [code]; a newer one stays. */
    fun cancel(context: Context, code: String) {
        if (confirm(context) == code) cancel(context)
    }
}
