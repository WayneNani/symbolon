package tools.symbolon.android.push

import android.Manifest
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
import android.os.Build
import kotlin.concurrent.thread
import tools.symbolon.android.SymbolonApp
import tools.symbolon.android.core.BackendException
import tools.symbolon.android.core.ErrorCode
import tools.symbolon.android.ui.MainActivity

/**
 * The job a ping schedules (NT-14): one job with a fixed id that needs a network, so any number of pings before it
 * runs is one sync. It brings the subscription up to date, then syncs; while the app is locked it shows the one
 * content-free notification of NT-13 instead. JobScheduler is part of the platform: no WorkManager.
 */
class PushSyncService : JobService() {
    override fun onStartJob(params: JobParameters): Boolean {
        val app = application as SymbolonApp
        thread(name = "symbolon-push-sync") {
            val locked = try {
                app.backend.pushReceived()
                false
            } catch (e: BackendException) {
                e.code == ErrorCode.LOCKED
            }
            if (locked) LockedNotification.show(this) else app.pushController.refresh()
            jobFinished(params, false)
        }
        return true
    }

    override fun onStopJob(params: JobParameters): Boolean = false

    companion object {
        private const val JOB_ID = 0x5359 // "SY"

        /** Schedules the sync unless one is pending already. */
        fun schedule(context: Context) {
            val js = context.getSystemService(JobScheduler::class.java) ?: return
            if (js.getPendingJob(JOB_ID) != null) return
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
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            context.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) return
        if (!nm.areNotificationsEnabled()) return
        nm.createNotificationChannel(NotificationChannel(CHANNEL, "Neues im Tresor", NotificationManager.IMPORTANCE_LOW))
        val open = PendingIntent.getActivity(context, 0, Intent(context, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE)
        val n = android.app.Notification.Builder(context, CHANNEL)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle("Symbolon")
            .setContentText("Es gibt Neues. Zum Abgleichen entsperren.")
            .setVisibility(android.app.Notification.VISIBILITY_PUBLIC)
            .setContentIntent(open)
            .setAutoCancel(true)
            .build()
        nm.notify(ID, n)
    }

    fun cancel(context: Context) {
        context.getSystemService(NotificationManager::class.java)?.cancel(ID)
    }
}
