package org.luff.colophon.device

import android.app.Activity
import android.app.Application
import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.os.Bundle
import android.os.Process
import androidx.work.BackoffPolicy
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.ExistingWorkPolicy
import androidx.work.NetworkType
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import com.luff.colophon.session.DeviceApp
import com.luff.colophon.session.DeviceLibraryFlow
import com.luff.colophon.session.Library
import com.luff.colophon.session.LibraryBackgroundWork
import com.luff.colophon.session.LibraryScheduler
import com.luff.colophon.session.WaitingChangeNotices
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import org.luff.colophon.hosts.AndroidHosts
import java.util.concurrent.TimeUnit

/**
 * The app's one [Library] on Android. Make it once in `Application.onCreate`; every entry point (activities, widgets,
 * tiles, services, jobs) then uses `Library.shared`. It tells the library when the app is on screen and when the network
 * comes back, and has WorkManager finish what waits when the app is not running.
 */
object AndroidLibrary {
    /** This process's scheduler, counting the process's own CPU time: give it to the [DeviceApp] ([AndroidDevice.app] does). */
    fun scheduler() = LibraryScheduler(processCpuNanos = { Process.getElapsedCpuTime() * 1_000_000 })

    /** [notices]: tells the person of changes that wait and were not made in this app ([WaitingChangeNotifications]); see [refreshRegularly]. */
    fun start(application: Application, app: DeviceApp, flow: DeviceLibraryFlow, notices: WaitingChangeNotices? = null): Library {
        val library = Library(app, flow, CoroutineScope(SupervisorJob() + Dispatchers.Default),
            socket = AndroidHosts.socketFactory(), clock = AndroidHosts.clock, work = LibraryWork(application), notices = notices)
        // No screen yet: a widget, a share or a job may have started the process.
        library.background()
        application.registerActivityLifecycleCallbacks(OnScreen(library))
        application.getSystemService(ConnectivityManager::class.java).registerDefaultNetworkCallback(object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) = library.networkCameBack()
        })
        return library
    }

    /**
     * Has the system sync the library about every [hours] while the app is not running, when there is a network: how a
     * change that waits is found and told of without a push. Call it at every launch; null stops it.
     */
    fun refreshRegularly(context: Context, hours: Long?) {
        val work = WorkManager.getInstance(context)
        if (hours == null) { work.cancelUniqueWork(REGULAR); return }
        work.enqueueUniquePeriodicWork(REGULAR, ExistingPeriodicWorkPolicy.UPDATE, PeriodicWorkRequestBuilder<LibraryRefreshWorker>(hours, TimeUnit.HOURS)
            .setConstraints(Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build()).build())
    }
    private const val REGULAR = "org.luff.colophon.library.regular"

    private class OnScreen(private val library: Library) : Application.ActivityLifecycleCallbacks {
        private var started = 0
        override fun onActivityStarted(activity: Activity) { if (started++ == 0) library.foreground() }
        override fun onActivityStopped(activity: Activity) { if (--started == 0 && !activity.isChangingConfigurations) library.background() }
        override fun onActivityCreated(activity: Activity, savedInstanceState: Bundle?) {}
        override fun onActivityResumed(activity: Activity) {}
        override fun onActivityPaused(activity: Activity) {}
        override fun onActivitySaveInstanceState(activity: Activity, outState: Bundle) {}
        override fun onActivityDestroyed(activity: Activity) {}
    }
}

/** Asks WorkManager for one run with a network while something waits on this device. */
internal class LibraryWork(private val context: Context) : LibraryBackgroundWork {
    override fun request() {
        val request = OneTimeWorkRequestBuilder<LibraryRefreshWorker>()
            .setConstraints(Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build())
            .setBackoffCriteria(BackoffPolicy.EXPONENTIAL, 1, TimeUnit.MINUTES)
            .build()
        WorkManager.getInstance(context).enqueueUniqueWork(NAME, ExistingWorkPolicy.KEEP, request)
    }
    override fun cancel() { WorkManager.getInstance(context).cancelUniqueWork(NAME) }
    private companion object { const val NAME = "org.luff.colophon.library" }
}

/** One background refresh of the app's library; tried again later while something still waits. */
class LibraryRefreshWorker(context: Context, parameters: WorkerParameters) : CoroutineWorker(context, parameters) {
    override suspend fun doWork(): Result {
        // An app that made no library in this process asks again when it does: trying again here would never end.
        val library = Library.shared ?: return Result.success()
        return if (library.backgroundRefresh()) Result.success() else Result.retry()
    }
}
