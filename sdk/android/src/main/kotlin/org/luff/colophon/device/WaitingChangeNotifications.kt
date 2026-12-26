package org.luff.colophon.device

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import com.luff.colophon.session.WaitingChangeNotice
import com.luff.colophon.session.WaitingChangeNotices

/**
 * Shows the changes of the library's keys, homes and access that wait as notifications, in a channel of their own:
 * hand it to [AndroidLibrary.start]. It never asks for the permission: the app declares and asks for
 * `android.permission.POST_NOTIFICATIONS` when it suits its person, and nothing is shown without it. [icon]: the app's
 * small notification icon. Tapping one opens the app.
 */
class WaitingChangeNotifications(context: Context, private val icon: Int, private val channelName: String = "Library changes") : WaitingChangeNotices {
    private val context = context.applicationContext

    override suspend fun show(notice: WaitingChangeNotice): Boolean {
        val manager = context.getSystemService(NotificationManager::class.java) ?: return false
        manager.createNotificationChannel(NotificationChannel(CHANNEL, channelName, NotificationManager.IMPORTANCE_HIGH))
        if (!manager.areNotificationsEnabled() || manager.getNotificationChannel(CHANNEL)?.importance == NotificationManager.IMPORTANCE_NONE) return false
        val open = context.packageManager.getLaunchIntentForPackage(context.packageName)
            ?.let { PendingIntent.getActivity(context, 0, it, PendingIntent.FLAG_IMMUTABLE) }
        manager.notify(notice.id, 0, Notification.Builder(context, CHANNEL).setSmallIcon(icon).setContentTitle(notice.title).setContentText(notice.body)
            .setStyle(Notification.BigTextStyle().bigText(notice.body)).setContentIntent(open).setAutoCancel(true).build())
        return true
    }

    private companion object { const val CHANNEL = "org.luff.colophon.waiting-changes" }
}
