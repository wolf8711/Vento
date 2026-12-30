package com.vento.vpn.ui

import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build

object SubscriptionAlertNotifier {
    private const val CHANNEL_ID = "vento_subscription_alerts"
    private const val NOTIFICATION_ID = 7410
    internal const val SCHEDULED_ID = 7411

    fun canPost(context: Context): Boolean =
        Build.VERSION.SDK_INT < 33 ||
            context.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED

    fun post(context: Context, title: String, message: String): Boolean =
        postWithId(context,title,message,NOTIFICATION_ID)

    internal fun postScheduled(context: Context, title: String, message: String): Boolean =
        postWithId(context,title,message,SCHEDULED_ID)

    private fun postWithId(context: Context, title: String, message: String, id: Int): Boolean {
        if (!canPost(context)) return false
        val manager = context.getSystemService(NotificationManager::class.java) ?: return false
        if (!manager.areNotificationsEnabled()) return false
        if (Build.VERSION.SDK_INT >= 26) {
            manager.createNotificationChannel(
                NotificationChannel(CHANNEL_ID, "Подписки Vento", NotificationManager.IMPORTANCE_DEFAULT).apply {
                    description = "Предупреждения об окончании подписок и остатке трафика"
                }
            )
            if (manager.getNotificationChannel(CHANNEL_ID)?.importance == NotificationManager.IMPORTANCE_NONE) return false
        }
        val builder = if (Build.VERSION.SDK_INT >= 26) {
            Notification.Builder(context, CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(context)
        }
        // Provider names and traffic details should not appear on the lock screen.
        val publicSummary = (if (Build.VERSION.SDK_INT >= 26) Notification.Builder(context, CHANNEL_ID)
            else {
                @Suppress("DEPRECATION")
                Notification.Builder(context)
            })
            .setSmallIcon(android.R.drawable.stat_sys_warning)
            .setContentTitle("Vento")
            .setContentText("Проверьте подписки в приложении")
            .build()
        val notification = builder
            .setSmallIcon(android.R.drawable.stat_sys_warning)
            .setContentTitle(title)
            .setContentText(message)
            .setStyle(Notification.BigTextStyle().bigText(message))
            .setAutoCancel(true)
            .setVisibility(Notification.VISIBILITY_PRIVATE)
            .setPublicVersion(publicSummary)
            .build()
        return try {
            // Permission may change between the checks and the IPC.
            if (!canPost(context) || !manager.areNotificationsEnabled()) false
            else { manager.notify(id, notification); true }
        } catch (_: SecurityException) { false }
    }
}
