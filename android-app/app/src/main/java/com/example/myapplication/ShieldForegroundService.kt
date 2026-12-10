package com.example.myapplication

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat

class ShieldForegroundService : Service() {
    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == "ACTION_STOP_SHIELD") {
            try {
                stopForeground(STOP_FOREGROUND_REMOVE)
            } catch (_: Exception) {}
            stopSelf()
            return START_NOT_STICKY
        }

        ThreatRepository.init(this)
        val count = intent?.getIntExtra(EXTRA_COUNT, ThreatRepository.totalSmsIntercepted)
            ?: ThreatRepository.totalSmsIntercepted
        val notification = buildNotification(this, count)
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                startForeground(NOTIFICATION_ID, notification, android.content.pm.ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC)
            } else {
                startForeground(NOTIFICATION_ID, notification)
            }
        } catch (e: Exception) {
            android.util.Log.w("ShieldService", "Failed to start foreground: ${e.message}")
        }
        return START_STICKY
    }

    companion object {
        const val EXTRA_COUNT = "extra_intercepted_count"
        const val CHANNEL_ID = "deceptiguard_shield_channel"
        const val NOTIFICATION_ID = 1001

        fun stopService(context: Context) {
            val intent = Intent(context, ShieldForegroundService::class.java).apply {
                action = "ACTION_STOP_SHIELD"
            }
            try {
                context.startService(intent)
                context.stopService(Intent(context, ShieldForegroundService::class.java))
            } catch (_: Exception) {}
        }

        fun buildNotification(context: Context, interceptedCount: Int): Notification {
            val manager = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                val channel = NotificationChannel(
                    CHANNEL_ID,
                    "DeceptiGuard Background Shield",
                    NotificationManager.IMPORTANCE_LOW
                ).apply {
                    description = "Ongoing status notification for real-time SMS protection"
                }
                manager.createNotificationChannel(channel)
            }

            val openIntent = Intent(context, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
            }
            val pendingIntent = PendingIntent.getActivity(
                context,
                NOTIFICATION_ID,
                openIntent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            )

            return NotificationCompat.Builder(context, CHANNEL_ID)
                .setSmallIcon(android.R.drawable.ic_lock_idle_lock)
                .setContentTitle("DeceptiGuard Protection Active")
                .setContentText("Real-time SMS shield running • Intercepted: $interceptedCount")
                .setOngoing(true)
                .setOnlyAlertOnce(true)
                .setContentIntent(pendingIntent)
                .build()
        }
    }
}
