package com.butterbuster.browser

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import java.io.FileInputStream
import java.nio.ByteBuffer
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Local VpnService tunnel routing ButterBuster traffic through `butterbuster-core`
 * with fail-closed IPv6 leak blocking, Play Store `addAllowedApplication` scoping,
 * and Android 14+ foreground notification controls ("Shred & Disconnect", "Pause").
 */
class ButterBusterVpnService : VpnService() {
    companion object {
        const val ACTION_START = "com.butterbuster.browser.VPN_START"
        const val ACTION_TOGGLE_PAUSE = "com.butterbuster.browser.VPN_TOGGLE_PAUSE"
        const val ACTION_SHRED_DISCONNECT = "com.butterbuster.browser.VPN_SHRED_DISCONNECT"
        const val EXTRA_SYSTEM_DNS_SHIELD = "system_dns_shield"

        private const val CHANNEL_ID = "butterbuster_vpn_channel"
        private const val NOTIF_ID = 1001
    }

    private var tunFd: ParcelFileDescriptor? = null
    private var worker: Thread? = null
    private val running = AtomicBoolean(false)
    private val paused = AtomicBoolean(false)
    private var systemDnsShield = false

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_SHRED_DISCONNECT -> {
                CoreBridge.shredState()
                teardownTunnel()
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_TOGGLE_PAUSE -> {
                paused.set(!paused.get())
                updateNotification()
                return START_STICKY
            }
            else -> {
                systemDnsShield = intent?.getBooleanExtra(EXTRA_SYSTEM_DNS_SHIELD, false) ?: false
                startForegroundWithNotification()
                establishTunnel()
                return START_STICKY
            }
        }
    }

    private fun startForegroundWithNotification() {
        val nm = getSystemService(NotificationManager::class.java)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val ch = NotificationChannel(
                CHANNEL_ID,
                "ButterBuster Shield",
                NotificationManager.IMPORTANCE_LOW,
            )
            nm.createNotificationChannel(ch)
        }
        val notif = buildNotification()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIF_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIF_ID, notif)
        }
    }

    private fun updateNotification() {
        val nm = getSystemService(NotificationManager::class.java)
        nm.notify(NOTIF_ID, buildNotification())
    }

    private fun buildNotification(): Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE,
        )
        val pauseLabel = if (paused.get()) "Resume" else "Pause"
        val pauseIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, ButterBusterVpnService::class.java).setAction(ACTION_TOGGLE_PAUSE),
            PendingIntent.FLAG_IMMUTABLE,
        )
        val shredIntent = PendingIntent.getService(
            this,
            2,
            Intent(this, ButterBusterVpnService::class.java).setAction(ACTION_SHRED_DISCONNECT),
            PendingIntent.FLAG_IMMUTABLE,
        )

        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }

        val status = if (paused.get()) "Paused (fail-closed)" else "Protected · IPv6 & DNS Shield Active"
        return builder
            .setContentTitle("ButterBuster Shield")
            .setContentText(status)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setOngoing(true)
            .setContentIntent(openIntent)
            .addAction(Notification.Action.Builder(null, pauseLabel, pauseIntent).build())
            .addAction(Notification.Action.Builder(null, "Shred & Disconnect", shredIntent).build())
            .build()
    }

    private fun establishTunnel() {
        teardownTunnel()
        CoreBridge.startProxy()

        val builder = Builder()
            .setSession("ButterBuster")
            .setMtu(1500)
            .setBlocking(true)
            .addAddress("10.89.0.2", 32)
            .addRoute("0.0.0.0", 0)
            // Capture all IPv6 traffic into TUN and drop it to prevent native IPv6 leaks
            .addAddress("fd00:bb::2", 128)
            .addRoute("::", 0)
            .addDnsServer("10.89.0.1")

        // Play Store VpnService compliance: scope to ButterBuster only unless System DNS Shield opted-in
        if (!systemDnsShield) {
            runCatching { builder.addAllowedApplication(packageName) }
        }

        tunFd = builder.establish() ?: return
        running.set(true)
        worker = Thread(::runTunLoop, "bb-tun-loop").apply { start() }
    }

    private fun runTunLoop() {
        val fd = tunFd ?: return
        val input = FileInputStream(fd.fileDescriptor)
        val buf = ByteBuffer.allocate(32768)
        while (running.get()) {
            buf.clear()
            val n = runCatching { input.read(buf.array()) }.getOrDefault(-1)
            if (n <= 0) break
            if (paused.get()) {
                // Fail-closed when paused: drop packets instead of bypassing to clearnet
                continue
            }
            val version = (buf.get(0).toInt() ushr 4) and 0x0F
            if (version == 6) {
                // Drop all IPv6 packets to guarantee zero IPv6 leak
                continue
            }
            // IPv4 UDP/DNS packets not routed via local SOCKS5 proxy are dropped fail-closed
        }
    }

    private fun teardownTunnel() {
        running.set(false)
        runCatching { tunFd?.close() }
        tunFd = null
        worker?.interrupt()
        worker = null
    }

    override fun onDestroy() {
        teardownTunnel()
        super.onDestroy()
    }
}
