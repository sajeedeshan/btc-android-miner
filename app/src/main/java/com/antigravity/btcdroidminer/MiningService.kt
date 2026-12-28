package com.antigravity.btcdroidminer

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.os.BatteryManager
import android.os.Build
import android.os.IBinder
import android.os.PowerManager
import androidx.core.app.NotificationCompat
import com.antigravity.btcdroidminer.stratum.ActiveMinerEngine
import com.antigravity.btcdroidminer.stratum.CoinAlgo
import com.antigravity.btcdroidminer.stratum.MinerConfig
import com.antigravity.btcdroidminer.stratum.MinerRepository
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.util.Locale

class MiningService : Service() {

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private var miner: ActiveMinerEngine? = null
    private var activeConfig: MinerConfig? = null
    private var wakeLock: PowerManager.WakeLock? = null
    private var notifJob: Job? = null
    private var thermalOverheated = false
    private var batteryReceiverRegistered = false

    private val batteryReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            if (intent == null) return
            val tempTenths = intent.getIntExtra(BatteryManager.EXTRA_TEMPERATURE, 0)
            val tempC = tempTenths / 10.0f
            val status = intent.getIntExtra(BatteryManager.EXTRA_STATUS, -1)
            val isCharging = status == BatteryManager.BATTERY_STATUS_CHARGING ||
                status == BatteryManager.BATTERY_STATUS_FULL

            MinerRepository.updateStats {
                it.copy(batteryTempC = tempC, isCharging = isCharging)
            }
            evaluateSafetyGuards(tempC, isCharging)
        }
    }

    override fun onCreate() {
        super.onCreate()
        createNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopMiningAndService()
                return START_NOT_STICKY
            }

            ACTION_START -> {
                val coinName = intent.getStringExtra(EXTRA_COIN) ?: CoinAlgo.VERUS.name
                val coin = try { CoinAlgo.valueOf(coinName) } catch (_: Throwable) { CoinAlgo.VERUS }
                val cfg = MinerConfig(
                    coin = coin,
                    poolUrl = intent.getStringExtra(EXTRA_POOL_URL) ?: "",
                    walletUser = intent.getStringExtra(EXTRA_WALLET) ?: "",
                    password = intent.getStringExtra(EXTRA_PASSWORD) ?: "x",
                    threads = intent.getIntExtra(EXTRA_THREADS, 4),
                    thermalGuard = intent.getBooleanExtra(EXTRA_THERMAL, true),
                    chargeOnly = intent.getBooleanExtra(EXTRA_CHARGE_ONLY, false)
                )
                startForegroundCompat(buildNotification("Starting ${coin.symbol} miner..."))
                startMiningSession(cfg)
            }
        }
        return START_NOT_STICKY
    }

    private fun startMiningSession(cfg: MinerConfig) {
        miner?.stop()
        activeConfig = cfg
        thermalOverheated = false

        acquireWakeLock()
        registerBatteryMonitor()

        val instance = ActiveMinerEngine.create(cfg)
        miner = instance
        instance.start()

        notifJob?.cancel()
        notifJob = serviceScope.launch {
            while (isActive) {
                delay(2000)
                val s = MinerRepository.stats.value
                if (!s.running) break
                val rateStr = formatHashrate(s.hashrateHps)
                val line = if (s.pausedReason != null) {
                    "Paused (${s.pausedReason}) • ${String.format(Locale.US, "%.1f°C", s.batteryTempC)}"
                } else {
                    "${s.coin.symbol} $rateStr • Shares ${s.acceptedShares}/${s.rejectedShares} • ${String.format(Locale.US, "%.1f°C", s.batteryTempC)}"
                }
                val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
                nm.notify(NOTIF_ID, buildNotification(line))
            }
        }
    }

    private fun evaluateSafetyGuards(tempC: Float, isCharging: Boolean) {
        val cfg = activeConfig ?: return
        val m = miner ?: return

        if (cfg.thermalGuard) {
            if (!thermalOverheated && tempC >= MAX_TEMP_C) {
                thermalOverheated = true
            } else if (thermalOverheated && tempC <= RESUME_TEMP_C) {
                thermalOverheated = false
            }
        } else {
            thermalOverheated = false
        }

        when {
            thermalOverheated -> m.setPaused(true, "Battery hot (${String.format(Locale.US, "%.1f°C", tempC)})")
            cfg.chargeOnly && !isCharging -> m.setPaused(true, "Waiting for charger")
            else -> m.setPaused(false, null)
        }
    }

    private fun registerBatteryMonitor() {
        if (batteryReceiverRegistered) return
        val sticky = registerReceiver(batteryReceiver, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
        batteryReceiverRegistered = true
        if (sticky != null) {
            batteryReceiver.onReceive(this, sticky)
        }
    }

    private fun unregisterBatteryMonitor() {
        if (!batteryReceiverRegistered) return
        try { unregisterReceiver(batteryReceiver) } catch (_: Throwable) {}
        batteryReceiverRegistered = false
    }

    private fun acquireWakeLock() {
        releaseWakeLock()
        val pm = getSystemService(Context.POWER_SERVICE) as PowerManager
        wakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "DroidMultiMiner::MiningWakeLock").apply {
            setReferenceCounted(false)
            acquire(12 * 60 * 60 * 1000L)
        }
    }

    private fun releaseWakeLock() {
        try { if (wakeLock?.isHeld == true) wakeLock?.release() } catch (_: Throwable) {}
        wakeLock = null
    }

    private fun stopMiningAndService() {
        notifJob?.cancel()
        miner?.stop()
        miner = null
        unregisterBatteryMonitor()
        releaseWakeLock()
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onDestroy() {
        miner?.stop()
        miner = null
        unregisterBatteryMonitor()
        releaseWakeLock()
        serviceScope.cancel()
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    private fun startForegroundCompat(notification: Notification) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            startForeground(NOTIF_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC)
        } else {
            startForeground(NOTIF_ID, notification)
        }
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                "Mobile Crypto Mining Status",
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = "Shows active coin, hashrate, and instant stop control"
            }
            val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            nm.createNotificationChannel(channel)
        }
    }

    private fun buildNotification(content: String): Notification {
        val openIntent = PendingIntent.getActivity(
            this, 0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val stopIntent = PendingIntent.getService(
            this, 1,
            Intent(this, MiningService::class.java).apply { action = ACTION_STOP },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_stat_btc)
            .setContentTitle("Droid Multi-Miner")
            .setContentText(content)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setContentIntent(openIntent)
            .addAction(0, "STOP", stopIntent)
            .build()
    }

    companion object {
        const val ACTION_START = "com.antigravity.btcdroidminer.START"
        const val ACTION_STOP = "com.antigravity.btcdroidminer.STOP"

        const val EXTRA_COIN = "coin"
        const val EXTRA_POOL_URL = "pool_url"
        const val EXTRA_WALLET = "wallet"
        const val EXTRA_PASSWORD = "password"
        const val EXTRA_THREADS = "threads"
        const val EXTRA_THERMAL = "thermal"
        const val EXTRA_CHARGE_ONLY = "charge_only"

        private const val CHANNEL_ID = "multi_mining_channel"
        private const val NOTIF_ID = 2100
        private const val MAX_TEMP_C = 44.0f
        private const val RESUME_TEMP_C = 41.0f

        fun formatHashrate(hps: Double): String {
            return when {
                hps >= 1e6 -> String.format(Locale.US, "%.2f MH/s", hps / 1e6)
                hps >= 1e3 -> String.format(Locale.US, "%.1f kH/s", hps / 1e3)
                else -> String.format(Locale.US, "%.0f H/s", hps)
            }
        }
    }
}
