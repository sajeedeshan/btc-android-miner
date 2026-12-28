package com.antigravity.btcdroidminer

import android.Manifest
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.content.res.ColorStateList
import android.os.BatteryManager
import android.os.Build
import android.os.Bundle
import android.widget.EditText
import android.widget.SeekBar
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import com.antigravity.btcdroidminer.crypto.Sha256dEngine
import com.antigravity.btcdroidminer.stratum.MinerRepository
import com.antigravity.btcdroidminer.stratum.StratumMiner
import com.google.android.material.button.MaterialButton
import com.google.android.material.materialswitch.MaterialSwitch
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import java.text.NumberFormat
import java.util.Locale

class MainActivity : AppCompatActivity() {

    private lateinit var tvSelfTest: TextView
    private lateinit var tvEngineBadge: TextView
    private lateinit var tvStatus: TextView
    private lateinit var tvHashrate: TextView
    private lateinit var tvAccepted: TextView
    private lateinit var tvBestDiff: TextView
    private lateinit var tvTotalHashes: TextView
    private lateinit var tvBatteryTemp: TextView
    private lateinit var tvSoloOdds: TextView
    private lateinit var tvThreadsLabel: TextView
    private lateinit var seekThreads: SeekBar
    private lateinit var swThermalGuard: MaterialSwitch
    private lateinit var swChargeOnly: MaterialSwitch
    private lateinit var etPoolUrl: EditText
    private lateinit var etWallet: EditText
    private lateinit var etPassword: EditText
    private lateinit var btnStartStop: MaterialButton
    private lateinit var btnBenchmark: MaterialButton
    private lateinit var tvLogs: TextView

    private var netDifficulty: Double = 0.0
    private var btcPriceUsd: Double = 0.0
    private var lastBenchHps: Double = 0.0

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)
        bindViews()
        setupCpuControls()
        restorePrefs()
        runStartupChecks()
        observeMinerState()
        fetchLiveBtcNetworkStats()
    }

    private fun bindViews() {
        tvSelfTest = findViewById(R.id.tvSelfTest)
        tvEngineBadge = findViewById(R.id.tvEngineBadge)
        tvStatus = findViewById(R.id.tvStatus)
        tvHashrate = findViewById(R.id.tvHashrate)
        tvAccepted = findViewById(R.id.tvAccepted)
        tvBestDiff = findViewById(R.id.tvBestDiff)
        tvTotalHashes = findViewById(R.id.tvTotalHashes)
        tvBatteryTemp = findViewById(R.id.tvBatteryTemp)
        tvSoloOdds = findViewById(R.id.tvSoloOdds)
        tvThreadsLabel = findViewById(R.id.tvThreadsLabel)
        seekThreads = findViewById(R.id.seekThreads)
        swThermalGuard = findViewById(R.id.swThermalGuard)
        swChargeOnly = findViewById(R.id.swChargeOnly)
        etPoolUrl = findViewById(R.id.etPoolUrl)
        etWallet = findViewById(R.id.etWallet)
        etPassword = findViewById(R.id.etPassword)
        btnStartStop = findViewById(R.id.btnStartStop)
        btnBenchmark = findViewById(R.id.btnBenchmark)
        tvLogs = findViewById(R.id.tvLogs)

        findViewById<MaterialButton>(R.id.btnPresetCkpool).setOnClickListener {
            etPoolUrl.setText("stratum+tcp://solo.ckpool.org:3333")
        }
        findViewById<MaterialButton>(R.id.btnPresetPublicPool).setOnClickListener {
            etPoolUrl.setText("stratum+tcp://public-pool.io:21496")
        }
        findViewById<MaterialButton>(R.id.btnPresetBraiins).setOnClickListener {
            etPoolUrl.setText("stratum+tcp://stratum.braiins.com:3333")
        }

        btnStartStop.setOnClickListener {
            if (MinerRepository.stats.value.running) {
                stopMinerService()
            } else {
                startMinerService()
            }
        }

        btnBenchmark.setOnClickListener {
            runBenchmark()
        }
    }

    private fun setupCpuControls() {
        val maxCores = Runtime.getRuntime().availableProcessors().coerceAtLeast(1)
        val defaultThreads = (maxCores - 1).coerceAtLeast(1)
        seekThreads.max = maxCores - 1
        seekThreads.progress = defaultThreads - 1
        updateThreadLabel(defaultThreads, maxCores)

        seekThreads.setOnSeekBarChangeListener(object : SeekBar.OnSeekBarChangeListener {
            override fun onProgressChanged(sb: SeekBar?, progress: Int, fromUser: Boolean) {
                updateThreadLabel(progress + 1, maxCores)
            }
            override fun onStartTrackingTouch(sb: SeekBar?) {}
            override fun onStopTrackingTouch(sb: SeekBar?) {}
        })

        findViewById<MaterialButton>(R.id.btnMaxThreads).setOnClickListener {
            seekThreads.progress = maxCores - 1
            updateThreadLabel(maxCores, maxCores)
        }
    }

    private fun selectedThreads(): Int = (seekThreads.progress + 1).coerceAtLeast(1)

    private fun updateThreadLabel(selected: Int, maxCores: Int) {
        tvThreadsLabel.text = "CPU Threads: $selected / $maxCores cores"
    }

    private fun runStartupChecks() {
        tvEngineBadge.text = Sha256dEngine.activeEngineName.uppercase(Locale.US)
        readInitialBatterySnapshot()

        lifecycleScope.launch(Dispatchers.Default) {
            val ok = try {
                Sha256dEngine.verifyGenesisSelfTest()
            } catch (_: Throwable) {
                false
            }
            withContext(Dispatchers.Main) {
                tvSelfTest.text = if (ok) {
                    "Genesis Block SHA-256d Self-Test: VERIFIED"
                } else {
                    "Self-Test warning: check engine"
                }
            }
        }
    }

    private fun readInitialBatterySnapshot() {
        val sticky = registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED)) ?: return
        val tempC = sticky.getIntExtra(BatteryManager.EXTRA_TEMPERATURE, 0) / 10.0f
        val status = sticky.getIntExtra(BatteryManager.EXTRA_STATUS, -1)
        val charging = status == BatteryManager.BATTERY_STATUS_CHARGING ||
            status == BatteryManager.BATTERY_STATUS_FULL
        tvBatteryTemp.text = formatBattery(tempC, charging)
    }

    private fun formatBattery(tempC: Float, charging: Boolean): String {
        if (tempC <= 0f) return "--°C"
        val state = if (charging) "Charging" else "Battery"
        return String.format(Locale.US, "%.1f°C • %s", tempC, state)
    }

    private fun observeMinerState() {
        val numFmt = NumberFormat.getIntegerInstance(Locale.US)
        val orange = ContextCompat.getColor(this, R.color.btc_orange)
        val red = ContextCompat.getColor(this, R.color.accent_red)

        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                MinerRepository.stats.collect { s ->
                    tvStatus.text = s.statusText
                    val shownHps = if (s.running) s.hashrateHps else lastBenchHps
                    tvHashrate.text = MiningService.formatHashrate(shownHps)
                    tvAccepted.text = "${s.acceptedShares} / ${s.rejectedShares}"
                    tvBestDiff.text = StratumMiner.formatDiff(s.bestShareDiff)
                    tvTotalHashes.text = numFmt.format(s.totalHashes)
                    if (s.batteryTempC > 0f) {
                        tvBatteryTemp.text = formatBattery(s.batteryTempC, s.isCharging)
                    }
                    tvLogs.text = s.logs.joinToString("\n")

                    if (s.running) {
                        btnStartStop.text = "STOP MINING"
                        btnStartStop.backgroundTintList = ColorStateList.valueOf(red)
                        btnBenchmark.isEnabled = false
                    } else {
                        btnStartStop.text = "START MINING"
                        btnStartStop.backgroundTintList = ColorStateList.valueOf(orange)
                        btnBenchmark.isEnabled = true
                    }

                    updateNetworkOddsLine(shownHps)
                }
            }
        }
    }

    private fun startMinerService() {
        val pool = etPoolUrl.text.toString().trim()
        val wallet = etWallet.text.toString().trim()
        val pass = etPassword.text.toString().trim().ifEmpty { "x" }

        if (pool.isEmpty()) {
            Toast.makeText(this, "Enter a Stratum pool URL", Toast.LENGTH_SHORT).show()
            return
        }
        val baseAddr = wallet.substringBefore('.')
        val looksValidBtc = (baseAddr.startsWith("bc1") && baseAddr.length in 42..64) ||
            ((baseAddr.startsWith("1") || baseAddr.startsWith("3")) && baseAddr.length in 26..36)
        if (!looksValidBtc) {
            Toast.makeText(
                this,
                "Enter your Bitcoin wallet address (bc1..., 1..., or 3...)",
                Toast.LENGTH_LONG
            ).show()
            return
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) !=
            PackageManager.PERMISSION_GRANTED
        ) {
            ActivityCompat.requestPermissions(
                this,
                arrayOf(Manifest.permission.POST_NOTIFICATIONS),
                1001
            )
        }

        savePrefs(pool, wallet, pass)

        val svcIntent = Intent(this, MiningService::class.java).apply {
            action = MiningService.ACTION_START
            putExtra(MiningService.EXTRA_POOL_URL, pool)
            putExtra(MiningService.EXTRA_WALLET, wallet)
            putExtra(MiningService.EXTRA_PASSWORD, pass)
            putExtra(MiningService.EXTRA_THREADS, selectedThreads())
            putExtra(MiningService.EXTRA_THERMAL, swThermalGuard.isChecked)
            putExtra(MiningService.EXTRA_CHARGE_ONLY, swChargeOnly.isChecked)
        }
        ContextCompat.startForegroundService(this, svcIntent)
    }

    private fun stopMinerService() {
        val svcIntent = Intent(this, MiningService::class.java).apply {
            action = MiningService.ACTION_STOP
        }
        startService(svcIntent)
    }

    private fun runBenchmark() {
        val threads = selectedThreads()
        btnBenchmark.isEnabled = false
        btnStartStop.isEnabled = false
        tvStatus.text = "BENCHMARKING • $threads threads (2.5s)..."
        MinerRepository.appendLog("Running $threads-thread SHA-256d benchmark...")

        lifecycleScope.launch {
            val hps = withContext(Dispatchers.Default) {
                StratumMiner.runLocalBenchmark(threads)
            }
            lastBenchHps = hps
            val formatted = MiningService.formatHashrate(hps)
            MinerRepository.appendLog("Benchmark result: $formatted on $threads threads")
            tvHashrate.text = formatted
            tvStatus.text = "BENCHMARK DONE • $formatted"
            updateNetworkOddsLine(hps)
            btnBenchmark.isEnabled = true
            btnStartStop.isEnabled = true
        }
    }

    private fun fetchLiveBtcNetworkStats() {
        lifecycleScope.launch(Dispatchers.IO) {
            try {
                val diffStr = httpGet("https://blockchain.info/q/getdifficulty").trim()
                netDifficulty = diffStr.toDoubleOrNull() ?: 0.0
            } catch (_: Throwable) {
            }
            try {
                val priceJson = JSONObject(
                    httpGet("https://api.coingecko.com/api/v3/simple/price?ids=bitcoin&vs_currencies=usd")
                )
                btcPriceUsd = priceJson.getJSONObject("bitcoin").optDouble("usd", 0.0)
            } catch (_: Throwable) {
            }
            withContext(Dispatchers.Main) {
                val curHps = MinerRepository.stats.value.hashrateHps.takeIf { it > 0.0 } ?: lastBenchHps
                updateNetworkOddsLine(curHps)
            }
        }
    }

    private fun updateNetworkOddsLine(hps: Double) {
        if (netDifficulty <= 0.0 && btcPriceUsd <= 0.0) {
            tvSoloOdds.text = "Solo block reward: 3.125 BTC • Connect to a Stratum pool or tap BENCHMARK"
            return
        }
        val pricePart = if (btcPriceUsd > 0.0) {
            String.format(Locale.US, "BTC $%,.0f", btcPriceUsd)
        } else {
            "BTC"
        }
        val blockValuePart = if (btcPriceUsd > 0.0) {
            String.format(Locale.US, " ($%,.0f/block)", btcPriceUsd * 3.125)
        } else {
            " (3.125 BTC/block)"
        }
        if (hps > 0.0 && netDifficulty > 0.0) {
            // Expected hashes per BTC block = difficulty * 2^32
            val hashesPerBlock = netDifficulty * 4294967296.0
            val dailyBlockChance = (hps * 86400.0) / hashesPerBlock
            tvSoloOdds.text = String.format(
                Locale.US,
                "%s • Diff %.1fT%s • Daily block chance: %.2e",
                pricePart,
                netDifficulty / 1e12,
                blockValuePart,
                dailyBlockChance
            )
        } else {
            tvSoloOdds.text = String.format(
                Locale.US,
                "%s • Network Diff %.1fT%s • Tap BENCHMARK to test phone MH/s",
                pricePart,
                netDifficulty / 1e12,
                blockValuePart
            )
        }
    }

    private fun httpGet(urlStr: String): String {
        val conn = (URL(urlStr).openConnection() as HttpURLConnection).apply {
            connectTimeout = 10_000
            readTimeout = 10_000
            requestMethod = "GET"
            setRequestProperty("User-Agent", "BtcDroidMiner/1.0")
        }
        return conn.inputStream.bufferedReader().use { it.readText() }
    }

    private fun savePrefs(pool: String, wallet: String, pass: String) {
        getSharedPreferences("btc_miner_prefs", Context.MODE_PRIVATE).edit()
            .putString("pool", pool)
            .putString("wallet", wallet)
            .putString("pass", pass)
            .putInt("threads", selectedThreads())
            .putBoolean("thermal", swThermalGuard.isChecked)
            .putBoolean("charge_only", swChargeOnly.isChecked)
            .apply()
    }

    private fun restorePrefs() {
        val prefs = getSharedPreferences("btc_miner_prefs", Context.MODE_PRIVATE)
        prefs.getString("pool", null)?.let { etPoolUrl.setText(it) }
        prefs.getString("wallet", null)?.let { etWallet.setText(it) }
        prefs.getString("pass", null)?.let { etPassword.setText(it) }
        val maxCores = Runtime.getRuntime().availableProcessors().coerceAtLeast(1)
        val savedThreads = prefs.getInt("threads", (maxCores - 1).coerceAtLeast(1)).coerceIn(1, maxCores)
        seekThreads.progress = savedThreads - 1
        updateThreadLabel(savedThreads, maxCores)
        swThermalGuard.isChecked = prefs.getBoolean("thermal", true)
        swChargeOnly.isChecked = prefs.getBoolean("charge_only", false)
    }
}
