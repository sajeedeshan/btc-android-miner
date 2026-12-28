package com.antigravity.btcdroidminer

import android.Manifest
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.content.res.ColorStateList
import android.net.Uri
import android.os.BatteryManager
import android.os.Build
import android.os.Bundle
import android.view.View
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
import com.antigravity.btcdroidminer.crypto.NativeSha256d
import com.antigravity.btcdroidminer.crypto.Sha256dEngine
import com.antigravity.btcdroidminer.stratum.CoinAlgo
import com.antigravity.btcdroidminer.stratum.DucoMiner
import com.antigravity.btcdroidminer.stratum.MinerRepository
import com.antigravity.btcdroidminer.stratum.StratumMiner
import com.antigravity.btcdroidminer.stratum.VerusStratumMiner
import com.google.android.material.button.MaterialButton
import com.google.android.material.materialswitch.MaterialSwitch
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.text.NumberFormat
import java.util.Locale

class MainActivity : AppCompatActivity() {

    private lateinit var tvSelfTest: TextView
    private lateinit var tvEngineBadge: TextView
    private lateinit var btnCoinVerus: MaterialButton
    private lateinit var btnCoinDuco: MaterialButton
    private lateinit var btnCoinBtc: MaterialButton
    private lateinit var tvStatus: TextView
    private lateinit var tvHashrate: TextView
    private lateinit var tvWalletBalance: TextView
    private lateinit var tvAccepted: TextView
    private lateinit var tvBestDiff: TextView
    private lateinit var tvTotalHashes: TextView
    private lateinit var tvBatteryTemp: TextView
    private lateinit var tvCoinHint: TextView
    private lateinit var tvPoolSectionTitle: TextView
    private lateinit var btnGetWallet: MaterialButton
    private lateinit var btnPreset1: MaterialButton
    private lateinit var btnPreset2: MaterialButton
    private lateinit var btnPreset3: MaterialButton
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

    private var selectedCoin: CoinAlgo = CoinAlgo.VERUS
    private var lastBenchHps: Double = 0.0

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)
        bindViews()
        setupCpuControls()
        restoreGlobalPrefs()
        applyCoinSelection(selectedCoin, savePrevious = false)
        runStartupChecks()
        observeMinerState()
    }

    private fun bindViews() {
        tvSelfTest = findViewById(R.id.tvSelfTest)
        tvEngineBadge = findViewById(R.id.tvEngineBadge)
        btnCoinVerus = findViewById(R.id.btnCoinVerus)
        btnCoinDuco = findViewById(R.id.btnCoinDuco)
        btnCoinBtc = findViewById(R.id.btnCoinBtc)
        tvStatus = findViewById(R.id.tvStatus)
        tvHashrate = findViewById(R.id.tvHashrate)
        tvWalletBalance = findViewById(R.id.tvWalletBalance)
        tvAccepted = findViewById(R.id.tvAccepted)
        tvBestDiff = findViewById(R.id.tvBestDiff)
        tvTotalHashes = findViewById(R.id.tvTotalHashes)
        tvBatteryTemp = findViewById(R.id.tvBatteryTemp)
        tvCoinHint = findViewById(R.id.tvCoinHint)
        tvPoolSectionTitle = findViewById(R.id.tvPoolSectionTitle)
        btnGetWallet = findViewById(R.id.btnGetWallet)
        btnPreset1 = findViewById(R.id.btnPreset1)
        btnPreset2 = findViewById(R.id.btnPreset2)
        btnPreset3 = findViewById(R.id.btnPreset3)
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

        btnCoinVerus.setOnClickListener { switchCoinIfIdle(CoinAlgo.VERUS) }
        btnCoinDuco.setOnClickListener { switchCoinIfIdle(CoinAlgo.DUINO) }
        btnCoinBtc.setOnClickListener { switchCoinIfIdle(CoinAlgo.BITCOIN) }

        btnGetWallet.setOnClickListener {
            val url = when (selectedCoin) {
                CoinAlgo.VERUS -> "https://verus.io/wallet"
                CoinAlgo.DUINO -> "https://wallet.duinocoin.com"
                CoinAlgo.BITCOIN -> "https://bitcoin.org/en/choose-your-wallet"
            }
            startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)))
        }

        btnPreset1.setOnClickListener { onPresetClicked(1) }
        btnPreset2.setOnClickListener { onPresetClicked(2) }
        btnPreset3.setOnClickListener { onPresetClicked(3) }

        btnStartStop.setOnClickListener {
            if (MinerRepository.stats.value.running) {
                stopMinerService()
            } else {
                startMinerService()
            }
        }

        btnBenchmark.setOnClickListener { runBenchmark() }
    }

    private fun switchCoinIfIdle(target: CoinAlgo) {
        if (MinerRepository.stats.value.running) {
            Toast.makeText(this, "Stop mining before switching coins", Toast.LENGTH_SHORT).show()
            return
        }
        applyCoinSelection(target, savePrevious = true)
    }

    private fun applyCoinSelection(coin: CoinAlgo, savePrevious: Boolean) {
        if (savePrevious) {
            saveCoinSpecificPrefs(selectedCoin)
        }
        selectedCoin = coin
        lastBenchHps = 0.0

        val orange = ContextCompat.getColor(this, R.color.btc_orange)
        val darkCard = ContextCompat.getColor(this, R.color.card_dark)
        val black = 0xFF000000.toInt()
        val white = ContextCompat.getColor(this, R.color.text_primary)

        fun styleTab(btn: MaterialButton, active: Boolean) {
            btn.backgroundTintList = ColorStateList.valueOf(if (active) orange else darkCard)
            btn.setTextColor(if (active) black else white)
        }
        styleTab(btnCoinVerus, coin == CoinAlgo.VERUS)
        styleTab(btnCoinDuco, coin == CoinAlgo.DUINO)
        styleTab(btnCoinBtc, coin == CoinAlgo.BITCOIN)

        when (coin) {
            CoinAlgo.VERUS -> {
                tvPoolSectionTitle.text = "VERUSCOIN (VRSC) • BEST FOR PHONES"
                btnPreset1.text = "Vipor VRSC"
                btnPreset2.text = "LuckPool"
                btnPreset3.text = "Zerg -> BTC"
                etPoolUrl.hint = "stratum+tcp://ap.vipor.net:5040"
                etWallet.hint = "Verus R... address (or BTC address on Zerg -> BTC)"
                etPassword.hint = "x (or c=BTC on Zergpool)"
                tvCoinHint.text =
                    "VerusCoin (VerusHash 2.2) is ASIC-resistant & built for ARMv8 phones (3–7 MH/s). Tap 'Zerg -> BTC' if you want VerusHash auto-paid in Bitcoin!"
            }

            CoinAlgo.DUINO -> {
                tvPoolSectionTitle.text = "DUINO-COIN (DUCO) • LOW-HEAT MOBILE COIN"
                btnPreset1.text = "Auto Best Node"
                btnPreset2.text = "Mobile Eco"
                btnPreset3.text = "Web Wallet"
                etPoolUrl.hint = "https://server.duinocoin.com/getPool"
                etWallet.hint = "Your Duino-Coin username (from wallet.duinocoin.com)"
                etPassword.hint = "Mining key (leave 'None' if not set)"
                tvCoinHint.text =
                    "Duino-Coin specifically rewards smartphones & low-power CPUs every few seconds and displays your live DUCO balance above."
            }

            CoinAlgo.BITCOIN -> {
                tvPoolSectionTitle.text = "BITCOIN (BTC) • SHA-256d SOLO LOTTERY"
                btnPreset1.text = "Public-Pool"
                btnPreset2.text = "CKPool Solo"
                btnPreset3.text = "Braiins Pool"
                etPoolUrl.hint = "stratum+tcp://public-pool.io:21496"
                etWallet.hint = "Your Bitcoin address (bc1q... or 1... or 3...)"
                etPassword.hint = "Pool password (usually x)"
                tvCoinHint.text =
                    "Bitcoin SHA-256d on a phone (~15–45 MH/s) is solo-lottery mining for a 3.125 BTC block. Use Verus or Duino-Coin for regular mobile payouts."
            }
        }

        restoreCoinSpecificPrefs(coin)
        getSharedPreferences("multi_miner_prefs", Context.MODE_PRIVATE)
            .edit().putString("selected_coin", coin.name).apply()
    }

    private fun onPresetClicked(slot: Int) {
        when (selectedCoin) {
            CoinAlgo.VERUS -> when (slot) {
                1 -> {
                    etPoolUrl.setText("stratum+tcp://ap.vipor.net:5040")
                    etPassword.setText("x")
                    etWallet.hint = "Your Verus address (R...).phone1"
                }
                2 -> {
                    etPoolUrl.setText("stratum+tcp://ap.luckpool.net:3956")
                    etPassword.setText("x")
                    etWallet.hint = "Your Verus address (R...).phone1"
                }
                3 -> {
                    etPoolUrl.setText("stratum+tcp://verushash.mine.zergpool.com:3300")
                    etPassword.setText("c=BTC")
                    etWallet.hint = "Your Bitcoin address (bc1q... or 1...)"
                    Toast.makeText(
                        this,
                        "Zergpool mines VerusHash on your phone & pays out in BTC (enter your BTC address)!",
                        Toast.LENGTH_LONG
                    ).show()
                }
            }

            CoinAlgo.DUINO -> when (slot) {
                1 -> etPoolUrl.setText("https://server.duinocoin.com/getPool")
                2 -> {
                    etPoolUrl.setText("https://server.duinocoin.com/getPool")
                    seekThreads.progress = 1 // 2 threads for ultra-cool Kolka efficiency
                    updateThreadLabel(selectedThreads(), Runtime.getRuntime().availableProcessors().coerceAtLeast(1))
                }
                3 -> startActivity(Intent(Intent.ACTION_VIEW, Uri.parse("https://wallet.duinocoin.com")))
            }

            CoinAlgo.BITCOIN -> when (slot) {
                1 -> etPoolUrl.setText("stratum+tcp://public-pool.io:21496")
                2 -> etPoolUrl.setText("stratum+tcp://solo.ckpool.org:3333")
                3 -> etPoolUrl.setText("stratum+tcp://stratum.braiins.com:3333")
            }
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
            val shaOk = try { Sha256dEngine.verifyGenesisSelfTest() } catch (_: Throwable) { false }
            val verusHw = NativeSha256d.isVerusSupported
            withContext(Dispatchers.Main) {
                tvSelfTest.text = when {
                    verusHw && shaOk -> "ARMv8 VerusHash + DUCO + SHA-256d: READY"
                    shaOk -> "DUCO + SHA-256d READY (enable NDK for Verus)"
                    else -> "Engine check warning"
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

                    if (s.walletBalanceText.isNotEmpty()) {
                        tvWalletBalance.text = s.walletBalanceText
                        tvWalletBalance.visibility = View.VISIBLE
                    } else {
                        tvWalletBalance.visibility = View.GONE
                    }

                    if (s.batteryTempC > 0f) {
                        tvBatteryTemp.text = formatBattery(s.batteryTempC, s.isCharging)
                    }
                    tvLogs.text = s.logs.joinToString("\n")

                    if (s.running) {
                        btnStartStop.text = "STOP ${s.coin.symbol} MINING"
                        btnStartStop.backgroundTintList = ColorStateList.valueOf(red)
                        btnBenchmark.isEnabled = false
                    } else {
                        btnStartStop.text = "START ${selectedCoin.symbol} MINING"
                        btnStartStop.backgroundTintList = ColorStateList.valueOf(orange)
                        btnBenchmark.isEnabled = true
                    }
                }
            }
        }
    }

    private fun isValidBtcAddress(addr: String): Boolean {
        return (addr.startsWith("bc1") && addr.length in 42..64) ||
            ((addr.startsWith("1") || addr.startsWith("3")) && addr.length in 26..36)
    }

    private fun startMinerService() {
        val pool = etPoolUrl.text.toString().trim()
        val wallet = etWallet.text.toString().trim()
        val pass = etPassword.text.toString().trim().ifEmpty {
            if (selectedCoin == CoinAlgo.DUINO) "None" else "x"
        }

        val baseAddr = wallet.substringBefore('.')
        when (selectedCoin) {
            CoinAlgo.VERUS -> {
                if (pool.isEmpty()) {
                    Toast.makeText(this, "Select a Verus pool preset", Toast.LENGTH_SHORT).show()
                    return
                }
                val isZergpool = pool.contains("zergpool", ignoreCase = true)
                val validVerus = (baseAddr.startsWith("R") || baseAddr.startsWith("i")) && baseAddr.length in 33..36
                if (!isZergpool && !validVerus) {
                    Toast.makeText(
                        this,
                        "Enter your VerusCoin address (starts with R..., tap 'Get Free Wallet') or tap 'Zerg -> BTC' to use a BTC address",
                        Toast.LENGTH_LONG
                    ).show()
                    return
                }
                if (isZergpool && baseAddr.length < 26) {
                    Toast.makeText(this, "Enter your payout wallet address for Zergpool", Toast.LENGTH_LONG).show()
                    return
                }
            }

            CoinAlgo.DUINO -> {
                if (wallet.length < 2 || wallet.contains(" ")) {
                    Toast.makeText(
                        this,
                        "Enter your Duino-Coin username (tap 'Get Free Wallet' to create one in 30 seconds)",
                        Toast.LENGTH_LONG
                    ).show()
                    return
                }
            }

            CoinAlgo.BITCOIN -> {
                if (pool.isEmpty() || !isValidBtcAddress(baseAddr)) {
                    Toast.makeText(
                        this,
                        "Enter your Bitcoin wallet address (bc1..., 1..., or 3...)",
                        Toast.LENGTH_LONG
                    ).show()
                    return
                }
            }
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

        saveGlobalPrefs()
        saveCoinSpecificPrefs(selectedCoin)

        val svcIntent = Intent(this, MiningService::class.java).apply {
            action = MiningService.ACTION_START
            putExtra(MiningService.EXTRA_COIN, selectedCoin.name)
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
        startService(Intent(this, MiningService::class.java).apply { action = MiningService.ACTION_STOP })
    }

    private fun runBenchmark() {
        val threads = selectedThreads()
        val coin = selectedCoin
        btnBenchmark.isEnabled = false
        btnStartStop.isEnabled = false
        tvStatus.text = "BENCHMARKING ${coin.symbol} • $threads threads..."
        MinerRepository.appendLog("Running $threads-thread ${coin.displayName} benchmark...")

        lifecycleScope.launch {
            val hps = withContext(Dispatchers.Default) {
                when (coin) {
                    CoinAlgo.VERUS -> VerusStratumMiner.runVerusBenchmark(threads)
                    CoinAlgo.DUINO -> DucoMiner.runDucoBenchmark(threads)
                    CoinAlgo.BITCOIN -> StratumMiner.runLocalBenchmark(threads)
                }
            }
            lastBenchHps = hps
            val formatted = MiningService.formatHashrate(hps)
            MinerRepository.appendLog("${coin.symbol} benchmark: $formatted on $threads threads")
            tvHashrate.text = formatted
            tvStatus.text = "${coin.symbol} BENCHMARK • $formatted"
            btnBenchmark.isEnabled = true
            btnStartStop.isEnabled = true
        }
    }

    private fun saveGlobalPrefs() {
        getSharedPreferences("multi_miner_prefs", Context.MODE_PRIVATE).edit()
            .putString("selected_coin", selectedCoin.name)
            .putInt("threads", selectedThreads())
            .putBoolean("thermal", swThermalGuard.isChecked)
            .putBoolean("charge_only", swChargeOnly.isChecked)
            .apply()
    }

    private fun restoreGlobalPrefs() {
        val prefs = getSharedPreferences("multi_miner_prefs", Context.MODE_PRIVATE)
        val coinStr = prefs.getString("selected_coin", CoinAlgo.VERUS.name) ?: CoinAlgo.VERUS.name
        selectedCoin = try { CoinAlgo.valueOf(coinStr) } catch (_: Throwable) { CoinAlgo.VERUS }
        val maxCores = Runtime.getRuntime().availableProcessors().coerceAtLeast(1)
        val savedThreads = prefs.getInt("threads", (maxCores - 1).coerceAtLeast(1)).coerceIn(1, maxCores)
        seekThreads.progress = savedThreads - 1
        updateThreadLabel(savedThreads, maxCores)
        swThermalGuard.isChecked = prefs.getBoolean("thermal", true)
        swChargeOnly.isChecked = prefs.getBoolean("charge_only", false)
    }

    private fun saveCoinSpecificPrefs(coin: CoinAlgo) {
        val key = coin.name.lowercase(Locale.US)
        getSharedPreferences("multi_miner_prefs", Context.MODE_PRIVATE).edit()
            .putString("${key}_pool", etPoolUrl.text.toString().trim())
            .putString("${key}_wallet", etWallet.text.toString().trim())
            .putString("${key}_pass", etPassword.text.toString().trim())
            .apply()
    }

    private fun restoreCoinSpecificPrefs(coin: CoinAlgo) {
        val prefs = getSharedPreferences("multi_miner_prefs", Context.MODE_PRIVATE)
        val key = coin.name.lowercase(Locale.US)
        val defaultPool = when (coin) {
            CoinAlgo.VERUS -> "stratum+tcp://ap.vipor.net:5040"
            CoinAlgo.DUINO -> "https://server.duinocoin.com/getPool"
            CoinAlgo.BITCOIN -> "stratum+tcp://public-pool.io:21496"
        }
        val defaultPass = if (coin == CoinAlgo.DUINO) "None" else "x"
        etPoolUrl.setText(prefs.getString("${key}_pool", defaultPool))
        etWallet.setText(prefs.getString("${key}_wallet", ""))
        etPassword.setText(prefs.getString("${key}_pass", defaultPass))
        btnStartStop.text = "START ${coin.symbol} MINING"
    }
}
