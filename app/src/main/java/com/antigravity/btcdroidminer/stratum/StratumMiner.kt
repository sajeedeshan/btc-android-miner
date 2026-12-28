package com.antigravity.btcdroidminer.stratum

import android.os.Process
import com.antigravity.btcdroidminer.crypto.Sha256dEngine
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedReader
import java.io.BufferedWriter
import java.io.InputStreamReader
import java.io.OutputStreamWriter
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URI
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

enum class CoinAlgo(val symbol: String, val displayName: String) {
    VERUS("VRSC", "VerusCoin (VerusHash 2.2)"),
    DUINO("DUCO", "Duino-Coin (DUCO-S1)"),
    BITCOIN("BTC", "Bitcoin (SHA-256d Solo)")
}

interface ActiveMinerEngine {
    fun start()
    fun setPaused(paused: Boolean, reason: String?)
    fun stop()

    companion object {
        fun create(config: MinerConfig): ActiveMinerEngine = when (config.coin) {
            CoinAlgo.VERUS -> VerusStratumMiner(config)
            CoinAlgo.DUINO -> DucoMiner(config)
            CoinAlgo.BITCOIN -> StratumMiner(config)
        }
    }
}

data class MinerConfig(
    val coin: CoinAlgo = CoinAlgo.VERUS,
    val poolUrl: String,
    val walletUser: String,
    val password: String = "x",
    val threads: Int = 4,
    val thermalGuard: Boolean = true,
    val chargeOnly: Boolean = false
)

data class StratumJob(
    val jobId: String,
    val prevhash: String,
    val coinb1: String,
    val coinb2: String,
    val merkleBranch: List<String>,
    val version: String,
    val nbits: String,
    val ntime: String,
    val cleanJobs: Boolean
)

data class MinerStats(
    val running: Boolean = false,
    val coin: CoinAlgo = CoinAlgo.VERUS,
    val pausedReason: String? = null,
    val statusText: String = "IDLE • Select a coin & tap START",
    val walletBalanceText: String = "",
    val hashrateHps: Double = 0.0,
    val totalHashes: Long = 0L,
    val poolDiff: Double = 0.0,
    val bestShareDiff: Double = 0.0,
    val acceptedShares: Int = 0,
    val rejectedShares: Int = 0,
    val activeThreads: Int = 0,
    val batteryTempC: Float = 0f,
    val isCharging: Boolean = false,
    val logs: List<String> = listOf("[init] Engine: ${Sha256dEngine.activeEngineName}")
)

object MinerRepository {
    private val _stats = MutableStateFlow(MinerStats())
    val stats: StateFlow<MinerStats> = _stats.asStateFlow()

    private val timeFmt = SimpleDateFormat("HH:mm:ss", Locale.US)

    fun updateStats(transform: (MinerStats) -> MinerStats) {
        _stats.update(transform)
    }

    fun appendLog(msg: String) {
        val line = "[${timeFmt.format(Date())}] $msg"
        _stats.update { cur ->
            val next = (cur.logs + line).takeLast(60)
            cur.copy(logs = next)
        }
    }
}

/**
 * Multi-threaded Stratum v1 Bitcoin SHA-256d miner engine.
 * Connects ONLY to the user's configured pool and submits shares ONLY for the user's BTC address.
 */
class StratumMiner(private val config: MinerConfig) : ActiveMinerEngine {

    private data class ShareSubmission(
        val jobId: String,
        val extranonce2Hex: String,
        val ntimeHex: String,
        val nonceHex: String
    )

    private val stopFlag = AtomicBoolean(false)
    private val pausedFlag = AtomicBoolean(false)
    private val jobGeneration = AtomicInteger(0)
    private val totalHashes = AtomicLong(0L)
    private val shareQueue = LinkedBlockingQueue<ShareSubmission>(256)
    private val pendingSubmits = ConcurrentHashMap<Int, Long>()
    private val nextRpcId = AtomicInteger(100)

    @Volatile private var currentJob: StratumJob? = null
    @Volatile private var extranonce1: ByteArray = ByteArray(0)
    @Volatile private var extranonce2Size: Int = 4
    @Volatile private var currentDiff: Double = 1.0
    @Volatile private var targetWords: IntArray = Sha256dEngine.diffToTargetWords(1.0)
    @Volatile private var activeSocket: Socket? = null

    private var workerThreads: List<Thread> = emptyList()
    private var controlThread: Thread? = null
    private var statsThread: Thread? = null

    override fun start() {
        if (controlThread != null) return
        stopFlag.set(false)
        totalHashes.set(0L)

        val nThreads = config.threads.coerceIn(1, Runtime.getRuntime().availableProcessors())
        MinerRepository.updateStats {
            it.copy(
                running = true,
                coin = CoinAlgo.BITCOIN,
                walletBalanceText = "",
                pausedReason = null,
                statusText = "CONNECTING...",
                hashrateHps = 0.0,
                totalHashes = 0L,
                acceptedShares = 0,
                rejectedShares = 0,
                bestShareDiff = 0.0,
                activeThreads = nThreads
            )
        }
        MinerRepository.appendLog("Starting $nThreads threads (${Sha256dEngine.activeEngineName})")

        workerThreads = (0 until nThreads).map { idx ->
            Thread({ workerLoop(idx, nThreads) }, "btc-worker-$idx").apply {
                isDaemon = true
                start()
            }
        }

        statsThread = Thread({ hashrateLoop() }, "btc-stats").apply {
            isDaemon = true
            start()
        }

        controlThread = Thread({ networkLoop() }, "btc-stratum").apply {
            isDaemon = true
            start()
        }
    }

    override fun setPaused(paused: Boolean, reason: String?) {
        val prev = pausedFlag.getAndSet(paused)
        if (prev != paused) {
            if (paused) {
                MinerRepository.appendLog("Paused: $reason")
                MinerRepository.updateStats {
                    it.copy(pausedReason = reason, statusText = "PAUSED • $reason", hashrateHps = 0.0)
                }
            } else {
                MinerRepository.appendLog("Resumed mining")
                MinerRepository.updateStats {
                    it.copy(pausedReason = null, statusText = "MINING • Diff ${formatDiff(currentDiff)}")
                }
            }
        }
    }

    override fun stop() {
        stopFlag.set(true)
        jobGeneration.incrementAndGet()
        try {
            activeSocket?.close()
        } catch (_: Throwable) {
        }
        workerThreads.forEach { it.interrupt() }
        controlThread?.interrupt()
        statsThread?.interrupt()
        MinerRepository.updateStats {
            it.copy(
                running = false,
                pausedReason = null,
                statusText = "STOPPED",
                hashrateHps = 0.0,
                activeThreads = 0
            )
        }
        MinerRepository.appendLog("Miner stopped.")
    }

    private fun workerLoop(workerIdx: Int, totalWorkers: Int) {
        try {
            Process.setThreadPriority(Process.THREAD_PRIORITY_BACKGROUND)
        } catch (_: Throwable) {
        }

        val scratch = Sha256dEngine.Scratch()
        val batchSize = Sha256dEngine.recommendedBatchSize

        while (!stopFlag.get()) {
            val job = currentJob
            if (job == null || pausedFlag.get()) {
                try {
                    Thread.sleep(150)
                } catch (_: InterruptedException) {
                    if (stopFlag.get()) return
                }
                continue
            }

            val myGen = jobGeneration.get()
            val en1 = extranonce1
            val en2Size = extranonce2Size.coerceIn(2, 8)
            var en2Counter = workerIdx.toLong() + (System.nanoTime() and 0xFFFFL) * totalWorkers

            while (!stopFlag.get() && !pausedFlag.get() && jobGeneration.get() == myGen) {
                val en2Bytes = ByteArray(en2Size)
                var tmp = en2Counter
                for (b in en2Size - 1 downTo 0) {
                    en2Bytes[b] = (tmp and 0xFFL).toByte()
                    tmp = tmp ushr 8
                }
                val en2Hex = Sha256dEngine.bytesToHex(en2Bytes)

                val prefix76 = Sha256dEngine.buildHeaderPrefix76(
                    versionHex = job.version,
                    prevhashHex = job.prevhash,
                    coinb1Hex = job.coinb1,
                    extranonce1 = en1,
                    extranonce2 = en2Bytes,
                    coinb2Hex = job.coinb2,
                    merkleBranchHex = job.merkleBranch,
                    ntimeHex = job.ntime,
                    nbitsHex = job.nbits
                )
                val midstate = Sha256dEngine.computeMidstate(prefix76)
                val w0 = Sha256dEngine.readBe32(prefix76, 64)
                val w1 = Sha256dEngine.readBe32(prefix76, 68)
                val w2 = Sha256dEngine.readBe32(prefix76, 72)

                var nonceCursor = 0L
                val maxNonce = 0x1_0000_0000L
                while (nonceCursor < maxNonce &&
                    !stopFlag.get() &&
                    !pausedFlag.get() &&
                    jobGeneration.get() == myGen
                ) {
                    val count = minOf(batchSize.toLong(), maxNonce - nonceCursor).toInt()
                    val tgt = targetWords
                    val batchBestDiff = Sha256dEngine.scanBatch(
                        midstate = midstate,
                        w0 = w0,
                        w1 = w1,
                        w2 = w2,
                        startNonce = nonceCursor.toInt(),
                        count = count,
                        targetWords = tgt,
                        scratch = scratch
                    )

                    totalHashes.addAndGet(count.toLong())
                    updateBestDiff(batchBestDiff)

                    var hIdx = 0
                    while (hIdx < scratch.outHits.size) {
                        val hitNonce = scratch.outHits[hIdx]
                        if (hitNonce < 0L) break
                        val nonceHex = String.format(Locale.US, "%08x", hitNonce)
                        shareQueue.offer(
                            ShareSubmission(
                                jobId = job.jobId,
                                extranonce2Hex = en2Hex,
                                ntimeHex = job.ntime,
                                nonceHex = nonceHex
                            )
                        )
                        hIdx++
                    }

                    nonceCursor += count.toLong()
                }
                en2Counter += totalWorkers.toLong()
            }
        }
    }

    private fun updateBestDiff(candidate: Double) {
        if (candidate.isNaN() || candidate.isInfinite() || candidate <= 0.0) return
        val cur = MinerRepository.stats.value.bestShareDiff
        if (candidate > cur) {
            MinerRepository.updateStats { s ->
                if (candidate > s.bestShareDiff) s.copy(bestShareDiff = candidate) else s
            }
        }
    }

    private fun hashrateLoop() {
        var lastHashes = totalHashes.get()
        var lastTimeNs = System.nanoTime()
        while (!stopFlag.get()) {
            try {
                Thread.sleep(1000)
            } catch (_: InterruptedException) {
                if (stopFlag.get()) return
            }
            val nowNs = System.nanoTime()
            val curHashes = totalHashes.get()
            val dtSec = (nowNs - lastTimeNs) / 1_000_000_000.0
            val rate = if (dtSec > 0.05 && !pausedFlag.get()) (curHashes - lastHashes) / dtSec else 0.0
            lastHashes = curHashes
            lastTimeNs = nowNs

            MinerRepository.updateStats { s ->
                s.copy(
                    hashrateHps = rate,
                    totalHashes = curHashes
                )
            }
        }
    }

    private fun networkLoop() {
        while (!stopFlag.get()) {
            try {
                runStratumSession()
            } catch (e: Throwable) {
                if (stopFlag.get()) break
                currentJob = null
                jobGeneration.incrementAndGet()
                val msg = e.message ?: e.javaClass.simpleName
                MinerRepository.appendLog("Connection lost: $msg (retrying in 8s)")
                MinerRepository.updateStats { it.copy(statusText = "RECONNECTING...") }
                try {
                    Thread.sleep(8000)
                } catch (_: InterruptedException) {
                    break
                }
            }
        }
    }

    private fun parseEndpoint(rawUrl: String): Triple<String, Int, Boolean> {
        val normalized = if ("://" in rawUrl) rawUrl.trim() else "stratum+tcp://${rawUrl.trim()}"
        val uri = URI(normalized)
        val scheme = (uri.scheme ?: "stratum+tcp").lowercase(Locale.US)
        val useTls = scheme.endsWith("ssl") || scheme.endsWith("tls")
        val host = uri.host ?: throw IllegalArgumentException("Invalid pool host in $rawUrl")
        val port = if (uri.port > 0) uri.port else if (useTls) 443 else 3333
        return Triple(host, port, useTls)
    }

    private fun runStratumSession() {
        val (host, port, useTls) = parseEndpoint(config.poolUrl)
        MinerRepository.appendLog("Connecting to $host:$port (TLS=$useTls)...")

        val rawSock = Socket()
        rawSock.tcpNoDelay = true
        rawSock.keepAlive = true
        rawSock.connect(InetSocketAddress(host, port), 20_000)

        val sock: Socket = if (useTls) {
            val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
            (factory.createSocket(rawSock, host, port, true) as SSLSocket).apply {
                startHandshake()
            }
        } else {
            rawSock
        }
        sock.soTimeout = 180_000
        activeSocket = sock

        val writer = BufferedWriter(OutputStreamWriter(sock.getOutputStream(), Charsets.UTF_8))
        val reader = BufferedReader(InputStreamReader(sock.getInputStream(), Charsets.UTF_8))
        val writeLock = Any()

        fun sendJson(obj: JSONObject) {
            val line = obj.toString() + "\n"
            synchronized(writeLock) {
                writer.write(line)
                writer.flush()
            }
        }

        val sessionOpen = AtomicBoolean(true)
        val submitThread = Thread({
            while (sessionOpen.get() && !stopFlag.get()) {
                val sub = try {
                    shareQueue.poll(500, TimeUnit.MILLISECONDS)
                } catch (_: InterruptedException) {
                    null
                } ?: continue

                val id = nextRpcId.getAndIncrement()
                pendingSubmits[id] = System.currentTimeMillis()
                val req = JSONObject().apply {
                    put("id", id)
                    put("method", "mining.submit")
                    put(
                        "params",
                        JSONArray()
                            .put(config.walletUser)
                            .put(sub.jobId)
                            .put(sub.extranonce2Hex)
                            .put(sub.ntimeHex)
                            .put(sub.nonceHex)
                    )
                }
                MinerRepository.appendLog("Share found! nonce=${sub.nonceHex} -> submitting")
                try {
                    sendJson(req)
                } catch (_: Throwable) {
                    return@Thread
                }
            }
        }, "btc-submitter").apply {
            isDaemon = true
            start()
        }

        try {
            sendJson(
                JSONObject().apply {
                    put("id", 1)
                    put("method", "mining.subscribe")
                    put("params", JSONArray().put("BtcDroidMiner/1.0"))
                }
            )
            sendJson(
                JSONObject().apply {
                    put("id", 2)
                    put("method", "mining.authorize")
                    put("params", JSONArray().put(config.walletUser).put(config.password))
                }
            )

            while (!stopFlag.get()) {
                val line = reader.readLine() ?: throw IllegalStateException("Pool closed connection")
                if (line.isBlank()) continue
                handleStratumMessage(JSONObject(line))
            }
        } finally {
            sessionOpen.set(false)
            submitThread.interrupt()
            try {
                sock.close()
            } catch (_: Throwable) {
            }
        }
    }

    private fun handleStratumMessage(msg: JSONObject) {
        val method = msg.optString("method", "")
        if (method.isNotEmpty()) {
            val params = msg.optJSONArray("params") ?: JSONArray()
            when (method) {
                "mining.set_difficulty" -> {
                    val d = params.optDouble(0, 1.0)
                    currentDiff = d
                    targetWords = Sha256dEngine.diffToTargetWords(d)
                    MinerRepository.updateStats {
                        it.copy(
                            poolDiff = d,
                            statusText = if (pausedFlag.get()) it.statusText else "MINING • Diff ${formatDiff(d)}"
                        )
                    }
                    MinerRepository.appendLog("Pool difficulty set to ${formatDiff(d)}")
                }

                "mining.set_extranonce" -> {
                    extranonce1 = Sha256dEngine.hexToBytes(params.optString(0, ""))
                    extranonce2Size = params.optInt(1, 4)
                    jobGeneration.incrementAndGet()
                }

                "mining.notify" -> {
                    val branchArr = params.optJSONArray(4) ?: JSONArray()
                    val branches = ArrayList<String>(branchArr.length())
                    for (i in 0 until branchArr.length()) {
                        branches.add(branchArr.getString(i))
                    }
                    val clean = params.optBoolean(8, false)
                    val job = StratumJob(
                        jobId = params.getString(0),
                        prevhash = params.getString(1),
                        coinb1 = params.getString(2),
                        coinb2 = params.getString(3),
                        merkleBranch = branches,
                        version = params.getString(5),
                        nbits = params.getString(6),
                        ntime = params.getString(7),
                        cleanJobs = clean
                    )
                    currentJob = job
                    jobGeneration.incrementAndGet()
                    if (clean) shareQueue.clear()
                    MinerRepository.updateStats {
                        it.copy(
                            poolDiff = currentDiff,
                            statusText = if (pausedFlag.get()) it.statusText else "MINING • Job ${job.jobId}"
                        )
                    }
                    MinerRepository.appendLog("New job ${job.jobId} (clean=$clean)")
                }

                "client.show_message" -> {
                    MinerRepository.appendLog("Pool: ${params.optString(0)}")
                }

                "client.reconnect" -> {
                    throw IllegalStateException("Pool requested reconnect")
                }
            }
            return
        }

        val id = msg.optInt("id", -1)
        val err = if (msg.isNull("error")) null else msg.opt("error")
        when (id) {
            1 -> {
                if (err != null) throw IllegalStateException("Subscribe error: $err")
                val res = msg.getJSONArray("result")
                val en1Hex = res.getString(1)
                extranonce1 = Sha256dEngine.hexToBytes(en1Hex)
                extranonce2Size = res.getInt(2)
                MinerRepository.appendLog("Subscribed (en1=$en1Hex, en2=${extranonce2Size}B)")
            }

            2 -> {
                val ok = msg.optBoolean("result", false)
                if (!ok) throw IllegalStateException("Wallet authorization rejected: $err")
                MinerRepository.appendLog("Authorized worker ${config.walletUser}")
            }

            else -> {
                val t0 = pendingSubmits.remove(id)
                if (t0 != null) {
                    val ms = System.currentTimeMillis() - t0
                    if (msg.optBoolean("result", false)) {
                        MinerRepository.updateStats { it.copy(acceptedShares = it.acceptedShares + 1) }
                        MinerRepository.appendLog("Share ACCEPTED (${ms}ms)")
                    } else {
                        MinerRepository.updateStats { it.copy(rejectedShares = it.rejectedShares + 1) }
                        MinerRepository.appendLog("Share REJECTED: $err")
                    }
                }
            }
        }
    }

    companion object {
        fun formatDiff(d: Double): String {
            return when {
                d >= 1e9 -> String.format(Locale.US, "%.2fG", d / 1e9)
                d >= 1e6 -> String.format(Locale.US, "%.2fM", d / 1e6)
                d >= 1e3 -> String.format(Locale.US, "%.1fk", d / 1e3)
                d >= 1.0 -> String.format(Locale.US, "%.1f", d)
                else -> String.format(Locale.US, "%.5f", d)
            }
        }

        /** Runs a 2.5-second multi-core local SHA-256d benchmark and returns total H/s. */
        fun runLocalBenchmark(threads: Int): Double {
            val n = threads.coerceIn(1, Runtime.getRuntime().availableProcessors())
            val dummyPrefix = ByteArray(76) { (it * 7 + 3).toByte() }
            val mid = Sha256dEngine.computeMidstate(dummyPrefix)
            val target = Sha256dEngine.diffToTargetWords(1e12)
            val batch = Sha256dEngine.recommendedBatchSize
            val counter = AtomicLong(0L)
            val running = AtomicBoolean(true)

            val startNs = System.nanoTime()
            val workers = (0 until n).map { idx ->
                Thread({
                    val scratch = Sha256dEngine.Scratch()
                    var nonce = idx * 1_000_000
                    while (running.get()) {
                        Sha256dEngine.scanBatch(mid, 0x12345678, 0x495fab29, 0x1d00ffff, nonce, batch, target, scratch)
                        counter.addAndGet(batch.toLong())
                        nonce += batch
                    }
                }, "bench-$idx").apply { start() }
            }

            Thread.sleep(2500)
            running.set(false)
            workers.forEach { it.join(1500) }
            val elapsedSec = (System.nanoTime() - startNs) / 1_000_000_000.0
            return counter.get() / elapsedSec
        }
    }
}
