package com.antigravity.btcdroidminer.stratum

import android.os.Process
import com.antigravity.btcdroidminer.crypto.NativeSha256d
import com.antigravity.btcdroidminer.crypto.Sha256dEngine
import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedReader
import java.io.BufferedWriter
import java.io.InputStreamReader
import java.io.OutputStreamWriter
import java.math.BigDecimal
import java.math.BigInteger
import java.math.RoundingMode
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URI
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * Equihash / ZIP-301 Stratum miner for VerusCoin (VRSC) using ARMv8 hardware AES + PMULL
 * VerusHash 2.2 / 2.3 (compatible with Vipor.net, LuckPool, and Zergpool auto-exchange).
 */
class VerusStratumMiner(private val config: MinerConfig) : ActiveMinerEngine {

    private data class VerusJob(
        val jobId: String,
        val versionBytes: ByteArray,
        val prevhashBytes: ByteArray,
        val merkleBytes: ByteArray,
        val reservedBytes: ByteArray,
        val ntimeHex: String,
        val ntimeBytes: ByteArray,
        val nbitsBytes: ByteArray,
        val cleanJobs: Boolean,
        val solution1344: ByteArray
    )

    private data class VerusShare(
        val jobId: String,
        val ntimeHex: String,
        val nonceHex: String,
        val solutionHex2694: String
    )

    private val stopFlag = AtomicBoolean(false)
    private val pausedFlag = AtomicBoolean(false)
    private val jobGeneration = AtomicInteger(0)
    private val totalHashes = AtomicLong(0L)
    private val shareQueue = LinkedBlockingQueue<VerusShare>(128)
    private val pendingSubmits = ConcurrentHashMap<Int, Long>()
    private val nextRpcId = AtomicInteger(100)

    @Volatile private var currentJob: VerusJob? = null
    @Volatile private var extranonce1: ByteArray = ByteArray(4)
    @Volatile private var currentDiff: Double = 1.0
    @Volatile private var targetWordsLe: IntArray = equiDiffToTargetWords(1.0)
    @Volatile private var activeSocket: Socket? = null

    private var workerThreads: List<Thread> = emptyList()
    private var controlThread: Thread? = null
    private var statsThread: Thread? = null

    override fun start() {
        if (controlThread != null) return
        if (!NativeSha256d.isVerusSupported) {
            MinerRepository.appendLog("ERROR: VerusHash requires the ARM64 NDK build (-PenableNdk=true) on an ARMv8 phone.")
            MinerRepository.updateStats {
                it.copy(running = false, statusText = "ERR • Rebuild APK with NDK enabled")
            }
            return
        }

        stopFlag.set(false)
        totalHashes.set(0L)
        val nThreads = config.threads.coerceIn(1, Runtime.getRuntime().availableProcessors())

        MinerRepository.updateStats {
            it.copy(
                running = true,
                coin = CoinAlgo.VERUS,
                pausedReason = null,
                statusText = "CONNECTING TO VERUS POOL...",
                hashrateHps = 0.0,
                totalHashes = 0L,
                acceptedShares = 0,
                rejectedShares = 0,
                bestShareDiff = 0.0,
                activeThreads = nThreads
            )
        }
        MinerRepository.appendLog("Starting VerusHash 2.2/2.3 on $nThreads ARMv8 threads")

        workerThreads = (0 until nThreads).map { idx ->
            Thread({ workerLoop(idx) }, "verus-worker-$idx").apply {
                isDaemon = true
                start()
            }
        }
        statsThread = Thread({ hashrateLoop() }, "verus-stats").apply {
            isDaemon = true
            start()
        }
        controlThread = Thread({ networkLoop() }, "verus-stratum").apply {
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
                MinerRepository.appendLog("Resumed VerusCoin mining")
                MinerRepository.updateStats {
                    it.copy(pausedReason = null, statusText = "MINING VRSC • Diff ${StratumMiner.formatDiff(currentDiff)}")
                }
            }
        }
    }

    override fun stop() {
        stopFlag.set(true)
        jobGeneration.incrementAndGet()
        try { activeSocket?.close() } catch (_: Throwable) {}
        workerThreads.forEach { it.interrupt() }
        controlThread?.interrupt()
        statsThread?.interrupt()
        MinerRepository.updateStats {
            it.copy(running = false, pausedReason = null, statusText = "STOPPED", hashrateHps = 0.0, activeThreads = 0)
        }
        MinerRepository.appendLog("VerusCoin miner stopped.")
    }

    private fun workerLoop(workerIdx: Int) {
        try { Process.setThreadPriority(Process.THREAD_PRIORITY_BACKGROUND) } catch (_: Throwable) {}

        val half64 = ByteArray(64)
        val key8832 = ByteArray(8832)
        val nonceSpace15 = ByteArray(15)
        val outHits = LongArray(8)
        val batchSize = 16384 // ~20-40ms per core on ARMv8

        var roundCounter = ((System.nanoTime() ushr 8) and 0xFFFFL).toInt()

        while (!stopFlag.get()) {
            val job = currentJob
            if (job == null || pausedFlag.get()) {
                try { Thread.sleep(150) } catch (_: InterruptedException) { if (stopFlag.get()) return }
                continue
            }

            val myGen = jobGeneration.get()
            val en1 = extranonce1

            while (!stopFlag.get() && !pausedFlag.get() && jobGeneration.get() == myGen) {
                roundCounter = (roundCounter + 1) and 0xFFFFFF
                val workerRoundTag = (roundCounter shl 8) or (workerIdx and 0xFF)

                // Assemble 140-byte Equihash/Verus block header
                val header140 = ByteArray(140)
                System.arraycopy(job.versionBytes, 0, header140, 0, 4)
                System.arraycopy(job.prevhashBytes, 0, header140, 4, 32)
                System.arraycopy(job.merkleBytes, 0, header140, 36, 32)
                System.arraycopy(job.reservedBytes, 0, header140, 68, 32)
                System.arraycopy(job.ntimeBytes, 0, header140, 100, 4)
                System.arraycopy(job.nbitsBytes, 0, header140, 104, 4)
                // nNonce [108..139]: extranonce1 at 108, unique thread/round tag at 128..131 (data[32])
                val copyEn1 = minOf(en1.size, 16)
                System.arraycopy(en1, 0, header140, 108, copyEn1)
                ByteBuffer.wrap(header140, 128, 4).order(ByteOrder.LITTLE_ENDIAN).putInt(workerRoundTag)

                val solVersion = NativeSha256d.verusPrepareJob(
                    header140, job.solution1344, half64, key8832, nonceSpace15
                )
                if (solVersion < 0) {
                    MinerRepository.appendLog("ARMv8 AES/PMULL instructions unavailable on this CPU.")
                    return
                }

                var nonceCursor = 0L
                val maxNonce = 0x1_0000_0000L
                while (nonceCursor < maxNonce &&
                    !stopFlag.get() &&
                    !pausedFlag.get() &&
                    jobGeneration.get() == myGen
                ) {
                    val count = minOf(batchSize.toLong(), maxNonce - nonceCursor).toInt()
                    val bestDiff = NativeSha256d.verusScanBatch(
                        half64, key8832, nonceSpace15, solVersion,
                        nonceCursor.toInt(), count, targetWordsLe, outHits
                    )
                    totalHashes.addAndGet(count.toLong())
                    updateBestDiff(bestDiff)

                    var hIdx = 0
                    while (hIdx < outHits.size) {
                        val hitNonce = outHits[hIdx]
                        if (hitNonce < 0L) break
                        val share = buildShareSubmission(job, header140, en1.size, nonceSpace15, hitNonce.toInt())
                        shareQueue.offer(share)
                        hIdx++
                    }
                    nonceCursor += count.toLong()
                }
            }
        }
    }

    private fun buildShareSubmission(
        job: VerusJob,
        header140: ByteArray,
        en1Size: Int,
        baseNonceSpace15: ByteArray,
        winningNonce32: Int
    ): VerusShare {
        // 1. Long nonce hex excluding extranonce1 prefix (32 - en1Size bytes)
        val safeEn1 = en1Size.coerceIn(0, 28)
        val nonceSuffix = header140.copyOfRange(108 + safeEn1, 140)
        val nonceHex = Sha256dEngine.bytesToHex(nonceSuffix)

        // 2. 1347-byte solution: {0xfd, 0x40, 0x05} + original solution1344 (with [8..71] intact)
        //    with the winning 15-byte nonceSpace written at offset 1332..1346
        val sol1347 = ByteArray(1347)
        sol1347[0] = 0xfd.toByte()
        sol1347[1] = 0x40.toByte()
        sol1347[2] = 0x05.toByte()
        System.arraycopy(job.solution1344, 0, sol1347, 3, 1344)

        val winNonce15 = baseNonceSpace15.clone()
        ByteBuffer.wrap(winNonce15, 11, 4).order(ByteOrder.LITTLE_ENDIAN).putInt(winningNonce32)
        System.arraycopy(winNonce15, 0, sol1347, 1332, 15)

        return VerusShare(
            jobId = job.jobId,
            ntimeHex = job.ntimeHex,
            nonceHex = nonceHex,
            solutionHex2694 = Sha256dEngine.bytesToHex(sol1347)
        )
    }

    private fun updateBestDiff(candidate: Double) {
        if (candidate.isNaN() || candidate.isInfinite() || candidate <= 0.0) return
        if (candidate > MinerRepository.stats.value.bestShareDiff) {
            MinerRepository.updateStats { s ->
                if (candidate > s.bestShareDiff) s.copy(bestShareDiff = candidate) else s
            }
        }
    }

    private fun hashrateLoop() {
        var lastHashes = totalHashes.get()
        var lastNs = System.nanoTime()
        while (!stopFlag.get()) {
            try { Thread.sleep(1000) } catch (_: InterruptedException) { if (stopFlag.get()) return }
            val nowNs = System.nanoTime()
            val cur = totalHashes.get()
            val dt = (nowNs - lastNs) / 1_000_000_000.0
            val rate = if (dt > 0.05 && !pausedFlag.get()) (cur - lastHashes) / dt else 0.0
            lastHashes = cur
            lastNs = nowNs
            MinerRepository.updateStats { it.copy(hashrateHps = rate, totalHashes = cur) }
        }
    }

    private fun networkLoop() {
        while (!stopFlag.get()) {
            try {
                runSession()
            } catch (e: Throwable) {
                if (stopFlag.get()) break
                currentJob = null
                jobGeneration.incrementAndGet()
                MinerRepository.appendLog("Verus pool disconnected: ${e.message ?: e.javaClass.simpleName} (retry 6s)")
                MinerRepository.updateStats { it.copy(statusText = "RECONNECTING...") }
                try { Thread.sleep(6000) } catch (_: InterruptedException) { break }
            }
        }
    }

    private fun parseEndpoint(rawUrl: String): Triple<String, Int, Boolean> {
        val normalized = if ("://" in rawUrl) rawUrl.trim() else "stratum+tcp://${rawUrl.trim()}"
        val uri = URI(normalized)
        val scheme = (uri.scheme ?: "stratum+tcp").lowercase(Locale.US)
        val useTls = scheme.endsWith("ssl") || scheme.endsWith("tls")
        val host = uri.host ?: throw IllegalArgumentException("Invalid pool host: $rawUrl")
        val port = if (uri.port > 0) uri.port else 5040
        return Triple(host, port, useTls)
    }

    private fun runSession() {
        val (host, port, useTls) = parseEndpoint(config.poolUrl)
        MinerRepository.appendLog("Connecting to Verus pool $host:$port...")

        val raw = Socket().apply {
            tcpNoDelay = true
            keepAlive = true
            connect(InetSocketAddress(host, port), 20_000)
        }
        val sock: Socket = if (useTls) {
            val f = SSLSocketFactory.getDefault() as SSLSocketFactory
            (f.createSocket(raw, host, port, true) as SSLSocket).apply { startHandshake() }
        } else raw
        sock.soTimeout = 180_000
        activeSocket = sock

        val writer = BufferedWriter(OutputStreamWriter(sock.getOutputStream(), Charsets.UTF_8))
        val reader = BufferedReader(InputStreamReader(sock.getInputStream(), Charsets.UTF_8))
        val lock = Any()

        fun send(obj: JSONObject) {
            val s = obj.toString() + "\n"
            synchronized(lock) {
                writer.write(s)
                writer.flush()
            }
        }

        val open = AtomicBoolean(true)
        val submitter = Thread({
            while (open.get() && !stopFlag.get()) {
                val sh = try { shareQueue.poll(500, TimeUnit.MILLISECONDS) } catch (_: InterruptedException) { null }
                    ?: continue
                val id = nextRpcId.getAndIncrement()
                pendingSubmits[id] = System.currentTimeMillis()
                val req = JSONObject().apply {
                    put("id", id)
                    put("method", "mining.submit")
                    put(
                        "params",
                        JSONArray()
                            .put(config.walletUser)
                            .put(sh.jobId)
                            .put(sh.ntimeHex)
                            .put(sh.nonceHex)
                            .put(sh.solutionHex2694)
                    )
                }
                MinerRepository.appendLog("VRSC share found -> submitting (job ${sh.jobId})")
                try { send(req) } catch (_: Throwable) { return@Thread }
            }
        }, "verus-submit").apply { isDaemon = true; start() }

        try {
            send(JSONObject().apply {
                put("id", 1)
                put("method", "mining.subscribe")
                put("params", JSONArray().put("DroidMultiMiner/2.0").put(JSONObject.NULL).put(host).put(port))
            })
            send(JSONObject().apply {
                put("id", 2)
                put("method", "mining.authorize")
                put("params", JSONArray().put(config.walletUser).put(config.password))
            })

            while (!stopFlag.get()) {
                val line = reader.readLine() ?: throw IllegalStateException("Pool closed socket")
                if (line.isBlank()) continue
                handleMessage(JSONObject(line), ::send)
            }
        } finally {
            open.set(false)
            submitter.interrupt()
            try { sock.close() } catch (_: Throwable) {}
        }
    }

    private fun handleMessage(msg: JSONObject, sendReply: (JSONObject) -> Unit) {
        val method = msg.optString("method", "")
        if (method.isNotEmpty()) {
            val params = msg.optJSONArray("params") ?: JSONArray()
            when (method) {
                "mining.set_target" -> {
                    val targetHex = params.optString(0, "")
                    if (targetHex.length == 64) {
                        val bin = Sha256dEngine.hexToBytes(targetHex)
                        val words = IntArray(8)
                        for (w in 0 until 8) {
                            words[7 - w] = Sha256dEngine.readBe32(bin, w * 4)
                        }
                        targetWordsLe = words
                        currentDiff = targetWordsToEquiDiff(words)
                        MinerRepository.updateStats {
                            it.copy(
                                poolDiff = currentDiff,
                                statusText = if (pausedFlag.get()) it.statusText else "MINING VRSC • Diff ${StratumMiner.formatDiff(currentDiff)}"
                            )
                        }
                        MinerRepository.appendLog("Target updated (diff ${StratumMiner.formatDiff(currentDiff)})")
                    }
                }

                "mining.set_difficulty" -> {
                    val d = params.optDouble(0, 1.0)
                    currentDiff = d
                    targetWordsLe = equiDiffToTargetWords(d)
                    MinerRepository.updateStats { it.copy(poolDiff = d) }
                }

                "mining.set_extranonce" -> {
                    val en1Hex = params.optString(0, "")
                    if (en1Hex.isNotEmpty()) {
                        extranonce1 = Sha256dEngine.hexToBytes(en1Hex)
                        jobGeneration.incrementAndGet()
                    }
                }

                "mining.notify" -> {
                    // ZIP-301 Verus notify: [jobId, version, prevhash, merkle, reserved, ntime, nbits, clean, solution(2688 hex)]
                    val jobId = params.getString(0)
                    val ver = Sha256dEngine.hexToBytes(params.getString(1))
                    val prev = Sha256dEngine.hexToBytes(params.getString(2))
                    val merkle = Sha256dEngine.hexToBytes(params.getString(3))
                    val reserved = Sha256dEngine.hexToBytes(params.getString(4))
                    val ntimeHex = params.getString(5)
                    val ntime = Sha256dEngine.hexToBytes(ntimeHex)
                    val nbits = Sha256dEngine.hexToBytes(params.getString(6))
                    val clean = params.optBoolean(7, false)
                    val solHex = params.optString(8, "")
                    val solBytes = if (solHex.length >= 2688) {
                        Sha256dEngine.hexToBytes(solHex.substring(0, 2688))
                    } else {
                        ByteArray(1344)
                    }

                    currentJob = VerusJob(
                        jobId = jobId,
                        versionBytes = ver,
                        prevhashBytes = prev,
                        merkleBytes = merkle,
                        reservedBytes = reserved,
                        ntimeHex = ntimeHex,
                        ntimeBytes = ntime,
                        nbitsBytes = nbits,
                        cleanJobs = clean,
                        solution1344 = solBytes
                    )
                    jobGeneration.incrementAndGet()
                    if (clean) shareQueue.clear()
                    MinerRepository.updateStats {
                        it.copy(statusText = if (pausedFlag.get()) it.statusText else "MINING VRSC • Job $jobId")
                    }
                    MinerRepository.appendLog("New Verus job $jobId (v=${solBytes[0].toInt() and 0xFF})")
                }

                "client.show_message" -> {
                    MinerRepository.appendLog("Pool: ${params.optString(0)}")
                    if (!msg.isNull("id")) {
                        sendReply(JSONObject().put("id", msg.opt("id")).put("result", true).put("error", JSONObject.NULL))
                    }
                }
            }
            return
        }

        val id = msg.optInt("id", -1)
        val err = if (msg.isNull("error")) null else msg.opt("error")
        when (id) {
            1 -> {
                if (err != null) throw IllegalStateException("Subscribe failed: $err")
                val res = msg.getJSONArray("result")
                val en1Hex = res.optString(1, "")
                if (en1Hex.isNotEmpty()) {
                    extranonce1 = Sha256dEngine.hexToBytes(en1Hex)
                }
                MinerRepository.appendLog("Subscribed to Verus pool (en1=$en1Hex)")
            }

            2 -> {
                if (!msg.optBoolean("result", false) && err != null) {
                    throw IllegalStateException("Authorize rejected: $err")
                }
                MinerRepository.appendLog("Authorized ${config.walletUser}")
            }

            else -> {
                val t0 = pendingSubmits.remove(id)
                if (t0 != null) {
                    val ms = System.currentTimeMillis() - t0
                    if (msg.optBoolean("result", false)) {
                        MinerRepository.updateStats { it.copy(acceptedShares = it.acceptedShares + 1) }
                        MinerRepository.appendLog("VRSC Share ACCEPTED (${ms}ms)!")
                    } else {
                        MinerRepository.updateStats { it.copy(rejectedShares = it.rejectedShares + 1) }
                        MinerRepository.appendLog("VRSC Share REJECTED: $err")
                    }
                }
            }
        }
    }

    companion object {
        private val DIFF1_EQUI_BIG: BigInteger = BigInteger.valueOf(0xFFFFL).shiftLeft(232)

        fun equiDiffToTargetWords(diff: Double): IntArray {
            val safe = if (diff <= 1e-12) 1e-12 else diff
            val targetInt = BigDecimal(DIFF1_EQUI_BIG)
                .divide(BigDecimal.valueOf(safe), 0, RoundingMode.FLOOR)
                .toBigInteger()
                .coerceIn(BigInteger.ONE, BigInteger.ONE.shiftLeft(256).subtract(BigInteger.ONE))
            val words = IntArray(8)
            for (i in 0 until 8) {
                words[i] = targetInt.shiftRight(i * 32).and(BigInteger.valueOf(0xFFFFFFFFL)).toInt()
            }
            return words
        }

        fun targetWordsToEquiDiff(words: IntArray): Double {
            val diff1 = Math.scalb(65535.0, 232)
            var v = 0.0
            v += Math.scalb((words[7].toLong() and 0xFFFFFFFFL).toDouble(), 224)
            v += Math.scalb((words[6].toLong() and 0xFFFFFFFFL).toDouble(), 192)
            v += Math.scalb((words[5].toLong() and 0xFFFFFFFFL).toDouble(), 160)
            return if (v <= 0.0) 1.0 else diff1 / v
        }

        fun runVerusBenchmark(threads: Int): Double {
            if (!NativeSha256d.isVerusSupported) return 0.0
            val n = threads.coerceIn(1, Runtime.getRuntime().availableProcessors())
            val header = ByteArray(140) { (it * 3 + 1).toByte() }
            val sol = ByteArray(1344).apply { this[0] = 8; this[5] = 1 }
            val half = ByteArray(64)
            val key = ByteArray(8832)
            val ns = ByteArray(15)
            val ver = NativeSha256d.verusPrepareJob(header, sol, half, key, ns)
            if (ver < 0) return 0.0

            val target = equiDiffToTargetWords(1e12)
            val batch = 8192
            val counter = AtomicLong(0L)
            val running = AtomicBoolean(true)
            val startNs = System.nanoTime()

            val workers = (0 until n).map { idx ->
                Thread({
                    val hits = LongArray(8)
                    val localNs = ns.clone().apply { this[10] = idx.toByte() }
                    var nonce = idx * 1_000_000
                    while (running.get()) {
                        NativeSha256d.verusScanBatch(half, key, localNs, ver, nonce, batch, target, hits)
                        counter.addAndGet(batch.toLong())
                        nonce += batch
                    }
                }, "vbench-$idx").apply { start() }
            }
            Thread.sleep(2500)
            running.set(false)
            workers.forEach { it.join(1500) }
            return counter.get() / ((System.nanoTime() - startNs) / 1_000_000_000.0)
        }
    }
}
