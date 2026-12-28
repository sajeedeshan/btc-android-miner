package com.antigravity.btcdroidminer.stratum

import android.os.Process
import com.antigravity.btcdroidminer.crypto.NativeSha256d
import com.antigravity.btcdroidminer.crypto.Sha256dEngine
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URL
import java.security.MessageDigest
import java.util.Locale
import java.util.Random
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/**
 * Duino-Coin (DUCO) mobile miner implementing the official DUCO-S1 protocol.
 * Designed specifically for phones & low-power devices — earns accepted shares every few seconds
 * and tracks the user's live DUCO wallet balance.
 */
class DucoMiner(private val config: MinerConfig) : ActiveMinerEngine {

    private val stopFlag = AtomicBoolean(false)
    private val pausedFlag = AtomicBoolean(false)
    private val totalHashes = AtomicLong(0L)
    private val activeSockets = java.util.Collections.synchronizedSet(HashSet<Socket>())
    private val singleMinerId = Random().nextInt(2812)

    private var workers: List<Thread> = emptyList()
    private var statsThread: Thread? = null
    private var balanceThread: Thread? = null

    override fun start() {
        if (statsThread != null) return
        stopFlag.set(false)
        totalHashes.set(0L)
        // Duino-Coin's Kolka system rewards 2-4 low-power mobile threads best without overheating
        val nThreads = config.threads.coerceIn(1, minOf(4, Runtime.getRuntime().availableProcessors()))

        MinerRepository.updateStats {
            it.copy(
                running = true,
                coin = CoinAlgo.DUINO,
                pausedReason = null,
                statusText = "FINDING DUCO NODE...",
                hashrateHps = 0.0,
                totalHashes = 0L,
                acceptedShares = 0,
                rejectedShares = 0,
                bestShareDiff = 0.0,
                activeThreads = nThreads
            )
        }
        MinerRepository.appendLog("Starting Duino-Coin mobile miner ($nThreads threads, user=${config.walletUser})")

        statsThread = Thread({ hashrateLoop() }, "duco-stats").apply { isDaemon = true; start() }
        balanceThread = Thread({ balanceLoop() }, "duco-balance").apply { isDaemon = true; start() }

        workers = (0 until nThreads).map { idx ->
            Thread({ workerThread(idx) }, "duco-worker-$idx").apply { isDaemon = true; start() }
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
                MinerRepository.appendLog("Resumed Duino-Coin mining")
                MinerRepository.updateStats { it.copy(pausedReason = null, statusText = "MINING DUCO") }
            }
        }
    }

    override fun stop() {
        stopFlag.set(true)
        synchronized(activeSockets) {
            activeSockets.forEach { try { it.close() } catch (_: Throwable) {} }
            activeSockets.clear()
        }
        workers.forEach { it.interrupt() }
        statsThread?.interrupt()
        balanceThread?.interrupt()
        MinerRepository.updateStats {
            it.copy(running = false, pausedReason = null, statusText = "STOPPED", hashrateHps = 0.0, activeThreads = 0)
        }
        MinerRepository.appendLog("Duino-Coin miner stopped.")
    }

    private fun fetchPoolNode(): Triple<String, Int, String> {
        val custom = config.poolUrl.trim()
        if (custom.isNotEmpty() && !custom.contains("duinocoin.com", ignoreCase = true) && ":" in custom) {
            val clean = custom.substringAfter("://")
            val host = clean.substringBefore(":")
            val port = clean.substringAfter(":").toIntOrNull() ?: 2813
            return Triple(host, port, host)
        }
        val json = JSONObject(httpGet("https://server.duinocoin.com/getPool"))
        if (!json.optBoolean("success", false)) {
            throw IllegalStateException(json.optString("message", "getPool temporarily busy"))
        }
        return Triple(
            json.getString("ip"),
            json.getInt("port"),
            json.optString("name", "duco-node")
        )
    }

    private fun workerThread(idx: Int) {
        try { Process.setThreadPriority(Process.THREAD_PRIORITY_BACKGROUND) } catch (_: Throwable) {}
        val username = config.walletUser.trim()
        val miningKey = config.password.trim().let { if (it.isEmpty() || it == "x") "None" else it }

        while (!stopFlag.get()) {
            if (pausedFlag.get()) {
                try { Thread.sleep(300) } catch (_: InterruptedException) { if (stopFlag.get()) return }
                continue
            }

            var sock: Socket? = null
            try {
                val (ip, port, nodeName) = fetchPoolNode()
                if (idx == 0) {
                    MinerRepository.appendLog("Connected to DUCO node $nodeName ($ip:$port)")
                }
                sock = Socket().apply {
                    tcpNoDelay = true
                    soTimeout = 25_000
                    connect(InetSocketAddress(ip, port), 15_000)
                }
                activeSockets.add(sock)

                val input = sock.getInputStream()
                val output = sock.getOutputStream()
                val buf = ByteArray(256)

                fun recvPacket(): String {
                    val n = input.read(buf)
                    if (n <= 0) throw IllegalStateException("Node closed socket")
                    return String(buf, 0, n, Charsets.UTF_8).trim()
                }

                fun sendPacket(s: String) {
                    output.write(s.toByteArray(Charsets.UTF_8))
                    output.flush()
                }

                val serverVer = recvPacket()
                if (idx == 0) {
                    MinerRepository.appendLog("DUCO server v$serverVer ready")
                    MinerRepository.updateStats { it.copy(statusText = "MINING DUCO • $nodeName") }
                }

                while (!stopFlag.get() && !pausedFlag.get()) {
                    // Use LOW/MEDIUM start tier so Kolka rewards this Android phone as a true mobile device
                    sendPacket("JOB,$username,MEDIUM,$miningKey")
                    val jobParts = recvPacket().split(",")
                    if (jobParts.size < 3) {
                        MinerRepository.appendLog("Node message: ${jobParts.joinToString(",")}")
                        Thread.sleep(3000)
                        continue
                    }

                    val lastHash = jobParts[0].trim()
                    val expectedHex = jobParts[1].trim()
                    val diff = jobParts[2].trim().toIntOrNull() ?: continue
                    val maxNonce = 100 * diff

                    val t0Ns = System.nanoTime()
                    val solvedNonce = solveDucoJob(lastHash, expectedHex, maxNonce)
                    if (solvedNonce < 0 || stopFlag.get()) break

                    val elapsedSec = ((System.nanoTime() - t0Ns) / 1_000_000_000.0).coerceAtLeast(0.0005)
                    val threadRate = (solvedNonce.toDouble() / elapsedSec).coerceAtLeast(100.0)

                    MinerRepository.updateStats {
                        it.copy(
                            poolDiff = diff.toDouble(),
                            bestShareDiff = maxOf(it.bestShareDiff, diff.toDouble())
                        )
                    }

                    val submitT0 = System.currentTimeMillis()
                    sendPacket("$solvedNonce,${threadRate.toLong()},Droid Multi-Miner 2.0,Android,,$singleMinerId")
                    val feedback = recvPacket().split(",")[0].trim()
                    val pingMs = System.currentTimeMillis() - submitT0

                    if (feedback.startsWith("GOOD") || feedback.startsWith("BLOCK")) {
                        MinerRepository.updateStats {
                            it.copy(
                                acceptedShares = it.acceptedShares + 1,
                                statusText = "MINING DUCO • Diff $diff"
                            )
                        }
                        if (idx == 0 || MinerRepository.stats.value.acceptedShares <= 5 ||
                            MinerRepository.stats.value.acceptedShares % 5 == 0
                        ) {
                            MinerRepository.appendLog("DUCO share GOOD (${pingMs}ms, diff=$diff)")
                        }
                    } else {
                        MinerRepository.updateStats { it.copy(rejectedShares = it.rejectedShares + 1) }
                        MinerRepository.appendLog("DUCO share rejected: $feedback")
                    }
                }
            } catch (e: Throwable) {
                if (stopFlag.get()) break
                if (idx == 0) {
                    MinerRepository.appendLog("DUCO retry in 5s: ${e.message ?: e.javaClass.simpleName}")
                }
                try { Thread.sleep(5000) } catch (_: InterruptedException) { break }
            } finally {
                if (sock != null) {
                    activeSockets.remove(sock)
                    try { sock.close() } catch (_: Throwable) {}
                }
            }
        }
    }

    private fun solveDucoJob(lastHash: String, expectedHex: String, maxNonce: Int): Int {
        if (lastHash.length == 40 && expectedHex.length == 40 && NativeSha256d.isAvailable) {
            val lastBytes = lastHash.toByteArray(Charsets.US_ASCII)
            val expBytes = Sha256dEngine.hexToBytes(expectedHex)
            val chunk = 50_000
            var start = 0
            while (start <= maxNonce && !stopFlag.get() && !pausedFlag.get()) {
                val end = minOf(maxNonce, start + chunk - 1)
                val found = NativeSha256d.ducoSolveBatch(lastBytes, expBytes, start, end)
                if (found >= 0) {
                    totalHashes.addAndGet((found - start + 1).toLong())
                    return found
                }
                totalHashes.addAndGet((end - start + 1).toLong())
                start = end + 1
            }
            return -1
        }

        // Pure Kotlin SHA-1 fallback
        val expBytes = Sha256dEngine.hexToBytes(expectedHex)
        val baseBytes = lastHash.toByteArray(Charsets.US_ASCII)
        val md = MessageDigest.getInstance("SHA-1")
        for (nonce in 0..maxNonce) {
            if ((nonce and 4095) == 0 && (stopFlag.get() || pausedFlag.get())) return -1
            md.reset()
            md.update(baseBytes)
            val digest = md.digest(nonce.toString().toByteArray(Charsets.US_ASCII))
            if (digest.contentEquals(expBytes)) {
                totalHashes.addAndGet((nonce + 1).toLong())
                return nonce
            }
        }
        return -1
    }

    private fun hashrateLoop() {
        var last = totalHashes.get()
        var lastNs = System.nanoTime()
        while (!stopFlag.get()) {
            try { Thread.sleep(1000) } catch (_: InterruptedException) { if (stopFlag.get()) return }
            val nowNs = System.nanoTime()
            val cur = totalHashes.get()
            val dt = (nowNs - lastNs) / 1_000_000_000.0
            val rate = if (dt > 0.05 && !pausedFlag.get()) (cur - last) / dt else 0.0
            last = cur
            lastNs = nowNs
            MinerRepository.updateStats { it.copy(hashrateHps = rate, totalHashes = cur) }
        }
    }

    private fun balanceLoop() {
        val user = config.walletUser.trim()
        while (!stopFlag.get()) {
            try {
                val resp = JSONObject(httpGet("https://server.duinocoin.com/users/$user"))
                val res = resp.optJSONObject("result")
                val balObj = res?.optJSONObject("balance")
                if (balObj != null) {
                    val bal = balObj.optDouble("balance", 0.0)
                    MinerRepository.updateStats {
                        it.copy(walletBalanceText = String.format(Locale.US, "Wallet Balance: %.4f DUCO", bal))
                    }
                }
            } catch (_: Throwable) {
            }
            try { Thread.sleep(20_000) } catch (_: InterruptedException) { return }
        }
    }

    private fun httpGet(url: String): String {
        val conn = (URL(url).openConnection() as HttpURLConnection).apply {
            connectTimeout = 12_000
            readTimeout = 12_000
            setRequestProperty("User-Agent", "DroidMultiMiner/2.0")
        }
        return conn.inputStream.bufferedReader().use { it.readText() }
    }

    companion object {
        fun runDucoBenchmark(threads: Int): Double {
            val n = threads.coerceIn(1, Runtime.getRuntime().availableProcessors())
            val last40 = "0123456789abcdef0123456789abcdef01234567".toByteArray(Charsets.US_ASCII)
            val impossibleExp = ByteArray(20) { 0xAA.toByte() }
            val counter = AtomicLong(0L)
            val running = AtomicBoolean(true)
            val startNs = System.nanoTime()

            val workers = (0 until n).map { idx ->
                Thread({
                    val md = MessageDigest.getInstance("SHA-1")
                    var base = idx * 100_000
                    while (running.get()) {
                        if (NativeSha256d.isAvailable) {
                            NativeSha256d.ducoSolveBatch(last40, impossibleExp, base, base + 49_999)
                            counter.addAndGet(50_000L)
                            base += 50_000
                        } else {
                            for (k in 0 until 5_000) {
                                md.reset()
                                md.update(last40)
                                md.digest((base + k).toString().toByteArray(Charsets.US_ASCII))
                            }
                            counter.addAndGet(5_000L)
                            base += 5_000
                        }
                    }
                }, "dbench-$idx").apply { start() }
            }
            Thread.sleep(2000)
            running.set(false)
            workers.forEach { it.join(1500) }
            return counter.get() / ((System.nanoTime() - startNs) / 1_000_000_000.0)
        }
    }
}
