package com.antigravity.btcdroidminer.crypto

import java.math.BigDecimal
import java.math.BigInteger
import java.math.RoundingMode
import java.security.MessageDigest

object NativeSha256d {
    val isAvailable: Boolean = try {
        System.loadLibrary("sha256d_miner")
        true
    } catch (_: Throwable) {
        false
    }

    val isVerusSupported: Boolean
        get() = isAvailable && try { hasVerusHwSupport() } catch (_: Throwable) { false }

    external fun engineInfo(): String
    external fun hasVerusHwSupport(): Boolean

    external fun scanBatch(
        midstate: IntArray,
        w0: Int,
        w1: Int,
        w2: Int,
        startNonce: Int,
        count: Int,
        targetWords: IntArray,
        outHits: LongArray
    ): Double

    external fun verusPrepareJob(
        header140: ByteArray,
        solution1344: ByteArray,
        outHalf64: ByteArray,
        outKey8832: ByteArray,
        outNonceSpace15: ByteArray
    ): Int

    external fun verusScanBatch(
        half64: ByteArray,
        key8832: ByteArray,
        nonceSpace15: ByteArray,
        solVersion: Int,
        startNonce: Int,
        count: Int,
        targetWordsLe: IntArray,
        outHits: LongArray
    ): Double

    external fun ducoSolveBatch(
        lastHashAscii40: ByteArray,
        expectedSha1Bytes20: ByteArray,
        startNonce: Int,
        endNonceInclusive: Int
    ): Int
}

/**
 * High-speed SHA-256d Bitcoin block-header engine with SHA-256 midstate precomputation.
 * Uses ARMv8 hardware SHA-256 / Native C++ when available, and a zero-allocation
 * Kotlin midstate loop otherwise.
 */
object Sha256dEngine {

    private val K = intArrayOf(
        0x428a2f98, 0x71374491, -0x4a3f0431, -0x164a245b,
        0x3956c25b, 0x59f111f1, -0x6dc07d5c, -0x54e3a12b,
        -0x27f85568, 0x12835b01, 0x243185be, 0x550c7dc3,
        0x72be5d74, -0x7f214e02, -0x6423f959, -0x3e640e8c,
        -0x1b64963f, -0x1041b87a, 0x0fc19dc6, 0x240ca1cc,
        0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        -0x67c1aeae, -0x57ce3993, -0x4ffcd838, -0x40a68039,
        -0x391ff40d, -0x2a586eb9, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
        0x650a7354, 0x766a0abb, -0x7e3d36d2, -0x6d8dd37b,
        -0x5d40175f, -0x57e599b5, -0x3db47490, -0x3893ae5d,
        -0x2e6d17e7, -0x2966f9dc, -0x0bf1ca7b, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
        0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, -0x7b3787ec, -0x7338fdf8,
        -0x6f410006, -0x5baf9315, -0x41065c09, -0x398e870e
    )

    private val IV = intArrayOf(
        0x6a09e667, -0x4498517b, 0x3c6ef372, -0x5ab00ac6,
        0x510e527f, -0x64fa9774, 0x1f83d9ab, 0x5be0cd19
    )

    private val DIFF1_BIG: BigInteger = BigInteger.valueOf(0xFFFFL).shiftLeft(208)

    val activeEngineName: String
        get() = if (NativeSha256d.isAvailable) NativeSha256d.engineInfo() else "Kotlin Midstate"

    val recommendedBatchSize: Int
        get() = if (NativeSha256d.isAvailable) 131072 else 32768

    /** Per-thread reusable buffers for zero-allocation Kotlin mining. */
    class Scratch {
        val w = IntArray(64)
        val h1 = IntArray(8)
        val h2 = IntArray(8)
        val bestH2 = IntArray(8)
        val outHits = LongArray(8)
    }

    fun hexToBytes(hex: String): ByteArray {
        val clean = hex.trim()
        require(clean.length % 2 == 0) { "Invalid hex length: ${clean.length}" }
        val out = ByteArray(clean.length / 2)
        for (i in out.indices) {
            val hi = Character.digit(clean[i * 2], 16)
            val lo = Character.digit(clean[i * 2 + 1], 16)
            require(hi >= 0 && lo >= 0) { "Invalid hex char in $clean" }
            out[i] = ((hi shl 4) or lo).toByte()
        }
        return out
    }

    fun bytesToHex(bytes: ByteArray): String {
        val chars = CharArray(bytes.size * 2)
        val digits = "0123456789abcdef"
        for (i in bytes.indices) {
            val v = bytes[i].toInt() and 0xFF
            chars[i * 2] = digits[v ushr 4]
            chars[i * 2 + 1] = digits[v and 0x0F]
        }
        return String(chars)
    }

    fun sha256d(data: ByteArray): ByteArray {
        val md = MessageDigest.getInstance("SHA-256")
        val first = md.digest(data)
        return md.digest(first)
    }

    /** Stratum prevhash sends eight 4-byte words each byte-reversed vs. block header order. */
    fun swapPrevhashWords(prevhashHex: String): ByteArray {
        val raw = hexToBytes(prevhashHex)
        require(raw.size == 32) { "prevhash must be 32 bytes" }
        val out = ByteArray(32)
        for (i in 0 until 32 step 4) {
            out[i] = raw[i + 3]
            out[i + 1] = raw[i + 2]
            out[i + 2] = raw[i + 1]
            out[i + 3] = raw[i]
        }
        return out
    }

    /** Builds the first 76 bytes of the 80-byte Bitcoin block header (everything before nonce). */
    fun buildHeaderPrefix76(
        versionHex: String,
        prevhashHex: String,
        coinb1Hex: String,
        extranonce1: ByteArray,
        extranonce2: ByteArray,
        coinb2Hex: String,
        merkleBranchHex: List<String>,
        ntimeHex: String,
        nbitsHex: String
    ): ByteArray {
        val c1 = hexToBytes(coinb1Hex)
        val c2 = hexToBytes(coinb2Hex)
        val coinbase = ByteArray(c1.size + extranonce1.size + extranonce2.size + c2.size)
        var pos = 0
        System.arraycopy(c1, 0, coinbase, pos, c1.size); pos += c1.size
        System.arraycopy(extranonce1, 0, coinbase, pos, extranonce1.size); pos += extranonce1.size
        System.arraycopy(extranonce2, 0, coinbase, pos, extranonce2.size); pos += extranonce2.size
        System.arraycopy(c2, 0, coinbase, pos, c2.size)

        val md = MessageDigest.getInstance("SHA-256")
        var merkleRoot = md.digest(md.digest(coinbase))
        val pairBuf = ByteArray(64)
        for (branchHex in merkleBranchHex) {
            val branchBytes = hexToBytes(branchHex)
            System.arraycopy(merkleRoot, 0, pairBuf, 0, 32)
            System.arraycopy(branchBytes, 0, pairBuf, 32, 32)
            merkleRoot = md.digest(md.digest(pairBuf))
        }

        val ver = hexToBytes(versionHex).reversedArray()
        val prev = swapPrevhashWords(prevhashHex)
        val ntime = hexToBytes(ntimeHex).reversedArray()
        val nbits = hexToBytes(nbitsHex).reversedArray()

        val prefix = ByteArray(76)
        System.arraycopy(ver, 0, prefix, 0, 4)
        System.arraycopy(prev, 0, prefix, 4, 32)
        System.arraycopy(merkleRoot, 0, prefix, 36, 32)
        System.arraycopy(ntime, 0, prefix, 68, 4)
        System.arraycopy(nbits, 0, prefix, 72, 4)
        return prefix
    }

    fun readBe32(buf: ByteArray, offset: Int): Int {
        return ((buf[offset].toInt() and 0xFF) shl 24) or
            ((buf[offset + 1].toInt() and 0xFF) shl 16) or
            ((buf[offset + 2].toInt() and 0xFF) shl 8) or
            (buf[offset + 3].toInt() and 0xFF)
    }

    /** Precomputes SHA-256 state after the first 64 bytes of the 80-byte block header. */
    fun computeMidstate(prefix76: ByteArray): IntArray {
        val w = IntArray(64)
        for (i in 0 until 16) {
            w[i] = readBe32(prefix76, i * 4)
        }
        val state = IV.clone()
        compressBlock(state, w)
        return state
    }

    /** Converts Stratum pool difficulty into 8 unsigned 32-bit target words (index 7 = MSB). */
    fun diffToTargetWords(diff: Double): IntArray {
        val safeDiff = if (diff <= 1e-12) 1e-12 else diff
        val targetDec = BigDecimal(DIFF1_BIG).divide(
            BigDecimal.valueOf(safeDiff),
            0,
            RoundingMode.FLOOR
        )
        val max256 = BigInteger.ONE.shiftLeft(256).subtract(BigInteger.ONE)
        val targetInt = targetDec.toBigInteger().coerceIn(BigInteger.ONE, max256)
        val words = IntArray(8)
        for (i in 0 until 8) {
            words[i] = targetInt.shiftRight(i * 32).and(BigInteger.valueOf(0xFFFFFFFFL)).toInt()
        }
        return words
    }

    /** Scans [count] nonces starting from [startNonce]; writes hit nonces (-1L terminated) to scratch.outHits. */
    fun scanBatch(
        midstate: IntArray,
        w0: Int,
        w1: Int,
        w2: Int,
        startNonce: Int,
        count: Int,
        targetWords: IntArray,
        scratch: Scratch
    ): Double {
        if (NativeSha256d.isAvailable) {
            return NativeSha256d.scanBatch(
                midstate, w0, w1, w2, startNonce, count, targetWords, scratch.outHits
            )
        }
        return scanBatchKotlin(midstate, w0, w1, w2, startNonce, count, targetWords, scratch)
    }

    private fun scanBatchKotlin(
        midstate: IntArray,
        w0: Int,
        w1: Int,
        w2: Int,
        startNonce: Int,
        count: Int,
        targetWords: IntArray,
        scratch: Scratch
    ): Double {
        val w = scratch.w
        val h1 = scratch.h1
        val h2 = scratch.h2
        val bestH2 = scratch.bestH2
        val hits = scratch.outHits
        var hitCount = 0

        for (k in 0 until 8) bestH2[k] = -1
        var bestHi = -1 // 0xFFFFFFFF unsigned
        var bestNext = -1
        val targetHi = targetWords[7]

        val m0 = midstate[0]; val m1 = midstate[1]; val m2 = midstate[2]; val m3 = midstate[3]
        val m4 = midstate[4]; val m5 = midstate[5]; val m6 = midstate[6]; val m7 = midstate[7]

        for (i in 0 until count) {
            val nonce = startNonce + i
            val w3Be = Integer.reverseBytes(nonce)

            w[0] = w0; w[1] = w1; w[2] = w2; w[3] = w3Be
            w[4] = -0x80000000 // 0x80000000
            w[5] = 0; w[6] = 0; w[7] = 0; w[8] = 0; w[9] = 0
            w[10] = 0; w[11] = 0; w[12] = 0; w[13] = 0; w[14] = 0
            w[15] = 640

            h1[0] = m0; h1[1] = m1; h1[2] = m2; h1[3] = m3
            h1[4] = m4; h1[5] = m5; h1[6] = m6; h1[7] = m7
            compressBlock(h1, w)

            w[0] = h1[0]; w[1] = h1[1]; w[2] = h1[2]; w[3] = h1[3]
            w[4] = h1[4]; w[5] = h1[5]; w[6] = h1[6]; w[7] = h1[7]
            w[8] = -0x80000000
            w[9] = 0; w[10] = 0; w[11] = 0; w[12] = 0; w[13] = 0; w[14] = 0
            w[15] = 256

            h2[0] = IV[0]; h2[1] = IV[1]; h2[2] = IV[2]; h2[3] = IV[3]
            h2[4] = IV[4]; h2[5] = IV[5]; h2[6] = IV[6]; h2[7] = IV[7]
            compressBlock(h2, w)

            val hi = Integer.reverseBytes(h2[7])
            if (Integer.compareUnsigned(hi, bestHi) <= 0) {
                val nxt = Integer.reverseBytes(h2[6])
                if (Integer.compareUnsigned(hi, bestHi) < 0 ||
                    Integer.compareUnsigned(nxt, bestNext) < 0
                ) {
                    bestHi = hi
                    bestNext = nxt
                    System.arraycopy(h2, 0, bestH2, 0, 8)
                }
            }
            if (Integer.compareUnsigned(hi, targetHi) <= 0 &&
                hashLessOrEqual256(h2, targetWords)
            ) {
                if (hitCount < 7) {
                    hits[hitCount++] = nonce.toLong() and 0xFFFFFFFFL
                }
            }
        }
        hits[hitCount] = -1L
        return hashToDifficulty(bestH2)
    }

    private fun compressBlock(state: IntArray, w: IntArray) {
        for (i in 16 until 64) {
            val v15 = w[i - 15]
            val s0 = Integer.rotateRight(v15, 7) xor Integer.rotateRight(v15, 18) xor (v15 ushr 3)
            val v2 = w[i - 2]
            val s1 = Integer.rotateRight(v2, 17) xor Integer.rotateRight(v2, 19) xor (v2 ushr 10)
            w[i] = w[i - 16] + s0 + w[i - 7] + s1
        }

        var a = state[0]; var b = state[1]; var c = state[2]; var d = state[3]
        var e = state[4]; var f = state[5]; var g = state[6]; var h = state[7]
        val kArr = K

        for (i in 0 until 64) {
            val s1 = Integer.rotateRight(e, 6) xor Integer.rotateRight(e, 11) xor Integer.rotateRight(e, 25)
            val ch = (e and f) xor (e.inv() and g)
            val temp1 = h + s1 + ch + kArr[i] + w[i]
            val s0 = Integer.rotateRight(a, 2) xor Integer.rotateRight(a, 13) xor Integer.rotateRight(a, 22)
            val maj = (a and b) xor (a and c) xor (b and c)
            val temp2 = s0 + maj

            h = g; g = f; f = e; e = d + temp1
            d = c; c = b; b = a; a = temp1 + temp2
        }

        state[0] += a; state[1] += b; state[2] += c; state[3] += d
        state[4] += e; state[5] += f; state[6] += g; state[7] += h
    }

    private fun hashLessOrEqual256(h2: IntArray, target: IntArray): Boolean {
        for (i in 7 downTo 0) {
            val hv = Integer.reverseBytes(h2[i])
            val tv = target[i]
            val cmp = Integer.compareUnsigned(hv, tv)
            if (cmp < 0) return true
            if (cmp > 0) return false
        }
        return true
    }

    private fun hashToDifficulty(h2: IntArray): Double {
        val diff1 = Math.scalb(65535.0, 208)
        var value = 0.0
        value += Math.scalb((Integer.reverseBytes(h2[7]).toLong() and 0xFFFFFFFFL).toDouble(), 224)
        value += Math.scalb((Integer.reverseBytes(h2[6]).toLong() and 0xFFFFFFFFL).toDouble(), 192)
        value += Math.scalb((Integer.reverseBytes(h2[5]).toLong() and 0xFFFFFFFFL).toDouble(), 160)
        value += Math.scalb((Integer.reverseBytes(h2[4]).toLong() and 0xFFFFFFFFL).toDouble(), 128)
        value += Math.scalb((Integer.reverseBytes(h2[3]).toLong() and 0xFFFFFFFFL).toDouble(), 96)
        return if (value <= 0.0) 1e30 else diff1 / value
    }

    /** Verifies our live Stratum->Header->Midstate->Nonce pipeline against Bitcoin Block #0 (Genesis). */
    fun verifyGenesisSelfTest(): Boolean {
        val genesisCoinbase =
            "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff" +
                "4d04ffff001d0104455468652054696d65732030332f4a616e2f32303039204368616e63656c6c6f72" +
                "206f6e206272696e6b206f66207365636f6e64206261696c6f757420666f722062616e6b73ffffffff" +
                "0100f2052a01000000434104678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f" +
                "61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5fac00000000"
        val cb = hexToBytes(genesisCoinbase)
        val c1 = bytesToHex(cb.copyOfRange(0, 50))
        val en1 = cb.copyOfRange(50, 54)
        val en2 = cb.copyOfRange(54, 58)
        val c2 = bytesToHex(cb.copyOfRange(58, cb.size))

        val prefix76 = buildHeaderPrefix76(
            versionHex = "00000001",
            prevhashHex = "00".repeat(32),
            coinb1Hex = c1,
            extranonce1 = en1,
            extranonce2 = en2,
            coinb2Hex = c2,
            merkleBranchHex = emptyList(),
            ntimeHex = "495fab29",
            nbitsHex = "1d00ffff"
        )

        val mid = computeMidstate(prefix76)
        val w0 = readBe32(prefix76, 64)
        val w1 = readBe32(prefix76, 68)
        val w2 = readBe32(prefix76, 72)
        val target = diffToTargetWords(1.0)
        val scratch = Scratch()

        val genesisNonce = 2083236893L
        val bestDiff = scanBatch(
            midstate = mid,
            w0 = w0,
            w1 = w1,
            w2 = w2,
            startNonce = (genesisNonce - 2L).toInt(),
            count = 5,
            targetWords = target,
            scratch = scratch
        )
        return scratch.outHits[0] == genesisNonce &&
            scratch.outHits[1] == -1L &&
            bestDiff > 2500.0
    }
}
