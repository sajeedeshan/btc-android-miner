/*
 * WinMultiMiner.cs — Standalone Windows x64 Desktop Multi-Coin Miner
 * Windows counterpart of Droid Multi-Miner:
 *   1. VerusCoin (VRSC) — VerusHash 2.2 / 2.3 (x64 AES-NI + PCLMULQDQ via verus_native.dll)
 *      Includes Vipor VRSC, LuckPool, and Zergpool -> BTC auto-payout presets.
 *   2. Duino-Coin (DUCO) — Fast Zero-Allocation DUCO-S1 SHA-1 + Live DUCO Balance
 *   3. Bitcoin (BTC) — Zero-Allocation SHA-256d Midstate Stratum v1 Solo-Lottery Miner
 *
 * Compiles with built-in Windows .NET Framework 4.x csc.exe (zero external NuGet deps):
 *   C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe /target:winexe /platform:x64 /optimize+ ^
 *     /r:System.Numerics.dll /r:System.Web.Extensions.dll /r:System.Windows.Forms.dll /r:System.Drawing.dll ^
 *     /out:dist\WinMultiMiner.exe windows\WinMultiMiner.cs
 */

using System;
using System.Collections;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Numerics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;
using System.Windows.Forms;

namespace WinMultiMiner
{
    public enum CoinMode
    {
        VERUS = 0,
        DUINO = 1,
        BITCOIN = 2
    }

    internal static class NativeVerus
    {
        [DllImport("verus_native.dll", CallingConvention = CallingConvention.Cdecl)]
        private static extern int verus_has_hw();

        [DllImport("verus_native.dll", CallingConvention = CallingConvention.Cdecl)]
        public static extern int verus_prepare_job(
            byte[] header140,
            byte[] solution1344,
            byte[] outHalf64,
            byte[] outKey8832,
            byte[] outNonceSpace15
        );

        [DllImport("verus_native.dll", CallingConvention = CallingConvention.Cdecl)]
        public static extern double verus_scan_batch(
            byte[] half64,
            byte[] key8832,
            byte[] nonceSpace15,
            int solVersion,
            uint startNonce,
            uint count,
            uint[] targetWordsLe,
            long[] outHits8
        );

        private static int _checked = 0;
        private static bool _available = false;

        public static bool IsSupported
        {
            get
            {
                if (_checked == 0)
                {
                    try
                    {
                        _available = (verus_has_hw() == 1);
                    }
                    catch
                    {
                        _available = false;
                    }
                    _checked = 1;
                }
                return _available;
            }
        }
    }

    // ========================================================================
    // Shared Cryptographic Helpers & Zero-Allocation Hashing Engines
    // ========================================================================
    public static class CryptoEngines
    {
        private static readonly uint[] K256 = new uint[] {
            0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
            0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
            0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
            0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
            0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
            0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
            0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
            0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
        };

        private static readonly uint[] IV256 = new uint[] {
            0x6a09e667u,0xbb67ae85u,0x3c6ef372u,0xa54ff53au,0x510e527fu,0x9b05688cu,0x1f83d9abu,0x5be0cd19u
        };

        public static uint Rotr(uint x, int n) { return (x >> n) | (x << (32 - n)); }
        public static uint Rotl(uint x, int n) { return (x << n) | (x >> (32 - n)); }
        public static uint Bswap(uint x)
        {
            return ((x & 0x000000FFu) << 24) |
                   ((x & 0x0000FF00u) << 8) |
                   ((x & 0x00FF0000u) >> 8) |
                   ((x & 0xFF000000u) >> 24);
        }

        public static uint ReadBe32(byte[] b, int o)
        {
            return ((uint)b[o] << 24) | ((uint)b[o + 1] << 16) | ((uint)b[o + 2] << 8) | b[o + 3];
        }

        public static byte[] HexToBytes(string hex)
        {
            string s = hex.Trim();
            byte[] b = new byte[s.Length / 2];
            for (int i = 0; i < b.Length; i++)
                b[i] = Convert.ToByte(s.Substring(i * 2, 2), 16);
            return b;
        }

        public static string BytesToHex(byte[] b)
        {
            char[] c = new char[b.Length * 2];
            const string d = "0123456789abcdef";
            for (int i = 0; i < b.Length; i++)
            {
                c[i * 2] = d[b[i] >> 4];
                c[i * 2 + 1] = d[b[i] & 0x0F];
            }
            return new string(c);
        }

        public static byte[] SwapPrevhashWords(string prevHex)
        {
            byte[] raw = HexToBytes(prevHex);
            byte[] res = new byte[32];
            for (int i = 0; i < 32; i += 4)
            {
                res[i] = raw[i + 3];
                res[i + 1] = raw[i + 2];
                res[i + 2] = raw[i + 1];
                res[i + 3] = raw[i];
            }
            return res;
        }

        public static byte[] BuildBtcPrefix76(
            string versionHex, string prevhashHex, string coinb1Hex,
            byte[] en1, byte[] en2, string coinb2Hex,
            List<string> branches, string ntimeHex, string nbitsHex)
        {
            byte[] c1 = HexToBytes(coinb1Hex);
            byte[] c2 = HexToBytes(coinb2Hex);
            byte[] cb = new byte[c1.Length + en1.Length + en2.Length + c2.Length];
            int p = 0;
            Buffer.BlockCopy(c1, 0, cb, p, c1.Length); p += c1.Length;
            Buffer.BlockCopy(en1, 0, cb, p, en1.Length); p += en1.Length;
            Buffer.BlockCopy(en2, 0, cb, p, en2.Length); p += en2.Length;
            Buffer.BlockCopy(c2, 0, cb, p, c2.Length);

            byte[] root;
            using (SHA256 sha = SHA256.Create())
            {
                root = sha.ComputeHash(sha.ComputeHash(cb));
                byte[] pair = new byte[64];
                for (int i = 0; i < branches.Count; i++)
                {
                    byte[] br = HexToBytes(branches[i]);
                    Buffer.BlockCopy(root, 0, pair, 0, 32);
                    Buffer.BlockCopy(br, 0, pair, 32, 32);
                    root = sha.ComputeHash(sha.ComputeHash(pair));
                }
            }

            byte[] ver = HexToBytes(versionHex); Array.Reverse(ver);
            byte[] prev = SwapPrevhashWords(prevhashHex);
            byte[] ntime = HexToBytes(ntimeHex); Array.Reverse(ntime);
            byte[] nbits = HexToBytes(nbitsHex); Array.Reverse(nbits);

            byte[] prefix = new byte[76];
            Buffer.BlockCopy(ver, 0, prefix, 0, 4);
            Buffer.BlockCopy(prev, 0, prefix, 4, 32);
            Buffer.BlockCopy(root, 0, prefix, 36, 32);
            Buffer.BlockCopy(ntime, 0, prefix, 68, 4);
            Buffer.BlockCopy(nbits, 0, prefix, 72, 4);
            return prefix;
        }

        public static uint[] ComputeBtcMidstate(byte[] prefix76)
        {
            uint[] state = (uint[])IV256.Clone();
            uint[] w = new uint[64];
            for (int i = 0; i < 16; i++) w[i] = ReadBe32(prefix76, i * 4);
            Sha256Compress(state, w);
            return state;
        }

        private static void Sha256Compress(uint[] s, uint[] w)
        {
            for (int i = 16; i < 64; i++)
            {
                uint v15 = w[i - 15];
                uint s0 = Rotr(v15, 7) ^ Rotr(v15, 18) ^ (v15 >> 3);
                uint v2 = w[i - 2];
                uint s1 = Rotr(v2, 17) ^ Rotr(v2, 19) ^ (v2 >> 10);
                w[i] = w[i - 16] + s0 + w[i - 7] + s1;
            }
            uint a = s[0], b = s[1], c = s[2], d = s[3], e = s[4], f = s[5], g = s[6], h = s[7];
            for (int i = 0; i < 64; i++)
            {
                uint S1 = Rotr(e, 6) ^ Rotr(e, 11) ^ Rotr(e, 25);
                uint ch = (e & f) ^ ((~e) & g);
                uint t1 = h + S1 + ch + K256[i] + w[i];
                uint S0 = Rotr(a, 2) ^ Rotr(a, 13) ^ Rotr(a, 22);
                uint maj = (a & b) ^ (a & c) ^ (b & c);
                uint t2 = S0 + maj;
                h = g; g = f; f = e; e = d + t1;
                d = c; c = b; b = a; a = t1 + t2;
            }
            s[0] += a; s[1] += b; s[2] += c; s[3] += d;
            s[4] += e; s[5] += f; s[6] += g; s[7] += h;
        }

        public static uint[] DiffToTargetWords(double diff, int shiftBits)
        {
            if (diff <= 1e-12) diff = 1e-12;
            BigInteger diff1 = new BigInteger(0xFFFF) << shiftBits;
            // Scale diff to preserve fractional precision
            BigInteger scale = new BigInteger(1000000000L);
            BigInteger scaledDiff = new BigInteger(diff * 1000000000.0);
            if (scaledDiff < BigInteger.One) scaledDiff = BigInteger.One;
            BigInteger target = (diff1 * scale) / scaledDiff;
            BigInteger max256 = (BigInteger.One << 256) - BigInteger.One;
            if (target > max256) target = max256;
            if (target < BigInteger.One) target = BigInteger.One;

            uint[] words = new uint[8];
            BigInteger mask = new BigInteger(0xFFFFFFFFu);
            for (int i = 0; i < 8; i++)
                words[i] = (uint)((target >> (i * 32)) & mask);
            return words;
        }

        public static double ScanBtcBatch(
            uint[] mid, uint w0, uint w1, uint w2,
            uint startNonce, int count, uint[] targetWords,
            uint[] scratchW, uint[] h1, uint[] h2, uint[] bestH2, long[] outHits)
        {
            for (int k = 0; k < 8; k++) bestH2[k] = 0xFFFFFFFFu;
            uint bestHi = 0xFFFFFFFFu, bestNext = 0xFFFFFFFFu;
            uint targetHi = targetWords[7];
            int hitCount = 0;

            for (int i = 0; i < count; i++)
            {
                uint nonce = startNonce + (uint)i;
                uint w3Be = Bswap(nonce);

                scratchW[0] = w0; scratchW[1] = w1; scratchW[2] = w2; scratchW[3] = w3Be;
                scratchW[4] = 0x80000000u;
                for (int z = 5; z < 15; z++) scratchW[z] = 0u;
                scratchW[15] = 640u;

                Buffer.BlockCopy(mid, 0, h1, 0, 32);
                Sha256Compress(h1, scratchW);

                for (int z = 0; z < 8; z++) scratchW[z] = h1[z];
                scratchW[8] = 0x80000000u;
                for (int z = 9; z < 15; z++) scratchW[z] = 0u;
                scratchW[15] = 256u;

                Buffer.BlockCopy(IV256, 0, h2, 0, 32);
                Sha256Compress(h2, scratchW);

                uint hi = Bswap(h2[7]);
                if (hi <= bestHi)
                {
                    uint nxt = Bswap(h2[6]);
                    if (hi < bestHi || nxt < bestNext)
                    {
                        bestHi = hi; bestNext = nxt;
                        Buffer.BlockCopy(h2, 0, bestH2, 0, 32);
                    }
                }
                if (hi <= targetHi && LessOrEqual256Be(h2, targetWords))
                {
                    if (hitCount < 7) outHits[hitCount++] = (long)nonce;
                }
            }
            outHits[hitCount] = -1L;

            double diff1 = 65535.0 * Math.Pow(2.0, 208);
            double val = Bswap(bestH2[7]) * Math.Pow(2.0, 224) +
                         Bswap(bestH2[6]) * Math.Pow(2.0, 192) +
                         Bswap(bestH2[5]) * Math.Pow(2.0, 160) +
                         Bswap(bestH2[4]) * Math.Pow(2.0, 128);
            return val <= 0.0 ? 1e30 : diff1 / val;
        }

        private static bool LessOrEqual256Be(uint[] h2, uint[] target)
        {
            for (int i = 7; i >= 0; i--)
            {
                uint hv = Bswap(h2[i]);
                uint tv = target[i];
                if (hv < tv) return true;
                if (hv > tv) return false;
            }
            return true;
        }

        // Fast zero-allocation single-block SHA-1 solver for Duino-Coin (DUCO-S1)
        public static int SolveDucoBatch(byte[] base40, uint[] expected5, int startNonce, int endNonce, byte[] blk64, uint[] w80)
        {
            Buffer.BlockCopy(base40, 0, blk64, 0, 40);
            for (int nonce = startNonce; nonce <= endNonce; nonce++)
            {
                int digits = WriteAsciiUInt((uint)nonce, blk64, 40);
                int msgLen = 40 + digits;
                for (int z = msgLen; z < 64; z++) blk64[z] = 0;
                blk64[msgLen] = 0x80;
                uint bitLen = (uint)(msgLen * 8);
                blk64[60] = (byte)(bitLen >> 24);
                blk64[61] = (byte)(bitLen >> 16);
                blk64[62] = (byte)(bitLen >> 8);
                blk64[63] = (byte)bitLen;

                for (int i = 0; i < 16; i++)
                {
                    w80[i] = ((uint)blk64[i * 4] << 24) |
                             ((uint)blk64[i * 4 + 1] << 16) |
                             ((uint)blk64[i * 4 + 2] << 8) |
                             blk64[i * 4 + 3];
                }
                for (int i = 16; i < 80; i++)
                    w80[i] = Rotl(w80[i - 3] ^ w80[i - 8] ^ w80[i - 14] ^ w80[i - 16], 1);

                uint a = 0x67452301u, b = 0xEFCDAB89u, c = 0x98BADCFEu, d = 0x10325476u, e = 0xC3D2E1F0u;
                for (int i = 0; i < 20; i++) { uint t = Rotl(a, 5) + ((b & c) | ((~b) & d)) + e + 0x5A827999u + w80[i]; e = d; d = c; c = Rotl(b, 30); b = a; a = t; }
                for (int i = 20; i < 40; i++) { uint t = Rotl(a, 5) + (b ^ c ^ d) + e + 0x6ED9EBA1u + w80[i]; e = d; d = c; c = Rotl(b, 30); b = a; a = t; }
                for (int i = 40; i < 60; i++) { uint t = Rotl(a, 5) + ((b & c) | (b & d) | (c & d)) + e + 0x8F1BBCDCu + w80[i]; e = d; d = c; c = Rotl(b, 30); b = a; a = t; }
                for (int i = 60; i < 80; i++) { uint t = Rotl(a, 5) + (b ^ c ^ d) + e + 0xCA62C1D6u + w80[i]; e = d; d = c; c = Rotl(b, 30); b = a; a = t; }

                if ((0x67452301u + a) == expected5[0] &&
                    (0xEFCDAB89u + b) == expected5[1] &&
                    (0x98BADCFEu + c) == expected5[2] &&
                    (0x10325476u + d) == expected5[3] &&
                    (0xC3D2E1F0u + e) == expected5[4])
                {
                    return nonce;
                }
            }
            return -1;
        }

        private static int WriteAsciiUInt(uint v, byte[] dst, int offset)
        {
            if (v < 10u)
            {
                dst[offset] = (byte)('0' + v);
                return 1;
            }
            byte[] tmp = new byte[12];
            int n = 0;
            while (v > 0u)
            {
                tmp[n++] = (byte)('0' + (v % 10u));
                v /= 10u;
            }
            for (int i = 0; i < n; i++)
                dst[offset + i] = tmp[n - 1 - i];
            return n;
        }

        public static bool RunSelfTest()
        {
            // 1. Bitcoin Genesis Block #0 verification
            string genesisCb =
                "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff" +
                "4d04ffff001d0104455468652054696d65732030332f4a616e2f32303039204368616e63656c6c6f72" +
                "206f6e206272696e6b206f66207365636f6e64206261696c6f757420666f722062616e6b73ffffffff" +
                "0100f2052a01000000434104678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f" +
                "61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5fac00000000";
            byte[] cb = HexToBytes(genesisCb);
            byte[] c1 = new byte[50]; Buffer.BlockCopy(cb, 0, c1, 0, 50);
            byte[] en1 = new byte[4]; Buffer.BlockCopy(cb, 50, en1, 0, 4);
            byte[] en2 = new byte[4]; Buffer.BlockCopy(cb, 54, en2, 0, 4);
            byte[] c2 = new byte[cb.Length - 58]; Buffer.BlockCopy(cb, 58, c2, 0, c2.Length);

            byte[] pre = BuildBtcPrefix76(
                "00000001", new string('0', 64), BytesToHex(c1), en1, en2, BytesToHex(c2),
                new List<string>(), "495fab29", "1d00ffff");
            uint[] mid = ComputeBtcMidstate(pre);
            uint[] tgt = DiffToTargetWords(1.0, 208);
            long[] hits = new long[8];
            double diff = ScanBtcBatch(
                mid, ReadBe32(pre, 64), ReadBe32(pre, 68), ReadBe32(pre, 72),
                2083236891u, 5, tgt,
                new uint[64], new uint[8], new uint[8], new uint[8], hits);
            if (hits[0] != 2083236893L || hits[1] != -1L || diff < 2530.0)
                return false;

            // 2. DUCO-S1 SHA-1 single-block verification
            string last40 = "0123456789abcdef0123456789abcdef01234567";
            byte[] refHash;
            using (SHA1 sha1 = SHA1.Create())
                refHash = sha1.ComputeHash(Encoding.ASCII.GetBytes(last40 + "12345"));
            uint[] exp5 = new uint[5];
            for (int i = 0; i < 5; i++) exp5[i] = ReadBe32(refHash, i * 4);
            int found = SolveDucoBatch(Encoding.ASCII.GetBytes(last40), exp5, 12300, 12400, new byte[64], new uint[80]);
            return found == 12345;
        }
    }

    // ========================================================================
    // Multi-Coin Mining Session Controller
    // ========================================================================
    public sealed class MiningController
    {
        public CoinMode Coin;
        public string PoolUrl;
        public string WalletUser;
        public string Password;
        public int Threads;
        public bool LowPriority;

        public volatile bool Running;
        public string StatusText = "IDLE";
        public string WalletBalanceText = "";
        public double HashrateHps;
        public long TotalHashes;
        public double BestShareDiff;
        public int AcceptedShares;
        public int RejectedShares;

        private readonly ConcurrentQueue<string> _logs = new ConcurrentQueue<string>();
        private volatile bool _stop;
        private int _jobGen;
        private long _hashCounter;
        private readonly List<Thread> _threads = new List<Thread>();
        private TcpClient _activeTcp;
        private readonly List<TcpClient> _ducoClients = new List<TcpClient>();

        public Action OnLogUpdated;

        public void Log(string msg)
        {
            string line = string.Format("[{0}] {1}", DateTime.Now.ToString("HH:mm:ss"), msg);
            _logs.Enqueue(line);
            string dummy;
            while (_logs.Count > 80) _logs.TryDequeue(out dummy);
            Action cb = OnLogUpdated;
            if (cb != null) { try { cb(); } catch { } }
        }

        public string GetLogsText()
        {
            return string.Join(Environment.NewLine, _logs.ToArray());
        }

        public void Start()
        {
            if (Running) return;
            if (Coin == CoinMode.VERUS && !NativeVerus.IsSupported)
            {
                Log("ERROR: verus_native.dll (AES-NI + PCLMULQDQ) not found next to WinMultiMiner.exe or CPU lacks AES-NI.");
                StatusText = "ERR • Missing verus_native.dll / AES-NI";
                return;
            }

            _stop = false;
            Running = true;
            _hashCounter = 0;
            TotalHashes = 0;
            HashrateHps = 0;
            BestShareDiff = 0;
            AcceptedShares = 0;
            RejectedShares = 0;
            WalletBalanceText = "";
            StatusText = "CONNECTING...";

            Thread statsT = new Thread(StatsLoop) { IsBackground = true, Name = "miner-stats" };
            statsT.Start();
            _threads.Add(statsT);

            if (Coin == CoinMode.DUINO)
                StartDuco();
            else if (Coin == CoinMode.VERUS)
                StartVerus();
            else
                StartBitcoin();
        }

        public void Stop()
        {
            _stop = true;
            Interlocked.Increment(ref _jobGen);
            try { if (_activeTcp != null) _activeTcp.Close(); } catch { }
            lock (_ducoClients)
            {
                foreach (TcpClient c in _ducoClients) { try { c.Close(); } catch { } }
                _ducoClients.Clear();
            }
            Running = false;
            HashrateHps = 0;
            StatusText = "STOPPED";
            Log("Miner stopped.");
        }

        private void StatsLoop()
        {
            long last = Interlocked.Read(ref _hashCounter);
            Stopwatch sw = Stopwatch.StartNew();
            while (!_stop)
            {
                Thread.Sleep(1000);
                double sec = sw.Elapsed.TotalSeconds;
                sw.Restart();
                long cur = Interlocked.Read(ref _hashCounter);
                HashrateHps = sec > 0.05 ? (cur - last) / sec : 0.0;
                TotalHashes = cur;
                last = cur;
            }
        }

        private void UpdateBestDiff(double d)
        {
            if (double.IsNaN(d) || double.IsInfinity(d) || d <= 0) return;
            if (d > BestShareDiff) BestShareDiff = d;
        }

        // --------------------------------------------------------------------
        // 1. DUINO-COIN (DUCO-S1) ENGINE
        // --------------------------------------------------------------------
        private void StartDuco()
        {
            int n = Math.Max(1, Math.Min(Threads, 6));
            int rigId = new Random().Next(2812);
            Log(string.Format("Starting Duino-Coin miner ({0} threads, user={1})", n, WalletUser));

            Thread balT = new Thread(DucoBalanceLoop) { IsBackground = true, Name = "duco-bal" };
            balT.Start();
            _threads.Add(balT);

            for (int i = 0; i < n; i++)
            {
                int idx = i;
                Thread wt = new Thread(() => DucoWorker(idx, rigId)) { IsBackground = true, Name = "duco-" + idx };
                if (LowPriority) wt.Priority = ThreadPriority.BelowNormal;
                wt.Start();
                _threads.Add(wt);
            }
        }

        private void DucoBalanceLoop()
        {
            JavaScriptSerializer js = new JavaScriptSerializer();
            while (!_stop)
            {
                try
                {
                    string json = HttpGet("https://server.duinocoin.com/users/" + Uri.EscapeDataString(WalletUser.Trim()));
                    Dictionary<string, object> root = js.Deserialize<Dictionary<string, object>>(json);
                    if (root != null && root.ContainsKey("result") && root["result"] is Dictionary<string, object>)
                    {
                        Dictionary<string, object> res = (Dictionary<string, object>)root["result"];
                        if (res.ContainsKey("balance") && res["balance"] is Dictionary<string, object>)
                        {
                            Dictionary<string, object> b = (Dictionary<string, object>)res["balance"];
                            if (b.ContainsKey("balance"))
                            {
                                double val = Convert.ToDouble(b["balance"], CultureInfo.InvariantCulture);
                                WalletBalanceText = string.Format(CultureInfo.InvariantCulture, "Wallet Balance: {0:F4} DUCO", val);
                            }
                        }
                    }
                }
                catch { }
                for (int s = 0; s < 20 && !_stop; s++) Thread.Sleep(1000);
            }
        }

        private void FetchDucoNode(out string ip, out int port, out string name)
        {
            string raw = (PoolUrl ?? "").Trim();
            if (raw.Length > 0 && raw.IndexOf("duinocoin.com", StringComparison.OrdinalIgnoreCase) < 0 && raw.Contains(":"))
            {
                int idx = raw.IndexOf("://", StringComparison.Ordinal);
                if (idx >= 0) raw = raw.Substring(idx + 3);
                string[] sp = raw.Split(':');
                ip = sp[0];
                if (!int.TryParse(sp[1], out port)) port = 2813;
                name = ip;
                return;
            }
            JavaScriptSerializer js = new JavaScriptSerializer();
            Dictionary<string, object> d = js.Deserialize<Dictionary<string, object>>(HttpGet("https://server.duinocoin.com/getPool"));
            if (d == null || !d.ContainsKey("ip"))
                throw new InvalidOperationException("getPool busy, retrying");
            ip = Convert.ToString(d["ip"]);
            port = Convert.ToInt32(d["port"]);
            name = d.ContainsKey("name") ? Convert.ToString(d["name"]) : "duco-node";
        }

        private void DucoWorker(int idx, int rigId)
        {
            string user = WalletUser.Trim();
            string key = string.IsNullOrEmpty(Password) || Password.Trim() == "x" ? "None" : Password.Trim();
            byte[] blk64 = new byte[64];
            uint[] w80 = new uint[80];
            byte[] recvBuf = new byte[256];

            while (!_stop)
            {
                TcpClient client = null;
                try
                {
                    string ip, nodeName;
                    int port;
                    FetchDucoNode(out ip, out port, out nodeName);
                    if (idx == 0) Log(string.Format("Connected to DUCO node {0} ({1}:{2})", nodeName, ip, port));

                    client = new TcpClient();
                    client.NoDelay = true;
                    client.ReceiveTimeout = 25000;
                    client.SendTimeout = 15000;
                    client.Connect(ip, port);
                    lock (_ducoClients) { _ducoClients.Add(client); }

                    NetworkStream ns = client.GetStream();
                    int greetLen = ns.Read(recvBuf, 0, recvBuf.Length);
                    if (greetLen <= 0) throw new IOException("Node closed greeting");
                    if (idx == 0) StatusText = "MINING DUCO • " + nodeName;

                    while (!_stop)
                    {
                        byte[] req = Encoding.UTF8.GetBytes(string.Format("JOB,{0},MEDIUM,{1}", user, key));
                        ns.Write(req, 0, req.Length);
                        ns.Flush();

                        int n = ns.Read(recvBuf, 0, recvBuf.Length);
                        if (n <= 0) throw new IOException("Node closed socket");
                        string[] parts = Encoding.UTF8.GetString(recvBuf, 0, n).Trim().Split(',');
                        if (parts.Length < 3)
                        {
                            Thread.Sleep(3000);
                            continue;
                        }

                        string lastHash = parts[0].Trim();
                        string expHex = parts[1].Trim();
                        int diff;
                        if (!int.TryParse(parts[2].Trim(), out diff) || lastHash.Length != 40 || expHex.Length != 40)
                            continue;

                        byte[] base40 = Encoding.ASCII.GetBytes(lastHash);
                        byte[] expBytes = CryptoEngines.HexToBytes(expHex);
                        uint[] exp5 = new uint[5];
                        for (int k = 0; k < 5; k++) exp5[k] = CryptoEngines.ReadBe32(expBytes, k * 4);

                        int maxNonce = 100 * diff;
                        Stopwatch jobSw = Stopwatch.StartNew();
                        int solved = -1;
                        int cursor = 0;
                        while (cursor <= maxNonce && !_stop)
                        {
                            int end = Math.Min(maxNonce, cursor + 49999);
                            int f = CryptoEngines.SolveDucoBatch(base40, exp5, cursor, end, blk64, w80);
                            if (f >= 0)
                            {
                                Interlocked.Add(ref _hashCounter, (f - cursor + 1));
                                solved = f;
                                break;
                            }
                            Interlocked.Add(ref _hashCounter, (end - cursor + 1));
                            cursor = end + 1;
                        }
                        if (solved < 0 || _stop) break;

                        double sec = Math.Max(0.0005, jobSw.Elapsed.TotalSeconds);
                        long rate = (long)Math.Max(100.0, solved / sec);
                        UpdateBestDiff(diff);

                        Stopwatch pingSw = Stopwatch.StartNew();
                        string sub = string.Format(CultureInfo.InvariantCulture,
                            "{0},{1},WinMultiMiner 2.0,WindowsPC,,{2}", solved, rate, rigId);
                        byte[] subBytes = Encoding.UTF8.GetBytes(sub);
                        ns.Write(subBytes, 0, subBytes.Length);
                        ns.Flush();

                        int rn = ns.Read(recvBuf, 0, recvBuf.Length);
                        if (rn <= 0) throw new IOException("No feedback");
                        string fb = Encoding.UTF8.GetString(recvBuf, 0, rn).Trim().Split(',')[0];
                        long pingMs = pingSw.ElapsedMilliseconds;

                        if (fb.StartsWith("GOOD") || fb.StartsWith("BLOCK"))
                        {
                            int acc = Interlocked.Increment(ref AcceptedShares);
                            StatusText = "MINING DUCO • Diff " + diff;
                            if (idx == 0 || acc <= 5 || acc % 5 == 0)
                                Log(string.Format("DUCO share GOOD ({0}ms, diff={1})", pingMs, diff));
                        }
                        else
                        {
                            Interlocked.Increment(ref RejectedShares);
                            Log("DUCO rejected: " + fb);
                        }
                    }
                }
                catch (Exception ex)
                {
                    if (_stop) break;
                    if (idx == 0) Log("DUCO retry in 5s: " + ex.Message);
                    Thread.Sleep(5000);
                }
                finally
                {
                    if (client != null)
                    {
                        lock (_ducoClients) { _ducoClients.Remove(client); }
                        try { client.Close(); } catch { }
                    }
                }
            }
        }

        // --------------------------------------------------------------------
        // 2. VERUSCOIN (VRSC — VerusHash 2.2 / 2.3 ZIP-301 Stratum)
        // --------------------------------------------------------------------
        private sealed class VerusJob
        {
            public string JobId;
            public byte[] Ver, Prev, Merkle, Reserved, Ntime, Nbits, Sol1344;
            public string NtimeHex;
        }

        private volatile VerusJob _verusJob;
        private volatile byte[] _verusEn1 = new byte[4];
        private volatile uint[] _verusTargetLe = CryptoEngines.DiffToTargetWords(1.0, 232);
        private double _verusDiff = 1.0;
        private readonly BlockingCollection<string[]> _verusShares = new BlockingCollection<string[]>(128);

        private void StartVerus()
        {
            int n = Math.Max(1, Math.Min(Threads, Environment.ProcessorCount));
            Log(string.Format("Starting VerusHash 2.2/2.3 x64 AES-NI miner on {0} threads", n));

            for (int i = 0; i < n; i++)
            {
                int idx = i;
                Thread wt = new Thread(() => VerusWorker(idx)) { IsBackground = true, Name = "verus-" + idx };
                if (LowPriority) wt.Priority = ThreadPriority.BelowNormal;
                wt.Start();
                _threads.Add(wt);
            }

            Thread netT = new Thread(VerusNetworkLoop) { IsBackground = true, Name = "verus-net" };
            netT.Start();
            _threads.Add(netT);
        }

        private void VerusWorker(int workerIdx)
        {
            byte[] half64 = new byte[64];
            byte[] key8832 = new byte[8832];
            byte[] nonceSpace15 = new byte[15];
            long[] outHits = new long[8];
            const uint batch = 32768u;
            int round = (Environment.TickCount & 0xFFFF);

            while (!_stop)
            {
                VerusJob job = _verusJob;
                if (job == null) { Thread.Sleep(100); continue; }
                int myGen = _jobGen;
                byte[] en1 = _verusEn1;

                while (!_stop && _jobGen == myGen)
                {
                    round = (round + 1) & 0xFFFFFF;
                    int tag = (round << 8) | (workerIdx & 0xFF);

                    byte[] hdr = new byte[140];
                    Buffer.BlockCopy(job.Ver, 0, hdr, 0, 4);
                    Buffer.BlockCopy(job.Prev, 0, hdr, 4, 32);
                    Buffer.BlockCopy(job.Merkle, 0, hdr, 36, 32);
                    Buffer.BlockCopy(job.Reserved, 0, hdr, 68, 32);
                    Buffer.BlockCopy(job.Ntime, 0, hdr, 100, 4);
                    Buffer.BlockCopy(job.Nbits, 0, hdr, 104, 4);
                    int en1Len = Math.Min(en1.Length, 16);
                    Buffer.BlockCopy(en1, 0, hdr, 108, en1Len);
                    Buffer.BlockCopy(BitConverter.GetBytes(tag), 0, hdr, 128, 4);

                    int solVer = NativeVerus.verus_prepare_job(hdr, job.Sol1344, half64, key8832, nonceSpace15);
                    ulong cursor = 0;
                    while (cursor < 0x100000000UL && !_stop && _jobGen == myGen)
                    {
                        uint cnt = (uint)Math.Min((ulong)batch, 0x100000000UL - cursor);
                        double best = NativeVerus.verus_scan_batch(
                            half64, key8832, nonceSpace15, solVer, (uint)cursor, cnt, _verusTargetLe, outHits);
                        Interlocked.Add(ref _hashCounter, cnt);
                        UpdateBestDiff(best);

                        for (int h = 0; h < outHits.Length && outHits[h] >= 0; h++)
                        {
                            uint winNonce = (uint)outHits[h];
                            int safeEn1 = Math.Max(0, Math.Min(28, en1.Length));
                            byte[] nonceSuffix = new byte[32 - safeEn1];
                            Buffer.BlockCopy(hdr, 108 + safeEn1, nonceSuffix, 0, nonceSuffix.Length);

                            byte[] sol1347 = new byte[1347];
                            sol1347[0] = 0xfd; sol1347[1] = 0x40; sol1347[2] = 0x05;
                            Buffer.BlockCopy(job.Sol1344, 0, sol1347, 3, 1344);
                            byte[] winNs = (byte[])nonceSpace15.Clone();
                            Buffer.BlockCopy(BitConverter.GetBytes(winNonce), 0, winNs, 11, 4);
                            Buffer.BlockCopy(winNs, 0, sol1347, 1332, 15);

                            _verusShares.TryAdd(new string[] {
                                job.JobId, job.NtimeHex, CryptoEngines.BytesToHex(nonceSuffix), CryptoEngines.BytesToHex(sol1347)
                            });
                        }
                        cursor += cnt;
                    }
                }
            }
        }

        private void VerusNetworkLoop()
        {
            JavaScriptSerializer js = new JavaScriptSerializer();
            while (!_stop)
            {
                try
                {
                    string host; int port; bool tls;
                    ParseStratumUrl(PoolUrl, 5040, out host, out port, out tls);
                    Log(string.Format("Connecting to Verus pool {0}:{1}...", host, port));

                    using (TcpClient tcp = new TcpClient())
                    {
                        tcp.NoDelay = true;
                        tcp.Connect(host, port);
                        _activeTcp = tcp;
                        Stream stream = tcp.GetStream();
                        if (tls)
                        {
                            SslStream ssl = new SslStream(stream, false);
                            ssl.AuthenticateAsClient(host);
                            stream = ssl;
                        }
                        stream.ReadTimeout = 180000;

                        StreamReader reader = new StreamReader(stream, Encoding.UTF8);
                        StreamWriter writer = new StreamWriter(stream, new UTF8Encoding(false)) { AutoFlush = true };
                        object writeLock = new object();

                        Action<string> sendLine = delegate(string s)
                        {
                            lock (writeLock) { writer.Write(s + "\n"); writer.Flush(); }
                        };

                        ConcurrentDictionary<int, Stopwatch> pending = new ConcurrentDictionary<int, Stopwatch>();
                        int rpcId = 100;
                        bool open = true;

                        Thread subT = new Thread(() =>
                        {
                            while (open && !_stop)
                            {
                                string[] sh;
                                if (!_verusShares.TryTake(out sh, 400)) continue;
                                int id = Interlocked.Increment(ref rpcId);
                                pending[id] = Stopwatch.StartNew();
                                string payload = js.Serialize(new Dictionary<string, object> {
                                    { "id", id },
                                    { "method", "mining.submit" },
                                    { "params", new object[] { WalletUser, sh[0], sh[1], sh[2], sh[3] } }
                                });
                                Log("VRSC share found -> submitting (job " + sh[0] + ")");
                                try { sendLine(payload); } catch { return; }
                            }
                        }) { IsBackground = true };
                        subT.Start();

                        try
                        {
                            sendLine(js.Serialize(new Dictionary<string, object> {
                                { "id", 1 }, { "method", "mining.subscribe" },
                                { "params", new object[] { "WinMultiMiner/2.0", null, host, port } }
                            }));
                            sendLine(js.Serialize(new Dictionary<string, object> {
                                { "id", 2 }, { "method", "mining.authorize" },
                                { "params", new object[] { WalletUser, string.IsNullOrEmpty(Password) ? "x" : Password } }
                            }));

                            while (!_stop)
                            {
                                string line = reader.ReadLine();
                                if (line == null) throw new IOException("Pool closed socket");
                                if (line.Trim().Length == 0) continue;
                                Dictionary<string, object> msg = js.Deserialize<Dictionary<string, object>>(line);
                                HandleVerusMsg(msg, pending, sendLine, js);
                            }
                        }
                        finally { open = false; }
                    }
                }
                catch (Exception ex)
                {
                    if (_stop) break;
                    _verusJob = null;
                    Interlocked.Increment(ref _jobGen);
                    StatusText = "RECONNECTING...";
                    Log("Verus pool disconnected: " + ex.Message + " (retry 6s)");
                    Thread.Sleep(6000);
                }
            }
        }

        private void HandleVerusMsg(
            Dictionary<string, object> m,
            ConcurrentDictionary<int, Stopwatch> pending,
            Action<string> sendLine,
            JavaScriptSerializer js)
        {
            if (m == null) return;
            if (m.ContainsKey("method") && m["method"] != null)
            {
                string meth = Convert.ToString(m["method"]);
                ArrayList p = m.ContainsKey("params") ? (m["params"] as ArrayList) : null;
                if (p == null) return;

                if (meth == "mining.set_target" && p.Count >= 1)
                {
                    string hex = Convert.ToString(p[0]);
                    if (hex.Length == 64)
                    {
                        byte[] bin = CryptoEngines.HexToBytes(hex);
                        uint[] words = new uint[8];
                        for (int w = 0; w < 8; w++) words[7 - w] = CryptoEngines.ReadBe32(bin, w * 4);
                        _verusTargetLe = words;
                        double d1 = 65535.0 * Math.Pow(2.0, 232);
                        double tv = words[7] * Math.Pow(2.0, 224) + words[6] * Math.Pow(2.0, 192) + words[5] * Math.Pow(2.0, 160);
                        _verusDiff = tv > 0 ? d1 / tv : 1.0;
                        StatusText = "MINING VRSC • Diff " + FormatDiff(_verusDiff);
                        Log("Target updated (diff " + FormatDiff(_verusDiff) + ")");
                    }
                }
                else if (meth == "mining.set_difficulty" && p.Count >= 1)
                {
                    _verusDiff = Convert.ToDouble(p[0], CultureInfo.InvariantCulture);
                    _verusTargetLe = CryptoEngines.DiffToTargetWords(_verusDiff, 232);
                }
                else if (meth == "mining.set_extranonce" && p.Count >= 1)
                {
                    _verusEn1 = CryptoEngines.HexToBytes(Convert.ToString(p[0]));
                    Interlocked.Increment(ref _jobGen);
                }
                else if (meth == "mining.notify" && p.Count >= 9)
                {
                    string solHex = Convert.ToString(p[8]);
                    VerusJob j = new VerusJob {
                        JobId = Convert.ToString(p[0]),
                        Ver = CryptoEngines.HexToBytes(Convert.ToString(p[1])),
                        Prev = CryptoEngines.HexToBytes(Convert.ToString(p[2])),
                        Merkle = CryptoEngines.HexToBytes(Convert.ToString(p[3])),
                        Reserved = CryptoEngines.HexToBytes(Convert.ToString(p[4])),
                        NtimeHex = Convert.ToString(p[5]),
                        Ntime = CryptoEngines.HexToBytes(Convert.ToString(p[5])),
                        Nbits = CryptoEngines.HexToBytes(Convert.ToString(p[6])),
                        Sol1344 = solHex.Length >= 2688 ? CryptoEngines.HexToBytes(solHex.Substring(0, 2688)) : new byte[1344]
                    };
                    _verusJob = j;
                    Interlocked.Increment(ref _jobGen);
                    StatusText = "MINING VRSC • Job " + j.JobId;
                    Log("New Verus job " + j.JobId);
                }
                else if (meth == "client.show_message" && p.Count >= 1)
                {
                    Log("Pool: " + Convert.ToString(p[0]));
                    if (m.ContainsKey("id") && m["id"] != null)
                        sendLine(js.Serialize(new Dictionary<string, object> { { "id", m["id"] }, { "result", true }, { "error", null } }));
                }
                return;
            }

            if (!m.ContainsKey("id") || m["id"] == null) return;
            int id = Convert.ToInt32(m["id"]);
            object err = m.ContainsKey("error") ? m["error"] : null;
            if (id == 1)
            {
                if (err != null) throw new InvalidOperationException("Subscribe error");
                ArrayList res = m["result"] as ArrayList;
                if (res != null && res.Count >= 2 && res[1] != null)
                    _verusEn1 = CryptoEngines.HexToBytes(Convert.ToString(res[1]));
                Log("Subscribed to Verus pool");
            }
            else if (id == 2)
            {
                bool ok = m.ContainsKey("result") && m["result"] is bool && (bool)m["result"];
                if (!ok && err != null) throw new InvalidOperationException("Authorization rejected");
                Log("Authorized " + WalletUser);
            }
            else
            {
                Stopwatch sw;
                if (pending.TryRemove(id, out sw))
                {
                    bool ok = m.ContainsKey("result") && m["result"] is bool && (bool)m["result"];
                    if (ok)
                    {
                        Interlocked.Increment(ref AcceptedShares);
                        Log(string.Format("VRSC Share ACCEPTED ({0}ms)!", sw.ElapsedMilliseconds));
                    }
                    else
                    {
                        Interlocked.Increment(ref RejectedShares);
                        Log("VRSC Share REJECTED");
                    }
                }
            }
        }

        // --------------------------------------------------------------------
        // 3. BITCOIN (BTC — SHA-256d Stratum v1)
        // --------------------------------------------------------------------
        private sealed class BtcJob
        {
            public string JobId, Prev, C1, C2, Ver, Nbits, Ntime;
            public List<string> Branches;
        }

        private volatile BtcJob _btcJob;
        private volatile byte[] _btcEn1 = new byte[0];
        private volatile int _btcEn2Size = 4;
        private volatile uint[] _btcTarget = CryptoEngines.DiffToTargetWords(1.0, 208);
        private double _btcDiff = 1.0;
        private readonly BlockingCollection<string[]> _btcShares = new BlockingCollection<string[]>(128);

        private void StartBitcoin()
        {
            int n = Math.Max(1, Math.Min(Threads, Environment.ProcessorCount));
            Log(string.Format("Starting Bitcoin SHA-256d Midstate miner on {0} threads", n));

            for (int i = 0; i < n; i++)
            {
                int idx = i;
                Thread wt = new Thread(() => BtcWorker(idx, n)) { IsBackground = true, Name = "btc-" + idx };
                if (LowPriority) wt.Priority = ThreadPriority.BelowNormal;
                wt.Start();
                _threads.Add(wt);
            }

            Thread netT = new Thread(BtcNetworkLoop) { IsBackground = true, Name = "btc-net" };
            netT.Start();
            _threads.Add(netT);
        }

        private void BtcWorker(int idx, int total)
        {
            uint[] w = new uint[64], h1 = new uint[8], h2 = new uint[8], bestH2 = new uint[8];
            long[] hits = new long[8];
            const int batch = 32768;

            while (!_stop)
            {
                BtcJob job = _btcJob;
                if (job == null) { Thread.Sleep(100); continue; }
                int myGen = _jobGen;
                byte[] en1 = _btcEn1;
                int en2Size = Math.Max(2, Math.Min(8, _btcEn2Size));
                ulong en2Counter = (ulong)idx + ((ulong)(Environment.TickCount & 0xFFFF) * (ulong)total);

                while (!_stop && _jobGen == myGen)
                {
                    byte[] en2 = new byte[en2Size];
                    ulong tmp = en2Counter;
                    for (int b = en2Size - 1; b >= 0; b--) { en2[b] = (byte)(tmp & 0xFF); tmp >>= 8; }
                    string en2Hex = CryptoEngines.BytesToHex(en2);

                    byte[] pre = CryptoEngines.BuildBtcPrefix76(
                        job.Ver, job.Prev, job.C1, en1, en2, job.C2, job.Branches, job.Ntime, job.Nbits);
                    uint[] mid = CryptoEngines.ComputeBtcMidstate(pre);
                    uint w0 = CryptoEngines.ReadBe32(pre, 64);
                    uint w1 = CryptoEngines.ReadBe32(pre, 68);
                    uint w2 = CryptoEngines.ReadBe32(pre, 72);

                    ulong cursor = 0;
                    while (cursor < 0x100000000UL && !_stop && _jobGen == myGen)
                    {
                        int cnt = (int)Math.Min((ulong)batch, 0x100000000UL - cursor);
                        double best = CryptoEngines.ScanBtcBatch(
                            mid, w0, w1, w2, (uint)cursor, cnt, _btcTarget, w, h1, h2, bestH2, hits);
                        Interlocked.Add(ref _hashCounter, cnt);
                        UpdateBestDiff(best);

                        for (int h = 0; h < hits.Length && hits[h] >= 0; h++)
                        {
                            string nonceHex = ((uint)hits[h]).ToString("x8");
                            _btcShares.TryAdd(new string[] { job.JobId, en2Hex, job.Ntime, nonceHex });
                        }
                        cursor += (ulong)cnt;
                    }
                    en2Counter += (ulong)total;
                }
            }
        }

        private void BtcNetworkLoop()
        {
            JavaScriptSerializer js = new JavaScriptSerializer();
            while (!_stop)
            {
                try
                {
                    string host; int port; bool tls;
                    ParseStratumUrl(PoolUrl, 3333, out host, out port, out tls);
                    Log(string.Format("Connecting to BTC pool {0}:{1}...", host, port));

                    using (TcpClient tcp = new TcpClient())
                    {
                        tcp.NoDelay = true;
                        tcp.Connect(host, port);
                        _activeTcp = tcp;
                        Stream stream = tcp.GetStream();
                        if (tls)
                        {
                            SslStream ssl = new SslStream(stream, false);
                            ssl.AuthenticateAsClient(host);
                            stream = ssl;
                        }
                        stream.ReadTimeout = 180000;

                        StreamReader reader = new StreamReader(stream, Encoding.UTF8);
                        StreamWriter writer = new StreamWriter(stream, new UTF8Encoding(false)) { AutoFlush = true };
                        object writeLock = new object();

                        Action<string> sendLine = delegate(string s)
                        {
                            lock (writeLock) { writer.Write(s + "\n"); writer.Flush(); }
                        };

                        ConcurrentDictionary<int, Stopwatch> pending = new ConcurrentDictionary<int, Stopwatch>();
                        int rpcId = 100;
                        bool open = true;

                        Thread subT = new Thread(() =>
                        {
                            while (open && !_stop)
                            {
                                string[] sh;
                                if (!_btcShares.TryTake(out sh, 400)) continue;
                                int id = Interlocked.Increment(ref rpcId);
                                pending[id] = Stopwatch.StartNew();
                                string payload = js.Serialize(new Dictionary<string, object> {
                                    { "id", id }, { "method", "mining.submit" },
                                    { "params", new object[] { WalletUser, sh[0], sh[1], sh[2], sh[3] } }
                                });
                                Log("BTC share found! nonce=" + sh[3] + " -> submitting");
                                try { sendLine(payload); } catch { return; }
                            }
                        }) { IsBackground = true };
                        subT.Start();

                        try
                        {
                            sendLine(js.Serialize(new Dictionary<string, object> {
                                { "id", 1 }, { "method", "mining.subscribe" },
                                { "params", new object[] { "WinMultiMiner/2.0" } }
                            }));
                            sendLine(js.Serialize(new Dictionary<string, object> {
                                { "id", 2 }, { "method", "mining.authorize" },
                                { "params", new object[] { WalletUser, string.IsNullOrEmpty(Password) ? "x" : Password } }
                            }));

                            while (!_stop)
                            {
                                string line = reader.ReadLine();
                                if (line == null) throw new IOException("Pool closed socket");
                                if (line.Trim().Length == 0) continue;
                                HandleBtcMsg(js.Deserialize<Dictionary<string, object>>(line), pending);
                            }
                        }
                        finally { open = false; }
                    }
                }
                catch (Exception ex)
                {
                    if (_stop) break;
                    _btcJob = null;
                    Interlocked.Increment(ref _jobGen);
                    StatusText = "RECONNECTING...";
                    Log("BTC pool disconnected: " + ex.Message + " (retry 8s)");
                    Thread.Sleep(8000);
                }
            }
        }

        private void HandleBtcMsg(Dictionary<string, object> m, ConcurrentDictionary<int, Stopwatch> pending)
        {
            if (m == null) return;
            if (m.ContainsKey("method") && m["method"] != null)
            {
                string meth = Convert.ToString(m["method"]);
                ArrayList p = m.ContainsKey("params") ? (m["params"] as ArrayList) : null;
                if (p == null) return;

                if (meth == "mining.set_difficulty" && p.Count >= 1)
                {
                    _btcDiff = Convert.ToDouble(p[0], CultureInfo.InvariantCulture);
                    _btcTarget = CryptoEngines.DiffToTargetWords(_btcDiff, 208);
                    StatusText = "MINING BTC • Diff " + FormatDiff(_btcDiff);
                    Log("Pool difficulty set to " + FormatDiff(_btcDiff));
                }
                else if (meth == "mining.set_extranonce" && p.Count >= 2)
                {
                    _btcEn1 = CryptoEngines.HexToBytes(Convert.ToString(p[0]));
                    _btcEn2Size = Convert.ToInt32(p[1]);
                    Interlocked.Increment(ref _jobGen);
                }
                else if (meth == "mining.notify" && p.Count >= 9)
                {
                    List<string> br = new List<string>();
                    ArrayList ba = p[4] as ArrayList;
                    if (ba != null) { foreach (object o in ba) br.Add(Convert.ToString(o)); }
                    BtcJob j = new BtcJob {
                        JobId = Convert.ToString(p[0]),
                        Prev = Convert.ToString(p[1]),
                        C1 = Convert.ToString(p[2]),
                        C2 = Convert.ToString(p[3]),
                        Branches = br,
                        Ver = Convert.ToString(p[5]),
                        Nbits = Convert.ToString(p[6]),
                        Ntime = Convert.ToString(p[7])
                    };
                    _btcJob = j;
                    Interlocked.Increment(ref _jobGen);
                    StatusText = "MINING BTC • Job " + j.JobId;
                    Log("New BTC job " + j.JobId);
                }
                return;
            }

            if (!m.ContainsKey("id") || m["id"] == null) return;
            int id = Convert.ToInt32(m["id"]);
            object err = m.ContainsKey("error") ? m["error"] : null;
            if (id == 1)
            {
                if (err != null) throw new InvalidOperationException("Subscribe failed");
                ArrayList res = m["result"] as ArrayList;
                if (res != null && res.Count >= 3)
                {
                    _btcEn1 = CryptoEngines.HexToBytes(Convert.ToString(res[1]));
                    _btcEn2Size = Convert.ToInt32(res[2]);
                }
                Log("Subscribed to BTC pool");
            }
            else if (id == 2)
            {
                bool ok = m.ContainsKey("result") && m["result"] is bool && (bool)m["result"];
                if (!ok) throw new InvalidOperationException("Authorization rejected");
                Log("Authorized " + WalletUser);
            }
            else
            {
                Stopwatch sw;
                if (pending.TryRemove(id, out sw))
                {
                    bool ok = m.ContainsKey("result") && m["result"] is bool && (bool)m["result"];
                    if (ok)
                    {
                        Interlocked.Increment(ref AcceptedShares);
                        Log(string.Format("BTC Share ACCEPTED ({0}ms)!", sw.ElapsedMilliseconds));
                    }
                    else
                    {
                        Interlocked.Increment(ref RejectedShares);
                        Log("BTC Share REJECTED");
                    }
                }
            }
        }

        // --------------------------------------------------------------------
        // Benchmarks & Utilities
        // --------------------------------------------------------------------
        public static double RunBenchmark(CoinMode coin, int threads)
        {
            int n = Math.Max(1, Math.Min(threads, Environment.ProcessorCount));
            if (coin == CoinMode.VERUS && !NativeVerus.IsSupported) return 0.0;

            long count = 0;
            bool run = true;
            Stopwatch sw = Stopwatch.StartNew();
            List<Thread> list = new List<Thread>();

            for (int i = 0; i < n; i++)
            {
                int idx = i;
                Thread t = new Thread(() =>
                {
                    if (coin == CoinMode.VERUS)
                    {
                        byte[] hdr = new byte[140]; hdr[0] = 4; hdr[128] = (byte)idx;
                        byte[] sol = new byte[1344]; sol[0] = 8; sol[5] = 1;
                        byte[] half = new byte[64], key = new byte[8832], ns = new byte[15];
                        int ver = NativeVerus.verus_prepare_job(hdr, sol, half, key, ns);
                        uint[] tgt = CryptoEngines.DiffToTargetWords(1e12, 232);
                        long[] hits = new long[8];
                        uint nonce = (uint)(idx * 1000000);
                        while (run)
                        {
                            NativeVerus.verus_scan_batch(half, key, ns, ver, nonce, 8192u, tgt, hits);
                            Interlocked.Add(ref count, 8192);
                            nonce += 8192u;
                        }
                    }
                    else if (coin == CoinMode.DUINO)
                    {
                        byte[] b40 = Encoding.ASCII.GetBytes("0123456789abcdef0123456789abcdef01234567");
                        uint[] exp = new uint[] { 0xAAAAAAAAu, 0xBBBBBBBBu, 0, 0, 0 };
                        byte[] blk = new byte[64];
                        uint[] w80 = new uint[80];
                        int baseN = idx * 100000;
                        while (run)
                        {
                            CryptoEngines.SolveDucoBatch(b40, exp, baseN, baseN + 24999, blk, w80);
                            Interlocked.Add(ref count, 25000);
                            baseN += 25000;
                        }
                    }
                    else
                    {
                        byte[] pre = new byte[76];
                        uint[] mid = CryptoEngines.ComputeBtcMidstate(pre);
                        uint[] tgt = CryptoEngines.DiffToTargetWords(1e12, 208);
                        uint[] w = new uint[64], h1 = new uint[8], h2 = new uint[8], bh = new uint[8];
                        long[] hits = new long[8];
                        uint nonce = (uint)(idx * 1000000);
                        while (run)
                        {
                            CryptoEngines.ScanBtcBatch(mid, 1u, 2u, 3u, nonce, 16384, tgt, w, h1, h2, bh, hits);
                            Interlocked.Add(ref count, 16384);
                            nonce += 16384u;
                        }
                    }
                }) { IsBackground = true };
                t.Start();
                list.Add(t);
            }

            Thread.Sleep(2200);
            run = false;
            foreach (Thread t in list) t.Join(1500);
            return count / Math.Max(0.1, sw.Elapsed.TotalSeconds);
        }

        private static void ParseStratumUrl(string raw, int defPort, out string host, out int port, out bool tls)
        {
            string s = (raw ?? "").Trim();
            if (!s.Contains("://")) s = "stratum+tcp://" + s;
            Uri u = new Uri(s);
            string sch = (u.Scheme ?? "").ToLowerInvariant();
            tls = sch.EndsWith("ssl") || sch.EndsWith("tls");
            host = u.Host;
            port = u.Port > 0 ? u.Port : (tls ? 443 : defPort);
        }

        private static string HttpGet(string url)
        {
            ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12;
            HttpWebRequest req = (HttpWebRequest)WebRequest.Create(url);
            req.Timeout = 12000;
            req.UserAgent = "WinMultiMiner/2.0";
            using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
            using (StreamReader sr = new StreamReader(resp.GetResponseStream(), Encoding.UTF8))
                return sr.ReadToEnd();
        }

        public static string FormatHashrate(double hps)
        {
            if (hps >= 1e6) return string.Format(CultureInfo.InvariantCulture, "{0:F2} MH/s", hps / 1e6);
            if (hps >= 1e3) return string.Format(CultureInfo.InvariantCulture, "{0:F1} kH/s", hps / 1e3);
            return string.Format(CultureInfo.InvariantCulture, "{0:F0} H/s", hps);
        }

        public static string FormatDiff(double d)
        {
            if (d >= 1e9) return string.Format(CultureInfo.InvariantCulture, "{0:F2}G", d / 1e9);
            if (d >= 1e6) return string.Format(CultureInfo.InvariantCulture, "{0:F2}M", d / 1e6);
            if (d >= 1e3) return string.Format(CultureInfo.InvariantCulture, "{0:F1}k", d / 1e3);
            if (d >= 1.0) return string.Format(CultureInfo.InvariantCulture, "{0:F1}", d);
            return string.Format(CultureInfo.InvariantCulture, "{0:F4}", d);
        }
    }

    // ========================================================================
    // Dark-Theme Windows Desktop Form
    // ========================================================================
    public sealed class MinerForm : Form
    {
        private readonly Color BgDark = Color.FromArgb(13, 17, 23);
        private readonly Color CardDark = Color.FromArgb(22, 27, 34);
        private readonly Color InputDark = Color.FromArgb(13, 17, 23);
        private readonly Color BorderDark = Color.FromArgb(48, 54, 61);
        private readonly Color AccentOrange = Color.FromArgb(247, 147, 26);
        private readonly Color AccentGreen = Color.FromArgb(46, 160, 67);
        private readonly Color AccentRed = Color.FromArgb(218, 54, 51);
        private readonly Color TextPrimary = Color.FromArgb(240, 246, 252);
        private readonly Color TextSecondary = Color.FromArgb(139, 148, 158);

        private Button _btnCoinVerus, _btnCoinDuco, _btnCoinBtc;
        private Label _lblEngineBadge, _lblStatus, _lblHashrate, _lblBalance;
        private Label _lblShares, _lblBestDiff, _lblTotalHashes, _lblThreadsVal, _lblHint;
        private Label _lblPoolSection;
        private Button _btnPreset1, _btnPreset2, _btnPreset3, _btnGetWallet;
        private TextBox _txtPool, _txtWallet, _txtPass, _txtLogs;
        private TrackBar _trkThreads;
        private CheckBox _chkLowPrio;
        private Button _btnStartStop, _btnBenchmark;
        private System.Windows.Forms.Timer _uiTimer;

        private CoinMode _selectedCoin = CoinMode.DUINO;
        private readonly MiningController _miner = new MiningController();
        private double _lastBenchHps;
        private readonly Dictionary<string, string> _settings = new Dictionary<string, string>();
        private readonly string _settingsPath;

        public MinerForm()
        {
            string dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "WinMultiMiner");
            Directory.CreateDirectory(dir);
            _settingsPath = Path.Combine(dir, "settings.ini");
            LoadSettingsFile();

            // Default to VERUS if native AES-NI DLL is present, otherwise DUINO (works immediately at full speed)
            _selectedCoin = NativeVerus.IsSupported ? CoinMode.VERUS : CoinMode.DUINO;
            if (_settings.ContainsKey("selected_coin"))
            {
                CoinMode parsed;
                if (Enum.TryParse(_settings["selected_coin"], out parsed)) _selectedCoin = parsed;
            }

            BuildUi();
            ApplyCoinTab(_selectedCoin, false);

            bool selfOk = CryptoEngines.RunSelfTest();
            _miner.Log(string.Format("Self-test: {0} | Native x64 AES-NI DLL: {1}",
                selfOk ? "VERIFIED" : "WARN",
                NativeVerus.IsSupported ? "LOADED (Hardware VerusHash Ready)" : "Not in folder (DUCO & BTC ready; place verus_native.dll for VRSC)"));
            RefreshLogsBox();

            _miner.OnLogUpdated = () =>
            {
                if (IsHandleCreated) { try { BeginInvoke(new Action(RefreshLogsBox)); } catch { } }
            };

            _uiTimer = new System.Windows.Forms.Timer { Interval = 500 };
            _uiTimer.Tick += (s, e) => RefreshStatsUi();
            _uiTimer.Start();

            FormClosing += (s, e) =>
            {
                SaveCoinPrefs(_selectedCoin);
                SaveSettingsFile();
                _miner.Stop();
            };
        }

        private void BuildUi()
        {
            Text = "WinMultiMiner v2.0 — VerusCoin • Duino-Coin • Bitcoin (Windows x64)";
            Size = new Size(620, 760);
            MinimumSize = new Size(580, 720);
            StartPosition = FormStartPosition.CenterScreen;
            BackColor = BgDark;
            ForeColor = TextPrimary;
            Font = new Font("Segoe UI", 9.5f, FontStyle.Regular);

            Panel root = new Panel { Dock = DockStyle.Fill, AutoScroll = true, Padding = new Padding(16) };
            Controls.Add(root);

            int y = 12;
            int w = 566;

            // Header
            Label title = new Label {
                Text = "WinMultiMiner",
                Font = new Font("Segoe UI", 17f, FontStyle.Bold),
                ForeColor = TextPrimary,
                Location = new Point(16, y),
                AutoSize = true
            };
            root.Controls.Add(title);

            _lblEngineBadge = new Label {
                Text = NativeVerus.IsSupported ? "x64 AES-NI HW" : "C# x64 ENGINE",
                Font = new Font("Segoe UI", 8.5f, FontStyle.Bold),
                ForeColor = AccentOrange,
                BackColor = CardDark,
                TextAlign = ContentAlignment.MiddleCenter,
                Size = new Size(125, 26),
                Location = new Point(16 + w - 125, y + 4)
            };
            root.Controls.Add(_lblEngineBadge);
            y += 40;

            // Coin Tabs
            int tabW = (w - 16) / 3;
            _btnCoinVerus = MakeFlatButton("Verus (VRSC)", new Point(16, y), new Size(tabW, 38));
            _btnCoinDuco = MakeFlatButton("Duino (DUCO)", new Point(16 + tabW + 8, y), new Size(tabW, 38));
            _btnCoinBtc = MakeFlatButton("BTC Solo", new Point(16 + (tabW + 8) * 2, y), new Size(tabW, 38));
            _btnCoinVerus.Click += (s, e) => SwitchCoin(CoinMode.VERUS);
            _btnCoinDuco.Click += (s, e) => SwitchCoin(CoinMode.DUINO);
            _btnCoinBtc.Click += (s, e) => SwitchCoin(CoinMode.BITCOIN);
            root.Controls.AddRange(new Control[] { _btnCoinVerus, _btnCoinDuco, _btnCoinBtc });
            y += 48;

            // Dashboard Card
            Panel dash = MakeCard(new Point(16, y), new Size(w, 178));
            _lblStatus = new Label {
                Text = "IDLE • Ready",
                Font = new Font("Segoe UI", 9f, FontStyle.Bold),
                ForeColor = TextSecondary,
                Location = new Point(14, 12),
                Size = new Size(w - 28, 18)
            };
            _lblHashrate = new Label {
                Text = "0.00 MH/s",
                Font = new Font("Segoe UI", 24f, FontStyle.Bold),
                ForeColor = AccentOrange,
                Location = new Point(12, 30),
                Size = new Size(310, 44)
            };
            _lblBalance = new Label {
                Text = "",
                Font = new Font("Segoe UI", 10f, FontStyle.Bold),
                ForeColor = AccentGreen,
                Location = new Point(320, 44),
                Size = new Size(w - 334, 22),
                TextAlign = ContentAlignment.MiddleRight
            };

            dash.Controls.Add(MakeCaption("SHARES (OK / REJ)", new Point(14, 82)));
            _lblShares = MakeMetric("0 / 0", new Point(14, 98));
            dash.Controls.Add(MakeCaption("BEST SHARE DIFF", new Point(200, 82)));
            _lblBestDiff = MakeMetric("0.0", new Point(200, 98));
            dash.Controls.Add(MakeCaption("TOTAL HASHES", new Point(380, 82)));
            _lblTotalHashes = MakeMetric("0", new Point(380, 98));

            _lblHint = new Label {
                Text = "",
                Font = new Font("Segoe UI", 8.5f),
                ForeColor = TextSecondary,
                Location = new Point(14, 130),
                Size = new Size(w - 28, 38)
            };

            dash.Controls.AddRange(new Control[] { _lblStatus, _lblHashrate, _lblBalance, _lblShares, _lblBestDiff, _lblTotalHashes, _lblHint });
            root.Controls.Add(dash);
            y += 188;

            // Start & Benchmark Buttons
            _btnStartStop = MakeFlatButton("START MINING", new Point(16, y), new Size(w - 150, 44));
            _btnStartStop.BackColor = AccentOrange;
            _btnStartStop.ForeColor = Color.Black;
            _btnStartStop.Font = new Font("Segoe UI", 11f, FontStyle.Bold);
            _btnStartStop.Click += (s, e) => ToggleMining();

            _btnBenchmark = MakeFlatButton("BENCHMARK", new Point(16 + w - 140, y), new Size(140, 44));
            _btnBenchmark.BackColor = CardDark;
            _btnBenchmark.ForeColor = AccentOrange;
            _btnBenchmark.FlatAppearance.BorderColor = AccentOrange;
            _btnBenchmark.FlatAppearance.BorderSize = 1;
            _btnBenchmark.Click += (s, e) => RunBenchmarkAsync();

            root.Controls.AddRange(new Control[] { _btnStartStop, _btnBenchmark });
            y += 54;

            // Pool & Wallet Card
            Panel poolCard = MakeCard(new Point(16, y), new Size(w, 178));
            _lblPoolSection = new Label {
                Text = "POOL & WALLET",
                Font = new Font("Segoe UI", 8.5f, FontStyle.Bold),
                ForeColor = TextSecondary,
                Location = new Point(14, 12),
                Size = new Size(360, 18)
            };
            _btnGetWallet = MakeFlatButton("Get Free Wallet", new Point(w - 140, 7), new Size(126, 26));
            _btnGetWallet.Font = new Font("Segoe UI", 8.5f, FontStyle.Bold);
            _btnGetWallet.ForeColor = AccentOrange;
            _btnGetWallet.Click += (s, e) => OpenWalletSite();

            int pw = (w - 40) / 3;
            _btnPreset1 = MakePresetButton("Preset 1", new Point(14, 36), pw);
            _btnPreset2 = MakePresetButton("Preset 2", new Point(14 + pw + 6, 36), pw);
            _btnPreset3 = MakePresetButton("Preset 3", new Point(14 + (pw + 6) * 2, 36), pw);
            _btnPreset1.Click += (s, e) => ApplyPreset(1);
            _btnPreset2.Click += (s, e) => ApplyPreset(2);
            _btnPreset3.Click += (s, e) => ApplyPreset(3);

            _txtPool = MakeInput(new Point(14, 74), w - 28);
            _txtWallet = MakeInput(new Point(14, 108), w - 28);
            _txtPass = MakeInput(new Point(14, 142), w - 28);

            poolCard.Controls.AddRange(new Control[] {
                _lblPoolSection, _btnGetWallet, _btnPreset1, _btnPreset2, _btnPreset3, _txtPool, _txtWallet, _txtPass
            });
            root.Controls.Add(poolCard);
            y += 188;

            // CPU Threads Card
            Panel cpuCard = MakeCard(new Point(16, y), new Size(w, 86));
            int maxCores = Math.Max(1, Environment.ProcessorCount);
            int defThreads = Math.Max(1, maxCores - 1);

            _lblThreadsVal = new Label {
                Text = string.Format("CPU Threads: {0} / {1} cores", defThreads, maxCores),
                Font = new Font("Segoe UI", 9.5f, FontStyle.Bold),
                ForeColor = TextPrimary,
                Location = new Point(14, 10),
                Size = new Size(240, 20)
            };

            Button btnMax = MakeFlatButton("MAX CORES", new Point(w - 114, 7), new Size(100, 26));
            btnMax.Font = new Font("Segoe UI", 8f, FontStyle.Bold);
            btnMax.ForeColor = AccentOrange;

            _trkThreads = new TrackBar {
                Minimum = 1,
                Maximum = maxCores,
                Value = defThreads,
                TickStyle = TickStyle.None,
                Location = new Point(10, 32),
                Size = new Size(260, 36),
                BackColor = CardDark
            };
            _trkThreads.ValueChanged += (s, e) =>
            {
                _lblThreadsVal.Text = string.Format("CPU Threads: {0} / {1} cores", _trkThreads.Value, maxCores);
            };
            btnMax.Click += (s, e) => { _trkThreads.Value = maxCores; };

            _chkLowPrio = new CheckBox {
                Text = "Background CPU priority (keep PC smooth)",
                Checked = true,
                ForeColor = TextSecondary,
                Location = new Point(280, 38),
                Size = new Size(274, 24)
            };

            cpuCard.Controls.AddRange(new Control[] { _lblThreadsVal, btnMax, _trkThreads, _chkLowPrio });
            root.Controls.Add(cpuCard);
            y += 96;

            // Console Log Card
            Panel logCard = MakeCard(new Point(16, y), new Size(w, 140));
            Label logCap = MakeCaption("MINER CONSOLE LOG", new Point(14, 8));
            _txtLogs = new TextBox {
                Multiline = true,
                ReadOnly = true,
                ScrollBars = ScrollBars.Vertical,
                BackColor = InputDark,
                ForeColor = TextPrimary,
                BorderStyle = BorderStyle.FixedSingle,
                Font = new Font("Consolas", 8.5f),
                Location = new Point(14, 26),
                Size = new Size(w - 28, 102)
            };
            logCard.Controls.AddRange(new Control[] { logCap, _txtLogs });
            root.Controls.Add(logCard);
        }

        private Panel MakeCard(Point loc, Size sz)
        {
            Panel p = new Panel { Location = loc, Size = sz, BackColor = CardDark };
            p.Paint += (s, e) =>
            {
                using (Pen pen = new Pen(BorderDark))
                    e.Graphics.DrawRectangle(pen, 0, 0, p.Width - 1, p.Height - 1);
            };
            return p;
        }

        private Button MakeFlatButton(string text, Point loc, Size sz)
        {
            Button b = new Button {
                Text = text,
                Location = loc,
                Size = sz,
                FlatStyle = FlatStyle.Flat,
                BackColor = CardDark,
                ForeColor = TextPrimary,
                Cursor = Cursors.Hand
            };
            b.FlatAppearance.BorderColor = BorderDark;
            b.FlatAppearance.BorderSize = 1;
            return b;
        }

        private Button MakePresetButton(string text, Point loc, int w)
        {
            Button b = MakeFlatButton(text, loc, new Size(w, 28));
            b.Font = new Font("Segoe UI", 8.5f, FontStyle.Bold);
            return b;
        }

        private TextBox MakeInput(Point loc, int w)
        {
            return new TextBox {
                Location = loc,
                Size = new Size(w, 26),
                BackColor = InputDark,
                ForeColor = TextPrimary,
                BorderStyle = BorderStyle.FixedSingle,
                Font = new Font("Consolas", 9.5f)
            };
        }

        private Label MakeCaption(string t, Point loc)
        {
            return new Label {
                Text = t,
                Location = loc,
                AutoSize = true,
                Font = new Font("Segoe UI", 7.5f, FontStyle.Bold),
                ForeColor = TextSecondary
            };
        }

        private Label MakeMetric(string t, Point loc)
        {
            return new Label {
                Text = t,
                Location = loc,
                Size = new Size(170, 24),
                Font = new Font("Segoe UI", 12f, FontStyle.Bold),
                ForeColor = TextPrimary
            };
        }

        private void SwitchCoin(CoinMode c)
        {
            if (_miner.Running)
            {
                MessageBox.Show("Stop mining before switching coins.", "WinMultiMiner", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            ApplyCoinTab(c, true);
        }

        private void ApplyCoinTab(CoinMode coin, bool savePrev)
        {
            if (savePrev) SaveCoinPrefs(_selectedCoin);
            _selectedCoin = coin;
            _lastBenchHps = 0;

            StyleTab(_btnCoinVerus, coin == CoinMode.VERUS);
            StyleTab(_btnCoinDuco, coin == CoinMode.DUINO);
            StyleTab(_btnCoinBtc, coin == CoinMode.BITCOIN);

            if (coin == CoinMode.VERUS)
            {
                _lblPoolSection.Text = "VERUSCOIN (VRSC) • x64 AES-NI CPU COIN";
                _btnPreset1.Text = "Vipor VRSC";
                _btnPreset2.Text = "LuckPool";
                _btnPreset3.Text = "Zerg -> BTC";
                _lblHint.Text = "VerusCoin is ASIC-resistant & fast on x64 AES-NI CPUs. Click 'Zerg -> BTC' to mine VerusHash and get auto-paid in Bitcoin (enter your bc1... BTC address)!";
            }
            else if (coin == CoinMode.DUINO)
            {
                _lblPoolSection.Text = "DUINO-COIN (DUCO) • LOW-POWER CPU COIN";
                _btnPreset1.Text = "Auto Best Node";
                _btnPreset2.Text = "Eco (2 Threads)";
                _btnPreset3.Text = "Web Wallet";
                _lblHint.Text = "Duino-Coin rewards low-power CPUs & laptops every few seconds (enter your Duino-Coin username below; click 'Get Free Wallet' to register in 30s).";
            }
            else
            {
                _lblPoolSection.Text = "BITCOIN (BTC) • SHA-256d SOLO LOTTERY";
                _btnPreset1.Text = "Public-Pool";
                _btnPreset2.Text = "CKPool Solo";
                _btnPreset3.Text = "Braiins Pool";
                _lblHint.Text = "Bitcoin SHA-256d on a PC CPU is solo-lottery mining for a 3.125 BTC block. Use VerusCoin or Duino-Coin for regular payouts.";
            }

            RestoreCoinPrefs(coin);
            _settings["selected_coin"] = coin.ToString();
            SaveSettingsFile();
        }

        private void StyleTab(Button b, bool active)
        {
            b.BackColor = active ? AccentOrange : CardDark;
            b.ForeColor = active ? Color.Black : TextPrimary;
            b.Font = new Font("Segoe UI", 9.5f, active ? FontStyle.Bold : FontStyle.Regular);
        }

        private void ApplyPreset(int slot)
        {
            if (_selectedCoin == CoinMode.VERUS)
            {
                if (slot == 1) { _txtPool.Text = "stratum+tcp://ap.vipor.net:5040"; _txtPass.Text = "x"; }
                else if (slot == 2) { _txtPool.Text = "stratum+tcp://ap.luckpool.net:3956"; _txtPass.Text = "x"; }
                else
                {
                    _txtPool.Text = "stratum+tcp://verushash.mine.zergpool.com:3300";
                    _txtPass.Text = "c=BTC";
                    MessageBox.Show("Zergpool -> BTC selected!\nEnter your Bitcoin wallet address (bc1... or 1...) in the middle box and keep password as c=BTC.",
                        "Auto-Pay in Bitcoin", MessageBoxButtons.OK, MessageBoxIcon.Information);
                }
            }
            else if (_selectedCoin == CoinMode.DUINO)
            {
                if (slot == 1) _txtPool.Text = "https://server.duinocoin.com/getPool";
                else if (slot == 2)
                {
                    _txtPool.Text = "https://server.duinocoin.com/getPool";
                    _trkThreads.Value = Math.Min(2, _trkThreads.Maximum);
                }
                else OpenWalletSite();
            }
            else
            {
                if (slot == 1) _txtPool.Text = "stratum+tcp://public-pool.io:21496";
                else if (slot == 2) _txtPool.Text = "stratum+tcp://solo.ckpool.org:3333";
                else _txtPool.Text = "stratum+tcp://stratum.braiins.com:3333";
            }
        }

        private void OpenWalletSite()
        {
            string url = _selectedCoin == CoinMode.VERUS ? "https://verus.io/wallet"
                : (_selectedCoin == CoinMode.DUINO ? "https://wallet.duinocoin.com" : "https://bitcoin.org/en/choose-your-wallet");
            try { Process.Start(url); } catch { }
        }

        private void ToggleMining()
        {
            if (_miner.Running)
            {
                _miner.Stop();
                RefreshStatsUi();
                return;
            }

            string pool = _txtPool.Text.Trim();
            string wallet = _txtWallet.Text.Trim();
            string pass = _txtPass.Text.Trim();

            if (wallet.Length < 2)
            {
                MessageBox.Show("Please enter your wallet address (or Duino-Coin username) in the middle input box before starting.",
                    "Wallet Required", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            SaveCoinPrefs(_selectedCoin);
            SaveSettingsFile();

            _miner.Coin = _selectedCoin;
            _miner.PoolUrl = pool;
            _miner.WalletUser = wallet;
            _miner.Password = pass;
            _miner.Threads = _trkThreads.Value;
            _miner.LowPriority = _chkLowPrio.Checked;
            _miner.Start();
            RefreshStatsUi();
        }

        private void RunBenchmarkAsync()
        {
            CoinMode c = _selectedCoin;
            int th = _trkThreads.Value;
            if (c == CoinMode.VERUS && !NativeVerus.IsSupported)
            {
                MessageBox.Show("verus_native.dll (x64 AES-NI) is required in the same folder as WinMultiMiner.exe to benchmark VerusHash.\n\nDuino-Coin and BTC work immediately without any DLL!",
                    "WinMultiMiner", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }

            _btnBenchmark.Enabled = false;
            _btnStartStop.Enabled = false;
            _lblStatus.Text = string.Format("BENCHMARKING {0} ({1} threads)...", c, th);
            _miner.Log(string.Format("Running {0} benchmark on {1} threads...", c, th));

            ThreadPool.QueueUserWorkItem(_ =>
            {
                double hps = MiningController.RunBenchmark(c, th);
                _lastBenchHps = hps;
                _miner.Log(string.Format("{0} benchmark result: {1}", c, MiningController.FormatHashrate(hps)));
                BeginInvoke(new Action(() =>
                {
                    _lblHashrate.Text = MiningController.FormatHashrate(hps);
                    _lblStatus.Text = string.Format("{0} BENCHMARK • {1}", c, MiningController.FormatHashrate(hps));
                    _btnBenchmark.Enabled = true;
                    _btnStartStop.Enabled = true;
                }));
            });
        }

        private void RefreshStatsUi()
        {
            if (_miner.Running)
            {
                _lblStatus.Text = _miner.StatusText;
                _lblHashrate.Text = MiningController.FormatHashrate(_miner.HashrateHps);
                _btnStartStop.Text = "STOP MINING";
                _btnStartStop.BackColor = AccentRed;
                _btnStartStop.ForeColor = Color.White;
                _btnBenchmark.Enabled = false;
            }
            else
            {
                if (_lastBenchHps <= 0) _lblHashrate.Text = "0.00 MH/s";
                _btnStartStop.Text = "START " + (_selectedCoin == CoinMode.VERUS ? "VRSC" : (_selectedCoin == CoinMode.DUINO ? "DUCO" : "BTC")) + " MINING";
                _btnStartStop.BackColor = AccentOrange;
                _btnStartStop.ForeColor = Color.Black;
                _btnBenchmark.Enabled = true;
            }

            _lblBalance.Text = _miner.WalletBalanceText;
            _lblShares.Text = string.Format("{0} / {1}", _miner.AcceptedShares, _miner.RejectedShares);
            _lblBestDiff.Text = MiningController.FormatDiff(_miner.BestShareDiff);
            _lblTotalHashes.Text = _miner.TotalHashes.ToString("N0", CultureInfo.InvariantCulture);
        }

        private void RefreshLogsBox()
        {
            _txtLogs.Text = _miner.GetLogsText();
            _txtLogs.SelectionStart = _txtLogs.Text.Length;
            _txtLogs.ScrollToCaret();
        }

        private void SaveCoinPrefs(CoinMode c)
        {
            string k = c.ToString().ToLowerInvariant();
            _settings[k + "_pool"] = _txtPool.Text.Trim();
            _settings[k + "_wallet"] = _txtWallet.Text.Trim();
            _settings[k + "_pass"] = _txtPass.Text.Trim();
            _settings["threads"] = _trkThreads.Value.ToString();
        }

        private void RestoreCoinPrefs(CoinMode c)
        {
            string k = c.ToString().ToLowerInvariant();
            string defPool = c == CoinMode.VERUS ? "stratum+tcp://ap.vipor.net:5040"
                : (c == CoinMode.DUINO ? "https://server.duinocoin.com/getPool" : "stratum+tcp://public-pool.io:21496");
            string defPass = c == CoinMode.DUINO ? "None" : "x";

            _txtPool.Text = _settings.ContainsKey(k + "_pool") && _settings[k + "_pool"].Length > 0 ? _settings[k + "_pool"] : defPool;
            _txtWallet.Text = _settings.ContainsKey(k + "_wallet") ? _settings[k + "_wallet"] : "";
            _txtPass.Text = _settings.ContainsKey(k + "_pass") && _settings[k + "_pass"].Length > 0 ? _settings[k + "_pass"] : defPass;

            int th;
            if (_settings.ContainsKey("threads") && int.TryParse(_settings["threads"], out th))
                _trkThreads.Value = Math.Max(1, Math.Min(_trkThreads.Maximum, th));
        }

        private void LoadSettingsFile()
        {
            try
            {
                if (!File.Exists(_settingsPath)) return;
                foreach (string line in File.ReadAllLines(_settingsPath))
                {
                    int eq = line.IndexOf('=');
                    if (eq > 0) _settings[line.Substring(0, eq).Trim()] = line.Substring(eq + 1).Trim();
                }
            }
            catch { }
        }

        private void SaveSettingsFile()
        {
            try
            {
                List<string> lines = new List<string>();
                foreach (KeyValuePair<string, string> kv in _settings)
                    lines.Add(kv.Key + "=" + kv.Value);
                File.WriteAllLines(_settingsPath, lines.ToArray());
            }
            catch { }
        }
    }

    internal static class Program
    {
        [DllImport("user32.dll")]
        private static extern bool SetProcessDPIAware();

        [STAThread]
        private static int Main(string[] args)
        {
            if (args != null && args.Length > 0 && args[0] == "--selftest")
            {
                bool ok = CryptoEngines.RunSelfTest();
                Console.WriteLine(ok ? "WINMULTIMINER SELFTEST PASSED" : "WINMULTIMINER SELFTEST FAILED");
                if (NativeVerus.IsSupported)
                {
                    double hps = MiningController.RunBenchmark(CoinMode.VERUS, 2);
                    Console.WriteLine(string.Format(CultureInfo.InvariantCulture, "VERUS AES-NI DLL VERIFIED ({0})", MiningController.FormatHashrate(hps)));
                    if (hps <= 0.0) ok = false;
                }
                return ok ? 0 : 1;
            }

            try { SetProcessDPIAware(); } catch { }
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.Run(new MinerForm());
            return 0;
        }
    }
}
