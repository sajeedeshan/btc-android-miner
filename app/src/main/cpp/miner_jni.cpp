#include <jni.h>
#include <cstdint>
#include <cstring>
#include <cmath>
#include <mutex>
#include <algorithm>

#if defined(__aarch64__)
#include <arm_neon.h>
#include <sys/auxv.h>
#ifndef HWCAP_AES
#define HWCAP_AES (1 << 3)
#endif
#ifndef HWCAP_PMULL
#define HWCAP_PMULL (1 << 4)
#endif
#ifndef HWCAP_SHA2
#define HWCAP_SHA2 (1 << 6)
#endif
#endif

#include "SSE2NEON.h"
extern "C" {
#include "haraka_portable.h"
}
#include "verus_multi.h"

namespace {

// ============================================================================
// 1. BITCOIN SHA-256d ENGINE (ARMv8 HW SHA-256 + Scalar Fallback)
// ============================================================================
alignas(64) constexpr uint32_t K256[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
    0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
    0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
    0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

constexpr uint32_t SHA256_IV[8] = {
    0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
    0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
};

inline uint32_t rotr32(uint32_t x, uint32_t n) { return (x >> n) | (x << (32u - n)); }
inline uint32_t rotl32(uint32_t x, uint32_t n) { return (x << n) | (x >> (32u - n)); }
inline uint32_t bswap32(uint32_t x) { return __builtin_bswap32(x); }

inline void sha256_transform_scalar(uint32_t state[8], const uint32_t block[16]) {
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) w[i] = block[i];
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32_t e = state[4], f = state[5], g = state[6], h = state[7];
    for (int i = 0; i < 64; ++i) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + K256[i] + w[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = S0 + maj;
        h = g; g = f; f = e; e = d + temp1;
        d = c; c = b; b = a; a = temp1 + temp2;
    }
    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

inline void sha256d_from_midstate_scalar(
    const uint32_t mid[8], uint32_t w0, uint32_t w1, uint32_t w2, uint32_t w3_be, uint32_t out[8]
) {
    uint32_t tail[16] = { w0, w1, w2, w3_be, 0x80000000u, 0,0,0, 0,0,0,0, 0,0,0, 640u };
    uint32_t h1[8];
    std::memcpy(h1, mid, sizeof(h1));
    sha256_transform_scalar(h1, tail);
    uint32_t blk2[16] = { h1[0],h1[1],h1[2],h1[3], h1[4],h1[5],h1[6],h1[7], 0x80000000u, 0,0,0, 0,0,0, 256u };
    std::memcpy(out, SHA256_IV, sizeof(SHA256_IV));
    sha256_transform_scalar(out, blk2);
}

#if defined(__aarch64__)
inline void sha256_compress_arm_crypto(uint32_t state[8], const uint32_t block[16]) {
    uint32x4_t abcd = vld1q_u32(state);
    uint32x4_t efgh = vld1q_u32(state + 4);
    const uint32x4_t abcd_save = abcd;
    const uint32x4_t efgh_save = efgh;

    uint32x4_t s0 = vld1q_u32(block + 0);
    uint32x4_t s1 = vld1q_u32(block + 4);
    uint32x4_t s2 = vld1q_u32(block + 8);
    uint32x4_t s3 = vld1q_u32(block + 12);

#define SHA256_ROUND4(msg, koff) do { \
        uint32x4_t wk = vaddq_u32((msg), vld1q_u32(K256 + (koff))); \
        uint32x4_t tmp = abcd; \
        abcd = vsha256hq_u32(abcd, efgh, wk); \
        efgh = vsha256h2q_u32(efgh, tmp, wk); \
    } while (0)

    SHA256_ROUND4(s0, 0);  SHA256_ROUND4(s1, 4);  SHA256_ROUND4(s2, 8);  SHA256_ROUND4(s3, 12);
    s0 = vsha256su1q_u32(vsha256su0q_u32(s0, s1), s2, s3); SHA256_ROUND4(s0, 16);
    s1 = vsha256su1q_u32(vsha256su0q_u32(s1, s2), s3, s0); SHA256_ROUND4(s1, 20);
    s2 = vsha256su1q_u32(vsha256su0q_u32(s2, s3), s0, s1); SHA256_ROUND4(s2, 24);
    s3 = vsha256su1q_u32(vsha256su0q_u32(s3, s0), s1, s2); SHA256_ROUND4(s3, 28);
    s0 = vsha256su1q_u32(vsha256su0q_u32(s0, s1), s2, s3); SHA256_ROUND4(s0, 32);
    s1 = vsha256su1q_u32(vsha256su0q_u32(s1, s2), s3, s0); SHA256_ROUND4(s1, 36);
    s2 = vsha256su1q_u32(vsha256su0q_u32(s2, s3), s0, s1); SHA256_ROUND4(s2, 40);
    s3 = vsha256su1q_u32(vsha256su0q_u32(s3, s0), s1, s2); SHA256_ROUND4(s3, 44);
    s0 = vsha256su1q_u32(vsha256su0q_u32(s0, s1), s2, s3); SHA256_ROUND4(s0, 48);
    s1 = vsha256su1q_u32(vsha256su0q_u32(s1, s2), s3, s0); SHA256_ROUND4(s1, 52);
    s2 = vsha256su1q_u32(vsha256su0q_u32(s2, s3), s0, s1); SHA256_ROUND4(s2, 56);
    s3 = vsha256su1q_u32(vsha256su0q_u32(s3, s0), s1, s2); SHA256_ROUND4(s3, 60);
#undef SHA256_ROUND4

    vst1q_u32(state, vaddq_u32(abcd, abcd_save));
    vst1q_u32(state + 4, vaddq_u32(efgh, efgh_save));
}

void sha256d_from_midstate_arm_crypto(
    const uint32_t mid[8], uint32_t w0, uint32_t w1, uint32_t w2, uint32_t w3_be, uint32_t out[8]
) {
    uint32_t tail[16] = { w0, w1, w2, w3_be, 0x80000000u, 0,0,0, 0,0,0,0, 0,0,0, 640u };
    uint32_t h1[8];
    std::memcpy(h1, mid, sizeof(h1));
    sha256_compress_arm_crypto(h1, tail);
    uint32_t blk2[16] = { h1[0],h1[1],h1[2],h1[3], h1[4],h1[5],h1[6],h1[7], 0x80000000u, 0,0,0, 0,0,0, 256u };
    std::memcpy(out, SHA256_IV, sizeof(SHA256_IV));
    sha256_compress_arm_crypto(out, blk2);
}
#endif

bool detect_arm_sha2() {
#if defined(__aarch64__)
    unsigned long hwcap = getauxval(AT_HWCAP);
    if ((hwcap & HWCAP_SHA2) == 0) return false;
    uint32_t mid[8];
    std::memcpy(mid, SHA256_IV, sizeof(SHA256_IV));
    uint32_t out_hw[8], out_sw[8];
    sha256d_from_midstate_arm_crypto(mid, 0x11223344u, 0x55667788u, 0x99aabbcdu, 0xeeff0011u, out_hw);
    sha256d_from_midstate_scalar(mid, 0x11223344u, 0x55667788u, 0x99aabbcdu, 0xeeff0011u, out_sw);
    return std::memcmp(out_hw, out_sw, sizeof(out_hw)) == 0;
#else
    return false;
#endif
}

bool has_arm_sha2() {
    static const bool supported = detect_arm_sha2();
    return supported;
}

bool has_arm_aes_pmull() {
#if defined(__aarch64__)
    static const bool supported = ((getauxval(AT_HWCAP) & (HWCAP_AES | HWCAP_PMULL)) == (HWCAP_AES | HWCAP_PMULL));
    return supported;
#else
    return false;
#endif
}

inline bool hash_less_or_equal_256_be_words(const uint32_t h2[8], const uint32_t target[8]) {
    for (int i = 7; i >= 0; --i) {
        uint32_t hv = bswap32(h2[i]);
        uint32_t tv = target[i];
        if (hv < tv) return true;
        if (hv > tv) return false;
    }
    return true;
}

double btc_hash_to_difficulty(const uint32_t h2[8]) {
    const double diff1 = std::ldexp(65535.0, 208);
    double val = 0.0;
    val += static_cast<double>(bswap32(h2[7])) * std::ldexp(1.0, 224);
    val += static_cast<double>(bswap32(h2[6])) * std::ldexp(1.0, 192);
    val += static_cast<double>(bswap32(h2[5])) * std::ldexp(1.0, 160);
    val += static_cast<double>(bswap32(h2[4])) * std::ldexp(1.0, 128);
    val += static_cast<double>(bswap32(h2[3])) * std::ldexp(1.0, 96);
    return (val <= 0.0) ? 1e30 : (diff1 / val);
}

// ============================================================================
// 2. VERUSHASH 2.2 / 2.3 ENGINE (ARMv8 Hardware AES + PMULL)
// ============================================================================
constexpr size_t VERUS_KEY_BYTES = 8832;
constexpr size_t VERUS_KEY_LANES = 552;

std::once_flag g_haraka_once;

void ensure_haraka_constants() {
    std::call_once(g_haraka_once, []() {
        load_constants_port();
    });
}

void verus_hash_half(uint8_t out64[64], const uint8_t* data, size_t len) {
    ensure_haraka_constants();
    alignas(16) unsigned char buf1[64] = {0};
    alignas(16) unsigned char buf2[64] = {0};
    unsigned char* curBuf = buf1;
    unsigned char* result = buf2;
    size_t curPos = 0;

    for (size_t pos = 0; pos < len; ) {
        size_t room = 32 - curPos;
        if (len - pos >= room) {
            std::memcpy(curBuf + 32 + curPos, data + pos, room);
            haraka512_port(result, curBuf);
            unsigned char* tmp = curBuf;
            curBuf = result;
            result = tmp;
            pos += room;
            curPos = 0;
        } else {
            std::memcpy(curBuf + 32 + curPos, data + pos, len - pos);
            curPos += len - pos;
            pos = len;
        }
    }
    std::memcpy(curBuf + 47, curBuf, 16);
    std::memcpy(curBuf + 63, curBuf, 1);
    std::memcpy(out64, curBuf, 64);
}

void verus_gen_cl_key(unsigned char* seedBytes32, __m128i* keyback) {
    ensure_haraka_constants();
    int n256blks = static_cast<int>(VERUS_KEY_BYTES >> 5);
    int nbytesExtra = static_cast<int>(VERUS_KEY_BYTES & 0x1f);
    unsigned char* pkey = reinterpret_cast<unsigned char*>(keyback);
    unsigned char* psrc = seedBytes32;
    for (int i = 0; i < n256blks; ++i) {
        haraka256_port(pkey, psrc);
        psrc = pkey;
        pkey += 32;
    }
    if (nbytesExtra) {
        unsigned char buf[32];
        haraka256_port(buf, psrc);
        std::memcpy(pkey, buf, nbytesExtra);
    }
}

inline bool verus_less_or_equal_256(const uint32_t vhash[8], const uint32_t target[8]) {
    for (int i = 7; i >= 0; --i) {
        if (vhash[i] < target[i]) return true;
        if (vhash[i] > target[i]) return false;
    }
    return true;
}

double verus_hash_to_difficulty(const uint32_t vhash[8]) {
    const double diff1_equi = std::ldexp(65535.0, 232);
    double val = 0.0;
    val += static_cast<double>(vhash[7]) * std::ldexp(1.0, 224);
    val += static_cast<double>(vhash[6]) * std::ldexp(1.0, 192);
    val += static_cast<double>(vhash[5]) * std::ldexp(1.0, 160);
    val += static_cast<double>(vhash[4]) * std::ldexp(1.0, 128);
    return (val <= 0.0) ? 1e30 : (diff1_equi / val);
}

#if VERUS_MULTI_AVAILABLE
struct ThreadVerusHolder {
    VerusMulti* vm = nullptr;
    ThreadVerusHolder() {
        if (has_arm_aes_pmull()) {
            vm = verus_multi_create(8);
        }
    }
    ~ThreadVerusHolder() {
        if (vm) verus_multi_destroy(vm);
    }
};
#endif

// ============================================================================
// 3. DUINO-COIN (DUCO-S1) SINGLE-BLOCK FAST SHA-1 ENGINE
// ============================================================================
inline bool sha1_single_block_matches(const uint8_t block64[64], const uint32_t expected[5]) {
    uint32_t w[80];
    for (int i = 0; i < 16; ++i) {
        w[i] = (static_cast<uint32_t>(block64[i * 4]) << 24) |
               (static_cast<uint32_t>(block64[i * 4 + 1]) << 16) |
               (static_cast<uint32_t>(block64[i * 4 + 2]) << 8) |
               static_cast<uint32_t>(block64[i * 4 + 3]);
    }
    for (int i = 16; i < 80; ++i) {
        w[i] = rotl32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    }

    uint32_t a = 0x67452301u;
    uint32_t b = 0xEFCDAB89u;
    uint32_t c = 0x98BADCFEu;
    uint32_t d = 0x10325476u;
    uint32_t e = 0xC3D2E1F0u;

    for (int i = 0; i < 20; ++i) {
        uint32_t f = (b & c) | ((~b) & d);
        uint32_t temp = rotl32(a, 5) + f + e + 0x5A827999u + w[i];
        e = d; d = c; c = rotl32(b, 30); b = a; a = temp;
    }
    for (int i = 20; i < 40; ++i) {
        uint32_t f = b ^ c ^ d;
        uint32_t temp = rotl32(a, 5) + f + e + 0x6ED9EBA1u + w[i];
        e = d; d = c; c = rotl32(b, 30); b = a; a = temp;
    }
    for (int i = 40; i < 60; ++i) {
        uint32_t f = (b & c) | (b & d) | (c & d);
        uint32_t temp = rotl32(a, 5) + f + e + 0x8F1BBCDCu + w[i];
        e = d; d = c; c = rotl32(b, 30); b = a; a = temp;
    }
    for (int i = 60; i < 80; ++i) {
        uint32_t f = b ^ c ^ d;
        uint32_t temp = rotl32(a, 5) + f + e + 0xCA62C1D6u + w[i];
        e = d; d = c; c = rotl32(b, 30); b = a; a = temp;
    }

    return (0x67452301u + a) == expected[0] &&
           (0xEFCDAB89u + b) == expected[1] &&
           (0x98BADCFEu + c) == expected[2] &&
           (0x10325476u + d) == expected[3] &&
           (0xC3D2E1F0u + e) == expected[4];
}

int u32_to_ascii(uint32_t v, uint8_t* dst) {
    char tmp[12];
    int n = 0;
    do {
        tmp[n++] = static_cast<char>('0' + (v % 10u));
        v /= 10u;
    } while (v > 0u);
    for (int i = 0; i < n; ++i) {
        dst[i] = static_cast<uint8_t>(tmp[n - 1 - i]);
    }
    return n;
}

} // namespace

// ============================================================================
// JNI EXPORTS
// ============================================================================
extern "C" JNIEXPORT jstring JNICALL
Java_com_antigravity_btcdroidminer_crypto_NativeSha256d_engineInfo(JNIEnv* env, jobject /*thiz*/) {
    if (has_arm_aes_pmull() && has_arm_sha2()) {
        return env->NewStringUTF("ARMv8 HW AES+SHA");
    }
    if (has_arm_aes_pmull()) {
        return env->NewStringUTF("ARMv8 HW AES");
    }
    return env->NewStringUTF("Native C++");
}

extern "C" JNIEXPORT jboolean JNICALL
Java_com_antigravity_btcdroidminer_crypto_NativeSha256d_hasVerusHwSupport(JNIEnv* /*env*/, jobject /*thiz*/) {
    return has_arm_aes_pmull() ? JNI_TRUE : JNI_FALSE;
}

extern "C" JNIEXPORT jdouble JNICALL
Java_com_antigravity_btcdroidminer_crypto_NativeSha256d_scanBatch(
    JNIEnv* env, jobject /*thiz*/,
    jintArray midstateArr, jint w0, jint w1, jint w2,
    jint startNonce, jint count, jintArray targetWordsArr, jlongArray outHitsArr
) {
    uint32_t mid[8], target[8];
    env->GetIntArrayRegion(midstateArr, 0, 8, reinterpret_cast<jint*>(mid));
    env->GetIntArrayRegion(targetWordsArr, 0, 8, reinterpret_cast<jint*>(target));

    const uint32_t uw0 = static_cast<uint32_t>(w0);
    const uint32_t uw1 = static_cast<uint32_t>(w1);
    const uint32_t uw2 = static_cast<uint32_t>(w2);
    const uint32_t baseNonce = static_cast<uint32_t>(startNonce);
    const uint32_t total = static_cast<uint32_t>(count);
    const uint32_t targetHi = target[7];

    uint32_t bestH2[8] = {0xFFFFFFFFu,0xFFFFFFFFu,0xFFFFFFFFu,0xFFFFFFFFu,0xFFFFFFFFu,0xFFFFFFFFu,0xFFFFFFFFu,0xFFFFFFFFu};
    uint32_t bestHi = 0xFFFFFFFFu, bestNext = 0xFFFFFFFFu;
    jlong hits[8];
    int hitCount = 0;
    uint32_t h2[8];
#if defined(__aarch64__)
    const bool useHw = has_arm_sha2();
#endif

    for (uint32_t i = 0; i < total; ++i) {
        uint32_t nonce = baseNonce + i;
        uint32_t w3_be = bswap32(nonce);
#if defined(__aarch64__)
        if (useHw) sha256d_from_midstate_arm_crypto(mid, uw0, uw1, uw2, w3_be, h2);
        else sha256d_from_midstate_scalar(mid, uw0, uw1, uw2, w3_be, h2);
#else
        sha256d_from_midstate_scalar(mid, uw0, uw1, uw2, w3_be, h2);
#endif
        uint32_t hi = bswap32(h2[7]);
        if (hi <= bestHi) {
            uint32_t nxt = bswap32(h2[6]);
            if (hi < bestHi || nxt < bestNext) {
                bestHi = hi; bestNext = nxt;
                std::memcpy(bestH2, h2, sizeof(h2));
            }
        }
        if (hi <= targetHi && hash_less_or_equal_256_be_words(h2, target)) {
            if (hitCount < 7) hits[hitCount++] = static_cast<jlong>(nonce);
        }
    }
    hits[hitCount] = -1LL;
    env->SetLongArrayRegion(outHitsArr, 0, hitCount + 1, hits);
    return static_cast<jdouble>(btc_hash_to_difficulty(bestH2));
}

extern "C" JNIEXPORT jint JNICALL
Java_com_antigravity_btcdroidminer_crypto_NativeSha256d_verusPrepareJob(
    JNIEnv* env, jobject /*thiz*/,
    jbyteArray header140Arr, jbyteArray solution1344Arr,
    jbyteArray outHalf64Arr, jbyteArray outKey8832Arr, jbyteArray outNonceSpace15Arr
) {
    if (!has_arm_aes_pmull()) {
        return -1;
    }
    uint8_t full_data[140 + 3 + 1344] = {0};
    env->GetByteArrayRegion(header140Arr, 0, 140, reinterpret_cast<jbyte*>(full_data));
    full_data[140] = 0xfd;
    full_data[141] = 0x40;
    full_data[142] = 0x05;
    env->GetByteArrayRegion(solution1344Arr, 0, 1344, reinterpret_cast<jbyte*>(full_data + 143));

    const uint8_t solVersion = full_data[143];
    const uint8_t pbaasFlag = full_data[143 + 5];
    uint8_t nonceSpace[15] = {0};

    if (solVersion >= 7 && pbaasFlag > 0) {
        // Save canonical extranonce + thread/round bytes before clearing merged-mining fields
        std::memcpy(nonceSpace, full_data + 108, 7);
        std::memcpy(nonceSpace + 7, full_data + 128, 4);

        std::memset(full_data + 4, 0, 96);
        std::memset(full_data + 104, 0, 4);
        std::memset(full_data + 108, 0, 32);
        std::memset(full_data + 143 + 8, 0, 64);
    }

    alignas(16) uint8_t half64[64] = {0};
    alignas(16) __m128i key[VERUS_KEY_LANES];
    verus_hash_half(half64, full_data, sizeof(full_data));
    verus_gen_cl_key(half64, key);

    env->SetByteArrayRegion(outHalf64Arr, 0, 64, reinterpret_cast<const jbyte*>(half64));
    env->SetByteArrayRegion(outKey8832Arr, 0, static_cast<jsize>(VERUS_KEY_BYTES), reinterpret_cast<const jbyte*>(key));
    env->SetByteArrayRegion(outNonceSpace15Arr, 0, 15, reinterpret_cast<const jbyte*>(nonceSpace));
    return static_cast<jint>(solVersion);
}

extern "C" JNIEXPORT jdouble JNICALL
Java_com_antigravity_btcdroidminer_crypto_NativeSha256d_verusScanBatch(
    JNIEnv* env, jobject /*thiz*/,
    jbyteArray half64Arr, jbyteArray key8832Arr, jbyteArray nonceSpace15Arr,
    jint solVersion, jint startNonce, jint count,
    jintArray targetWordsLeArr, jlongArray outHitsArr
) {
    if (!has_arm_aes_pmull()) {
        jlong emptyHit = -1LL;
        env->SetLongArrayRegion(outHitsArr, 0, 1, &emptyHit);
        return 0.0;
    }

    alignas(16) uint8_t half64[64];
    alignas(16) __m128i masterKey[VERUS_KEY_LANES];
    uint8_t nonceSpace[15];
    uint32_t target[8];

    env->GetByteArrayRegion(half64Arr, 0, 64, reinterpret_cast<jbyte*>(half64));
    env->GetByteArrayRegion(key8832Arr, 0, static_cast<jsize>(VERUS_KEY_BYTES), reinterpret_cast<jbyte*>(masterKey));
    env->GetByteArrayRegion(nonceSpace15Arr, 0, 15, reinterpret_cast<jbyte*>(nonceSpace));
    env->GetIntArrayRegion(targetWordsLeArr, 0, 8, reinterpret_cast<jint*>(target));

    const uint32_t baseNonce = static_cast<uint32_t>(startNonce);
    const uint32_t total = static_cast<uint32_t>(count);
    const uint32_t targetHi = target[7];

    uint32_t bestHash[8] = {0xFFFFFFFFu,0xFFFFFFFFu,0xFFFFFFFFu,0xFFFFFFFFu,0xFFFFFFFFu,0xFFFFFFFFu,0xFFFFFFFFu,0xFFFFFFFFu};
    jlong hits[8];
    int hitCount = 0;

#if VERUS_MULTI_AVAILABLE
    thread_local ThreadVerusHolder holder;
    if (holder.vm != nullptr) {
        verus_multi_load(holder.vm, half64, nonceSpace, masterKey, solVersion >= 9);
        const int nif = verus_multi_in_flight(holder.vm);
        uint32_t digests[VERUS_MULTI_MAX_IN_FLIGHT][8];
        uint32_t pos = 0;
        while (pos < total) {
            int n = static_cast<int>(std::min<uint32_t>(static_cast<uint32_t>(nif), total - pos));
            verus_multi_run(holder.vm, baseNonce + pos, n, digests);
            for (int i = 0; i < n; ++i) {
                uint32_t hi = digests[i][7];
                if (hi <= bestHash[7]) {
                    if (hi < bestHash[7] || digests[i][6] < bestHash[6]) {
                        std::memcpy(bestHash, digests[i], sizeof(bestHash));
                    }
                }
                if (hi <= targetHi && verus_less_or_equal_256(digests[i], target)) {
                    if (hitCount < 7) {
                        hits[hitCount++] = static_cast<jlong>(baseNonce + pos + static_cast<uint32_t>(i));
                    }
                }
            }
            pos += static_cast<uint32_t>(n);
        }
    }
#endif

    hits[hitCount] = -1LL;
    env->SetLongArrayRegion(outHitsArr, 0, hitCount + 1, hits);
    return static_cast<jdouble>(verus_hash_to_difficulty(bestHash));
}

extern "C" JNIEXPORT jint JNICALL
Java_com_antigravity_btcdroidminer_crypto_NativeSha256d_ducoSolveBatch(
    JNIEnv* env, jobject /*thiz*/,
    jbyteArray lastHashAscii40Arr, jbyteArray expectedSha1Bytes20Arr,
    jint startNonce, jint endNonceInclusive
) {
    uint8_t base40[40];
    uint8_t expBytes[20];
    env->GetByteArrayRegion(lastHashAscii40Arr, 0, 40, reinterpret_cast<jbyte*>(base40));
    env->GetByteArrayRegion(expectedSha1Bytes20Arr, 0, 20, reinterpret_cast<jbyte*>(expBytes));

    uint32_t expected[5];
    for (int i = 0; i < 5; ++i) {
        expected[i] = (static_cast<uint32_t>(expBytes[i * 4]) << 24) |
                      (static_cast<uint32_t>(expBytes[i * 4 + 1]) << 16) |
                      (static_cast<uint32_t>(expBytes[i * 4 + 2]) << 8) |
                      static_cast<uint32_t>(expBytes[i * 4 + 3]);
    }

    uint8_t block[64];
    std::memcpy(block, base40, 40);

    const uint32_t start = static_cast<uint32_t>(startNonce);
    const uint32_t end = static_cast<uint32_t>(endNonceInclusive);
    for (uint32_t nonce = start; nonce <= end; ++nonce) {
        int digits = u32_to_ascii(nonce, block + 40);
        int msgLen = 40 + digits;
        std::memset(block + msgLen, 0, 64 - msgLen);
        block[msgLen] = 0x80u;
        uint32_t bitLen = static_cast<uint32_t>(msgLen * 8);
        block[60] = static_cast<uint8_t>(bitLen >> 24);
        block[61] = static_cast<uint8_t>(bitLen >> 16);
        block[62] = static_cast<uint8_t>(bitLen >> 8);
        block[63] = static_cast<uint8_t>(bitLen);

        if (sha1_single_block_matches(block, expected)) {
            return static_cast<jint>(nonce);
        }
    }
    return -1;
}
