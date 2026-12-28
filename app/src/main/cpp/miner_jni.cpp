#include <jni.h>
#include <cstdint>
#include <cstring>
#include <cmath>

#if defined(__aarch64__)
#include <arm_neon.h>
#include <sys/auxv.h>
#ifndef HWCAP_SHA2
#define HWCAP_SHA2 (1 << 6)
#endif
#endif

namespace {

alignas(64) constexpr uint32_t K[64] = {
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

inline uint32_t rotr(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32u - n));
}

inline uint32_t bswap32(uint32_t x) {
    return __builtin_bswap32(x);
}

inline void sha256_transform_scalar(uint32_t state[8], const uint32_t block[16]) {
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) w[i] = block[i];
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32_t e = state[4], f = state[5], g = state[6], h = state[7];

    for (int i = 0; i < 64; ++i) {
        uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + K[i] + w[i];
        uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = S0 + maj;

        h = g; g = f; f = e; e = d + temp1;
        d = c; c = b; b = a; a = temp1 + temp2;
    }

    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

inline void sha256d_from_midstate_scalar(
    const uint32_t mid[8],
    uint32_t w0, uint32_t w1, uint32_t w2, uint32_t w3_be,
    uint32_t out[8]
) {
    uint32_t tail[16] = {
        w0, w1, w2, w3_be,
        0x80000000u, 0u, 0u, 0u,
        0u, 0u, 0u, 0u,
        0u, 0u, 0u, 640u
    };
    uint32_t h1[8];
    std::memcpy(h1, mid, sizeof(h1));
    sha256_transform_scalar(h1, tail);

    uint32_t blk2[16] = {
        h1[0], h1[1], h1[2], h1[3],
        h1[4], h1[5], h1[6], h1[7],
        0x80000000u, 0u, 0u, 0u,
        0u, 0u, 0u, 256u
    };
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
        uint32x4_t wk = vaddq_u32((msg), vld1q_u32(K + (koff))); \
        uint32x4_t tmp = abcd; \
        abcd = vsha256hq_u32(abcd, efgh, wk); \
        efgh = vsha256h2q_u32(efgh, tmp, wk); \
    } while (0)

    SHA256_ROUND4(s0, 0);
    SHA256_ROUND4(s1, 4);
    SHA256_ROUND4(s2, 8);
    SHA256_ROUND4(s3, 12);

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
    const uint32_t mid[8],
    uint32_t w0, uint32_t w1, uint32_t w2, uint32_t w3_be,
    uint32_t out[8]
) {
    uint32_t tail[16] = {
        w0, w1, w2, w3_be,
        0x80000000u, 0u, 0u, 0u,
        0u, 0u, 0u, 0u,
        0u, 0u, 0u, 640u
    };
    uint32_t h1[8];
    std::memcpy(h1, mid, sizeof(h1));
    sha256_compress_arm_crypto(h1, tail);

    uint32_t blk2[16] = {
        h1[0], h1[1], h1[2], h1[3],
        h1[4], h1[5], h1[6], h1[7],
        0x80000000u, 0u, 0u, 0u,
        0u, 0u, 0u, 256u
    };
    std::memcpy(out, SHA256_IV, sizeof(SHA256_IV));
    sha256_compress_arm_crypto(out, blk2);
}
#endif

bool detect_arm_crypto() {
#if defined(__aarch64__)
    unsigned long hwcap = getauxval(AT_HWCAP);
    if ((hwcap & HWCAP_SHA2) == 0) return false;
    // Self-verify hardware path against scalar path before enabling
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

bool has_arm_crypto() {
    static const bool supported = detect_arm_crypto();
    return supported;
}

inline bool hash_less_or_equal_256(const uint32_t h2[8], const uint32_t target[8]) {
    for (int i = 7; i >= 0; --i) {
        uint32_t hv = bswap32(h2[i]);
        uint32_t tv = target[i];
        if (hv < tv) return true;
        if (hv > tv) return false;
    }
    return true;
}

double hash_to_difficulty(const uint32_t h2[8]) {
    const double diff1 = std::ldexp(65535.0, 208);
    double val = 0.0;
    val += static_cast<double>(bswap32(h2[7])) * std::ldexp(1.0, 224);
    val += static_cast<double>(bswap32(h2[6])) * std::ldexp(1.0, 192);
    val += static_cast<double>(bswap32(h2[5])) * std::ldexp(1.0, 160);
    val += static_cast<double>(bswap32(h2[4])) * std::ldexp(1.0, 128);
    val += static_cast<double>(bswap32(h2[3])) * std::ldexp(1.0, 96);
    if (val <= 0.0) return 1e30;
    return diff1 / val;
}

} // namespace

extern "C" JNIEXPORT jstring JNICALL
Java_com_antigravity_btcdroidminer_crypto_NativeSha256d_engineInfo(JNIEnv* env, jobject /*thiz*/) {
    if (has_arm_crypto()) {
        return env->NewStringUTF("ARMv8 HW SHA-256");
    }
    return env->NewStringUTF("Native C++ Midstate");
}

extern "C" JNIEXPORT jdouble JNICALL
Java_com_antigravity_btcdroidminer_crypto_NativeSha256d_scanBatch(
    JNIEnv* env,
    jobject /*thiz*/,
    jintArray midstateArr,
    jint w0,
    jint w1,
    jint w2,
    jint startNonce,
    jint count,
    jintArray targetWordsArr,
    jlongArray outHitsArr
) {
    uint32_t mid[8];
    uint32_t target[8];
    env->GetIntArrayRegion(midstateArr, 0, 8, reinterpret_cast<jint*>(mid));
    env->GetIntArrayRegion(targetWordsArr, 0, 8, reinterpret_cast<jint*>(target));

    const uint32_t uw0 = static_cast<uint32_t>(w0);
    const uint32_t uw1 = static_cast<uint32_t>(w1);
    const uint32_t uw2 = static_cast<uint32_t>(w2);
    const uint32_t baseNonce = static_cast<uint32_t>(startNonce);
    const uint32_t total = static_cast<uint32_t>(count);
    const uint32_t targetHi = target[7];

    uint32_t bestH2[8] = {
        0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu,
        0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu
    };
    uint32_t bestHi = 0xFFFFFFFFu;
    uint32_t bestNext = 0xFFFFFFFFu;

    jlong hits[8];
    int hitCount = 0;

    uint32_t h2[8];
#if defined(__aarch64__)
    const bool useHw = has_arm_crypto();
#endif

    for (uint32_t i = 0; i < total; ++i) {
        uint32_t nonce = baseNonce + i;
        // Header stores nonce little-endian at bytes 76..79; SHA-256 reads bytes 76..79 big-endian.
        uint32_t w3_be = bswap32(nonce);

#if defined(__aarch64__)
        if (useHw) {
            sha256d_from_midstate_arm_crypto(mid, uw0, uw1, uw2, w3_be, h2);
        } else {
            sha256d_from_midstate_scalar(mid, uw0, uw1, uw2, w3_be, h2);
        }
#else
        sha256d_from_midstate_scalar(mid, uw0, uw1, uw2, w3_be, h2);
#endif

        uint32_t hi = bswap32(h2[7]);
        if (hi <= bestHi) {
            uint32_t nxt = bswap32(h2[6]);
            if (hi < bestHi || nxt < bestNext) {
                bestHi = hi;
                bestNext = nxt;
                std::memcpy(bestH2, h2, sizeof(h2));
            }
        }
        if (hi <= targetHi && hash_less_or_equal_256(h2, target)) {
            if (hitCount < 7) {
                hits[hitCount++] = static_cast<jlong>(nonce);
            }
        }
    }

    hits[hitCount] = -1LL;
    env->SetLongArrayRegion(outHitsArr, 0, hitCount + 1, hits);
    return static_cast<jdouble>(hash_to_difficulty(bestH2));
}
