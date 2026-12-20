/* lecatchu_v10_blake2b_match.c
 * Zero-alloc comparison:
 *   1) LeCatchu-v10-u64   (masksteps ~19, BLAKE2b word width = 64-bit)
 *   2) LeCatchu-v10-u512  (masksteps ~154, BLAKE2b state width = 512-bit)
 *   3) BLAKE2b-256        (RFC 7693 reference)
 *
 * Build (MinGW x86_64 / GCC / Clang):
 *   gcc -O3 -march=native -std=c11 lecatchu_v10_blake2b_match.c -lm -o lecatchu_v10_vs_blake2b.exe
 * Run:
 *   .\lecatchu_v10_vs_blake2b.exe
 */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <math.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#else
#include <time.h>
#endif

static double now_sec(void) {
#ifdef _WIN32
    static LARGE_INTEGER freq = {0};
    LARGE_INTEGER counter;
    if (freq.QuadPart == 0) QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&counter);
    return (double)counter.QuadPart / (double)freq.QuadPart;
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
#endif
}

static inline uint64_t rotr64(uint64_t x, unsigned n) {
    return (x >> n) | (x << (64u - n));
}
static inline uint64_t load64_le(const uint8_t p[8]) {
    uint64_t x;
    memcpy(&x, p, 8);
    return x;
}
static inline void store64_le(uint8_t p[8], uint64_t x) {
    memcpy(p, &x, 8);
}

/* =========================================================================
 * 1. BLAKE2b-256 (RFC 7693)
 * ========================================================================= */
static const uint64_t BLAKE2B_IV[8] = {
    0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL,
    0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
    0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL,
    0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL
};

static const uint8_t BLAKE2B_SIGMA[12][16] = {
    {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15},
    {14,10,4,8,9,15,13,6,1,12,0,2,11,7,5,3},
    {11,8,12,0,5,2,15,13,10,14,3,6,7,1,9,4},
    {7,9,3,1,13,12,11,14,2,6,5,10,4,0,15,8},
    {9,0,5,7,2,4,10,15,14,1,11,12,6,8,3,13},
    {2,12,6,10,0,11,8,3,4,13,7,5,15,14,1,9},
    {12,5,1,15,14,13,4,10,0,7,6,3,9,2,8,11},
    {13,11,7,14,12,1,3,9,5,0,15,4,8,6,2,10},
    {6,15,14,9,11,3,0,8,12,2,13,7,1,4,10,5},
    {10,2,8,4,7,6,1,5,15,11,9,14,3,12,13,0},
    {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15},
    {14,10,4,8,9,15,13,6,1,12,0,2,11,7,5,3}
};

typedef struct {
    uint64_t h[8];
    uint64_t t[2];
    uint8_t buf[128];
} Blake2bCtx;

static void blake2b_compress(Blake2bCtx *ctx, int last) {
    uint64_t v[16], m[16];
    for (int i = 0; i < 16; i++) m[i] = load64_le(ctx->buf + i * 8);
    for (int i = 0; i < 8; i++) {
        v[i] = ctx->h[i];
        v[i + 8] = BLAKE2B_IV[i];
    }
    v[12] ^= ctx->t[0];
    v[13] ^= ctx->t[1];
    if (last) v[14] = ~v[14];

    for (int r = 0; r < 12; r++) {
        const uint8_t *s = BLAKE2B_SIGMA[r];
        #define G(a,b,c,d,x,y) do { \
            v[a] = v[a] + v[b] + x; v[d] = rotr64(v[d] ^ v[a], 32); \
            v[c] = v[c] + v[d];     v[b] = rotr64(v[b] ^ v[c], 24); \
            v[a] = v[a] + v[b] + y; v[d] = rotr64(v[d] ^ v[a], 16); \
            v[c] = v[c] + v[d];     v[b] = rotr64(v[b] ^ v[c], 63); \
        } while (0)
        G(0, 4,  8, 12, m[s[0]],  m[s[1]]);
        G(1, 5,  9, 13, m[s[2]],  m[s[3]]);
        G(2, 6, 10, 14, m[s[4]],  m[s[5]]);
        G(3, 7, 11, 15, m[s[6]],  m[s[7]]);
        G(0, 5, 10, 15, m[s[8]],  m[s[9]]);
        G(1, 6, 11, 12, m[s[10]], m[s[11]]);
        G(2, 7,  8, 13, m[s[12]], m[s[13]]);
        G(3, 4,  9, 14, m[s[14]], m[s[15]]);
        #undef G
    }
    for (int i = 0; i < 8; i++) ctx->h[i] ^= v[i] ^ v[i + 8];
}

static void blake2b_256(const uint8_t *data, size_t len, uint8_t out[32]) {
    Blake2bCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    for (int i = 0; i < 8; i++) ctx.h[i] = BLAKE2B_IV[i];
    ctx.h[0] ^= 0x01010020ULL;

    size_t off = 0;
    while (len - off > 128) {
        memcpy(ctx.buf, data + off, 128);
        ctx.t[0] += 128;
        if (ctx.t[0] < 128) ctx.t[1]++;
        blake2b_compress(&ctx, 0);
        off += 128;
    }
    size_t rem = len - off;
    if (rem > 0) memcpy(ctx.buf, data + off, rem);
    memset(ctx.buf + rem, 0, 128 - rem);
    ctx.t[0] += rem;
    if (ctx.t[0] < rem) ctx.t[1]++;
    blake2b_compress(&ctx, 1);

    for (int i = 0; i < 4; i++) store64_le(out + i * 8, ctx.h[i]);
}

/* =========================================================================
 * 2. LeCatchu v10 — 64-bit (masksteps ~19, BLAKE2b word size)
 * ========================================================================= */
static const uint64_t LC_C = 6364136223846793007ULL;
static const uint64_t LC_P64 = 0x56a3d7a14f9b2c13ULL; /* odd 64-bit folded key */

static inline uint64_t u64_fold(uint64_t x) {
    return __builtin_bswap64(x);
}
static inline uint64_t lev10_onebyte64(uint64_t i) {
    return ((LC_P64 * (i + 1ULL) + i * 3ULL) * LC_C + i);
}
static inline uint64_t lev10_onebyte_fold64(uint64_t i) {
    uint64_t i2 = u64_fold(lev10_onebyte64(i));
    return ((LC_P64 + i2) * (i2 + 1ULL) * LC_C + i2 + i);
}
static inline uint64_t lev10_mixstate64(uint64_t state, uint64_t salt) {
    uint64_t s = state + salt;
    s = (s + (s >> 16)) * LC_C + salt;
    return (s + (s >> 32)) * LC_P64;
}

static void lev10_u64_process(const uint8_t *buf, size_t n, uint8_t out[32]) {
    uint64_t c2 = (uint64_t)n, sum = 0;
    size_t k = 0;
    for (; k + 8 <= n; k += 8) {
        uint64_t v = load64_le(buf + k);
        sum += v;
        c2 = c2 * 31ULL + (LC_P64 + v) * (v + 1ULL) * LC_C + v;
    }
    for (; k < n; k++) {
        uint64_t v = buf[k];
        sum += v;
        c2 = c2 * 31ULL + (LC_P64 + v) * (v + 1ULL) * LC_C + v;
    }
    uint64_t i2 = u64_fold(c2);
    uint64_t value = (LC_P64 + i2) * (i2 + 1ULL) * LC_C + i2 + sum;
    uint64_t valuef = value;

    value = lev10_onebyte_fold64(value + 33ULL + n);
    value = lev10_mixstate64(value, 33ULL);

    for (size_t i = 0; i < 32; i++) {
        value = lev10_onebyte64(value + (uint64_t)i * LC_C + 34ULL + n + valuef);
        value = lev10_mixstate64(value, (uint64_t)i * LC_C + 1ULL);
        out[i] = (uint8_t)((value + (value >> 16) + (value >> 32) + (value >> 48)) & 0xFFu);
    }
}

/* =========================================================================
 * 3. LeCatchu v10 — 512-bit (masksteps ~154, BLAKE2b state size)
 * ========================================================================= */
typedef struct {
    uint64_t w[8];
} u512;

static inline u512 u512_zero(void) {
    u512 r = {{0,0,0,0,0,0,0,0}};
    return r;
}

static inline u512 u512_add(u512 a, u512 b) {
    u512 r;
    unsigned __int128 c = 0;
    for (int i = 0; i < 8; i++) {
        c += (unsigned __int128)a.w[i] + b.w[i];
        r.w[i] = (uint64_t)c;
        c >>= 64;
    }
    return r;
}

static inline u512 u512_add_u64(u512 a, uint64_t b) {
    u512 r;
    unsigned __int128 c = (unsigned __int128)a.w[0] + b;
    r.w[0] = (uint64_t)c;
    c >>= 64;
    for (int i = 1; i < 8; i++) {
        c += a.w[i];
        r.w[i] = (uint64_t)c;
        c >>= 64;
    }
    return r;
}

static inline u512 u512_mul_u64(u512 a, uint64_t m) {
    u512 r;
    unsigned __int128 c = 0;
    for (int i = 0; i < 8; i++) {
        c += (unsigned __int128)a.w[i] * m;
        r.w[i] = (uint64_t)c;
        c >>= 64;
    }
    return r;
}

static inline u512 u512_mul(u512 a, u512 b) {
    u512 r = u512_zero();
    for (int i = 0; i < 8; i++) {
        unsigned __int128 c = 0;
        for (int j = 0; i + j < 8; j++) {
            unsigned __int128 t = (unsigned __int128)a.w[i] * b.w[j] + r.w[i + j] + c;
            r.w[i + j] = (uint64_t)t;
            c = t >> 64;
        }
    }
    return r;
}

static inline u512 u512_shr_words(u512 a, int shift_w) {
    u512 r = u512_zero();
    for (int i = 0; i + shift_w < 8; i++) r.w[i] = a.w[i + shift_w];
    return r;
}

static inline u512 u512_fold(u512 x) {
    return (u512){{
        __builtin_bswap64(x.w[7]), __builtin_bswap64(x.w[6]),
        __builtin_bswap64(x.w[5]), __builtin_bswap64(x.w[4]),
        __builtin_bswap64(x.w[3]), __builtin_bswap64(x.w[2]),
        __builtin_bswap64(x.w[1]), __builtin_bswap64(x.w[0])
    }};
}

static u512 LC_P512;

static void lev10_u512_init(void) {
    const char *p_str = "26874162980237961996882280910979";
    u512 p = u512_zero();
    for (size_t i = 0; p_str[i]; i++) {
        p = u512_mul_u64(p, 10ULL);
        p = u512_add_u64(p, (uint64_t)(p_str[i] - '0'));
    }
    for (int r = 0; r < 3; r++) {
        p = u512_mul(p, p);
        p.w[0] |= 1ULL;
    }
    LC_P512 = p;
}

static inline u512 lev10_onebyte512(u512 i) {
    u512 t = u512_mul(LC_P512, u512_add_u64(i, 1ULL));
    t = u512_add(t, u512_mul_u64(i, 3ULL));
    t = u512_mul_u64(t, LC_C);
    return u512_add(t, i);
}

static inline u512 lev10_onebyte_fold512(u512 i) {
    u512 i2 = u512_fold(lev10_onebyte512(i));
    u512 t = u512_mul(u512_add(LC_P512, i2), u512_add_u64(i2, 1ULL));
    t = u512_mul_u64(t, LC_C);
    return u512_add(u512_add(t, i2), i);
}

static inline u512 lev10_mixstate512(u512 state, uint64_t salt) {
    u512 s = u512_add_u64(state, salt);
    u512 t = u512_mul_u64(u512_add(s, u512_shr_words(s, 2)), LC_C);
    t = u512_add_u64(t, salt);
    return u512_mul(u512_add(t, u512_shr_words(t, 4)), LC_P512);
}

static void lev10_u512_process(const uint8_t *buf, size_t n, uint8_t out[32]) {
    u512 c2 = u512_zero();
    c2.w[0] = (uint64_t)n;
    uint64_t sum = 0;
    size_t k = 0;
    for (; k + 8 <= n; k += 8) {
        uint64_t v = load64_le(buf + k);
        sum += v;
        c2 = u512_mul_u64(c2, 31ULL);
        u512 term = u512_mul_u64(u512_add_u64(LC_P512, v), v + 1ULL);
        term = u512_mul_u64(term, LC_C);
        c2 = u512_add(c2, u512_add_u64(term, v));
    }
    for (; k < n; k++) {
        uint64_t v = buf[k];
        sum += v;
        c2 = u512_mul_u64(c2, 31ULL);
        u512 term = u512_mul_u64(u512_add_u64(LC_P512, v), v + 1ULL);
        term = u512_mul_u64(term, LC_C);
        c2 = u512_add(c2, u512_add_u64(term, v));
    }

    u512 i2 = u512_fold(c2);
    u512 value = u512_mul(u512_add(LC_P512, i2), u512_add_u64(i2, 1ULL));
    value = u512_mul_u64(value, LC_C);
    value = u512_add_u64(u512_add(value, i2), sum);
    u512 valuef = value;

    value = lev10_onebyte_fold512(u512_add_u64(value, 33ULL + n));
    value = lev10_mixstate512(value, 33ULL);

    for (size_t i = 0; i < 32; i++) {
        u512 idx = u512_add(u512_add_u64(value, (uint64_t)i * LC_C + 34ULL + n), valuef);
        value = lev10_onebyte512(idx);
        value = lev10_mixstate512(value, (uint64_t)i * LC_C + 1ULL);
        u512 acc = u512_add(u512_add(value, u512_shr_words(value, 2)),
                            u512_add(u512_shr_words(value, 4), u512_shr_words(value, 6)));
        out[i] = (uint8_t)(acc.w[0] & 0xFFu);
    }
}

/* =========================================================================
 * Metrics & Benchmark Harness
 * ========================================================================= */
static int popcount8(uint8_t x) {
    int c = 0;
    while (x) { c += x & 1u; x >>= 1; }
    return c;
}
static int hamming32(const uint8_t a[32], const uint8_t b[32]) {
    int d = 0;
    for (int i = 0; i < 32; i++) d += popcount8(a[i] ^ b[i]);
    return d;
}
static double shannon_entropy(const uint8_t *buf, size_t n) {
    size_t cnt[256] = {0};
    for (size_t i = 0; i < n; i++) cnt[buf[i]]++;
    double h = 0.0;
    for (int i = 0; i < 256; i++) {
        if (cnt[i]) {
            double p = (double)cnt[i] / (double)n;
            h -= p * log2(p);
        }
    }
    return h;
}
static double chi2_bytes(const uint8_t *buf, size_t n) {
    size_t cnt[256] = {0};
    for (size_t i = 0; i < n; i++) cnt[buf[i]]++;
    double exp = (double)n / 256.0, c2 = 0.0;
    for (int i = 0; i < 256; i++) {
        double d = (double)cnt[i] - exp;
        c2 += (d * d) / exp;
    }
    return c2;
}

typedef void (*HashFn)(const uint8_t *, size_t, uint8_t[32]);

static void audit_alg(const char *name, HashFn fn, int n_samples, int speed_iters) {
    uint8_t *pool = (uint8_t *)malloc((size_t)n_samples * 32);
    uint8_t *p16 = (uint8_t *)malloc((size_t)n_samples * 2);
    int c16 = 0;
    double seq_sum = 0.0;

    for (int i = 0; i < n_samples; i++) {
        uint8_t inb[8];
        uint64_t v = (uint64_t)i;
        memcpy(inb, &v, 8);
        uint8_t *d = pool + i * 32;
        fn(inb, 8, d);
        memcpy(p16 + i * 2, d, 2);
        for (int k = 0; k < i; k++) {
            if (memcmp(p16 + k * 2, d, 2) == 0) c16++;
        }
        if (i > 0) seq_sum += (double)hamming32(pool + (i - 1) * 32, d) / 256.0;
    }

    int trials = 256;
    double sac_sum = 0.0, sac_min = 1.0, sac_max = 0.0;
    for (int t = 0; t < trials; t++) {
        uint8_t base[24];
        uint64_t seed = (uint64_t)(t * 97 + 13);
        memcpy(base, &seed, 8);
        memcpy(base + 8, "avalanche-probe!", 16);
        uint8_t h0[32], h1[32];
        fn(base, 24, h0);
        base[t % 24] ^= (uint8_t)(1u << (t % 8));
        fn(base, 24, h1);
        double r = (double)hamming32(h0, h1) / 256.0;
        sac_sum += r;
        if (r < sac_min) sac_min = r;
        if (r > sac_max) sac_max = r;
    }

    volatile uint8_t sink = 0;
    uint8_t out[32], msg8[8] = {1,2,3,4,5,6,7,8};
    double ts0 = now_sec();
    for (int i = 0; i < speed_iters; i++) {
        msg8[0] = (uint8_t)i;
        fn(msg8, 8, out);
        sink ^= out[0];
    }
    double ts_dt = now_sec() - ts0;

    size_t blk_sz = 1024 * 1024;
    uint8_t *blk = (uint8_t *)malloc(blk_sz);
    memset(blk, 0xA5, blk_sz);
    double tb0 = now_sec();
    for (int r = 0; r < 64; r++) {
        blk[0] ^= (uint8_t)r;
        fn(blk, blk_sz, out);
        sink ^= out[0];
    }
    double tb_dt = now_sec() - tb0;
    (void)sink;

    printf("%-20s | %10.1f h/s | %8.2f MB/s | ent=%.4f | chi2=%6.2f | SAC=%.2f%% [%.1f..%.1f] | seq=%.2f%% | c16=%d\n",
           name,
           (double)speed_iters / ts_dt,
           (64.0 * (double)blk_sz / (1024.0 * 1024.0)) / tb_dt,
           shannon_entropy(pool, (size_t)n_samples * 32),
           chi2_bytes(pool, (size_t)n_samples * 32),
           (sac_sum / trials) * 100.0, sac_min * 100.0, sac_max * 100.0,
           (seq_sum / (n_samples - 1)) * 100.0,
           c16);

    free(pool);
    free(p16);
    free(blk);
}

int main(void) {
    lev10_u512_init();
    printf("Algoritma            |     Hiz (8B) |   1MB Hiz |  Entropi |   Chi2 | SAC (ort [min..max]) |  SeqHam | c16\n");
    printf("---------------------+--------------+-----------+----------+--------+------------------------+---------+----\n");
    audit_alg("LeCatchu-v10-u64",  lev10_u64_process,  4000, 300000);
    audit_alg("LeCatchu-v10-u512", lev10_u512_process, 4000, 150000);
    audit_alg("BLAKE2b-256",       blake2b_256,        4000, 300000);
    return 0;
}

///
///  Algoritma            |     Hiz (8B) |   1MB Hiz |  Entropi |   Chi2 | SAC (ort [min..max]) |  SeqHam | c16
///---------------------+--------------+-----------+----------+--------+------------------------+---------+----
///LeCatchu-v10-u64     |  5558314.1 h/s |  7928.64 MB/s | ent=7.9986 | chi2=254.17 | SAC=50.34% [43.0..60.2] | seq=50.08% | c16=106
///LeCatchu-v10-u512    |   247906.8 h/s |   359.64 MB/s | ent=7.9987 | chi2=231.28 | SAC=50.21% [43.4..59.4] | seq=49.99% | c16=109
///BLAKE2b-256          |  5265023.7 h/s |   684.59 MB/s | ent=7.9987 | chi2=233.47 | SAC=50.32% [41.8..59.0] | seq=49.91% | c16=117
///
