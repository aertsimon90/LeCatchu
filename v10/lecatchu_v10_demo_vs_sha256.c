#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <math.h>
#include <time.h>

/* =========================================================
 *  SHA-256 SEVIYESINDE 256-BIT (4 x uint64_t, ~77 basamak)
 *  mod 2^256 donanimda bedavadir (sifir bolme / sifir mod).
 * ========================================================= */
typedef unsigned __int128 u128;

typedef struct {
    uint64_t w[4];
} u256;

static inline u256 u256_zero(void) { return (u256){{0, 0, 0, 0}}; }
static inline u256 u256_from_u64(uint64_t v) { return (u256){{v, 0, 0, 0}}; }

static inline u256 u256_add(u256 a, u256 b) {
    u256 r;
    u128 c = 0;
    for (int i = 0; i < 4; i++) {
        u128 s = (u128)a.w[i] + b.w[i] + c;
        r.w[i] = (uint64_t)s;
        c = s >> 64;
    }
    return r;
}

static inline u256 u256_add_u64(u256 a, uint64_t v) {
    u256 r;
    u128 c = v;
    for (int i = 0; i < 4; i++) {
        u128 s = (u128)a.w[i] + c;
        r.w[i] = (uint64_t)s;
        c = s >> 64;
    }
    return r;
}

static inline u256 u256_mul(u256 a, u256 b) {
    u256 r = u256_zero();
    for (int i = 0; i < 4; i++) {
        u128 c = 0;
        for (int j = 0; j < 4 - i; j++) {
            u128 p = (u128)a.w[i] * b.w[j] + r.w[i + j] + c;
            r.w[i + j] = (uint64_t)p;
            c = p >> 64;
        }
    }
    return r;
}

static inline u256 u256_mul_u64(u256 a, uint64_t m) {
    u256 r;
    u128 c = 0;
    for (int i = 0; i < 4; i++) {
        u128 p = (u128)a.w[i] * m + c;
        r.w[i] = (uint64_t)p;
        c = p >> 64;
    }
    return r;
}

static inline u256 u256_rshift64(u256 a)  { return (u256){{a.w[1], a.w[2], a.w[3], 0}}; }
static inline u256 u256_rshift128(u256 a) { return (u256){{a.w[2], a.w[3], 0, 0}}; }

static inline uint64_t bitrev64(uint64_t x) {
    x = ((x >> 1)  & 0x5555555555555555ULL) | ((x & 0x5555555555555555ULL) << 1);
    x = ((x >> 2)  & 0x3333333333333333ULL) | ((x & 0x3333333333333333ULL) << 2);
    x = ((x >> 4)  & 0x0F0F0F0F0F0F0F0FULL) | ((x & 0x0F0F0F0F0F0F0F0FULL) << 4);
    x = ((x >> 8)  & 0x00FF00FF00FF00FFULL) | ((x & 0x00FF00FF00FF00FFULL) << 8);
    x = ((x >> 16) & 0x0000FFFF0000FFFFULL) | ((x & 0x0000FFFF0000FFFFULL) << 16);
    return (x >> 32) | (x << 32);
}

static inline u256 u256_fold(u256 x) {
    return (u256){{
        bitrev64(x.w[3]),
        bitrev64(x.w[2]),
        bitrev64(x.w[1]),
        bitrev64(x.w[0])
    }};
}

/* =========================================================
 *  LeCatchu v10 - SHA-256 Seviyesi (256-bit, ~77 Basamak)
 * ========================================================= */
typedef struct {
    u256 p;
    uint64_t c;
} LeCustomHash;

static void le_init(LeCustomHash *q) {
    q->p = (u256){{0xB74D43F85F4B1C23ULL, 0x9E3779B97F4A7C15ULL, 0xC6BC279692B5C323ULL, 0x517CC1B727220A95ULL}};
    q->c = 6364136223846793007ULL;
}

static inline u256 intpr_onebyte(const LeCustomHash *q, u256 i) {
    u256 t1 = u256_mul(q->p, u256_add_u64(i, 1));
    u256 i3 = u256_mul_u64(i, 3);
    return u256_add(u256_mul_u64(u256_add(t1, i3), q->c), i);
}

static inline u256 intpr_onebyte_fold(const LeCustomHash *q, u256 i) {
    u256 x  = intpr_onebyte(q, i);
    u256 i2 = u256_fold(x);
    u256 t  = u256_mul(u256_add(q->p, i2), u256_add_u64(i2, 1));
    return u256_add(u256_add(u256_mul_u64(t, q->c), i2), i);
}

static inline u256 intpr_mulbyte(const LeCustomHash *q, const uint8_t *il, size_t len) {
    u256 c2 = u256_from_u64(len);
    for (size_t k = 0; k < len; k++) {
        uint64_t b = il[k];
        u256 term = u256_add_u64(q->p, b);
        term = u256_mul_u64(term, b + 1);
        term = u256_mul_u64(term, q->c);
        term = u256_add_u64(term, b);
        c2 = u256_add(u256_mul_u64(c2, 31), term);
    }
    return c2;
}

static inline u256 intpr_mulbyte_fold(const LeCustomHash *q, const uint8_t *il, size_t len) {
    u256 x  = intpr_mulbyte(q, il, len);
    u256 i2 = u256_fold(x);
    uint64_t sum = 0;
    for (size_t k = 0; k < len; k++) sum += il[k];
    u256 t = u256_mul(u256_add(q->p, i2), u256_add_u64(i2, 1));
    return u256_add_u64(u256_add(u256_mul_u64(t, q->c), i2), sum);
}

static inline u256 mixstate(const LeCustomHash *q, u256 state, u256 salt) {
    u256 s = u256_add(state, salt);
    s = u256_add(u256_mul_u64(u256_add(s, u256_rshift64(s)), q->c), salt);
    return u256_mul(u256_add(s, u256_rshift128(s)), q->p);
}

/* SHA-256 ile esit: 32 byte'i tek seferde blok olarak cikar! */
static inline void u256_to_bytes32(u256 v, uint8_t out[32]) {
    memcpy(out, v.w, 32);
}

static void bytes_hash_best(
    const LeCustomHash *q,
    const uint8_t *data, size_t len,
    uint8_t out[32],
    int pl, int ff, int pl_deep, int gen_deep, int gen_deep_fold
) {
    u256 value  = intpr_mulbyte_fold(q, data, len);
    u256 valuef = ff ? value : u256_zero();

    if (pl_deep) {
        for (int i = 0; i < pl; i++) {
            value = intpr_onebyte_fold(q, u256_add_u64(value, (uint64_t)i + 32 + pl + len));
            value = mixstate(q, value, u256_from_u64((uint64_t)i * q->c + 32 + pl));
        }
    } else {
        for (int i = 0; i < pl; i++) {
            value = mixstate(q, value, u256_from_u64((uint64_t)i * q->c + 32 + pl));
        }
    }

    if (gen_deep) {
        u256 arg = u256_add_u64(u256_add(value, valuef), 1 + 32 + pl + len);
        value = gen_deep_fold ? intpr_onebyte_fold(q, arg) : intpr_onebyte(q, arg);
        value = mixstate(q, value, u256_from_u64(1));
    } else {
        u256 salt = u256_add(u256_from_u64(1), valuef);
        value = mixstate(q, value, salt);
    }

    u256_to_bytes32(value, out);
}

/* =========================================================
 *  Minimal SHA-256 (Referans)
 * ========================================================= */
static const uint32_t K256[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};
#define ROR32(x,n) (((x)>>(n))|((x)<<(32-(n))))

static void sha256_simple(const uint8_t *msg, size_t len, uint8_t out[32]) {
    uint32_t h[8] = {
        0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
        0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19
    };
    size_t padded = ((len + 9 + 63) / 64) * 64;
    uint8_t *buf = calloc(1, padded);
    memcpy(buf, msg, len);
    buf[len] = 0x80;
    uint64_t bitlen = len * 8;
    for (int i = 0; i < 8; i++) buf[padded - 1 - i] = (uint8_t)(bitlen >> (i * 8));

    for (size_t off = 0; off < padded; off += 64) {
        uint32_t w[64];
        for (int i = 0; i < 16; i++)
            w[i] = ((uint32_t)buf[off+i*4]<<24)|((uint32_t)buf[off+i*4+1]<<16)|((uint32_t)buf[off+i*4+2]<<8)|buf[off+i*4+3];
        for (int i = 16; i < 64; i++) {
            uint32_t s0 = ROR32(w[i-15],7)^ROR32(w[i-15],18)^(w[i-15]>>3);
            uint32_t s1 = ROR32(w[i-2],17)^ROR32(w[i-2],19)^(w[i-2]>>10);
            w[i] = w[i-16]+s0+w[i-7]+s1;
        }
        uint32_t a=h[0],b=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],hh=h[7];
        for (int i = 0; i < 64; i++) {
            uint32_t S1 = ROR32(e,6)^ROR32(e,11)^ROR32(e,25);
            uint32_t ch = (e&f)^((~e)&g);
            uint32_t t1 = hh+S1+ch+K256[i]+w[i];
            uint32_t S0 = ROR32(a,2)^ROR32(a,13)^ROR32(a,22);
            uint32_t maj = (a&b)^(a&c)^(b&c);
            uint32_t t2 = S0+maj;
            hh=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
        }
        h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d; h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=hh;
    }
    free(buf);
    for (int i = 0; i < 8; i++) {
        out[i*4]   = (uint8_t)(h[i]>>24);
        out[i*4+1] = (uint8_t)(h[i]>>16);
        out[i*4+2] = (uint8_t)(h[i]>>8);
        out[i*4+3] = (uint8_t)(h[i]);
    }
}

/* =========================================================
 *  TEST DÜZENEĞİ
 * ========================================================= */
typedef struct {
    const char *label;
    int pl, ff, pl_deep, gen_deep, gen_deep_fold, is_sha256;
} Config;

static double now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec * 1e-9;
}

static uint64_t rng_state = 123456789ULL;
static uint64_t xorshift64(void) {
    uint64_t x = rng_state;
    x ^= x << 13; x ^= x >> 7; x ^= x << 17;
    return rng_state = x;
}

static void run_hash(const LeCustomHash *q, const Config *cfg, const uint8_t *in, size_t len, uint8_t out[32]) {
    if (cfg->is_sha256) sha256_simple(in, len, out);
    else bytes_hash_best(q, in, len, out, cfg->pl, cfg->ff, cfg->pl_deep, cfg->gen_deep, cfg->gen_deep_fold);
}

static int cmp_32b(const void *a, const void *b) { return memcmp(a, b, 32); }
static int cmp_u32(const void *a, const void *b) {
    uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b;
    return (x > y) - (x < y);
}

int main(void) {
    const int digest_size = 32, N = 5000, runs = 3, sac_samples = 300;
    LeCustomHash q;
    le_init(&q);

    Config configs[] = {
        {"Hizli (pl=1, salt+ff)",    1, 1, 0, 0, 0, 0},
        {"Dengeli (pl=2, salt+ff)",  2, 1, 0, 0, 0, 0},
        {"Orta (gen_deep, no fold)", 1, 1, 1, 1, 0, 0},
        {"Orta+ (pl=2, no fold)",    2, 1, 1, 1, 0, 0},
        {"Agir (fold, ff=True)",     1, 1, 1, 1, 1, 0},
        {"Maks (pl=2, fold, ff)",    2, 1, 1, 1, 1, 0},
        {"Agir (ff=False)",          1, 0, 1, 1, 1, 0},
        {"SHA-256 (Ref)",            0, 0, 0, 0, 0, 1},
    };
    int num_cfg = (int)(sizeof(configs) / sizeof(configs[0]));
    double exp_3b = (double)N * (N - 1) / (2.0 * 16777216.0);

    printf("========================================================================================================================\n");
    printf("LeCatchu v10 (256-bit / ~77 Basamak, SHA-256 Esit) | TEST (runs=%d, N=%d, digest=%dB)\n", runs, N, digest_size);
    printf("========================================================================================================================\n");
    printf("%-26s | %-10s | %-4s | %-9s | %-8s | %-14s | %-9s | %-6s | %-6s\n",
           "Ayar", "Hiz (h/s)", "Cak.", "24b Ort.", "SAC Ort%", "SAC Min-Max%", "Entropi", "Chi2", "Bias%");
    printf("------------------------------------------------------------------------------------------------------------------------\n");

    uint8_t *hashes = malloc((size_t)N * 32);
    uint32_t *prefixes = malloc((size_t)N * sizeof(uint32_t));

    for (int ci = 0; ci < num_cfg; ci++) {
        Config *cfg = &configs[ci];
        uint8_t out[32], h1[32], h2[32], b[32], m[32];
        char msg[64];

        double t0 = now_sec();
        for (int i = 0; i < 100000; i++) {
            int l = sprintf(msg, "speed_%d", i);
            run_hash(&q, cfg, (uint8_t *)msg, (size_t)l, out);
        }
        double hps = 100000.0 / (now_sec() - t0);

        int total_col = 0;
        double sum_3b = 0, sum_ent = 0, sum_chi = 0, sum_bias = 0;
        double sum_sac = 0, g_min = 100.0, g_max = 0.0;
        int sac_count = 0;

        for (int r = 0; r < runs; r++) {
            rng_state = 1000ULL + (uint64_t)r * 77ULL;
            long counts[256] = {0};
            long ones = 0, total_bits = (long)N * digest_size * 8;

            for (int i = 0; i < N; i++) {
                int l = sprintf(msg, "r%d_bench_%d", r, i);
                run_hash(&q, cfg, (uint8_t *)msg, (size_t)l, hashes + i * 32);
                uint8_t *h = hashes + i * 32;
                prefixes[i] = ((uint32_t)h[0] << 16) | ((uint32_t)h[1] << 8) | h[2];
                for (int k = 0; k < 32; k++) {
                    counts[h[k]]++;
                    ones += __builtin_popcount(h[k]);
                }
            }

            qsort(hashes, (size_t)N, 32, cmp_32b);
            for (int i = 1; i < N; i++)
                if (memcmp(hashes + (i - 1) * 32, hashes + i * 32, 32) == 0) total_col++;

            qsort(prefixes, (size_t)N, sizeof(uint32_t), cmp_u32);
            int col3 = 0;
            for (int i = 1; i < N; i++)
                if (prefixes[i - 1] == prefixes[i]) col3++;
            sum_3b += col3;

            double total_bytes = (double)N * 32.0;
            double ent = 0.0, chi = 0.0, exp_b = total_bytes / 256.0;
            for (int k = 0; k < 256; k++) {
                if (counts[k] > 0) {
                    double p = counts[k] / total_bytes;
                    ent -= p * log2(p);
                }
                double diff = counts[k] - exp_b;
                chi += (diff * diff) / exp_b;
            }
            sum_ent += ent;
            sum_chi += chi;
            sum_bias += fabs(((double)ones / total_bits) * 100.0 - 50.0);

            for (int s = 0; s < sac_samples; s++) {
                for (int k = 0; k < 32; k++) b[k] = (uint8_t)(xorshift64() & 0xFF);
                memcpy(m, b, 32);
                int idx = (int)(xorshift64() % 32);
                int bit = (int)(xorshift64() % 8);
                m[idx] ^= (uint8_t)(1U << bit);

                run_hash(&q, cfg, b, 32, h1);
                run_hash(&q, cfg, m, 32, h2);
                int diff_bits = 0;
                for (int k = 0; k < 32; k++) diff_bits += __builtin_popcount(h1[k] ^ h2[k]);
                double ratio = ((double)diff_bits / 256.0) * 100.0;
                sum_sac += ratio;
                if (ratio < g_min) g_min = ratio;
                if (ratio > g_max) g_max = ratio;
                sac_count++;
            }
        }

        printf("%-26s | %10.1f | %4d | %4.1f/%-4.1f | %7.3f%% | %5.1f%%-%5.1f%% | %9.6f | %6.1f | %5.3f%%\n",
               cfg->label, hps, total_col, sum_3b / runs, exp_3b,
               sum_sac / sac_count, g_min, g_max,
               sum_ent / runs, sum_chi / runs, sum_bias / runs);
    }

    free(hashes);
    free(prefixes);
    printf("========================================================================================================================\n");
    printf("Ideal -> Cak: 0 | 24b Ort: ~%.2f | SAC Ort: ~50.000%% | Entropi: ~8.000000 | Chi2: ~255 | Bias: ~0.000%%\n", exp_3b);
    return 0;
}

Output:

C:\Users\melih>.\lecatchu_v10.exe
========================================================================================================================
LeCatchu v10 (256-bit / ~77 Basamak, SHA-256 Esit) | TEST (runs=3, N=5000, digest=32B)
========================================================================================================================
Ayar                       | Hiz (h/s)  | Cak. | 24b Ort.  | SAC Ort% | SAC Min-Max%   | Entropi   | Chi2   | Bias%
------------------------------------------------------------------------------------------------------------------------
Hizli (pl=1, salt+ff)      |  4382870.0 |    0 |  0.0/0.7  |  50.149% |  39.5%- 59.0% |  7.998844 |  256.5 | 0.028%
Dengeli (pl=2, salt+ff)    |  4150118.1 |    0 |  1.0/0.7  |  49.979% |  39.5%- 59.0% |  7.998858 |  253.9 | 0.028%
Orta (gen_deep, no fold)   |  3396981.4 |    0 |  0.7/0.7  |  50.114% |  39.8%- 61.7% |  7.998809 |  263.9 | 0.026%
Orta+ (pl=2, no fold)      |  2882708.4 |    0 |  0.3/0.7  |  49.935% |  41.0%- 59.0% |  7.998716 |  285.0 | 0.080%
Agir (fold, ff=True)       |  3145633.4 |    0 |  1.0/0.7  |  50.012% |  41.4%- 60.2% |  7.998963 |  229.8 | 0.040%
Maks (pl=2, fold, ff)      |  2688974.4 |    0 |  1.0/0.7  |  50.069% |  41.4%- 59.4% |  7.998868 |  250.8 | 0.041%
Agir (ff=False)            |  3114469.2 |    0 |  1.0/0.7  |  50.067% |  41.0%- 61.7% |  7.998820 |  261.4 | 0.047%
SHA-256 (Ref)              |  2710269.5 |    0 |  2.3/0.7  |  50.018% |  41.0%- 59.0% |  7.998998 |  222.2 | 0.033%
========================================================================================================================
Ideal -> Cak: 0 | 24b Ort: ~0.74 | SAC Ort: ~50.000% | Entropi: ~8.000000 | Chi2: ~255 | Bias: ~0.000%

C:\Users\melih>
