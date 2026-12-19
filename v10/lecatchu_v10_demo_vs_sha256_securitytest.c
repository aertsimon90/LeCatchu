#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <math.h>
#include <time.h>

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif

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
 *  TEST DUZENEGI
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

/* =========================================================
 *  ZOR TESTLER
 *  1) Kisaltilmis hash'te dogum gunu cakismasi (16/24/32/36 bit)
 *  2) Avalanche matrisi (her girdi biti -> her cikti biti)
 *  3) Diferansiyel testi (tek bit farki + ardisik sayac farki)
 * ========================================================= */

/* 64 bitlik pencere: win=0 -> cikti baytlari 0..7 (sayinin DUSUK bitleri),
 * win=1 -> baytlar 31..24 (sayinin YUKSEK bitleri). Ilk bayt en anlamli. */
static uint64_t win64(const uint8_t *h, int win) {
    uint64_t v = 0;
    if (win == 0) for (int i = 0; i < 8; i++) v = (v << 8) | h[i];
    else          for (int i = 0; i < 8; i++) v = (v << 8) | h[31 - i];
    return v;
}

/* ---- TEST 1: Dogum gunu cakismasi (ideal: sqrt(pi/2 * 2^k)) ---- */
static double birthday_trial(const LeCustomHash *q, const Config *cfg, int k, int win,
                             int tbits, uint64_t *tbl, int trial) {
    size_t size = (size_t)1 << tbits, mask = size - 1;
    memset(tbl, 0, size * sizeof(uint64_t));
    long limit = (long)(size / 2);
    uint8_t h[32];
    char msg[64];
    for (long n = 1; n <= limit; n++) {
        int l = sprintf(msg, "bd%d_%ld", trial, n);
        run_hash(q, cfg, (uint8_t *)msg, (size_t)l, h);
        uint64_t key = (win64(h, win) >> (64 - k)) + 1; /* 0 = bos */
        size_t pos = (size_t)((key * 0x9E3779B97F4A7C15ULL) >> (64 - tbits));
        while (tbl[pos]) {
            if (tbl[pos] == key) return (double)n;
            pos = (pos + 1) & mask;
        }
        tbl[pos] = key;
    }
    return -1.0;
}

static void test_birthday(const LeCustomHash *q, const Config *cfg, uint64_t *tbl) {
    const int ks[]     = {16, 24, 32, 36};
    const int trials[] = {200, 100, 30, 10};
    const int tbs[]    = {14, 18, 22, 22};
    printf("  [1] Dogum gunu cakismasi (kisaltilmis hash)\n");
    printf("      %-9s %-5s %-12s %-12s %-7s %s\n", "Pencere", "Bit", "Ort. hash", "Beklenen", "Oran", "Durum");
    for (int win = 0; win < 2; win++) {
        for (int ki = 0; ki < 4; ki++) {
            int k = ks[ki], T = trials[ki];
            double sum = 0;
            int ok = 0;
            for (int t = 0; t < T; t++) {
                double n = birthday_trial(q, cfg, k, win, tbs[ki], tbl, t);
                if (n > 0) { sum += n; ok++; }
            }
            double expected = sqrt(M_PI / 2.0 * pow(2.0, k));
            if (ok == 0) { printf("      %-9s %-5d (cakisma bulunamadi)\n", win ? "yuksek" : "dusuk", k); continue; }
            double avg = sum / ok, ratio = avg / expected;
            double tol = 3.0 * 0.52 / sqrt((double)ok); /* tek deneme goreli std ~0.52 */
            printf("      %-9s %-5d %-12.1f %-12.1f %-7.3f %s\n",
                   win ? "yuksek" : "dusuk", k, avg, expected, ratio,
                   fabs(ratio - 1.0) > tol ? "UYARI (beklentiden sapma)" : "ok");
        }
    }
    fflush(stdout);
}

/* ---- TEST 2: Avalanche matrisi ---- */
static uint32_t av_cnt[256][256];

static void test_avalanche(const LeCustomHash *q, const Config *cfg, int len, int M) {
    int nin = len * 8;
    memset(av_cnt, 0, sizeof(av_cnt));
    uint8_t b[32], m[32], h0[32], h1[32];
    for (int s = 0; s < M; s++) {
        for (int k = 0; k < len; k++) b[k] = (uint8_t)(xorshift64() & 0xFF);
        run_hash(q, cfg, b, (size_t)len, h0);
        for (int ib = 0; ib < nin; ib++) {
            memcpy(m, b, (size_t)len);
            m[ib >> 3] ^= (uint8_t)(1U << (ib & 7));
            run_hash(q, cfg, m, (size_t)len, h1);
            for (int ob = 0; ob < 256; ob++)
                av_cnt[ib][ob] += ((h0[ob >> 3] ^ h1[ob >> 3]) >> (ob & 7)) & 1;
        }
    }
    double sigma = 0.5 / sqrt((double)M);
    double zmax = 0, in_min = 1.0, in_max = 0.0;
    int bad = 0, wi = 0, wo = 0;
    for (int ib = 0; ib < nin; ib++) {
        double row = 0;
        for (int ob = 0; ob < 256; ob++) {
            double p = (double)av_cnt[ib][ob] / M;
            double z = fabs(p - 0.5) / sigma;
            if (z > zmax) { zmax = z; wi = ib; wo = ob; }
            if (z > 5.0) bad++;
            row += p;
        }
        row /= 256.0;
        if (row < in_min) in_min = row;
        if (row > in_max) in_max = row;
    }
    printf("  [2] Avalanche matrisi (girdi=%dB, %d hucre, M=%d)\n", len, nin * 256, M);
    printf("      En kotu hucre: girdi biti %d -> cikti biti %d, z=%.2f (rastgelede ~4.4 beklenir)\n", wi, wo, zmax);
    printf("      5-sigma ustu hucre sayisi: %d (ideal ~0)\n", bad);
    printf("      Girdi biti basina ort. degisim: %.2f%% - %.2f%%  %s\n",
           in_min * 100, in_max * 100, (bad > 0 || zmax > 6.0) ? "UYARI" : "ok");
    fflush(stdout);
}

/* ---- TEST 3a: Tek bit farki icin en sik cikti farki ---- */
static uint32_t diff_cnt2[2][65536];

static void test_differential(const LeCustomHash *q, const Config *cfg, int len, int S) {
    int nin = len * 8;
    uint8_t b[32], m[32], h0[32], h1[32];
    uint32_t gmax[2] = {0, 0};
    int gpos[2] = {0, 0};
    for (int ib = 0; ib < nin; ib++) {
        memset(diff_cnt2, 0, sizeof(diff_cnt2));
        for (int s = 0; s < S; s++) {
            for (int k = 0; k < len; k++) b[k] = (uint8_t)(xorshift64() & 0xFF);
            memcpy(m, b, (size_t)len);
            m[ib >> 3] ^= (uint8_t)(1U << (ib & 7));
            run_hash(q, cfg, b, (size_t)len, h0);
            run_hash(q, cfg, m, (size_t)len, h1);
            for (int win = 0; win < 2; win++) {
                uint32_t d = (uint32_t)((win64(h0, win) ^ win64(h1, win)) >> 48);
                diff_cnt2[win][d]++;
            }
        }
        for (int win = 0; win < 2; win++)
            for (int v = 0; v < 65536; v++)
                if (diff_cnt2[win][v] > gmax[win]) { gmax[win] = diff_cnt2[win][v]; gpos[win] = ib; }
    }
    double mean = (double)S / 65536.0;
    double thr = mean + 5.0 * sqrt(mean) + 4.0;
    printf("  [3a] Tek bit diferansiyeli (girdi=%dB, S=%d/bit)\n", len, S);
    for (int win = 0; win < 2; win++)
        printf("      %-7s pencere: en sik fark %u kez (girdi biti %d), esik %.1f  %s\n",
               win ? "yuksek" : "dusuk", gmax[win], gpos[win], thr,
               gmax[win] > thr ? "UYARI (yuksek olasilikli diferansiyel)" : "ok");
    fflush(stdout);
}

/* ---- TEST 3b: Ardisik sayac farki H(i) ^ H(i+1) ---- */
static void test_sequential(const LeCustomHash *q, const Config *cfg, uint64_t n) {
    memset(diff_cnt2, 0, sizeof(diff_cnt2));
    uint8_t in[8], hp[32], hc[32];
    uint64_t i = 0;
    memcpy(in, &i, 8);
    run_hash(q, cfg, in, 8, hp);
    for (i = 1; i <= n; i++) {
        memcpy(in, &i, 8);
        run_hash(q, cfg, in, 8, hc);
        for (int win = 0; win < 2; win++) {
            uint32_t d = (uint32_t)((win64(hp, win) ^ win64(hc, win)) >> 48);
            diff_cnt2[win][d]++;
        }
        memcpy(hp, hc, 32);
    }
    double mean = (double)n / 65536.0;
    double thr = mean + 5.0 * sqrt(mean) + 4.0;
    printf("  [3b] Ardisik sayac farki H(i)^H(i+1) (n=%llu)\n", (unsigned long long)n);
    for (int win = 0; win < 2; win++) {
        uint32_t mx = 0;
        for (int v = 0; v < 65536; v++) if (diff_cnt2[win][v] > mx) mx = diff_cnt2[win][v];
        printf("      %-7s pencere: en sik fark %u kez, ortalama %.1f, esik %.1f  %s\n",
               win ? "yuksek" : "dusuk", mx, mean, thr,
               mx > thr ? "UYARI (yapi sizdiriyor)" : "ok");
    }
    fflush(stdout);
}

int main(void) {
    LeCustomHash q;
    le_init(&q);

    Config configs[] = {
        {"Hizli (pl=1, salt+ff)",   1, 1, 0, 0, 0, 0},
        {"Dengeli (pl=2, salt+ff)", 2, 1, 0, 0, 0, 0},
        {"Maks (pl=2, fold, ff)",   2, 1, 1, 1, 1, 0},
        {"SHA-256 (Ref)",           0, 0, 0, 0, 0, 1},
    };
    int num_cfg = (int)(sizeof(configs) / sizeof(configs[0]));

    uint64_t *tbl = malloc(((size_t)1 << 22) * sizeof(uint64_t));
    if (!tbl) { fprintf(stderr, "bellek yok\n"); return 1; }

    for (int ci = 0; ci < num_cfg; ci++) {
        const Config *cfg = &configs[ci];
        rng_state = 987654321ULL + (uint64_t)ci * 13ULL;
        double t0 = now_sec();
        printf("\n==============================================================\n");
        printf(" %s\n", cfg->label);
        printf("==============================================================\n");
        fflush(stdout);
        test_birthday(&q, cfg, tbl);
        test_avalanche(&q, cfg, 4, 4000);
        test_avalanche(&q, cfg, 32, 4000);
        test_differential(&q, cfg, 4, 20000);
        test_differential(&q, cfg, 32, 4000);
        test_sequential(&q, cfg, 1ULL << 19);
        printf("  (sure: %.1f sn)\n", now_sec() - t0);
    }
    free(tbl);
    printf("\nNot: SHA-256 satirinda UYARI gorursen test esigi cok siki demektir.\n"
           "LeCatchu'da SHA-256'da olmayan bir UYARI cikarsa gercek bir zayiflik isaretidir.\n");
    return 0;
}
