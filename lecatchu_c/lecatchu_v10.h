#ifndef LECATCHU_V10_H
#define LECATCHU_V10_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define LC_VERSION 10

typedef enum {
    LC_OK = 0,
    LC_ERR_ALLOC = -1,
    LC_ERR_INVALID_ARG = -2,
    LC_ERR_ANCHOR = -3,
    LC_ERR_MAC = -4,
    LC_ERR_EMPTY = -5,
    LC_ERR_OVERFLOW = -6
} lc_status_t;

/* Dinamik taban-2^64 BigInt (parity bozulmadan keyfi masksteps destekler) */
typedef struct {
    uint64_t *limbs;
    size_t len;
    size_t cap;
    int sign; /* 0 if zero, 1 if positive, -1 if negative */
} lc_big_t;

/* Yeniden kullanilabilir scratch tamponu (cagri basina heap alloc azaltir) */
typedef struct {
    lc_big_t t0, t1, t2, t3, t4, t5;
} lc_scratch_t;

typedef struct {
    int masksteps;
    lc_big_t p;
    lc_big_t intr;
    uint64_t c;
    int s1;
    int s2;
    int s3;
    lc_big_t mul;
    lc_big_t add;
    lc_big_t fold_mul;
    lc_big_t fold_add;
    lc_big_t *table; /* 256 eleman */
    lc_scratch_t scratch;
    int version;
} lc_hash_t;

typedef struct {
    int digest_size;
    int pl;
    int ff;
    int pl_deep;
    int gen_deep;
    int gen_deep_fold;
} lc_hash_flags_t;

typedef struct {
    lc_hash_t *engine;
    int digest_size;
    int pl;
    int ff;
    int pl_deep;
    int gen_deep;
    int gen_deep_fold;
    int reseed_every;
    int min_block;
    double start;
    int customseed;
    int64_t seed;
    uint64_t customusage;
    uint8_t tag[128];
    size_t tag_len;
    uint8_t *chain;
    size_t chain_len;
    uint8_t *buf;
    size_t buf_len;
    size_t pos;
} lc_random_t;

typedef struct {
    lc_hash_t *engine;
    int digest_size;
    int pl;
    int ff;
    int pl_deep;
    int gen_deep;
    int gen_deep_fold;
    int block_size;
    uint8_t *hashmind;
    size_t hashmind_len;
    uint8_t *digest_output;
    size_t digest_output_len;
    uint8_t *curbytes;
    size_t curbytes_len;
    size_t curbytes_cap;
} lc_stream_multi_t;

typedef struct {
    lc_hash_t *engine;
    int digest_size;
    int pl;
    int ff;
    int pl_deep;
    int gen_deep;
    int gen_deep_fold;
    uint8_t *byteshash;
    size_t byteshash_len;
} lc_stream_one_t;

typedef struct {
    lc_hash_t hash_engine;
    lc_random_t random_engine;
    int version;
    int hash_digest_size;
    int hash_pl;
    int hash_ff;
    int hash_pl_deep;
    int hash_gen_deep;
    int hash_gen_deep_fold;
    int hash_stream_base;
} lc_engine_t;

typedef struct {
    int interval;
    const uint8_t *salt;
    size_t saltlength;
    int iv;
    size_t ivlength;
    int ivinterval;
    int la;
    size_t la_maxlength;
    int mac;
    size_t mac_length;
} lc_envelope_opts_t;

/* Dinamik BigInt yardimcilari */
void lc_big_init(lc_big_t *a);
void lc_big_free(lc_big_t *a);
lc_status_t lc_big_reserve(lc_big_t *a, size_t cap);
lc_status_t lc_big_clone(lc_big_t *dst, const lc_big_t *src);
lc_status_t lc_big_from_u64(lc_big_t *a, uint64_t v);
lc_status_t lc_big_from_str(lc_big_t *a, const char *dec);
char *lc_big_to_str(const lc_big_t *a);
lc_status_t lc_big_rev_digits(lc_big_t *dst, const lc_big_t *src);
lc_status_t lc_big_from_bytes_be(lc_big_t *a, const uint8_t *data, size_t len);
int lc_big_bitlen(const lc_big_t *a);

/* Scratch */
void lc_scratch_init(lc_scratch_t *sc);
void lc_scratch_free(lc_scratch_t *sc);

/* LeCustomHash */
lc_status_t lc_hash_init(lc_hash_t *h, int masksteps, const char *p_dec, uint64_t c);
lc_status_t lc_hash_change_init(lc_hash_t *h, int masksteps, const char *p_dec, uint64_t c);
void lc_hash_free(lc_hash_t *h);

lc_status_t lc_hash_intpr_onebyte(const lc_hash_t *h, const lc_big_t *i, lc_big_t *out);
lc_status_t lc_hash_intpr_onebyte_fold(const lc_hash_t *h, const lc_big_t *i, lc_big_t *out);
lc_status_t lc_hash_intpr_mulbyte(const lc_hash_t *h, const uint8_t *data, size_t len, lc_big_t *out);
lc_status_t lc_hash_intpr_mulbyte_fold(const lc_hash_t *h, const uint8_t *data, size_t len, lc_big_t *out);
lc_status_t lc_hash_mixstate(const lc_hash_t *h, const lc_big_t *state, const lc_big_t *salt, lc_big_t *out);

lc_status_t lc_hash_process(
    const lc_hash_t *h,
    const uint8_t *data,
    size_t len,
    lc_hash_flags_t flags,
    uint8_t *out
);

/* OneByte & MultiByte Stream */
lc_status_t lc_stream_one_init(lc_stream_one_t *s, lc_hash_t *engine, lc_hash_flags_t flags);
lc_status_t lc_stream_one_update(lc_stream_one_t *s, const uint8_t *data, size_t len);
lc_status_t lc_stream_one_copy(lc_stream_one_t *dst, const lc_stream_one_t *src);
lc_status_t lc_stream_one_reset(lc_stream_one_t *s);
void lc_stream_one_free(lc_stream_one_t *s);

lc_status_t lc_stream_multi_init(lc_stream_multi_t *s, lc_hash_t *engine, lc_hash_flags_t flags, int block_size);
lc_status_t lc_stream_multi_update(lc_stream_multi_t *s, const uint8_t *data, size_t len);
lc_status_t lc_stream_multi_copy(lc_stream_multi_t *dst, const lc_stream_multi_t *src);
lc_status_t lc_stream_multi_reset(lc_stream_multi_t *s);
void lc_stream_multi_free(lc_stream_multi_t *s);

/* LeRandom */
lc_status_t lc_random_init(lc_random_t *r, lc_hash_t *engine, lc_hash_flags_t flags, int reseed_every, int min_block);
void lc_random_free(lc_random_t *r);
lc_status_t lc_random_set_profile(lc_random_t *r, lc_hash_flags_t flags);
lc_status_t lc_random_setseed(lc_random_t *r, int has_seed, int64_t seed);
lc_status_t lc_random_randbytes(lc_random_t *r, size_t n, uint8_t *out);
lc_status_t lc_random_randbytes_hex(lc_random_t *r, size_t n, char *out_hex);
lc_status_t lc_random_token_bytes(lc_random_t *r, size_t n, uint8_t *out);
lc_status_t lc_random_getrandbits(lc_random_t *r, int k, lc_big_t *out);
double lc_random_uniform01(lc_random_t *r);
double lc_random_uniform(lc_random_t *r, double a, double b);
lc_status_t lc_random_randint(lc_random_t *r, int64_t a, int64_t b, int64_t *out);
lc_status_t lc_random_randrange(lc_random_t *r, int64_t start, int has_stop, int64_t stop, int64_t step, int64_t *out);
double lc_random_gauss(lc_random_t *r, double mu, double sigma);
double lc_random_normalvariate(lc_random_t *r, double mu, double sigma);
lc_status_t lc_random_expovariate(lc_random_t *r, double lambd, double *out);
double lc_random_triangular(lc_random_t *r, double low, double high, int has_mode, double mode);
lc_status_t lc_random_betavariate(lc_random_t *r, double alpha, double beta, double *out);
lc_status_t lc_random_paretovariate(lc_random_t *r, double alpha, double *out);
double lc_random_vonmisesvariate(lc_random_t *r, double mu, double kappa);
lc_status_t lc_random_urandom(lc_random_t *r, size_t n, uint8_t *out);

/* LeCatchu_Engine */
lc_status_t lc_engine_init(lc_engine_t *e, int masksteps);
void lc_engine_free(lc_engine_t *e);
lc_status_t lc_engine_process_hash(lc_engine_t *e, const uint8_t *data, size_t len, uint8_t *out);

lc_status_t lc_engine_raw_encrypt(lc_engine_t *e, const uint8_t *data, size_t len, const uint8_t *key, size_t key_len, int interval, uint8_t *out);
lc_status_t lc_engine_raw_decrypt(lc_engine_t *e, const uint8_t *data, size_t len, const uint8_t *key, size_t key_len, int interval, uint8_t *out);

lc_status_t lc_engine_addiv(lc_engine_t *e, const uint8_t *data, size_t len, size_t iv_len, int interval, uint8_t **out, size_t *out_len);
lc_status_t lc_engine_deliv(lc_engine_t *e, const uint8_t *data, size_t len, size_t iv_len, int interval, uint8_t **out, size_t *out_len);

lc_status_t lc_engine_addla(lc_engine_t *e, const uint8_t *data, size_t len, size_t maxlength, uint8_t **out, size_t *out_len);
lc_status_t lc_engine_della(const uint8_t *data, size_t len, uint8_t **out, size_t *out_len);

lc_status_t lc_engine_addmac(lc_engine_t *e, const uint8_t *data, size_t len, const uint8_t *key, size_t key_len, size_t mac_len, uint8_t **out, size_t *out_len);
lc_status_t lc_engine_delmac(lc_engine_t *e, const uint8_t *data, size_t len, const uint8_t *key, size_t key_len, size_t mac_len, uint8_t **out, size_t *out_len);

lc_status_t lc_engine_encrypt(lc_engine_t *e, const uint8_t *data, size_t len, const uint8_t *key, size_t key_len, int interval, const uint8_t *salt, size_t salt_len, uint8_t **out, size_t *out_len);
lc_status_t lc_engine_decrypt(lc_engine_t *e, const uint8_t *data, size_t len, const uint8_t *key, size_t key_len, int interval, size_t salt_len, uint8_t **out, size_t *out_len);

lc_status_t lc_engine_encrypt_full(lc_engine_t *e, const uint8_t *data, size_t len, const uint8_t *key, size_t key_len, lc_envelope_opts_t opts, uint8_t **out, size_t *out_len);
lc_status_t lc_engine_decrypt_full(lc_engine_t *e, const uint8_t *data, size_t len, const uint8_t *key, size_t key_len, lc_envelope_opts_t opts, uint8_t **out, size_t *out_len);

#ifdef __cplusplus
}
#endif

#endif
