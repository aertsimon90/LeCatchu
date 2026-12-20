#define PY_SSIZE_T_CLEAN
#include <Python.h>
#include <stdint.h>
#include <string.h>
#include "lecatchu_core.h"

#if defined(_MSC_VER)
#include <stdlib.h>
#include <intrin.h>
#define LC_BSWAP64(x) _byteswap_uint64(x)
#else
#define LC_BSWAP64(x) __builtin_bswap64(x)
#endif

static const uint64_t LC_C = 6364136223846793007ULL;
static lc_u256 LC_P256;
static lc_u512 LC_P512;
static int LC_INITED = 0;

static inline uint64_t load64_le(const uint8_t *p) {
    uint64_t x;
    memcpy(&x, p, 8);
    return x;
}

/* ---------------- 64-bit carry/mul helpers ---------------- */
static inline uint64_t add64_c(uint64_t a, uint64_t b, uint64_t *carry) {
    uint64_t sum = a + b;
    uint64_t c = (sum < a) ? 1ULL : 0ULL;
    uint64_t sum2 = sum + *carry;
    c += (sum2 < sum) ? 1ULL : 0ULL;
    *carry = c;
    return sum2;
}

static inline uint64_t muladd64(uint64_t a, uint64_t b, uint64_t add_val, uint64_t *carry) {
#if defined(_MSC_VER) && defined(_M_X64)
    uint64_t hi = 0;
    uint64_t lo = _umul128(a, b, &hi);
    uint64_t c1 = 0, c2 = 0;
    uint64_t s1 = add64_c(lo, add_val, &c1);
    uint64_t s2 = add64_c(s1, *carry, &c2);
    *carry = hi + c1 + c2;
    return s2;
#elif defined(__SIZEOF_INT128__)
    unsigned __int128 prod = (unsigned __int128)a * b + add_val + *carry;
    *carry = (uint64_t)(prod >> 64);
    return (uint64_t)prod;
#else
    uint64_t a_lo = (uint32_t)a, a_hi = a >> 32;
    uint64_t b_lo = (uint32_t)b, b_hi = b >> 32;
    uint64_t p0 = a_lo * b_lo;
    uint64_t p1 = a_lo * b_hi;
    uint64_t p2 = a_hi * b_lo;
    uint64_t p3 = a_hi * b_hi;
    uint64_t mid = (p0 >> 32) + (p1 & 0xFFFFFFFFULL) + (p2 & 0xFFFFFFFFULL);
    uint64_t lo = (mid << 32) | (p0 & 0xFFFFFFFFULL);
    uint64_t hi = p3 + (p1 >> 32) + (p2 >> 32) + (mid >> 32);
    uint64_t c1 = 0, c2 = 0;
    uint64_t s1 = add64_c(lo, add_val, &c1);
    uint64_t s2 = add64_c(s1, *carry, &c2);
    *carry = hi + c1 + c2;
    return s2;
#endif
}

/* ---------------- u64 ---------------- */
static inline uint64_t mix64(uint64_t s, uint64_t salt, uint64_t p) {
    s += salt;
    s = (s + (s >> 16)) * LC_C + salt;
    return (s + (s >> 32)) * p;
}

static void hash_u64(const uint8_t *buf, size_t n, uint8_t *out, size_t dsz,
                     int pl, int ff, int pl_deep, int gen_deep, int gen_deep_fold) {
    const uint64_t p = 0x56a3d7a14f9b2c13ULL;
    uint64_t c2 = (uint64_t)n, sum = 0;
    size_t k = 0;
    for (; k + 8 <= n; k += 8) {
        uint64_t v = load64_le(buf + k);
        sum += v;
        c2 = c2 * 31ULL + (p + v) * (v + 1ULL) * LC_C + v;
    }
    for (; k < n; k++) {
        uint64_t v = buf[k];
        sum += v;
        c2 = c2 * 31ULL + (p + v) * (v + 1ULL) * LC_C + v;
    }
    uint64_t i2 = LC_BSWAP64(c2);
    uint64_t value = (p + i2) * (i2 + 1ULL) * LC_C + i2 + sum;
    uint64_t valuef = ff ? value : 0ULL;

    for (int i = 0; i < pl; i++) {
        uint64_t idx = value + (uint64_t)i + dsz + (uint64_t)pl + n;
        if (pl_deep) idx = LC_BSWAP64((p * (idx + 1ULL) + idx * 3ULL) * LC_C + idx);
        value = mix64(idx, (uint64_t)i * LC_C + dsz + (uint64_t)pl, p);
    }
    for (size_t i = 0; i < dsz; i++) {
        uint64_t idx = value + (uint64_t)i * LC_C + 1ULL + dsz + (uint64_t)pl + n + valuef;
        if (gen_deep) {
            uint64_t x = (p * (idx + 1ULL) + idx * 3ULL) * LC_C + idx;
            idx = gen_deep_fold ? LC_BSWAP64(x) : x;
        }
        value = mix64(idx, (uint64_t)i * LC_C + 1ULL, p);
        out[i] = (uint8_t)((value + (value >> 16) + (value >> 32) + (value >> 48)) & 0xFFu);
    }
}

/* ---------------- u256 ---------------- */
static inline lc_u256 u256_zero(void) {
    lc_u256 r;
    memset(&r, 0, sizeof(r));
    return r;
}

static inline lc_u256 u256_add(lc_u256 a, lc_u256 b) {
    lc_u256 r;
    uint64_t c = 0;
    for (int i = 0; i < 4; i++) r.w[i] = add64_c(a.w[i], b.w[i], &c);
    return r;
}

static inline lc_u256 u256_add_u64(lc_u256 a, uint64_t b) {
    lc_u256 r;
    uint64_t c = 0;
    r.w[0] = add64_c(a.w[0], b, &c);
    for (int i = 1; i < 4; i++) r.w[i] = add64_c(a.w[i], 0ULL, &c);
    return r;
}

static inline lc_u256 u256_mul_u64(lc_u256 a, uint64_t m) {
    lc_u256 r;
    uint64_t c = 0;
    for (int i = 0; i < 4; i++) r.w[i] = muladd64(a.w[i], m, 0ULL, &c);
    return r;
}

static inline lc_u256 u256_mul(lc_u256 a, lc_u256 b) {
    lc_u256 r = u256_zero();
    for (int i = 0; i < 4; i++) {
        uint64_t c = 0;
        for (int j = 0; i + j < 4; j++) {
            uint64_t c_prev = c;
            c = 0;
            r.w[i + j] = muladd64(a.w[i], b.w[j], r.w[i + j] + c_prev, &c);
        }
    }
    return r;
}

static inline lc_u256 u256_fold(lc_u256 x) {
    lc_u256 r;
    r.w[0] = LC_BSWAP64(x.w[3]);
    r.w[1] = LC_BSWAP64(x.w[2]);
    r.w[2] = LC_BSWAP64(x.w[1]);
    r.w[3] = LC_BSWAP64(x.w[0]);
    return r;
}

static inline lc_u256 u256_shr_w(lc_u256 a, int sw) {
    lc_u256 r = u256_zero();
    for (int i = 0; i + sw < 4; i++) r.w[i] = a.w[i + sw];
    return r;
}

static inline lc_u256 mix256(lc_u256 s, uint64_t salt) {
    s = u256_add_u64(s, salt);
    lc_u256 t = u256_mul_u64(u256_add(s, u256_shr_w(s, 1)), LC_C);
    t = u256_add_u64(t, salt);
    return u256_mul(u256_add(t, u256_shr_w(t, 2)), LC_P256);
}

static void hash_u256(const uint8_t *buf, size_t n, uint8_t *out, size_t dsz,
                      int pl, int ff, int pl_deep, int gen_deep, int gen_deep_fold) {
    lc_u256 c2 = u256_zero();
    c2.w[0] = (uint64_t)n;
    uint64_t sum = 0;
    size_t k = 0;
    for (; k + 8 <= n; k += 8) {
        uint64_t v = load64_le(buf + k);
        sum += v;
        c2 = u256_add(u256_mul_u64(c2, 31ULL), u256_add_u64(u256_mul_u64(u256_add_u64(LC_P256, v), (v + 1ULL) * LC_C), v));
    }
    for (; k < n; k++) {
        uint64_t v = buf[k];
        sum += v;
        c2 = u256_add(u256_mul_u64(c2, 31ULL), u256_add_u64(u256_mul_u64(u256_add_u64(LC_P256, v), (v + 1ULL) * LC_C), v));
    }
    lc_u256 i2 = u256_fold(c2);
    lc_u256 value = u256_add_u64(u256_mul_u64(u256_mul(u256_add(LC_P256, i2), u256_add_u64(i2, 1ULL)), LC_C), sum);
    lc_u256 valuef = ff ? value : u256_zero();

    for (int i = 0; i < pl; i++) {
        lc_u256 idx = u256_add_u64(value, (uint64_t)i + dsz + (uint64_t)pl + n);
        if (pl_deep) idx = u256_fold(u256_add(u256_mul_u64(u256_mul(LC_P256, u256_add_u64(idx, 1ULL)), LC_C), idx));
        value = mix256(idx, (uint64_t)i * LC_C + dsz + (uint64_t)pl);
    }
    for (size_t i = 0; i < dsz; i++) {
        lc_u256 idx = u256_add(u256_add_u64(value, (uint64_t)i * LC_C + 1ULL + dsz + (uint64_t)pl + n), valuef);
        if (gen_deep) {
            lc_u256 x = u256_add(u256_mul_u64(u256_mul(LC_P256, u256_add_u64(idx, 1ULL)), LC_C), idx);
            idx = gen_deep_fold ? u256_fold(x) : x;
        }
        value = mix256(idx, (uint64_t)i * LC_C + 1ULL);
        lc_u256 acc = u256_add(u256_add(value, u256_shr_w(value, 1)), u256_add(u256_shr_w(value, 2), u256_shr_w(value, 3)));
        out[i] = (uint8_t)(acc.w[0] & 0xFFu);
    }
}

/* ---------------- u512 ---------------- */
static inline lc_u512 u512_zero(void) {
    lc_u512 r;
    memset(&r, 0, sizeof(r));
    return r;
}

static inline lc_u512 u512_add(lc_u512 a, lc_u512 b) {
    lc_u512 r;
    uint64_t c = 0;
    for (int i = 0; i < 8; i++) r.w[i] = add64_c(a.w[i], b.w[i], &c);
    return r;
}

static inline lc_u512 u512_add_u64(lc_u512 a, uint64_t b) {
    lc_u512 r;
    uint64_t c = 0;
    r.w[0] = add64_c(a.w[0], b, &c);
    for (int i = 1; i < 8; i++) r.w[i] = add64_c(a.w[i], 0ULL, &c);
    return r;
}

static inline lc_u512 u512_mul_u64(lc_u512 a, uint64_t m) {
    lc_u512 r;
    uint64_t c = 0;
    for (int i = 0; i < 8; i++) r.w[i] = muladd64(a.w[i], m, 0ULL, &c);
    return r;
}

static inline lc_u512 u512_mul(lc_u512 a, lc_u512 b) {
    lc_u512 r = u512_zero();
    for (int i = 0; i < 8; i++) {
        uint64_t c = 0;
        for (int j = 0; i + j < 8; j++) {
            uint64_t c_prev = c;
            c = 0;
            r.w[i + j] = muladd64(a.w[i], b.w[j], r.w[i + j] + c_prev, &c);
        }
    }
    return r;
}

static inline lc_u512 u512_fold(lc_u512 x) {
    lc_u512 r;
    for (int i = 0; i < 8; i++) r.w[i] = LC_BSWAP64(x.w[7 - i]);
    return r;
}

static inline lc_u512 u512_shr_w(lc_u512 a, int sw) {
    lc_u512 r = u512_zero();
    for (int i = 0; i + sw < 8; i++) r.w[i] = a.w[i + sw];
    return r;
}

static inline lc_u512 mix512(lc_u512 s, uint64_t salt) {
    s = u512_add_u64(s, salt);
    lc_u512 t = u512_mul_u64(u512_add(s, u512_shr_w(s, 2)), LC_C);
    t = u512_add_u64(t, salt);
    return u512_mul(u512_add(t, u512_shr_w(t, 4)), LC_P512);
}

static void hash_u512(const uint8_t *buf, size_t n, uint8_t *out, size_t dsz,
                      int pl, int ff, int pl_deep, int gen_deep, int gen_deep_fold) {
    lc_u512 c2 = u512_zero();
    c2.w[0] = (uint64_t)n;
    uint64_t sum = 0;
    size_t k = 0;
    for (; k + 8 <= n; k += 8) {
        uint64_t v = load64_le(buf + k);
        sum += v;
        c2 = u512_add(u512_mul_u64(c2, 31ULL), u512_add_u64(u512_mul_u64(u512_add_u64(LC_P512, v), (v + 1ULL) * LC_C), v));
    }
    for (; k < n; k++) {
        uint64_t v = buf[k];
        sum += v;
        c2 = u512_add(u512_mul_u64(c2, 31ULL), u512_add_u64(u512_mul_u64(u512_add_u64(LC_P512, v), (v + 1ULL) * LC_C), v));
    }
    lc_u512 i2 = u512_fold(c2);
    lc_u512 value = u512_add_u64(u512_mul_u64(u512_mul(u512_add(LC_P512, i2), u512_add_u64(i2, 1ULL)), LC_C), sum);
    lc_u512 valuef = ff ? value : u512_zero();

    for (int i = 0; i < pl; i++) {
        lc_u512 idx = u512_add_u64(value, (uint64_t)i + dsz + (uint64_t)pl + n);
        if (pl_deep) idx = u512_fold(u512_add(u512_mul_u64(u512_mul(LC_P512, u512_add_u64(idx, 1ULL)), LC_C), idx));
        value = mix512(idx, (uint64_t)i * LC_C + dsz + (uint64_t)pl);
    }
    for (size_t i = 0; i < dsz; i++) {
        lc_u512 idx = u512_add(u512_add_u64(value, (uint64_t)i * LC_C + 1ULL + dsz + (uint64_t)pl + n), valuef);
        if (gen_deep) {
            lc_u512 x = u512_add(u512_mul_u64(u512_mul(LC_P512, u512_add_u64(idx, 1ULL)), LC_C), idx);
            idx = gen_deep_fold ? u512_fold(x) : x;
        }
        value = mix512(idx, (uint64_t)i * LC_C + 1ULL);
        lc_u512 acc = u512_add(u512_add(value, u512_shr_w(value, 2)), u512_add(u512_shr_w(value, 4), u512_shr_w(value, 6)));
        out[i] = (uint8_t)(acc.w[0] & 0xFFu);
    }
}

void lc_init(void) {
    if (LC_INITED) return;
    const char *s = "26874162980237961996882280910979";
    lc_u256 p2 = u256_zero();
    lc_u512 p5 = u512_zero();
    for (size_t i = 0; s[i]; i++) {
        uint64_t d = (uint64_t)(s[i] - '0');
        p2 = u256_add_u64(u256_mul_u64(p2, 10ULL), d);
        p5 = u512_add_u64(u512_mul_u64(p5, 10ULL), d);
    }
    for (int r = 0; r < 2; r++) { p2 = u256_mul(p2, p2); p2.w[0] |= 1ULL; }
    for (int r = 0; r < 3; r++) { p5 = u512_mul(p5, p5); p5.w[0] |= 1ULL; }
    LC_P256 = p2;
    LC_P512 = p5;
    LC_INITED = 1;
}

void lc_hash(int mode, const uint8_t *data, size_t len, uint8_t *out, size_t dsz,
             int pl, int ff, int pl_deep, int gen_deep, int gen_deep_fold) {
    lc_init();
    if (mode == 0)      hash_u64(data, len, out, dsz, pl, ff, pl_deep, gen_deep, gen_deep_fold);
    else if (mode == 1) hash_u256(data, len, out, dsz, pl, ff, pl_deep, gen_deep, gen_deep_fold);
    else                hash_u512(data, len, out, dsz, pl, ff, pl_deep, gen_deep, gen_deep_fold);
}

void lc_stream_init(int mode, uint8_t *state, size_t dsz) {
    uint8_t zero = 0;
    lc_hash(mode, &zero, 1, state, dsz, 1, 1, 1, 1, 0);
}

void lc_stream_update_onebyte(int mode, uint8_t *state, size_t dsz, const uint8_t *data, size_t len,
                              int pl, int ff, int pl_deep, int gen_deep, int gen_deep_fold) {
    uint8_t tmp[4096];
    uint8_t *buf = (dsz + 1 <= sizeof(tmp)) ? tmp : (uint8_t *)PyMem_Malloc(dsz + 1);
    if (!buf) return;
    memcpy(buf, state, dsz);
    for (size_t i = 0; i < len; i++) {
        buf[dsz] = data[i];
        lc_hash(mode, buf, dsz + 1, state, dsz, pl, ff, pl_deep, gen_deep, gen_deep_fold);
        memcpy(buf, state, dsz);
    }
    if (buf != tmp) PyMem_Free(buf);
}

/* ---------------- Python bindings ---------------- */
static PyObject *py_digest(PyObject *self, PyObject *args, PyObject *kw) {
    static char *kwlist[] = {"data", "mode", "digest_size", "pl", "ff", "pl_deep", "gen_deep", "gen_deep_fold", NULL};
    Py_buffer view;
    int mode = 0, pl = 1, ff = 1, pl_deep = 1, gen_deep = 1, gen_deep_fold = 0;
    Py_ssize_t dsz = 32;
    if (!PyArg_ParseTupleAndKeywords(args, kw, "s*|inppppp", kwlist,
                                     &view, &mode, &dsz, &pl, &ff, &pl_deep, &gen_deep, &gen_deep_fold))
        return NULL;
    if (dsz <= 0) { PyBuffer_Release(&view); PyErr_SetString(PyExc_ValueError, "digest_size must be > 0"); return NULL; }
    PyObject *out = PyBytes_FromStringAndSize(NULL, dsz);
    if (!out) { PyBuffer_Release(&view); return NULL; }
    uint8_t *dst = (uint8_t *)PyBytes_AsString(out);
    const uint8_t *src = (const uint8_t *)view.buf;
    size_t len = (size_t)view.len;
    Py_BEGIN_ALLOW_THREADS
    lc_hash(mode, src, len, dst, (size_t)dsz, pl, ff, pl_deep, gen_deep, gen_deep_fold);
    Py_END_ALLOW_THREADS
    PyBuffer_Release(&view);
    return out;
}

static PyObject *py_stream_onebyte_update(PyObject *self, PyObject *args, PyObject *kw) {
    static char *kwlist[] = {"state", "data", "mode", "pl", "ff", "pl_deep", "gen_deep", "gen_deep_fold", NULL};
    Py_buffer st_view, data_view;
    int mode = 0, pl = 1, ff = 1, pl_deep = 1, gen_deep = 1, gen_deep_fold = 0;
    if (!PyArg_ParseTupleAndKeywords(args, kw, "y*s*|ippppp", kwlist,
                                     &st_view, &data_view, &mode, &pl, &ff, &pl_deep, &gen_deep, &gen_deep_fold))
        return NULL;
    uint8_t *state = (uint8_t *)st_view.buf;
    size_t dsz = (size_t)st_view.len;
    const uint8_t *src = (const uint8_t *)data_view.buf;
    size_t len = (size_t)data_view.len;
    Py_BEGIN_ALLOW_THREADS
    lc_stream_update_onebyte(mode, state, dsz, src, len, pl, ff, pl_deep, gen_deep, gen_deep_fold);
    Py_END_ALLOW_THREADS
    PyBuffer_Release(&st_view);
    PyBuffer_Release(&data_view);
    Py_RETURN_NONE;
}

static PyMethodDef Methods[] = {
    {"digest", (PyCFunction)py_digest, METH_VARARGS | METH_KEYWORDS, "Fast C LeCatchu v10 digest (nogil)."},
    {"stream_onebyte_update", (PyCFunction)py_stream_onebyte_update, METH_VARARGS | METH_KEYWORDS, "In-place one-byte stream update (nogil)."},
    {NULL, NULL, 0, NULL}
};

static struct PyModuleDef moduledef = {
    PyModuleDef_HEAD_INIT, "_lecatchu_c", "Native C core for LeCatchu v10", -1, Methods
};

PyMODINIT_FUNC PyInit__lecatchu_c(void) {
    lc_init();
    return PyModule_Create(&moduledef);
}
