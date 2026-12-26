#include "lecatchu_v10.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_MSC_VER) && defined(_M_X64)
#include <intrin.h>
#pragma intrinsic(_umul128, _addcarry_u64, _subborrow_u64)
#endif

#if defined(_WIN32)
#include <windows.h>
#else
#include <time.h>
#endif

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif

#define LC_DEC_BASE 1000000000ULL
#define LC_DEC_DIGITS 9

/* ---------------- 64x64->128 & Carry Zincirleri ---------------- */

static inline void mul64_128(uint64_t a, uint64_t b, uint64_t *hi, uint64_t *lo) {
#if defined(__SIZEOF_INT128__)
    unsigned __int128 p = (unsigned __int128)a * (unsigned __int128)b;
    *lo = (uint64_t)p;
    *hi = (uint64_t)(p >> 64);
#elif defined(_MSC_VER) && defined(_M_X64)
    *lo = _umul128(a, b, hi);
#else
    uint64_t a_lo = a & 0xFFFFFFFFULL, a_hi = a >> 32;
    uint64_t b_lo = b & 0xFFFFFFFFULL, b_hi = b >> 32;
    uint64_t p0 = a_lo * b_lo;
    uint64_t p1 = a_lo * b_hi;
    uint64_t p2 = a_hi * b_lo;
    uint64_t p3 = a_hi * b_hi;
    uint64_t mid = (p0 >> 32) + (p1 & 0xFFFFFFFFULL) + (p2 & 0xFFFFFFFFULL);
    *lo = (mid << 32) | (p0 & 0xFFFFFFFFULL);
    *hi = p3 + (p1 >> 32) + (p2 >> 32) + (mid >> 32);
#endif
}

static inline uint64_t div128_64(uint64_t hi, uint64_t lo, uint64_t d, uint64_t *rem) {
#if defined(__SIZEOF_INT128__)
    unsigned __int128 u = ((unsigned __int128)hi << 64) | (unsigned __int128)lo;
    uint64_t q = (uint64_t)(u / d);
    *rem = (uint64_t)(u % d);
    return q;
#else
    uint64_t q = 0, r = hi;
    for (int i = 63; i >= 0; i--) {
        uint64_t msb = r >> 63;
        r = (r << 1) | ((lo >> i) & 1ULL);
        if (msb || r >= d) {
            r -= d;
            q |= (1ULL << i);
        }
    }
    *rem = r;
    return q;
#endif
}

static inline unsigned char add_u64_carry(unsigned char c_in, uint64_t a, uint64_t b, uint64_t *out) {
#if defined(_MSC_VER) && defined(_M_X64)
    return _addcarry_u64(c_in, a, b, out);
#elif defined(__SIZEOF_INT128__)
    unsigned __int128 s = (unsigned __int128)a + (unsigned __int128)b + c_in;
    *out = (uint64_t)s;
    return (unsigned char)(s >> 64);
#else
    uint64_t s1 = a + b;
    unsigned char c1 = (s1 < a) ? 1 : 0;
    uint64_t s2 = s1 + c_in;
    unsigned char c2 = (s2 < s1) ? 1 : 0;
    *out = s2;
    return (unsigned char)(c1 + c2);
#endif
}

static inline unsigned char sub_u64_borrow(unsigned char b_in, uint64_t a, uint64_t b, uint64_t *out) {
#if defined(_MSC_VER) && defined(_M_X64)
    return _subborrow_u64(b_in, a, b, out);
#elif defined(__SIZEOF_INT128__)
    unsigned __int128 diff = (unsigned __int128)a - (unsigned __int128)b - b_in;
    *out = (uint64_t)diff;
    return (unsigned char)((diff >> 64) ? 1 : 0);
#else
    uint64_t d1 = a - b;
    unsigned char b1 = (a < b) ? 1 : 0;
    uint64_t d2 = d1 - b_in;
    unsigned char b2 = (d1 < b_in) ? 1 : 0;
    *out = d2;
    return (unsigned char)(b1 + b2);
#endif
}

/* ---------------- Dinamik BigInt Cekirdegi ---------------- */

static void lc_big_trim(lc_big_t *a) {
    while (a->len > 0 && a->limbs[a->len - 1] == 0) {
        a->len--;
    }
    if (a->len == 0) a->sign = 0;
}

void lc_big_init(lc_big_t *a) {
    a->limbs = NULL;
    a->len = 0;
    a->cap = 0;
    a->sign = 0;
}

void lc_big_free(lc_big_t *a) {
    if (!a) return;
    free(a->limbs);
    a->limbs = NULL;
    a->len = 0;
    a->cap = 0;
    a->sign = 0;
}

lc_status_t lc_big_reserve(lc_big_t *a, size_t cap) {
    if (cap <= a->cap) return LC_OK;
    size_t ncap = a->cap ? a->cap : 8;
    while (ncap < cap) ncap *= 2;
    uint64_t *p = (uint64_t *)realloc(a->limbs, ncap * sizeof(uint64_t));
    if (!p) return LC_ERR_ALLOC;
    memset(p + a->cap, 0, (ncap - a->cap) * sizeof(uint64_t));
    a->limbs = p;
    a->cap = ncap;
    return LC_OK;
}

lc_status_t lc_big_clone(lc_big_t *dst, const lc_big_t *src) {
    if (dst == src) return LC_OK;
    if (src->len == 0 || src->sign == 0) {
        dst->len = 0;
        dst->sign = 0;
        return LC_OK;
    }
    lc_status_t st = lc_big_reserve(dst, src->len);
    if (st != LC_OK) return st;
    memcpy(dst->limbs, src->limbs, src->len * sizeof(uint64_t));
    dst->len = src->len;
    dst->sign = src->sign;
    lc_big_trim(dst);
    return LC_OK;
}

lc_status_t lc_big_from_u64(lc_big_t *a, uint64_t v) {
    if (v == 0) {
        a->len = 0;
        a->sign = 0;
        return LC_OK;
    }
    lc_status_t st = lc_big_reserve(a, 1);
    if (st != LC_OK) return st;
    a->limbs[0] = v;
    a->len = 1;
    a->sign = 1;
    return LC_OK;
}

static int lc_big_cmp_abs(const lc_big_t *a, const lc_big_t *b) {
    if (a->len != b->len) return (a->len < b->len) ? -1 : 1;
    for (size_t i = a->len; i > 0; i--) {
        if (a->limbs[i - 1] != b->limbs[i - 1]) {
            return (a->limbs[i - 1] < b->limbs[i - 1]) ? -1 : 1;
        }
    }
    return 0;
}

static lc_status_t lc_big_add_abs_to(const lc_big_t *a, const lc_big_t *b, lc_big_t *tmp) {
    size_t n = a->len > b->len ? a->len : b->len;
    lc_status_t st = lc_big_reserve(tmp, n + 1);
    if (st != LC_OK) return st;
    unsigned char carry = 0;
    for (size_t i = 0; i < n; i++) {
        uint64_t av = i < a->len ? a->limbs[i] : 0;
        uint64_t bv = i < b->len ? b->limbs[i] : 0;
        carry = add_u64_carry(carry, av, bv, &tmp->limbs[i]);
    }
    if (carry) {
        tmp->limbs[n] = carry;
        tmp->len = n + 1;
    } else {
        tmp->len = n;
    }
    tmp->sign = tmp->len ? 1 : 0;
    lc_big_trim(tmp);
    return LC_OK;
}

static lc_status_t lc_big_sub_abs_to(const lc_big_t *a, const lc_big_t *b, lc_big_t *tmp) {
    lc_status_t st = lc_big_reserve(tmp, a->len);
    if (st != LC_OK) return st;
    unsigned char borrow = 0;
    for (size_t i = 0; i < a->len; i++) {
        uint64_t av = a->limbs[i];
        uint64_t bv = i < b->len ? b->limbs[i] : 0;
        borrow = sub_u64_borrow(borrow, av, bv, &tmp->limbs[i]);
    }
    tmp->len = a->len;
    tmp->sign = tmp->len ? 1 : 0;
    lc_big_trim(tmp);
    return LC_OK;
}

static lc_status_t lc_big_add_sc(const lc_big_t *a, const lc_big_t *b, lc_big_t *out, lc_big_t *tmp) {
    if (a->sign == 0) return lc_big_clone(out, b);
    if (b->sign == 0) return lc_big_clone(out, a);
    if (a->sign == b->sign) {
        lc_status_t st = lc_big_add_abs_to(a, b, tmp);
        if (st != LC_OK) return st;
        int s = a->sign;
        st = lc_big_clone(out, tmp);
        if (st == LC_OK && out->len) out->sign = s;
        return st;
    }
    int cmp = lc_big_cmp_abs(a, b);
    if (cmp == 0) {
        out->len = 0;
        out->sign = 0;
        return LC_OK;
    }
    if (cmp > 0) {
        lc_status_t st = lc_big_sub_abs_to(a, b, tmp);
        if (st != LC_OK) return st;
        int s = a->sign;
        st = lc_big_clone(out, tmp);
        if (st == LC_OK && out->len) out->sign = s;
        return st;
    }
    lc_status_t st = lc_big_sub_abs_to(b, a, tmp);
    if (st != LC_OK) return st;
    int s = b->sign;
    st = lc_big_clone(out, tmp);
    if (st == LC_OK && out->len) out->sign = s;
    return st;
}

static lc_status_t lc_big_mul_sc(const lc_big_t *a, const lc_big_t *b, lc_big_t *out, lc_big_t *tmp) {
    if (a->sign == 0 || b->sign == 0) {
        out->len = 0;
        out->sign = 0;
        return LC_OK;
    }
    size_t n = a->len + b->len;
    lc_status_t st = lc_big_reserve(tmp, n + 1);
    if (st != LC_OK) return st;
    memset(tmp->limbs, 0, (n + 1) * sizeof(uint64_t));

    for (size_t i = 0; i < a->len; i++) {
        uint64_t carry = 0;
        uint64_t av = a->limbs[i];
        for (size_t j = 0; j < b->len; j++) {
            uint64_t hi, lo;
            mul64_128(av, b->limbs[j], &hi, &lo);
            uint64_t s1 = 0, s2 = 0;
            unsigned char c1 = add_u64_carry(0, tmp->limbs[i + j], lo, &s1);
            unsigned char c2 = add_u64_carry(0, s1, carry, &s2);
            tmp->limbs[i + j] = s2;
            carry = hi + (uint64_t)c1 + (uint64_t)c2;
        }
        size_t k = i + b->len;
        while (carry) {
            uint64_t s = 0;
            unsigned char c = add_u64_carry(0, tmp->limbs[k], carry, &s);
            tmp->limbs[k++] = s;
            carry = (uint64_t)c;
        }
    }
    tmp->len = n + 1;
    tmp->sign = (a->sign == b->sign) ? 1 : -1;
    lc_big_trim(tmp);
    return lc_big_clone(out, tmp);
}

static lc_status_t lc_big_mul_u64_sc(const lc_big_t *a, uint64_t m, lc_big_t *out, lc_scratch_t *sc) {
    lc_big_from_u64(&sc->t5, m);
    return lc_big_mul_sc(a, &sc->t5, out, &sc->t4);
}

static lc_status_t lc_big_add_u64_sc(const lc_big_t *a, uint64_t v, lc_big_t *out, lc_scratch_t *sc) {
    lc_big_from_u64(&sc->t5, v);
    return lc_big_add_sc(a, &sc->t5, out, &sc->t4);
}

static uint64_t lc_big_divmod_u64(lc_big_t *a, uint64_t d) {
    uint64_t rem = 0;
    for (size_t i = a->len; i > 0; i--) {
        uint64_t q = div128_64(rem, a->limbs[i - 1], d, &rem);
        a->limbs[i - 1] = q;
    }
    lc_big_trim(a);
    return rem;
}

static lc_status_t lc_big_shift_right_sc(const lc_big_t *a, int shift, lc_big_t *out, lc_big_t *tmp) {
    if (shift <= 0) return lc_big_clone(out, a);
    size_t limb_shift = (size_t)shift / 64;
    int bit_shift = shift % 64;
    if (limb_shift >= a->len || a->sign == 0) {
        out->len = 0;
        out->sign = 0;
        return LC_OK;
    }
    size_t n = a->len - limb_shift;
    lc_status_t st = lc_big_reserve(tmp, n);
    if (st != LC_OK) return st;
    for (size_t i = 0; i < n; i++) {
        uint64_t lo = a->limbs[i + limb_shift] >> bit_shift;
        uint64_t hi = (bit_shift && (i + limb_shift + 1 < a->len))
            ? (a->limbs[i + limb_shift + 1] << (64 - bit_shift))
            : 0;
        tmp->limbs[i] = lo | hi;
    }
    tmp->len = n;
    tmp->sign = a->sign;
    lc_big_trim(tmp);
    return lc_big_clone(out, tmp);
}

int lc_big_bitlen(const lc_big_t *a) {
    if (a->len == 0 || a->sign == 0) return 0;
    uint64_t top = a->limbs[a->len - 1];
    int bits = (int)((a->len - 1) * 64);
    while (top) {
        bits++;
        top >>= 1;
    }
    return bits;
}

static lc_status_t lc_big_shl_bits_to(const lc_big_t *a, int bits, lc_big_t *tmp) {
    if (a->sign == 0 || bits <= 0) return lc_big_clone(tmp, a);
    size_t lshift = (size_t)bits / 64;
    int bshift = bits % 64;
    size_t n = a->len + lshift + 1;
    lc_status_t st = lc_big_reserve(tmp, n);
    if (st != LC_OK) return st;
    memset(tmp->limbs, 0, n * sizeof(uint64_t));
    uint64_t carry = 0;
    for (size_t i = 0; i < a->len; i++) {
        uint64_t cur = a->limbs[i];
        tmp->limbs[i + lshift] = (cur << bshift) | carry;
        carry = bshift ? (cur >> (64 - bshift)) : 0;
    }
    if (carry) tmp->limbs[a->len + lshift] = carry;
    tmp->len = n;
    tmp->sign = a->sign;
    lc_big_trim(tmp);
    return LC_OK;
}

static lc_status_t lc_big_mod_sc(const lc_big_t *a, const lc_big_t *m, lc_big_t *rem, lc_scratch_t *sc) {
    if (m->sign <= 0 || m->len == 0) return LC_ERR_INVALID_ARG;
    if (a->sign == 0 || a->len == 0) {
        rem->len = 0;
        rem->sign = 0;
        return LC_OK;
    }
    int cmp = lc_big_cmp_abs(a, m);
    if (cmp < 0) {
        if (a->sign > 0) return lc_big_clone(rem, a);
        lc_status_t st = lc_big_sub_abs_to(m, a, &sc->t4);
        if (st != LC_OK) return st;
        st = lc_big_clone(rem, &sc->t4);
        if (st == LC_OK && rem->len) rem->sign = 1;
        return st;
    }
    if (cmp == 0) {
        rem->len = 0;
        rem->sign = 0;
        return LC_OK;
    }

    lc_status_t st = lc_big_clone(&sc->t2, a);
    if (st != LC_OK) return st;
    sc->t2.sign = 1;
    int m_bits = lc_big_bitlen(m);

    while (lc_big_cmp_abs(&sc->t2, m) >= 0) {
        int r_bits = lc_big_bitlen(&sc->t2);
        int shift = r_bits - m_bits;
        st = lc_big_shl_bits_to(m, shift, &sc->t3);
        if (st != LC_OK) return st;
        if (lc_big_cmp_abs(&sc->t2, &sc->t3) < 0 && shift > 0) {
            shift--;
            st = lc_big_shl_bits_to(m, shift, &sc->t3);
            if (st != LC_OK) return st;
        }
        st = lc_big_sub_abs_to(&sc->t2, &sc->t3, &sc->t4);
        if (st != LC_OK) return st;
        st = lc_big_clone(&sc->t2, &sc->t4);
        if (st != LC_OK) return st;
    }

    if (a->sign < 0 && sc->t2.sign != 0) {
        st = lc_big_sub_abs_to(m, &sc->t2, &sc->t4);
        if (st != LC_OK) return st;
        return lc_big_clone(rem, &sc->t4);
    }
    return lc_big_clone(rem, &sc->t2);
}

lc_status_t lc_big_from_str(lc_big_t *a, const char *dec) {
    a->len = 0;
    a->sign = 0;
    int neg = 0;
    if (*dec == '-') { neg = 1; dec++; }
    size_t n = strlen(dec);
    if (n == 0) return LC_ERR_INVALID_ARG;

    lc_scratch_t sc;
    lc_scratch_init(&sc);
    size_t i = 0;
    size_t first = n % LC_DEC_DIGITS;
    lc_status_t st = LC_OK;
    if (first > 0) {
        uint64_t val = 0;
        for (size_t k = 0; k < first; k++) {
            char ch = dec[i++];
            if (ch < '0' || ch > '9') { lc_scratch_free(&sc); return LC_ERR_INVALID_ARG; }
            val = val * 10ULL + (uint64_t)(ch - '0');
        }
        st = lc_big_from_u64(a, val);
        if (st != LC_OK) { lc_scratch_free(&sc); return st; }
    }
    while (i < n) {
        uint64_t val = 0;
        for (size_t k = 0; k < LC_DEC_DIGITS; k++) {
            char ch = dec[i++];
            if (ch < '0' || ch > '9') { lc_scratch_free(&sc); return LC_ERR_INVALID_ARG; }
            val = val * 10ULL + (uint64_t)(ch - '0');
        }
        st = lc_big_mul_u64_sc(a, LC_DEC_BASE, a, &sc);
        if (st != LC_OK) { lc_scratch_free(&sc); return st; }
        st = lc_big_add_u64_sc(a, val, a, &sc);
        if (st != LC_OK) { lc_scratch_free(&sc); return st; }
    }
    lc_scratch_free(&sc);
    if (a->len > 0 && neg) a->sign = -1;
    return LC_OK;
}

char *lc_big_to_str(const lc_big_t *a) {
    if (a->sign == 0 || a->len == 0) {
        char *s = (char *)malloc(2);
        if (s) strcpy(s, "0");
        return s;
    }
    lc_big_t tmp;
    lc_big_init(&tmp);
    if (lc_big_clone(&tmp, a) != LC_OK) { lc_big_free(&tmp); return NULL; }
    tmp.sign = 1;

    size_t cap = tmp.len * 24 + 32;
    uint32_t *chunks = (uint32_t *)malloc((cap / LC_DEC_DIGITS + 8) * sizeof(uint32_t));
    char *buf = (char *)malloc(cap);
    if (!chunks || !buf) {
        free(chunks); free(buf); lc_big_free(&tmp);
        return NULL;
    }
    size_t nchunks = 0;
    while (tmp.len > 0) {
        chunks[nchunks++] = (uint32_t)lc_big_divmod_u64(&tmp, LC_DEC_BASE);
    }
    size_t pos = 0;
    if (a->sign < 0) buf[pos++] = '-';
    pos += (size_t)snprintf(buf + pos, cap - pos, "%u", chunks[nchunks - 1]);
    for (size_t i = nchunks - 1; i > 0; i--) {
        pos += (size_t)snprintf(buf + pos, cap - pos, "%09u", chunks[i - 1]);
    }
    free(chunks);
    lc_big_free(&tmp);
    return buf;
}

/* Parity kurali: decimal str(x)[::-1] birebir korunur */
lc_status_t lc_big_rev_digits(lc_big_t *dst, const lc_big_t *src) {
    char *s = lc_big_to_str(src);
    if (!s) return LC_ERR_ALLOC;
    size_t n = strlen(s);
    char *rev = (char *)malloc(n + 1);
    if (!rev) { free(s); return LC_ERR_ALLOC; }
    if (s[0] == '-') {
        rev[0] = '-';
        for (size_t i = 1; i < n; i++) rev[i] = s[n - i];
        rev[n] = '\0';
    } else {
        for (size_t i = 0; i < n; i++) rev[i] = s[n - 1 - i];
        rev[n] = '\0';
    }
    lc_status_t st = lc_big_from_str(dst, rev);
    free(s);
    free(rev);
    return st;
}

lc_status_t lc_big_from_bytes_be(lc_big_t *a, const uint8_t *data, size_t len) {
    a->len = 0;
    a->sign = 0;
    if (len == 0) return LC_OK;
    size_t nlimbs = (len + 7) / 8;
    lc_status_t st = lc_big_reserve(a, nlimbs);
    if (st != LC_OK) return st;
    memset(a->limbs, 0, nlimbs * sizeof(uint64_t));
    for (size_t i = 0; i < len; i++) {
        size_t rev_idx = len - 1 - i;
        size_t limb_idx = rev_idx / 8;
        size_t shift = (rev_idx % 8) * 8;
        a->limbs[limb_idx] |= ((uint64_t)data[i] << shift);
    }
    a->len = nlimbs;
    a->sign = 1;
    lc_big_trim(a);
    return LC_OK;
}

void lc_scratch_init(lc_scratch_t *sc) {
    lc_big_init(&sc->t0); lc_big_init(&sc->t1); lc_big_init(&sc->t2);
    lc_big_init(&sc->t3); lc_big_init(&sc->t4); lc_big_init(&sc->t5);
}

void lc_scratch_free(lc_scratch_t *sc) {
    lc_big_free(&sc->t0); lc_big_free(&sc->t1); lc_big_free(&sc->t2);
    lc_big_free(&sc->t3); lc_big_free(&sc->t4); lc_big_free(&sc->t5);
}

/* ---------------- LeCustomHash ---------------- */

static lc_status_t lc_pow10_big(int exp, lc_big_t *out, lc_scratch_t *sc) {
    lc_big_from_u64(out, 1);
    lc_big_t base;
    lc_big_init(&base);
    lc_big_from_u64(&base, 10);
    int e = exp;
    while (e > 0) {
        if (e & 1) lc_big_mul_sc(out, &base, out, &sc->t4);
        e >>= 1;
        if (e > 0) lc_big_mul_sc(&base, &base, &base, &sc->t4);
    }
    lc_big_free(&base);
    return LC_OK;
}

lc_status_t lc_hash_change_init(lc_hash_t *h, int masksteps, const char *p_dec, uint64_t c) {
    lc_hash_free(h);
    memset(h, 0, sizeof(*h));
    h->masksteps = masksteps;
    h->c = c;
    h->version = LC_VERSION;
    lc_scratch_init(&h->scratch);

    lc_status_t st = lc_big_from_str(&h->p, p_dec);
    if (st != LC_OK) return st;
    st = lc_pow10_big(masksteps, &h->intr, &h->scratch);
    if (st != LC_OK) return st;

    lc_big_t sq;
    lc_big_init(&sq);
    while (lc_big_cmp_abs(&h->p, &h->intr) < 0) {
        lc_big_mul_sc(&h->p, &h->p, &sq, &h->scratch.t4);
        if (sq.len > 0) sq.limbs[0] |= 1ULL;
        lc_big_clone(&h->p, &sq);
    }
    lc_big_free(&sq);

    lc_big_t p_mod;
    lc_big_init(&p_mod);
    lc_big_mod_sc(&h->p, &h->intr, &p_mod, &h->scratch);
    lc_big_clone(&h->p, &p_mod);
    lc_big_free(&p_mod);

    int bits = lc_big_bitlen(&h->intr);
    h->s1 = (bits / 4 > 1) ? (bits / 4) : 1;
    h->s2 = (bits / 2 > 1) ? (bits / 2) : 1;
    h->s3 = ((bits * 3) / 4 > 1) ? ((bits * 3) / 4) : 1;

    /* Overflow-safe 3*c + 1 */
    lc_big_t p_orig, c_big, three, one, three_c, three_c_plus_1, pc;
    lc_big_init(&p_orig); lc_big_init(&c_big); lc_big_init(&three);
    lc_big_init(&one); lc_big_init(&three_c); lc_big_init(&three_c_plus_1); lc_big_init(&pc);

    lc_big_from_str(&p_orig, p_dec);
    lc_big_from_u64(&c_big, c);
    lc_big_from_u64(&three, 3ULL);
    lc_big_from_u64(&one, 1ULL);

    lc_big_mul_sc(&three, &c_big, &three_c, &h->scratch.t4);
    lc_big_add_sc(&three_c, &one, &three_c_plus_1, &h->scratch.t4);

    lc_big_mul_sc(&p_orig, &c_big, &pc, &h->scratch.t4);
    lc_big_add_sc(&pc, &three_c_plus_1, &h->mul, &h->scratch.t4);
    lc_big_clone(&h->add, &h->mul);

    lc_big_mul_sc(&h->p, &c_big, &pc, &h->scratch.t4);
    lc_big_add_sc(&pc, &three_c_plus_1, &h->fold_mul, &h->scratch.t4);
    lc_big_clone(&h->fold_add, &h->fold_mul);

    lc_big_free(&p_orig); lc_big_free(&c_big); lc_big_free(&three);
    lc_big_free(&one); lc_big_free(&three_c); lc_big_free(&three_c_plus_1); lc_big_free(&pc);

    h->table = (lc_big_t *)calloc(256, sizeof(lc_big_t));
    if (!h->table) return LC_ERR_ALLOC;

    lc_scratch_t t_sc;
    lc_scratch_init(&t_sc);
    lc_big_t idx, prod, sum;
    lc_big_init(&idx); lc_big_init(&prod); lc_big_init(&sum);

    for (int i = 0; i < 256; i++) {
        lc_big_from_u64(&idx, (uint64_t)i);
        lc_big_mul_sc(&idx, &h->mul, &prod, &t_sc.t4);
        lc_big_add_sc(&prod, &h->add, &sum, &t_sc.t4);
        lc_big_mod_sc(&sum, &h->intr, &h->table[i], &t_sc);
    }

    lc_big_free(&idx); lc_big_free(&prod); lc_big_free(&sum);
    lc_scratch_free(&t_sc);
    return LC_OK;
}

lc_status_t lc_hash_init(lc_hash_t *h, int masksteps, const char *p_dec, uint64_t c) {
    memset(h, 0, sizeof(*h));
    return lc_hash_change_init(h, masksteps, p_dec, c);
}

void lc_hash_free(lc_hash_t *h) {
    if (!h) return;
    if (h->table) {
        for (int i = 0; i < 256; i++) lc_big_free(&h->table[i]);
        free(h->table);
        h->table = NULL;
    }
    lc_big_free(&h->p);
    lc_big_free(&h->intr);
    lc_big_free(&h->mul);
    lc_big_free(&h->add);
    lc_big_free(&h->fold_mul);
    lc_big_free(&h->fold_add);
    lc_scratch_free(&h->scratch);
}

lc_status_t lc_hash_intpr_onebyte(const lc_hash_t *h, const lc_big_t *i, lc_big_t *out) {
    if (i->sign >= 0 && i->len == 1 && i->limbs[0] < 256 && h->table) {
        return lc_big_clone(out, &h->table[i->limbs[0]]);
    }
    lc_hash_t *mh = (lc_hash_t *)h;
    lc_big_mul_sc(i, &h->mul, &mh->scratch.t0, &mh->scratch.t4);
    lc_big_add_sc(&mh->scratch.t0, &h->add, &mh->scratch.t1, &mh->scratch.t4);
    return lc_big_mod_sc(&mh->scratch.t1, &h->intr, out, &mh->scratch);
}

lc_status_t lc_hash_intpr_onebyte_fold(const lc_hash_t *h, const lc_big_t *i, lc_big_t *out) {
    lc_hash_t *mh = (lc_hash_t *)h;
    lc_big_t x, i2, p_plus_i2, i2_plus_1, c_big, prod, sum, sum2;
    lc_big_init(&x); lc_big_init(&i2); lc_big_init(&p_plus_i2); lc_big_init(&i2_plus_1);
    lc_big_init(&c_big); lc_big_init(&prod); lc_big_init(&sum); lc_big_init(&sum2);

    lc_big_mul_sc(i, &h->fold_mul, &prod, &mh->scratch.t4);
    lc_big_add_sc(&prod, &h->fold_add, &x, &mh->scratch.t4);
    lc_big_rev_digits(&i2, &x);

    lc_big_from_u64(&c_big, h->c);
    lc_big_add_sc(&h->p, &i2, &p_plus_i2, &mh->scratch.t4);
    lc_big_add_u64_sc(&i2, 1, &i2_plus_1, &mh->scratch);
    lc_big_mul_sc(&p_plus_i2, &i2_plus_1, &prod, &mh->scratch.t4);
    lc_big_mul_sc(&prod, &c_big, &prod, &mh->scratch.t4);
    lc_big_add_sc(&prod, &i2, &sum, &mh->scratch.t4);
    lc_big_add_sc(&sum, i, &sum2, &mh->scratch.t4);
    lc_status_t st = lc_big_mod_sc(&sum2, &h->intr, out, &mh->scratch);

    lc_big_free(&x); lc_big_free(&i2); lc_big_free(&p_plus_i2); lc_big_free(&i2_plus_1);
    lc_big_free(&c_big); lc_big_free(&prod); lc_big_free(&sum); lc_big_free(&sum2);
    return st;
}

lc_status_t lc_hash_intpr_mulbyte(const lc_hash_t *h, const uint8_t *data, size_t len, lc_big_t *out) {
    lc_hash_t *mh = (lc_hash_t *)h;
    lc_big_t c2, c_big, p_i, i_1, prod, term, sum;
    lc_big_init(&c2); lc_big_init(&c_big); lc_big_init(&p_i);
    lc_big_init(&i_1); lc_big_init(&prod); lc_big_init(&term); lc_big_init(&sum);

    lc_big_from_u64(&c2, (uint64_t)len);
    lc_big_from_u64(&c_big, h->c);

    for (size_t idx = 0; idx < len; idx++) {
        uint64_t b = data[idx];
        lc_big_mul_u64_sc(&c2, 31, &prod, &mh->scratch);
        lc_big_add_u64_sc(&h->p, b, &p_i, &mh->scratch);
        lc_big_from_u64(&i_1, b + 1ULL);
        lc_big_mul_sc(&p_i, &i_1, &term, &mh->scratch.t4);
        lc_big_mul_sc(&term, &c_big, &term, &mh->scratch.t4);
        lc_big_add_sc(&prod, &term, &sum, &mh->scratch.t4);
        lc_big_add_u64_sc(&sum, b, &sum, &mh->scratch);
        lc_big_mod_sc(&sum, &h->intr, &c2, &mh->scratch);
    }
    lc_status_t st = lc_big_clone(out, &c2);
    lc_big_free(&c2); lc_big_free(&c_big); lc_big_free(&p_i);
    lc_big_free(&i_1); lc_big_free(&prod); lc_big_free(&term); lc_big_free(&sum);
    return st;
}

lc_status_t lc_hash_intpr_mulbyte_fold(const lc_hash_t *h, const uint8_t *data, size_t len, lc_big_t *out) {
    lc_hash_t *mh = (lc_hash_t *)h;
    lc_big_t x, i2, p_i2, i2_1, c_big, prod, sum;
    lc_big_init(&x); lc_big_init(&i2); lc_big_init(&p_i2);
    lc_big_init(&i2_1); lc_big_init(&c_big); lc_big_init(&prod); lc_big_init(&sum);

    lc_hash_intpr_mulbyte(h, data, len, &x);
    lc_big_rev_digits(&i2, &x);
    lc_big_from_u64(&c_big, h->c);
    lc_big_add_sc(&h->p, &i2, &p_i2, &mh->scratch.t4);
    lc_big_add_u64_sc(&i2, 1, &i2_1, &mh->scratch);
    lc_big_mul_sc(&p_i2, &i2_1, &prod, &mh->scratch.t4);
    lc_big_mul_sc(&prod, &c_big, &prod, &mh->scratch.t4);
    lc_big_add_sc(&prod, &i2, &sum, &mh->scratch.t4);
    lc_status_t st = lc_big_mod_sc(&sum, &h->intr, out, &mh->scratch);

    lc_big_free(&x); lc_big_free(&i2); lc_big_free(&p_i2);
    lc_big_free(&i2_1); lc_big_free(&c_big); lc_big_free(&prod); lc_big_free(&sum);
    return st;
}

lc_status_t lc_hash_mixstate(const lc_hash_t *h, const lc_big_t *state, const lc_big_t *salt, lc_big_t *out) {
    lc_hash_t *mh = (lc_hash_t *)h;
    lc_big_t s, sh, c_big, prod, sum;
    lc_big_init(&s); lc_big_init(&sh); lc_big_init(&c_big); lc_big_init(&prod); lc_big_init(&sum);

    lc_big_from_u64(&c_big, h->c);
    lc_big_add_sc(state, salt, &sum, &mh->scratch.t4);
    lc_big_mod_sc(&sum, &h->intr, &s, &mh->scratch);

    lc_big_shift_right_sc(&s, h->s1, &sh, &mh->scratch.t4);
    lc_big_add_sc(&s, &sh, &sum, &mh->scratch.t4);
    lc_big_mul_sc(&sum, &c_big, &prod, &mh->scratch.t4);
    lc_big_add_sc(&prod, salt, &sum, &mh->scratch.t4);
    lc_big_mod_sc(&sum, &h->intr, &s, &mh->scratch);

    lc_big_shift_right_sc(&s, h->s2, &sh, &mh->scratch.t4);
    lc_big_add_sc(&s, &sh, &sum, &mh->scratch.t4);
    lc_big_mul_sc(&sum, &h->p, &prod, &mh->scratch.t4);
    lc_status_t st = lc_big_mod_sc(&prod, &h->intr, out, &mh->scratch);

    lc_big_free(&s); lc_big_free(&sh); lc_big_free(&c_big); lc_big_free(&prod); lc_big_free(&sum);
    return st;
}

lc_status_t lc_hash_process(
    const lc_hash_t *h,
    const uint8_t *data,
    size_t len,
    lc_hash_flags_t flags,
    uint8_t *out
) {
    lc_hash_t *mh = (lc_hash_t *)h;
    lc_big_t value, valuef, salt, arg, sh1, sh2, sh3, sum;
    lc_big_t c_big, i_big, ic, base_salt_big, extra_big;
    lc_big_init(&value); lc_big_init(&valuef); lc_big_init(&salt); lc_big_init(&arg);
    lc_big_init(&sh1); lc_big_init(&sh2); lc_big_init(&sh3); lc_big_init(&sum);
    lc_big_init(&c_big); lc_big_init(&i_big); lc_big_init(&ic);
    lc_big_init(&base_salt_big); lc_big_init(&extra_big);

    lc_big_from_u64(&c_big, h->c);
    lc_hash_intpr_mulbyte_fold(h, data, len, &value);
    if (flags.ff) lc_big_clone(&valuef, &value);

    for (int i = 0; i < flags.pl; i++) {
        lc_big_from_u64(&i_big, (uint64_t)i);
        lc_big_mul_sc(&i_big, &c_big, &ic, &mh->scratch.t4);
        lc_big_add_u64_sc(&ic, (uint64_t)flags.digest_size + (uint64_t)flags.pl, &salt, &mh->scratch);
        if (flags.pl_deep) {
            uint64_t extra_arg = (uint64_t)i + (uint64_t)flags.digest_size + (uint64_t)flags.pl + (uint64_t)len;
            lc_big_add_u64_sc(&value, extra_arg, &arg, &mh->scratch);
            lc_hash_intpr_onebyte_fold(h, &arg, &value);
        }
        lc_hash_mixstate(h, &value, &salt, &value);
    }

    for (int i = 0; i < flags.digest_size; i++) {
        lc_big_from_u64(&i_big, (uint64_t)i);
        lc_big_mul_sc(&i_big, &c_big, &ic, &mh->scratch.t4);
        lc_big_add_u64_sc(&ic, 1ULL, &base_salt_big, &mh->scratch);
        if (flags.gen_deep) {
            lc_big_add_u64_sc(&base_salt_big, (uint64_t)flags.digest_size + (uint64_t)flags.pl + (uint64_t)len, &extra_big, &mh->scratch);
            lc_big_add_sc(&value, &extra_big, &arg, &mh->scratch.t4);
            lc_big_add_sc(&arg, &valuef, &arg, &mh->scratch.t4);
            if (flags.gen_deep_fold) lc_hash_intpr_onebyte_fold(h, &arg, &value);
            else lc_hash_intpr_onebyte(h, &arg, &value);
            lc_big_clone(&salt, &base_salt_big);
        } else {
            lc_big_add_sc(&base_salt_big, &valuef, &salt, &mh->scratch.t4);
        }
        lc_hash_mixstate(h, &value, &salt, &value);

        lc_big_shift_right_sc(&value, h->s1, &sh1, &mh->scratch.t4);
        lc_big_shift_right_sc(&value, h->s2, &sh2, &mh->scratch.t4);
        lc_big_shift_right_sc(&value, h->s3, &sh3, &mh->scratch.t4);
        lc_big_add_sc(&value, &sh1, &sum, &mh->scratch.t4);
        lc_big_add_sc(&sum, &sh2, &sum, &mh->scratch.t4);
        lc_big_add_sc(&sum, &sh3, &sum, &mh->scratch.t4);
        uint64_t m = lc_big_divmod_u64(&sum, 256ULL);
        out[i] = (uint8_t)(m & 0xFFULL);
    }

    lc_big_free(&value); lc_big_free(&valuef); lc_big_free(&salt); lc_big_free(&arg);
    lc_big_free(&sh1); lc_big_free(&sh2); lc_big_free(&sh3); lc_big_free(&sum);
    lc_big_free(&c_big); lc_big_free(&i_big); lc_big_free(&ic);
    lc_big_free(&base_salt_big); lc_big_free(&extra_big);
    return LC_OK;
}

/* ---------------- Stream Nesneleri ---------------- */

lc_status_t lc_stream_one_init(lc_stream_one_t *s, lc_hash_t *engine, lc_hash_flags_t flags) {
    memset(s, 0, sizeof(*s));
    s->engine = engine;
    s->digest_size = flags.digest_size; s->pl = flags.pl; s->ff = flags.ff;
    s->pl_deep = flags.pl_deep; s->gen_deep = flags.gen_deep; s->gen_deep_fold = flags.gen_deep_fold;
    s->byteshash_len = (size_t)flags.digest_size;
    s->byteshash = (uint8_t *)malloc(s->byteshash_len);
    if (!s->byteshash) return LC_ERR_ALLOC;
    uint8_t zero = 0;
    return lc_hash_process(engine, &zero, 1, flags, s->byteshash);
}

lc_status_t lc_stream_one_update(lc_stream_one_t *s, const uint8_t *data, size_t len) {
    if (!data || len == 0) return LC_OK;
    lc_hash_flags_t flags = {s->digest_size, s->pl, s->ff, s->pl_deep, s->gen_deep, s->gen_deep_fold};
    uint8_t *tmp = (uint8_t *)malloc(s->byteshash_len + 1);
    if (!tmp) return LC_ERR_ALLOC;
    for (size_t i = 0; i < len; i++) {
        memcpy(tmp, s->byteshash, s->byteshash_len);
        tmp[s->byteshash_len] = data[i];
        lc_status_t st = lc_hash_process(s->engine, tmp, s->byteshash_len + 1, flags, s->byteshash);
        if (st != LC_OK) { free(tmp); return st; }
    }
    free(tmp);
    return LC_OK;
}

lc_status_t lc_stream_one_copy(lc_stream_one_t *dst, const lc_stream_one_t *src) {
    *dst = *src;
    dst->byteshash = (uint8_t *)malloc(src->byteshash_len);
    if (!dst->byteshash) return LC_ERR_ALLOC;
    memcpy(dst->byteshash, src->byteshash, src->byteshash_len);
    return LC_OK;
}

lc_status_t lc_stream_one_reset(lc_stream_one_t *s) {
    lc_hash_flags_t flags = {s->digest_size, s->pl, s->ff, s->pl_deep, s->gen_deep, s->gen_deep_fold};
    uint8_t zero = 0;
    return lc_hash_process(s->engine, &zero, 1, flags, s->byteshash);
}

void lc_stream_one_free(lc_stream_one_t *s) {
    free(s->byteshash);
    s->byteshash = NULL;
}

static lc_status_t lc_stream_multi_recompute(lc_stream_multi_t *s) {
    lc_hash_flags_t flags = {s->digest_size, s->pl, s->ff, s->pl_deep, s->gen_deep, s->gen_deep_fold};
    size_t bsz = (size_t)s->block_size;
    uint8_t *tmp = (uint8_t *)malloc(s->hashmind_len + (s->curbytes_len > bsz ? s->curbytes_len : bsz));
    if (!tmp) return LC_ERR_ALLOC;
    while (s->curbytes_len >= bsz) {
        memcpy(tmp, s->hashmind, s->hashmind_len);
        memcpy(tmp + s->hashmind_len, s->curbytes, bsz);
        lc_status_t st = lc_hash_process(s->engine, tmp, s->hashmind_len + bsz, flags, s->hashmind);
        if (st != LC_OK) { free(tmp); return st; }
        memmove(s->curbytes, s->curbytes + bsz, s->curbytes_len - bsz);
        s->curbytes_len -= bsz;
    }
    memcpy(tmp, s->hashmind, s->hashmind_len);
    if (s->curbytes_len > 0) memcpy(tmp + s->hashmind_len, s->curbytes, s->curbytes_len);
    lc_status_t st = lc_hash_process(s->engine, tmp, s->hashmind_len + s->curbytes_len, flags, s->digest_output);
    free(tmp);
    return st;
}

lc_status_t lc_stream_multi_init(lc_stream_multi_t *s, lc_hash_t *engine, lc_hash_flags_t flags, int block_size) {
    memset(s, 0, sizeof(*s));
    s->engine = engine;
    s->digest_size = flags.digest_size; s->pl = flags.pl; s->ff = flags.ff;
    s->pl_deep = flags.pl_deep; s->gen_deep = flags.gen_deep; s->gen_deep_fold = flags.gen_deep_fold;
    s->block_size = block_size > 0 ? block_size : 64;
    s->hashmind_len = (size_t)flags.digest_size;
    s->digest_output_len = (size_t)flags.digest_size;
    s->hashmind = (uint8_t *)malloc(s->hashmind_len);
    s->digest_output = (uint8_t *)malloc(s->digest_output_len);
    if (!s->hashmind || !s->digest_output) return LC_ERR_ALLOC;
    uint8_t zero = 0;
    lc_status_t st = lc_hash_process(engine, &zero, 1, flags, s->hashmind);
    if (st == LC_OK) memcpy(s->digest_output, s->hashmind, s->digest_output_len);
    return st;
}

lc_status_t lc_stream_multi_update(lc_stream_multi_t *s, const uint8_t *data, size_t len) {
    if (!data || len == 0) return LC_OK;
    size_t need = s->curbytes_len + len;
    if (need > s->curbytes_cap) {
        size_t ncap = need * 2;
        uint8_t *p = (uint8_t *)realloc(s->curbytes, ncap);
        if (!p) return LC_ERR_ALLOC;
        s->curbytes = p;
        s->curbytes_cap = ncap;
    }
    memcpy(s->curbytes + s->curbytes_len, data, len);
    s->curbytes_len += len;
    return lc_stream_multi_recompute(s);
}

lc_status_t lc_stream_multi_copy(lc_stream_multi_t *dst, const lc_stream_multi_t *src) {
    *dst = *src;
    dst->hashmind = (uint8_t *)malloc(src->hashmind_len);
    dst->digest_output = (uint8_t *)malloc(src->digest_output_len);
    dst->curbytes = src->curbytes_len ? (uint8_t *)malloc(src->curbytes_len) : NULL;
    if (!dst->hashmind || !dst->digest_output || (src->curbytes_len && !dst->curbytes)) return LC_ERR_ALLOC;
    memcpy(dst->hashmind, src->hashmind, src->hashmind_len);
    memcpy(dst->digest_output, src->digest_output, src->digest_output_len);
    if (src->curbytes_len) memcpy(dst->curbytes, src->curbytes, src->curbytes_len);
    dst->curbytes_cap = src->curbytes_len;
    return LC_OK;
}

lc_status_t lc_stream_multi_reset(lc_stream_multi_t *s) {
    s->curbytes_len = 0;
    lc_hash_flags_t flags = {s->digest_size, s->pl, s->ff, s->pl_deep, s->gen_deep, s->gen_deep_fold};
    uint8_t zero = 0;
    lc_status_t st = lc_hash_process(s->engine, &zero, 1, flags, s->hashmind);
    if (st == LC_OK) memcpy(s->digest_output, s->hashmind, s->digest_output_len);
    return st;
}

void lc_stream_multi_free(lc_stream_multi_t *s) {
    free(s->hashmind); free(s->digest_output); free(s->curbytes);
    s->hashmind = NULL; s->digest_output = NULL; s->curbytes = NULL;
}

/* ---------------- Zaman & LeRandom ---------------- */

static uint64_t lc_time_ns(void) {
#if defined(_WIN32)
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    uint64_t t = (((uint64_t)ft.dwHighDateTime) << 32) | ft.dwLowDateTime;
    return (t - 116444736000000000ULL) * 100ULL;
#else
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
#endif
}

static uint64_t lc_perf_ns(void) {
#if defined(_WIN32)
    LARGE_INTEGER freq, cnt;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&cnt);
    return (uint64_t)((cnt.QuadPart * 1000000000.0) / (double)freq.QuadPart);
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
#endif
}

static void lc_sync_tag(lc_random_t *r) {
    r->tag_len = (size_t)snprintf(
        (char *)r->tag, sizeof(r->tag),
        "%d:%d:%d:%d:%d:%d",
        r->digest_size, r->pl, r->ff ? 1 : 0, r->pl_deep ? 1 : 0, r->gen_deep ? 1 : 0, r->gen_deep_fold ? 1 : 0
    );
}

static lc_status_t lc_random_reset_chain(lc_random_t *r) {
    char src[256];
    int n = r->customseed
        ? snprintf(src, sizeof(src), "seed:%lld:%.*s", (long long)r->seed, (int)r->tag_len, (const char *)r->tag)
        : snprintf(src, sizeof(src), "auto:%.6f:%llu:%.*s", r->start, (unsigned long long)lc_time_ns(), (int)r->tag_len, (const char *)r->tag);
    lc_hash_flags_t flags = {r->digest_size, r->pl > 1 ? r->pl : 1, 1, r->pl_deep, 1, 0};
    free(r->chain);
    r->chain_len = (size_t)r->digest_size;
    r->chain = (uint8_t *)malloc(r->chain_len);
    if (!r->chain) return LC_ERR_ALLOC;
    return lc_hash_process(r->engine, (const uint8_t *)src, (size_t)n, flags, r->chain);
}

static lc_status_t lc_random_mix_chain(lc_random_t *r) {
    uint8_t u[8];
    for (int i = 0; i < 8; i++) u[7 - i] = (uint8_t)((r->customusage >> (i * 8)) & 0xFFU);
    size_t slen = r->chain_len + 3 + 8 + 1 + r->tag_len + (r->customseed ? 0 : 8);
    uint8_t *src = (uint8_t *)malloc(slen);
    if (!src) return LC_ERR_ALLOC;
    size_t o = 0;
    memcpy(src + o, r->chain, r->chain_len); o += r->chain_len;
    memcpy(src + o, "|m|", 3); o += 3;
    memcpy(src + o, u, 8); o += 8;
    src[o++] = '|';
    memcpy(src + o, r->tag, r->tag_len); o += r->tag_len;
    if (!r->customseed) {
        uint64_t p = lc_perf_ns();
        for (int i = 0; i < 8; i++) src[o + 7 - i] = (uint8_t)((p >> (i * 8)) & 0xFFU);
        o += 8;
    }
    lc_hash_flags_t flags = {r->digest_size, r->pl > 1 ? r->pl : 1, 1, r->pl_deep, 1, 0};
    lc_status_t st = lc_hash_process(r->engine, src, o, flags, r->chain);
    free(src);
    return st;
}

lc_status_t lc_random_init(lc_random_t *r, lc_hash_t *engine, lc_hash_flags_t flags, int reseed_every, int min_block) {
    memset(r, 0, sizeof(*r));
    r->engine = engine;
    r->digest_size = flags.digest_size > 0 ? flags.digest_size : 32;
    r->pl = flags.pl; r->ff = flags.ff; r->pl_deep = flags.pl_deep;
    r->gen_deep = flags.gen_deep; r->gen_deep_fold = flags.gen_deep_fold;
    r->reseed_every = reseed_every > 0 ? reseed_every : 64;
    r->min_block = min_block > r->digest_size ? min_block : r->digest_size;
    r->start = (double)lc_time_ns() / 1e9;
    lc_sync_tag(r);
    return lc_random_reset_chain(r);
}

void lc_random_free(lc_random_t *r) {
    free(r->chain); free(r->buf);
    r->chain = NULL; r->buf = NULL;
}

lc_status_t lc_random_set_profile(lc_random_t *r, lc_hash_flags_t flags) {
    r->digest_size = flags.digest_size > 0 ? flags.digest_size : 32;
    r->pl = flags.pl; r->ff = flags.ff; r->pl_deep = flags.pl_deep;
    r->gen_deep = flags.gen_deep; r->gen_deep_fold = flags.gen_deep_fold;
    if (r->min_block < r->digest_size) r->min_block = r->digest_size;
    lc_sync_tag(r);
    r->buf_len = 0; r->pos = 0;
    return lc_random_reset_chain(r);
}

lc_status_t lc_random_setseed(lc_random_t *r, int has_seed, int64_t seed) {
    r->customseed = has_seed ? 1 : 0;
    r->seed = has_seed ? seed : 0;
    r->customusage = 0;
    r->buf_len = 0; r->pos = 0;
    return lc_random_reset_chain(r);
}

static lc_status_t lc_random_refill(lc_random_t *r, int n) {
    int ds = r->digest_size;
    int cap = (n < 0) ? r->min_block : (n >= ds ? n : ds);
    r->customusage++;
    uint8_t u[8];
    for (int i = 0; i < 8; i++) u[7 - i] = (uint8_t)((r->customusage >> (i * 8)) & 0xFFU);

    uint8_t t_bytes[16] = {0};
    if (!r->customseed) {
        uint64_t t = lc_time_ns();
        for (int i = 0; i < 8; i++) t_bytes[15 - i] = (uint8_t)((t >> (i * 8)) & 0xFFU);
    }
    size_t sep_len = r->customseed ? 3 : 19;
    size_t slen = r->chain_len + sep_len + 8 + 1 + r->tag_len;
    uint8_t *src = (uint8_t *)malloc(slen);
    if (!src) return LC_ERR_ALLOC;
    size_t o = 0;
    memcpy(src + o, r->chain, r->chain_len); o += r->chain_len;
    if (r->customseed) {
        memcpy(src + o, "|s|", 3); o += 3;
    } else {
        memcpy(src + o, "|t|", 3); o += 3;
        memcpy(src + o, t_bytes, 16); o += 16;
    }
    memcpy(src + o, u, 8); o += 8;
    src[o++] = '|';
    memcpy(src + o, r->tag, r->tag_len); o += r->tag_len;

    size_t raw_len = (size_t)(cap + ds);
    uint8_t *raw = (uint8_t *)malloc(raw_len);
    if (!raw) { free(src); return LC_ERR_ALLOC; }
    lc_hash_flags_t flags = {cap + ds, r->pl, r->ff, r->pl_deep, r->gen_deep, r->gen_deep_fold};
    lc_status_t st = lc_hash_process(r->engine, src, o, flags, raw);
    free(src);
    if (st != LC_OK) { free(raw); return st; }
    free(r->buf);
    r->buf = raw;
    r->buf_len = (size_t)cap;
    memcpy(r->chain, raw + cap, (size_t)ds);
    r->chain_len = (size_t)ds;
    r->pos = 0;
    if ((r->customusage % (uint64_t)r->reseed_every) == 0) st = lc_random_mix_chain(r);
    return st;
}

lc_status_t lc_random_randbytes(lc_random_t *r, size_t n, uint8_t *out) {
    if (n == 0) return LC_OK;
    size_t got = 0;
    if (r->pos < r->buf_len) {
        size_t avail = r->buf_len - r->pos;
        size_t take = avail < n ? avail : n;
        memcpy(out, r->buf + r->pos, take);
        r->pos += take; got += take;
    }
    while (got < n) {
        size_t need = n - got;
        int req = (need >= (size_t)r->min_block) ? (int)need : r->min_block;
        lc_status_t st = lc_random_refill(r, req);
        if (st != LC_OK) return st;
        size_t take = need < r->buf_len ? need : r->buf_len;
        memcpy(out + got, r->buf, take);
        r->pos = take; got += take;
    }
    return LC_OK;
}

lc_status_t lc_random_randbytes_hex(lc_random_t *r, size_t n, char *out_hex) {
    uint8_t *tmp = (uint8_t *)malloc(n ? n : 1);
    if (!tmp) return LC_ERR_ALLOC;
    lc_status_t st = lc_random_randbytes(r, n, tmp);
    if (st == LC_OK) {
        static const char hex[] = "0123456789abcdef";
        for (size_t i = 0; i < n; i++) {
            out_hex[i * 2] = hex[(tmp[i] >> 4) & 0x0F];
            out_hex[i * 2 + 1] = hex[tmp[i] & 0x0F];
        }
        out_hex[n * 2] = '\0';
    }
    free(tmp);
    return st;
}

lc_status_t lc_random_token_bytes(lc_random_t *r, size_t n, uint8_t *out) {
    return lc_random_randbytes(r, n, out);
}

lc_status_t lc_random_getrandbits(lc_random_t *r, int k, lc_big_t *out) {
    if (k < 0) return LC_ERR_INVALID_ARG;
    if (k == 0) return lc_big_from_u64(out, 0);
    size_t nbytes = (size_t)((k + 7) >> 3);
    uint8_t *raw = (uint8_t *)malloc(nbytes);
    if (!raw) return LC_ERR_ALLOC;
    lc_status_t st = lc_random_randbytes(r, nbytes, raw);
    if (st != LC_OK) { free(raw); return st; }
    lc_big_t v, tmp;
    lc_big_init(&v); lc_big_init(&tmp);
    lc_big_from_bytes_be(&v, raw, nbytes);
    free(raw);
    int ex = (int)(nbytes << 3) - k;
    st = lc_big_shift_right_sc(&v, ex, out, &tmp);
    lc_big_free(&v); lc_big_free(&tmp);
    return st;
}

double lc_random_uniform01(lc_random_t *r) {
    lc_big_t b;
    lc_big_init(&b);
    lc_random_getrandbits(r, 53, &b);
    uint64_t v = (b.len > 0) ? b.limbs[0] : 0ULL;
    lc_big_free(&b);
    return (double)v / 9007199254740992.0;
}

double lc_random_uniform(lc_random_t *r, double a, double b) {
    return a + (b - a) * lc_random_uniform01(r);
}

lc_status_t lc_random_randint(lc_random_t *r, int64_t a, int64_t b, int64_t *out) {
    if (a > b) return LC_ERR_INVALID_ARG;
    uint64_t span = (uint64_t)(b - a) + 1ULL;
    int bits = 0;
    uint64_t t = span;
    while (t) { bits++; t >>= 1; }
    lc_big_t rb;
    lc_big_init(&rb);
    lc_random_getrandbits(r, bits, &rb);
    uint64_t rv = rb.len ? rb.limbs[0] : 0ULL;
    int guard = 0;
    while (rv >= span) {
        lc_random_getrandbits(r, bits, &rb);
        rv = rb.len ? rb.limbs[0] : 0ULL;
        if (++guard > 64) { rv %= span; break; }
    }
    lc_big_free(&rb);
    *out = a + (int64_t)rv;
    return LC_OK;
}

lc_status_t lc_random_randrange(lc_random_t *r, int64_t start, int has_stop, int64_t stop, int64_t step, int64_t *out) {
    if (!has_stop) {
        if (start <= 0) return LC_ERR_INVALID_ARG;
        return lc_random_randint(r, 0, start - 1, out);
    }
    if (step == 0) return LC_ERR_INVALID_ARG;
    if (step > 0) {
        if (start >= stop) return LC_ERR_INVALID_ARG;
        int64_t n = (stop - start + step - 1) / step;
        int64_t idx = 0;
        lc_status_t st = lc_random_randint(r, 0, n - 1, &idx);
        if (st == LC_OK) *out = start + step * idx;
        return st;
    }
    if (start <= stop) return LC_ERR_INVALID_ARG;
    int64_t s = -step;
    int64_t n = (start - stop + s - 1) / s;
    int64_t idx = 0;
    lc_status_t st = lc_random_randint(r, 0, n - 1, &idx);
    if (st == LC_OK) *out = start - s * idx;
    return st;
}

static double lc_unit_u(lc_random_t *r) {
    double u = lc_random_uniform01(r);
    if (u > 1e-15 && u < 1.0) return u;
    for (int g = 0; g < 64; g++) {
        u = lc_random_uniform01(r);
        if (u > 1e-15 && u < 1.0) return u;
    }
    return 0.5;
}

double lc_random_gauss(lc_random_t *r, double mu, double sigma) {
    double u1 = lc_unit_u(r);
    double u2 = lc_random_uniform01(r);
    double z0 = sqrt(-2.0 * log(u1)) * cos(2.0 * M_PI * u2);
    return mu + sigma * z0;
}

double lc_random_normalvariate(lc_random_t *r, double mu, double sigma) {
    return lc_random_gauss(r, mu, sigma);
}

lc_status_t lc_random_expovariate(lc_random_t *r, double lambd, double *out) {
    if (!isfinite(lambd) || lambd <= 0.0) return LC_ERR_INVALID_ARG;
    *out = -log(lc_unit_u(r)) / lambd;
    return LC_OK;
}

double lc_random_triangular(lc_random_t *r, double low, double high, int has_mode, double mode) {
    double u = lc_random_uniform01(r);
    if (high == low) return low;
    double c = has_mode ? (mode - low) / (high - low) : 0.5;
    if (c < 0.0) c = 0.0;
    else if (c > 1.0) c = 1.0;
    if (u <= c) return low + (high - low) * sqrt(u * c);
    return high - (high - low) * sqrt((1.0 - u) * (1.0 - c));
}

static double lc_gamma_draw(lc_random_t *r, double k) {
    double scale = 1.0;
    while (k < 1.0) { scale *= pow(lc_unit_u(r), 1.0 / k); k += 1.0; }
    double d = k - 1.0 / 3.0;
    double c = 1.0 / sqrt(9.0 * d);
    for (int g = 0; g < 129; g++) {
        double x = lc_random_gauss(r, 0.0, 1.0);
        double v = 1.0 + c * x;
        if (v <= 0.0) continue;
        v = v * v * v;
        double u = lc_random_uniform01(r);
        double x2 = x * x;
        if (u < 1.0 - 0.0331 * x2 * x2) return scale * d * v;
        if (u > 1e-15 && u < 1.0 && log(u) < 0.5 * x2 + d * (1.0 - v + log(v))) return scale * d * v;
    }
    return scale * d;
}

lc_status_t lc_random_betavariate(lc_random_t *r, double alpha, double beta, double *out) {
    if (!isfinite(alpha) || !isfinite(beta) || alpha <= 0.0 || beta <= 0.0) return LC_ERR_INVALID_ARG;
    double ga = lc_gamma_draw(r, alpha);
    double gb = lc_gamma_draw(r, beta);
    double denom = ga + gb;
    *out = (denom == 0.0) ? 0.0 : (ga / denom);
    return LC_OK;
}

lc_status_t lc_random_paretovariate(lc_random_t *r, double alpha, double *out) {
    if (!isfinite(alpha) || alpha <= 0.0) return LC_ERR_INVALID_ARG;
    *out = 1.0 / pow(lc_unit_u(r), 1.0 / alpha);
    return LC_OK;
}

double lc_random_vonmisesvariate(lc_random_t *r, double mu, double kappa) {
    double tau = 2.0 * M_PI;
    if (!isfinite(kappa) || kappa <= 1e-6) return lc_random_uniform(r, 0.0, tau);
    if (kappa > 1e6) return fmod(mu, tau);
    double s = 0.5 / kappa;
    double rr = s + sqrt(1.0 + s * s);
    double f = 0.0;
    for (int g = 0; g < 129; g++) {
        double u1 = lc_random_uniform01(r);
        double z = cos(M_PI * u1);
        double d = z / (rr + z);
        double u2 = lc_random_uniform01(r);
        if (u2 < 1.0 - d * d || u2 <= 0.0) {
            double q = 1.0 / rr;
            f = (q + z) / (1.0 + q * z);
            break;
        }
    }
    double sign = (lc_random_uniform01(r) > 0.5) ? 1.0 : -1.0;
    if (f < -1.0) f = -1.0;
    else if (f > 1.0) f = 1.0;
    double res = fmod(mu + sign * acos(f), tau);
    return res < 0.0 ? res + tau : res;
}

lc_status_t lc_random_urandom(lc_random_t *r, size_t n, uint8_t *out) {
    if (n == 0) return LC_OK;
    int step_size = r->digest_size > 32 ? r->digest_size : 32;
    int pl = r->pl < 1 ? 1 : r->pl;
    size_t offset = 0;
    uint32_t step = 0;

    while (offset < n) {
        r->customusage++;
        step++;
        int chunk = (int)(n - offset) < step_size ? (int)(n - offset) : step_size;
        uint8_t u[8];
        for (int i = 0; i < 8; i++) u[7 - i] = (uint8_t)((r->customusage >> (i * 8)) & 0xFFU);

        uint8_t *src = NULL;
        size_t slen = 0;
        if (r->customseed) {
            slen = r->chain_len + 4 + 8 + 1 + r->tag_len + 4;
            src = (uint8_t *)malloc(slen);
            if (!src) return LC_ERR_ALLOC;
            size_t o = 0;
            memcpy(src + o, r->chain, r->chain_len); o += r->chain_len;
            memcpy(src + o, "|us|", 4); o += 4;
            memcpy(src + o, u, 8); o += 8;
            src[o++] = '|';
            memcpy(src + o, r->tag, r->tag_len); o += r->tag_len;
            for (int i = 0; i < 4; i++) src[o + 3 - i] = (uint8_t)((step >> (i * 8)) & 0xFFU);
        } else {
            uint64_t t_ns = lc_time_ns();
            uint64_t p_ns = lc_perf_ns();
            uint64_t jitter = (p_ns ^ (t_ns >> 7) ^ ((uint64_t)step * 0x9E3779B97F4A7C15ULL)) * r->engine->c;
            slen = r->chain_len + 4 + 16 + 16 + 8 + 1 + r->tag_len;
            src = (uint8_t *)malloc(slen);
            if (!src) return LC_ERR_ALLOC;
            size_t o = 0;
            memcpy(src + o, r->chain, r->chain_len); o += r->chain_len;
            memcpy(src + o, "|ut|", 4); o += 4;
            memset(src + o, 0, 8);
            for (int i = 0; i < 8; i++) src[o + 15 - i] = (uint8_t)((t_ns >> (i * 8)) & 0xFFU);
            o += 16;
            memset(src + o, 0, 8);
            for (int i = 0; i < 8; i++) src[o + 15 - i] = (uint8_t)((jitter >> (i * 8)) & 0xFFU);
            o += 16;
            memcpy(src + o, u, 8); o += 8;
            src[o++] = '|';
            memcpy(src + o, r->tag, r->tag_len);
        }

        uint8_t *block = (uint8_t *)malloc((size_t)chunk);
        if (!block) { free(src); return LC_ERR_ALLOC; }
        lc_hash_flags_t flags = {chunk, pl, 1, r->pl_deep, 1, r->gen_deep_fold};
        lc_status_t st = lc_hash_process(r->engine, src, slen, flags, block);
        free(src);
        if (st != LC_OK) { free(block); return st; }

        memcpy(out + offset, block, (size_t)chunk);
        size_t mix_len = (size_t)chunk < r->chain_len ? (size_t)chunk : r->chain_len;
        size_t mlen = r->chain_len + mix_len + 8;
        uint8_t *msrc = (uint8_t *)malloc(mlen);
        if (!msrc) { free(block); return LC_ERR_ALLOC; }
        memcpy(msrc, r->chain, r->chain_len);
        memcpy(msrc + r->chain_len, block, mix_len);
        memcpy(msrc + r->chain_len + mix_len, u, 8);
        lc_hash_flags_t mflags = {r->digest_size, 1, 1, 0, 0, 0};
        st = lc_hash_process(r->engine, msrc, mlen, mflags, r->chain);
        free(msrc); free(block);
        if (st != LC_OK) return st;
        offset += (size_t)chunk;
    }
    return LC_OK;
}

/* ---------------- LeCatchu_Engine ---------------- */

lc_status_t lc_engine_init(lc_engine_t *e, int masksteps) {
    memset(e, 0, sizeof(*e));
    e->version = LC_VERSION;
    e->hash_digest_size = 32; e->hash_pl = 1; e->hash_ff = 1;
    e->hash_pl_deep = 1; e->hash_gen_deep = 1; e->hash_gen_deep_fold = 0;
    e->hash_stream_base = 16;

    lc_status_t st = lc_hash_init(&e->hash_engine, masksteps, "26874162980237961996882280910979", 6364136223846793007ULL);
    if (st != LC_OK) return st;
    lc_hash_flags_t rflags = {32, 1, 1, 1, 1, 0};
    return lc_random_init(&e->random_engine, &e->hash_engine, rflags, 64, 64);
}

void lc_engine_free(lc_engine_t *e) {
    lc_random_free(&e->random_engine);
    lc_hash_free(&e->hash_engine);
}

lc_status_t lc_engine_process_hash(lc_engine_t *e, const uint8_t *data, size_t len, uint8_t *out) {
    lc_hash_flags_t flags = {e->hash_digest_size, e->hash_pl, e->hash_ff, e->hash_pl_deep, e->hash_gen_deep, e->hash_gen_deep_fold};
    return lc_hash_process(&e->hash_engine, data, len, flags, out);
}

static lc_status_t lc_hash_stream_next_byte_mod256(
    lc_engine_t *e, const uint8_t *key_first, size_t key_first_len,
    uint8_t *key_now, int interval, uint64_t *step, uint8_t *out_byte
) {
    lc_hash_flags_t flags = {e->hash_digest_size, e->hash_pl, e->hash_ff, e->hash_pl_deep, e->hash_gen_deep, e->hash_gen_deep_fold};
    size_t ds = (size_t)e->hash_digest_size;
    if (interval == 1 || (*step % (uint64_t)interval) == 0) {
        size_t tlen = key_first_len + ds;
        uint8_t *tmp = (uint8_t *)malloc(tlen);
        if (!tmp) return LC_ERR_ALLOC;
        memcpy(tmp, key_first, key_first_len);
        memcpy(tmp + key_first_len, key_now, ds);
        lc_status_t st = lc_hash_process(&e->hash_engine, tmp, tlen, flags, key_now);
        free(tmp);
        if (st != LC_OK) return st;
    }
    (*step)++;
    *out_byte = key_now[ds - 1];
    return LC_OK;
}

static lc_status_t lc_engine_raw_codec(
    lc_engine_t *e, const uint8_t *data, size_t len, const uint8_t *key, size_t key_len,
    int interval, int decrypt, uint8_t *out
) {
    if (len == 0) return LC_OK;
    lc_hash_flags_t flags = {e->hash_digest_size, e->hash_pl, e->hash_ff, e->hash_pl_deep, e->hash_gen_deep, e->hash_gen_deep_fold};
    size_t ds = (size_t)e->hash_digest_size;
    uint8_t *key_first = (uint8_t *)malloc(ds);
    uint8_t *key_now = (uint8_t *)malloc(ds);
    if (!key_first || !key_now) { free(key_first); free(key_now); return LC_ERR_ALLOC; }
    lc_status_t st = lc_hash_process(&e->hash_engine, key, key_len, flags, key_first);
    if (st != LC_OK) { free(key_first); free(key_now); return st; }
    memcpy(key_now, key_first, ds);
    uint64_t step = (interval == 1) ? 0 : (uint64_t)interval;
    for (size_t i = 0; i < len; i++) {
        uint8_t ks = 0;
        st = lc_hash_stream_next_byte_mod256(e, key_first, ds, key_now, interval, &step, &ks);
        if (st != LC_OK) { free(key_first); free(key_now); return st; }
        out[i] = decrypt ? (uint8_t)((data[i] - ks) & 0xFFU) : (uint8_t)((data[i] + ks) & 0xFFU);
    }
    free(key_first); free(key_now);
    return LC_OK;
}

lc_status_t lc_engine_raw_encrypt(lc_engine_t *e, const uint8_t *data, size_t len, const uint8_t *key, size_t key_len, int interval, uint8_t *out) {
    return lc_engine_raw_codec(e, data, len, key, key_len, interval, 0, out);
}

lc_status_t lc_engine_raw_decrypt(lc_engine_t *e, const uint8_t *data, size_t len, const uint8_t *key, size_t key_len, int interval, uint8_t *out) {
    return lc_engine_raw_codec(e, data, len, key, key_len, interval, 1, out);
}

lc_status_t lc_engine_addiv(lc_engine_t *e, const uint8_t *data, size_t len, size_t iv_len, int interval, uint8_t **out, size_t *out_len) {
    uint8_t *iv = (uint8_t *)malloc(iv_len ? iv_len : 1);
    uint8_t *enc = (uint8_t *)malloc(len ? len : 1);
    if (!iv || !enc) { free(iv); free(enc); return LC_ERR_ALLOC; }
    lc_status_t st = lc_random_urandom(&e->random_engine, iv_len, iv);
    if (st == LC_OK) st = lc_engine_raw_encrypt(e, data, len, iv, iv_len, interval, enc);
    if (st != LC_OK) { free(iv); free(enc); return st; }
    *out_len = iv_len + len;
    *out = (uint8_t *)malloc(*out_len ? *out_len : 1);
    if (!*out) { free(iv); free(enc); return LC_ERR_ALLOC; }
    memcpy(*out, iv, iv_len);
    memcpy(*out + iv_len, enc, len);
    free(iv); free(enc);
    return LC_OK;
}

lc_status_t lc_engine_deliv(lc_engine_t *e, const uint8_t *data, size_t len, size_t iv_len, int interval, uint8_t **out, size_t *out_len) {
    if (len < iv_len) return LC_ERR_INVALID_ARG;
    *out_len = len - iv_len;
    *out = (uint8_t *)malloc(*out_len ? *out_len : 1);
    if (!*out) return LC_ERR_ALLOC;
    return lc_engine_raw_decrypt(e, data + iv_len, *out_len, data, iv_len, interval, *out);
}

lc_status_t lc_engine_addla(lc_engine_t *e, const uint8_t *data, size_t len, size_t maxlength, uint8_t **out, size_t *out_len) {
    int64_t pad = 1;
    lc_status_t st = lc_random_randint(&e->random_engine, 1, (int64_t)maxlength, &pad);
    if (st != LC_OK) return st;
    *out_len = (size_t)pad + 1 + len;
    *out = (uint8_t *)malloc(*out_len);
    if (!*out) return LC_ERR_ALLOC;
    memset(*out, 0, (size_t)pad);
    (*out)[pad] = 0xFF;
    memcpy(*out + pad + 1, data, len);
    return LC_OK;
}

lc_status_t lc_engine_della(const uint8_t *data, size_t len, uint8_t **out, size_t *out_len) {
    size_t i = 0;
    while (i < len && data[i] == 0) i++;
    if (i == 0 || i >= len || data[i] != 0xFF) return LC_ERR_ANCHOR;
    *out_len = len - (i + 1);
    *out = (uint8_t *)malloc(*out_len ? *out_len : 1);
    if (!*out) return LC_ERR_ALLOC;
    if (*out_len) memcpy(*out, data + i + 1, *out_len);
    return LC_OK;
}

static int lc_ct_memeq(const uint8_t *a, const uint8_t *b, size_t n) {
    uint8_t diff = 0;
    for (size_t i = 0; i < n; i++) diff |= (uint8_t)(a[i] ^ b[i]);
    return diff == 0;
}

lc_status_t lc_engine_addmac(lc_engine_t *e, const uint8_t *data, size_t len, const uint8_t *key, size_t key_len, size_t mac_len, uint8_t **out, size_t *out_len) {
    size_t ds = (size_t)e->hash_digest_size;
    size_t kd_len = key_len + len;
    uint8_t *kd = (uint8_t *)malloc(kd_len ? kd_len : 1);
    uint8_t *h1 = (uint8_t *)malloc(ds);
    uint8_t *h2 = (uint8_t *)malloc(ds);
    if (!kd || !h1 || !h2) { free(kd); free(h1); free(h2); return LC_ERR_ALLOC; }
    memcpy(kd, key, key_len);
    if (len) memcpy(kd + key_len, data, len);
    lc_status_t st = lc_engine_process_hash(e, kd, kd_len, h1);
    if (st == LC_OK) st = lc_engine_process_hash(e, h1, ds, h2);
    free(kd); free(h1);
    if (st != LC_OK) { free(h2); return st; }
    *out_len = mac_len + len;
    *out = (uint8_t *)malloc(*out_len ? *out_len : 1);
    if (!*out) { free(h2); return LC_ERR_ALLOC; }
    memcpy(*out, h2, mac_len);
    if (len) memcpy(*out + mac_len, data, len);
    free(h2);
    return LC_OK;
}

lc_status_t lc_engine_delmac(lc_engine_t *e, const uint8_t *data, size_t len, const uint8_t *key, size_t key_len, size_t mac_len, uint8_t **out, size_t *out_len) {
    if (len < mac_len) return LC_ERR_MAC;
    const uint8_t *org = data + mac_len;
    size_t org_len = len - mac_len;
    size_t ds = (size_t)e->hash_digest_size;
    size_t kd_len = key_len + org_len;
    uint8_t *kd = (uint8_t *)malloc(kd_len ? kd_len : 1);
    uint8_t *h1 = (uint8_t *)malloc(ds);
    uint8_t *h2 = (uint8_t *)malloc(ds);
    if (!kd || !h1 || !h2) { free(kd); free(h1); free(h2); return LC_ERR_ALLOC; }
    memcpy(kd, key, key_len);
    if (org_len) memcpy(kd + key_len, org, org_len);
    lc_status_t st = lc_engine_process_hash(e, kd, kd_len, h1);
    if (st == LC_OK) st = lc_engine_process_hash(e, h1, ds, h2);
    free(kd); free(h1);
    if (st != LC_OK) { free(h2); return st; }
    if (!lc_ct_memeq(data, h2, mac_len)) { free(h2); return LC_ERR_MAC; }
    free(h2);
    *out_len = org_len;
    *out = (uint8_t *)malloc(org_len ? org_len : 1);
    if (!*out) return LC_ERR_ALLOC;
    if (org_len) memcpy(*out, org, org_len);
    return LC_OK;
}

lc_status_t lc_engine_encrypt(lc_engine_t *e, const uint8_t *data, size_t len, const uint8_t *key, size_t key_len, int interval, const uint8_t *salt, size_t salt_len, uint8_t **out, size_t *out_len) {
    uint8_t *s = (uint8_t *)malloc(salt_len ? salt_len : 1);
    if (!s) return LC_ERR_ALLOC;
    if (salt) memcpy(s, salt, salt_len);
    else {
        lc_status_t st = lc_random_urandom(&e->random_engine, salt_len, s);
        if (st != LC_OK) { free(s); return st; }
    }
    size_t ks_len = key_len + salt_len;
    uint8_t *ks = (uint8_t *)malloc(ks_len ? ks_len : 1);
    uint8_t *enc = (uint8_t *)malloc(len ? len : 1);
    if (!ks || !enc) { free(s); free(ks); free(enc); return LC_ERR_ALLOC; }
    memcpy(ks, key, key_len);
    memcpy(ks + key_len, s, salt_len);
    lc_status_t st = lc_engine_raw_encrypt(e, data, len, ks, ks_len, interval, enc);
    free(ks);
    if (st != LC_OK) { free(s); free(enc); return st; }
    *out_len = salt_len + len;
    *out = (uint8_t *)malloc(*out_len ? *out_len : 1);
    if (!*out) { free(s); free(enc); return LC_ERR_ALLOC; }
    memcpy(*out, s, salt_len);
    memcpy(*out + salt_len, enc, len);
    free(s); free(enc);
    return LC_OK;
}

lc_status_t lc_engine_decrypt(lc_engine_t *e, const uint8_t *data, size_t len, const uint8_t *key, size_t key_len, int interval, size_t salt_len, uint8_t **out, size_t *out_len) {
    if (len < salt_len) return LC_ERR_INVALID_ARG;
    size_t ks_len = key_len + salt_len;
    uint8_t *ks = (uint8_t *)malloc(ks_len ? ks_len : 1);
    if (!ks) return LC_ERR_ALLOC;
    memcpy(ks, key, key_len);
    memcpy(ks + key_len, data, salt_len);
    *out_len = len - salt_len;
    *out = (uint8_t *)malloc(*out_len ? *out_len : 1);
    if (!*out) { free(ks); return LC_ERR_ALLOC; }
    lc_status_t st = lc_engine_raw_decrypt(e, data + salt_len, *out_len, ks, ks_len, interval, *out);
    free(ks);
    return st;
}

lc_status_t lc_engine_encrypt_full(lc_engine_t *e, const uint8_t *data, size_t len, const uint8_t *key, size_t key_len, lc_envelope_opts_t opts, uint8_t **out, size_t *out_len) {
    uint8_t *cur = (uint8_t *)malloc(len ? len : 1);
    if (!cur) return LC_ERR_ALLOC;
    if (len) memcpy(cur, data, len);
    size_t cur_len = len;
    lc_status_t st = LC_OK;

    if (opts.mac) {
        uint8_t *next = NULL; size_t next_len = 0;
        st = lc_engine_addmac(e, cur, cur_len, key, key_len, opts.mac_length, &next, &next_len);
        free(cur); if (st != LC_OK) return st;
        cur = next; cur_len = next_len;
    }
    if (opts.la) {
        uint8_t *next = NULL; size_t next_len = 0;
        st = lc_engine_addla(e, cur, cur_len, opts.la_maxlength, &next, &next_len);
        free(cur); if (st != LC_OK) return st;
        cur = next; cur_len = next_len;
    }
    if (opts.iv) {
        uint8_t *next = NULL; size_t next_len = 0;
        st = lc_engine_addiv(e, cur, cur_len, opts.ivlength, opts.ivinterval, &next, &next_len);
        free(cur); if (st != LC_OK) return st;
        cur = next; cur_len = next_len;
    }
    st = lc_engine_encrypt(e, cur, cur_len, key, key_len, opts.interval, opts.salt, opts.saltlength, out, out_len);
    free(cur);
    return st;
}

lc_status_t lc_engine_decrypt_full(lc_engine_t *e, const uint8_t *data, size_t len, const uint8_t *key, size_t key_len, lc_envelope_opts_t opts, uint8_t **out, size_t *out_len) {
    uint8_t *cur = NULL; size_t cur_len = 0;
    lc_status_t st = lc_engine_decrypt(e, data, len, key, key_len, opts.interval, opts.saltlength, &cur, &cur_len);
    if (st != LC_OK) return st;

    if (opts.iv) {
        uint8_t *next = NULL; size_t next_len = 0;
        st = lc_engine_deliv(e, cur, cur_len, opts.ivlength, opts.ivinterval, &next, &next_len);
        free(cur); if (st != LC_OK) return st;
        cur = next; cur_len = next_len;
    }
    if (opts.la) {
        uint8_t *next = NULL; size_t next_len = 0;
        st = lc_engine_della(cur, cur_len, &next, &next_len);
        free(cur); if (st != LC_OK) return st;
        cur = next; cur_len = next_len;
    }
    if (opts.mac) {
        st = lc_engine_delmac(e, cur, cur_len, key, key_len, opts.mac_length, out, out_len);
        free(cur);
        return st;
    }
    *out = cur;
    *out_len = cur_len;
    return LC_OK;
}
