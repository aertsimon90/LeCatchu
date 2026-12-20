#ifndef LECATCHU_CORE_H
#define LECATCHU_CORE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct { uint64_t w[4]; } lc_u256;
typedef struct { uint64_t w[8]; } lc_u512;

void lc_init(void);

/* mode: 0 = u64 (max speed), 1 = u256 (balanced), 2 = u512 (wide state) */
void lc_hash(
    int mode,
    const uint8_t *data,
    size_t len,
    uint8_t *out,
    size_t digest_size,
    int pl,
    int ff,
    int pl_deep,
    int gen_deep,
    int gen_deep_fold
);

void lc_stream_init(int mode, uint8_t *state, size_t digest_size);
void lc_stream_update_onebyte(
    int mode,
    uint8_t *state,
    size_t digest_size,
    const uint8_t *data,
    size_t len,
    int pl,
    int ff,
    int pl_deep,
    int gen_deep,
    int gen_deep_fold
);

#ifdef __cplusplus
}
#endif

#endif
