import hashlib
import math
import os
import time
from collections import Counter

import lecatchu_native as lc


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def chi_square_bytes(data: bytes) -> float:
    counts = Counter(data)
    n = len(data)
    expected = n / 256.0
    return sum(((counts[b] - expected) ** 2) / expected for b in range(256))


def hamming_bits(a: bytes, b: bytes) -> int:
    return sum((x ^ y).bit_count() for x, y in zip(a, b))


def sac_test(hash_fn, trials: int = 2000, msg_len: int = 32):
    rng = os.urandom
    total_bits = 0
    flipped_bits = 0
    per_bit = [0] * (len(hash_fn(b"\x00")) * 8)

    for _ in range(trials):
        msg = bytearray(rng(msg_len))
        h0 = hash_fn(bytes(msg))
        byte_idx = int.from_bytes(rng(2), "little") % msg_len
        bit_idx = rng(1)[0] & 7
        msg[byte_idx] ^= (1 << bit_idx)
        h1 = hash_fn(bytes(msg))

        for i, (x, y) in enumerate(zip(h0, h1)):
            diff = x ^ y
            flipped_bits += diff.bit_count()
            total_bits += 8
            for b in range(8):
                if (diff >> b) & 1:
                    per_bit[i * 8 + b] += 1

    mean_pct = (flipped_bits / total_bits) * 100.0
    bit_pcts = [(c / trials) * 100.0 for c in per_bit]
    return mean_pct, min(bit_pcts), max(bit_pcts)


def differential_xor_probe(hash_fn, trials: int = 2000):
    deltas = [0x01, 0x02, 0x80, 0xFF]
    xor_counter = Counter()
    for d in deltas:
        for i in range(trials):
            m0 = i.to_bytes(8, "little")
            m1 = bytes([m0[0] ^ d]) + m0[1:]
            h0 = int.from_bytes(hash_fn(m0)[:8], "little")
            h1 = int.from_bytes(hash_fn(m1)[:8], "little")
            xor_counter[(d, (h0 ^ h1) & 0xFFFF)] += 1
    top_delta, top_cnt = xor_counter.most_common(1)[0]
    return top_delta, top_cnt, len(xor_counter)


def birthday_prefix_collisions(hash_fn, n: int = 20000, prefix_bytes: int = 2):
    seen = set()
    collisions = 0
    for i in range(n):
        p = hash_fn(i.to_bytes(8, "little"))[:prefix_bytes]
        if p in seen:
            collisions += 1
        else:
            seen.add(p)
    return collisions


def sequential_hamming(hash_fn, n: int = 4096):
    prev = hash_fn((0).to_bytes(8, "little"))
    total = 0
    bits = len(prev) * 8
    for i in range(1, n):
        cur = hash_fn(i.to_bytes(8, "little"))
        total += hamming_bits(prev, cur)
        prev = cur
    return (total / ((n - 1) * bits)) * 100.0


def bit_bias_audit(hash_fn, n: int = 4096):
    first = hash_fn(b"\x00")
    bit_len = len(first) * 8
    ones = [0] * bit_len
    for i in range(n):
        h = hash_fn(i.to_bytes(8, "little"))
        for bi, val in enumerate(h):
            for k in range(8):
                ones[bi * 8 + k] += (val >> k) & 1
    ratios = [c / n for c in ones]
    max_skew = max(abs(r - 0.5) for r in ratios) * 100.0
    return max_skew


def stream_consistency_audit(engine):
    payload = os.urandom(1024)
    a, b = payload[:377], payload[377:]

    s_one_joint = engine.process_stream(payload)
    s_one_split = engine.process_stream(a)
    s_one_split.update(b)
    one_ok = s_one_joint.digest() == s_one_split.digest()

    s_blk_joint = engine.process_stream_block(payload, block_size=64)
    s_blk_split = engine.process_stream_block(a, block_size=64)
    s_blk_split.update(b)
    blk_ok = s_blk_joint.digest() == s_blk_split.digest()

    # copy() izolasyonu
    c1 = s_blk_split.copy()
    c1.update(b"extra")
    copy_isolated = c1.digest() != s_blk_split.digest()
    return one_ok, blk_ok, copy_isolated


def flag_sensitivity_audit(engine):
    msg = b"cryptanalysis-flag-probe"
    digests = set()
    combos = 0
    for pl in (0, 1, 2):
        for ff in (False, True):
            for pl_deep in (False, True):
                for gen_deep in (False, True):
                    for gen_deep_fold in (False, True):
                        combos += 1
                        digests.add(
                            engine.process(
                                msg,
                                digest_size=32,
                                pl=pl,
                                ff=ff,
                                pl_deep=pl_deep,
                                gen_deep=gen_deep,
                                gen_deep_fold=gen_deep_fold,
                            )
                        )
    return len(digests), combos


def run_target(name: str, hash_fn, engine=None, sample_n: int = 16384):
    t0 = time.perf_counter()
    stream_buf = bytearray()
    for i in range(sample_n):
        stream_buf.extend(hash_fn(i.to_bytes(8, "little")))
    dt = time.perf_counter() - t0

    raw = bytes(stream_buf)
    ent = shannon_entropy(raw)
    chi2 = chi_square_bytes(raw)
    sac_mean, sac_min, sac_max = sac_test(hash_fn, trials=1500, msg_len=32)
    seq_ham = sequential_hamming(hash_fn, n=2048)
    c16 = birthday_prefix_collisions(hash_fn, n=12000, prefix_bytes=2)
    skew = bit_bias_audit(hash_fn, n=2048)
    top_dx, top_dcnt, uniq_dx = differential_xor_probe(hash_fn, trials=1000)
    hps = sample_n / dt

    print(
        f"{name:18s} | {hps:10.0f} h/s | ent={ent:.4f} | chi2={chi2:6.2f} | "
        f"SAC={sac_mean:5.2f}% [{sac_min:4.1f}..{sac_max:4.1f}] | "
        f"seq={seq_ham:5.2f}% | skew={skew:4.2f}% | c16={c16:3d} | "
        f"dx_top={top_dx}:{top_dcnt}/{uniq_dx}"
    )

    if engine is not None:
        one_ok, blk_ok, copy_ok = stream_consistency_audit(engine)
        uniq_flags, total_flags = flag_sensitivity_audit(engine)
        print(
            f"   └─ stream(1B={one_ok}, blk={blk_ok}, copy={copy_ok}) | "
            f"flags={uniq_flags}/{total_flags} unique"
        )


def main():
    print("Target             |       Speed |       Ent |   chi2 |           SAC range |    Seq |  Bias | c16 | Diff probe")
    print("-" * 126)

    for mode in ("u64", "u256", "u512"):
        eng = lc.LeCustomHash(mode=mode)
        run_target(f"LeCatchu-{mode}", lambda b, e=eng: e.process(b, digest_size=32), engine=eng)

    run_target("BLAKE2b-256", lambda b: hashlib.blake2b(b, digest_size=32).digest())
    run_target("SHA-256", lambda b: hashlib.sha256(b).digest())


if __name__ == "__main__":
    main()
