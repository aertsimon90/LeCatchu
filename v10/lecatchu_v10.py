# LeCatchu v10
# LehnCATH5 - Most lightweight and secure engine ever
# Everything was built from scratch.
# The summit isn't crowded—there is only one path worthy of it. LeCatchu.
# COMING SOON.

import sys

sys.set_int_max_str_digits((2**31)-1)
version = 10

class LeCustomHash:
    def __init__(self, masksteps=90):
        self.masksteps = masksteps
        self.p = 26874162980237961996882280910979 # hash algo key (not a prime)
        self.intr = 10**masksteps # integer steps count. (for hash security and speed) (high=security,low=fast)
        while self.p < self.intr:
            self.p = (self.p * self.p) | 1 # odd
        self.c = 6364136223846793007
        bits=self.intr.bit_length()
        self.s1=max(1,bits//4)
        self.s2=max(1,bits//2)
        self.s3=max(1,(bits*3)//4)
    def intpr_onebyte(self, i): # basic integer algo for one byte (not a hash)
        return ((self.p * (i + 1) + i * 3) * self.c + i) % self.intr
    def intpr_onebyte_fold(self, i): # integer algo for one byte (not a hash but must be a hash with looping usage)
        x = (self.p * (i + 1) + i * 3) * self.c + i
        i2 = int(str(x).zfill(self.masksteps)[::-1])
        return ((self.p + i2) * (i2 + 1) * self.c + i2 + i) % self.intr
    def intpr_mulbyte(self, il): # basic integer algo for multi byte (not a hash)
        c2 = len(il)
        for i in il:
            c2 = (c2 * 31 + (self.p + i) * (i + 1) * self.c + i) % self.intr
        return c2
    def intpr_mulbyte_fold(self, il): # integer algo for multi byte (not a hash but must be a hash with looping usage) (created by human btw)
        x = self.intpr_mulbyte(il)
        i2 = int(str(x).zfill(self.masksteps)[::-1])
        return ((self.p + i2) * (i2 + 1) * self.c + i2 + sum(il)) % self.intr
    def mixstate(self,state,salt=0):
        s=(state+salt)%self.intr
        s=((s+(s>>self.s1))*self.c+salt)%self.intr
        return ((s+(s>>self.s2))*self.p)%self.intr
    def bytes_hash_best(self,bytes_target,digest_size=32,pl=1,ff=True,pl_deep=True,gen_deep=True,gen_deep_fold=False): 
        """
        pl=process loop(extra hardened key)
        ff=feed forwad hashing (recommended lecatchu standart)
        pl_deep=not just a mix(with hash algo)
        gen_deep=hardened output(with hash algo)
        gen_deep_fold=use fold algo for hardened output
        """
        value=self.intpr_mulbyte_fold(bytes_target)
        valuef=int(value) if ff else 0
        if pl_deep:
            for i in range(pl):
                value=self.intpr_onebyte_fold(value+i+digest_size+pl+len(bytes_target))
                value=self.mixstate(value,i*self.c+digest_size+pl)
        else:
            for i in range(pl):
                value=self.mixstate(value,i*self.c+digest_size+pl)
        out=bytearray(digest_size)
        if gen_deep:
            if gen_deep_fold:
                for i in range(digest_size):
                    value=self.intpr_onebyte_fold(value+i*self.c+1+digest_size+pl+len(bytes_target)+valuef)
                    value=self.mixstate(value,i*self.c+1)
                    out[i]=(value+(value>>self.s1)+(value>>self.s2)+(value>>self.s3))%256
            else:
                for i in range(digest_size):
                    value=self.intpr_onebyte(value+i*self.c+1+digest_size+pl+len(bytes_target)+valuef)
                    value=self.mixstate(value,i*self.c+1)
                    out[i]=(value+(value>>self.s1)+(value>>self.s2)+(value>>self.s3))%256
        else:
            for i in range(digest_size):
                value=self.mixstate(value,i*self.c+1+valuef)
                out[i]=(value+(value>>self.s1)+(value>>self.s2)+(value>>self.s3))%256
        return bytes(out)

import hashlib
import math
import random
import time
from collections import Counter

def test_bytes_hash_best(masksteps=90, digest_size=32, N=5000, runs=3, sac_samples=300):
    q = LeCustomHash(masksteps=masksteps)

    # (Etiket, pl, ff, pl_deep, gen_deep, gen_deep_fold)
    configs = [
        ("Hızlı (pl=1, salt+ff)",   1, True,  False, False, False),
        ("Dengeli (pl=2, salt+ff)", 2, True,  False, False, False),
        ("Orta (gen_deep, no fold)",1, True,  True,  True,  False),
        ("Orta+ (pl=2, no fold)",   2, True,  True,  True,  False),
        ("Ağır (fold, ff=True)",    1, True,  True,  True,  True),
        ("Maks (pl=2, fold, ff)",   2, True,  True,  True,  True),
        ("Ağır (ff=False)",         1, False, True,  True,  True),
    ]

    algos = [
        (label, lambda d, pl=pl, ff=ff, pld=pld, gd=gd, gdf=gdf:
            q.bytes_hash_best(d, digest_size=digest_size, pl=pl, ff=ff, pl_deep=pld, gen_deep=gd, gen_deep_fold=gdf))
        for label, pl, ff, pld, gd, gdf in configs
    ]
    # Referans olarak SHA-256
    algos.append(("SHA-256 (Ref)", lambda d: hashlib.sha256(d).digest()))

    exp_3b = (N * (N - 1)) / (2 * (256 ** 3))
    print("=" * 120)
    print(f"LeCatchu v{version} | bytes_hash_best TESTİ (runs={runs}, N={N:,}, masksteps={masksteps}, digest={digest_size}B)")
    print("=" * 120)
    print(f"{'Ayar':<26} | {'Hız (h/s)':<9} | {'Çak.':<4} | {'24b Ort.':<9} | {'SAC Ort%':<8} | {'SAC Min-Max%':<14} | {'Entropi':<9} | {'Chi2':<6} | {'Bias%':<6}")
    print("-" * 120)

    for label, fn in algos:
        sample_len = len(fn(b"x"))

        # Hız ölçümü
        speed_data = [f"speed_{i}".encode() for i in range(2000)]
        t0 = time.perf_counter()
        for d in speed_data:
            fn(d)
        hps = len(speed_data) / (time.perf_counter() - t0)

        total_col = 0
        col3_list, sac_list, ent_list, chi_list, bias_list = [], [], [], [], []
        g_min, g_max = 100.0, 0.0

        for r in range(runs):
            rng = random.Random(1000 + r * 77)
            seen_full, seen_3b = set(), set()
            col_full = col_3b = 0
            counts = Counter()
            ones = total_bits = 0

            for i in range(N):
                h = fn(f"r{r}_bench_{i}".encode())
                if h in seen_full:
                    col_full += 1
                else:
                    seen_full.add(h)
                p3 = h[:3]
                if p3 in seen_3b:
                    col_3b += 1
                else:
                    seen_3b.add(p3)
                counts.update(h)
                ones += sum(x.bit_count() for x in h)
                total_bits += sample_len * 8

            total_col += col_full
            col3_list.append(col_3b)
            total_bytes = N * sample_len
            ent_list.append(-sum((c / total_bytes) * math.log2(c / total_bytes) for c in counts.values()))
            exp_b = total_bytes / 256
            chi_list.append(sum(((counts.get(k, 0) - exp_b) ** 2) / exp_b for k in range(256)))
            bias_list.append(abs((ones / total_bits) * 100 - 50.0))

            for _ in range(sac_samples):
                b = bytearray(rng.randbytes(32))
                m = bytearray(b)
                m[rng.randint(0, 31)] ^= 1 << (rng.randint(0, 7))
                h1, h2 = fn(bytes(b)), fn(bytes(m))
                ratio = (sum((x ^ y).bit_count() for x, y in zip(h1, h2)) / (sample_len * 8)) * 100
                sac_list.append(ratio)
                if ratio < g_min: g_min = ratio
                if ratio > g_max: g_max = ratio

        avg_3b = sum(col3_list) / runs
        avg_sac = sum(sac_list) / len(sac_list)
        avg_ent = sum(ent_list) / runs
        avg_chi = sum(chi_list) / runs
        avg_bias = sum(bias_list) / runs

        print(f"{label:<26} | {hps:>9,.1f} | {total_col:>4} | {avg_3b:>4.1f}/{exp_3b:<4.1f} | {avg_sac:>7.3f}% | {g_min:5.1f}%-{g_max:5.1f}% | {avg_ent:>9.6f} | {avg_chi:>6.1f} | {avg_bias:>5.3f}%")

    print("=" * 120)
    print(f"İdeal -> Çak: 0 | 24b Ort: ~{exp_3b:.2f} | SAC Ort: ~50.000% | Entropi: ~8.000000 | Chi2: ~255 | Bias: ~0.000%")

# Çalıştır:
test_bytes_hash_best(masksteps=90, digest_size=32, N=5000, runs=3, sac_samples=300)
