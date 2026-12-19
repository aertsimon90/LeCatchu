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
        self.p = 26874162980237961996882280910979 # hash algo key (not a prime)
        self.intr = 10**masksteps # integer steps count. (for hash security and speed) (high=security,low=fast)
        while self.p<self.intr:
            self.p=self.p*self.p
        self.c = 6364136223846793007
    def intpr_onebyte(self, i): # basic integer algo for one byte (not a hash)
        return ((self.p*(i+1)+i*3)*self.c+i)%self.intr
    def intpr_onebyte_noloop(self, i): # integer algo for one byte (not a hash but must be a hash with looping usage)
        x = (self.p*(i+1)+i*3)*self.c+i
        i2 = int(str(x)[::-1])
        return ((self.p+i2)*(i2+1)*self.c+i2+i)%self.intr
    def intpr_mulbyte(self, il): # basic integer algo for multi byte (not a hash)
        c2 = len(il)
        for i in il:
            c2 = (c2 * 31 + (self.p + i) * (i + 1) * self.c + i) % self.intr
        return c2
    def intpr_mulbyte_noloop(self, il): # integer algo for multi byte (not a hash but must be a hash with looping usage) (created by human btw)
        x=self.intpr_mulbyte(il)
        i2 = int(str(x)[::-1])
        return ((self.p+i2)*(i2+1)*self.c+i2+sum(il))%self.intr
    def inthide(self, i): # integer algo hiding (so weak hash) (created by ai btw)
        n=abs(int(i))or self.p+1;b=max(64,n.bit_length());m=(1<<b)-1;h2,h3=b>>1,b//3;s=(n^(n>>1)^(n+self.p))&m;o,t,x=0,n,0
        while t:
            h=t%10;t//=10;r=(h+x)%(b-1)+1;s=((s^((s>>r)|((s<<(b-r))&m)))*((n+h+1)|1))&m;s^=s>>h2;d=(s^(s>>h2)^(s>>h3))%10;o=o*10+(d if x else d%9+1);x+=1
        return o 

import random
import time
from collections import Counter

def full_lecatchu_audit(masksteps=90, loop_rounds=6):
    q = LeCustomHash(masksteps=masksteps)
    rng = random.Random(42)

    print("=" * 65)
    print(f"LeCatchu v{version} | TAM MOTOR DENETİMİ (masksteps={masksteps}, tur={loop_rounds})")
    print("=" * 65 + "\n")

    def check_digits(values, width):
        first, mid, last = Counter(), Counter(), Counter()
        for v in values:
            s = str(v).zfill(width)
            first[s[0]] += 1
            mid[s[len(s) // 2]] += 1
            last[s[-1]] += 1
        return dict(sorted(first.items())), dict(sorted(mid.items())), dict(sorted(last.items()))

    def check_avalanche(fn, pairs):
        ratios = []
        for a, b in pairs:
            s1 = str(fn(a)).zfill(masksteps)
            s2 = str(fn(b)).zfill(masksteps)
            w = max(len(s1), len(s2))
            s1, s2 = s1.zfill(w), s2.zfill(w)
            ratios.append(sum(x != y for x, y in zip(s1, s2)) / w)
        return (sum(ratios) / len(ratios)) * 100

    # --- 1. intpr_onebyte_noloop (6 Tur Döngülü) ---
    def onebyte_loop(x):
        for _ in range(loop_rounds):
            x = q.intpr_onebyte_noloop(x)
        return x

    pairs_int = [(v := rng.randint(0, 10**18), v + 1) for _ in range(1000)]
    t0 = time.perf_counter()
    vals_ob = [onebyte_loop(i if i < 10_000 else rng.randint(10**9, 10**30)) for i in range(20_000)]
    dt_ob = time.perf_counter() - t0
    col_ob = len(vals_ob) - len(set(vals_ob))
    ava_ob = check_avalanche(onebyte_loop, pairs_int)
    f_ob, m_ob, l_ob = check_digits(vals_ob[:5000], masksteps)

    print(f"[1] intpr_onebyte_noloop ({loop_rounds} tur)")
    print(f"    Hız / Çakışma (20k) : {20_000/dt_ob:,.0f} hash/sn ({dt_ob:.2f} sn) | {col_ob} çakışma")
    print(f"    Çığ Etkisi (+1)     : %{ava_ob:.2f} (İdeal: ~%90.0)")
    print(f"    Son hane (5k)       : {l_ob}\n")

    # --- 2. intpr_mulbyte_noloop (Tek Tur) ---
    pairs_bytes = []
    for _ in range(1000):
        b = [rng.randint(0, 255) for _ in range(16)]
        m = list(b)
        pos = rng.randint(0, 15)
        m[pos] = (m[pos] + 1) % 256
        pairs_bytes.append((b, m))

    t0 = time.perf_counter()
    vals_mb = [q.intpr_mulbyte_noloop(f"user_{i}@lecatchu.dev".encode()) for i in range(20_000)]
    dt_mb = time.perf_counter() - t0
    col_mb = len(vals_mb) - len(set(vals_mb))
    ava_mb = check_avalanche(q.intpr_mulbyte_noloop, pairs_bytes)
    base_perm = list(range(16))
    seen_perm = set()
    perm_col = 0
    for _ in range(5_000):
        p = list(base_perm)
        rng.shuffle(p)
        h = q.intpr_mulbyte_noloop(p)
        if h in seen_perm:
            perm_col += 1
        else:
            seen_perm.add(h)
    pad_ok = len({q.intpr_mulbyte_noloop([0] * k) for k in range(1, 51)})
    f_mb, m_mb, l_mb = check_digits(vals_mb[:5000], masksteps)

    print("[2] intpr_mulbyte_noloop (Tek Tur)")
    print(f"    Hız / Çakışma (20k) : {20_000/dt_mb:,.0f} hash/sn ({dt_mb:.2f} sn) | {col_mb} çakışma")
    print(f"    Çığ Etkisi (1 byte) : %{ava_mb:.2f} (İdeal: ~%90.0)")
    print(f"    Permütasyon / Sıfır : {perm_col}/5,000 çakışma | {pad_ok}/50 benzersiz ([0]*k)")
    print(f"    İlk hane (5k)       : {f_mb}")
    print(f"    Orta hane (5k)      : {m_mb}")
    print(f"    Son hane (5k)       : {l_mb}\n")

    # --- 3. inthide (Tek başına) ---
    pairs_hide = [(v := rng.randint(10**10, 10**40), v + 1) for _ in range(500)]
    t0 = time.perf_counter()
    vals_hd = [q.inthide(i) for i in range(5_000)]
    dt_hd = time.perf_counter() - t0
    col_hd = len(vals_hd) - len(set(vals_hd))
    ava_hd = check_avalanche(q.inthide, pairs_hide)
    len_set = {len(str(q.inthide(10**k))) for k in range(1, 21)}

    print("[3] inthide (Tek Başına)")
    print(f"    Hız / Çakışma (5k)  : {5_000/dt_hd:,.0f} hash/sn ({dt_hd:.2f} sn) | {col_hd} çakışma")
    print(f"    Çığ Etkisi (+1)     : %{ava_hd:.2f} (İdeal: ~%90.0)")
    print(f"    Farklı çıktı uzunluğu (10^1..10^20): {len(len_set)} (20 ise girdi boyu sızıyor)\n")

    # --- 4. UÇTAN UCA TAM ZİNCİR: mulbyte_noloop -> looped onebyte_noloop -> inthide ---
    def full_pipeline(data):
        x = q.intpr_mulbyte_noloop(data)
        for _ in range(loop_rounds):
            x = q.intpr_onebyte_noloop(x)
        return q.inthide(x)

    t0 = time.perf_counter()
    vals_full = [full_pipeline(f"msg_{i}_lecatchu".encode()) for i in range(5_000)]
    dt_full = time.perf_counter() - t0
    col_full = len(vals_full) - len(set(vals_full))
    ava_full = check_avalanche(full_pipeline, pairs_bytes[:300])
    f_fl, m_fl, l_fl = check_digits(vals_full, masksteps)
    empty_ok = len({full_pipeline(b"\x00" * k) for k in range(1, 31)})

    print(f"[4] TAM ZİNCİR (mulbyte_noloop -> {loop_rounds}x onebyte_noloop -> inthide)")
    print(f"    Hız / Çakışma (5k)  : {5_000/dt_full:,.0f} hash/sn ({dt_full:.2f} sn) | {col_full} çakışma")
    print(f"    Çığ Etkisi (1 byte) : %{ava_full:.2f} (İdeal: ~%90.0)")
    print(f"    Sıfır Padding Testi : {empty_ok}/30 benzersiz çıktı")
    print(f"    İlk hane (5k)       : {f_fl}")
    print(f"    Orta hane (5k)      : {m_fl}")
    print(f"    Son hane (5k)       : {l_fl}\n")

    # --- 5. KÜÇÜLTÜLMÜŞ UZAY (6 Hane) DOĞUM GÜNÜ PARADOKSU ---
    q6 = LeCustomHash(masksteps=6)
    seen_mb6, seen_ob6 = set(), set()
    col_mb6, col_ob6 = 0, 0
    for i in range(10_000):
        h1 = q6.intpr_mulbyte_noloop(f"k:{i}".encode())
        h2 = q6.intpr_onebyte_noloop(i)
        if h1 in seen_mb6: col_mb6 += 1
        else: seen_mb6.add(h1)
        if h2 in seen_ob6: col_ob6 += 1
        else: seen_ob6.add(h2)
    expected6 = (10_000 * 9_999) / (2 * 10**6)
    print(f"[5] 6 Hane Yapısal Test (10k girdi, teorik beklenen: {expected6:.1f})")
    print(f"    onebyte_noloop      : {col_ob6} çakışma")
    print(f"    mulbyte_noloop      : {col_mb6} çakışma")
    print("=" * 65)

if __name__ == "__main__":
    full_lecatchu_audit(masksteps=90, loop_rounds=6)

"""=================================================================
LeCatchu v10 | TAM MOTOR DENETİMİ (masksteps=90, tur=6)
=================================================================

[1] intpr_onebyte_noloop (6 tur)
    Hız / Çakışma (20k) : 37,094 hash/sn (0.54 sn) | 0 çakışma
    Çığ Etkisi (+1)     : %90.13 (İdeal: ~%90.0)
    Son hane (5k)       : {'0': 502, '1': 491, '2': 496, '3': 510, '4': 490, '5': 510, '6': 519, '7': 524, '8': 493, '9': 465}

[2] intpr_mulbyte_noloop (Tek Tur)
    Hız / Çakışma (20k) : 66,521 hash/sn (0.30 sn) | 0 çakışma
    Çığ Etkisi (1 byte) : %90.24 (İdeal: ~%90.0)
    Permütasyon / Sıfır : 0/5,000 çakışma | 50/50 benzersiz ([0]*k)
    İlk hane (5k)       : {'0': 478, '1': 517, '2': 510, '3': 493, '4': 488, '5': 519, '6': 509, '7': 491, '8': 513, '9': 482}
    Orta hane (5k)      : {'0': 492, '1': 497, '2': 495, '3': 505, '4': 519, '5': 523, '6': 493, '7': 498, '8': 507, '9': 471}
    Son hane (5k)       : {'0': 501, '1': 498, '2': 501, '3': 499, '4': 496, '5': 493, '6': 495, '7': 510, '8': 507, '9': 500}

[3] inthide (Tek Başına)
    Hız / Çakışma (5k)  : 255,978 hash/sn (0.02 sn) | 1174 çakışma
    Çığ Etkisi (+1)     : %39.83 (İdeal: ~%90.0)
    Farklı çıktı uzunluğu (10^1..10^20): 20 (20 ise girdi boyu sızıyor)

[4] TAM ZİNCİR (mulbyte_noloop -> 6x onebyte_noloop -> inthide)
    Hız / Çakışma (5k)  : 6,748 hash/sn (0.74 sn) | 0 çakışma
    Çığ Etkisi (1 byte) : %89.87 (İdeal: ~%90.0)
    Sıfır Padding Testi : 30/30 benzersiz çıktı
    İlk hane (5k)       : {'0': 504, '1': 943, '2': 447, '3': 457, '4': 430, '5': 460, '6': 447, '7': 445, '8': 438, '9': 429}
    Orta hane (5k)      : {'0': 508, '1': 480, '2': 496, '3': 505, '4': 501, '5': 514, '6': 479, '7': 520, '8': 520, '9': 477}
    Son hane (5k)       : {'0': 506, '1': 510, '2': 504, '3': 477, '4': 489, '5': 511, '6': 515, '7': 487, '8': 496, '9': 505}

[5] 6 Hane Yapısal Test (10k girdi, teorik beklenen: 50.0)
    onebyte_noloop      : 44 çakışma
    mulbyte_noloop      : 102 çakışma
================================================================="""
