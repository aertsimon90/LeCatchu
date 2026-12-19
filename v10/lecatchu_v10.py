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
    def intpr_mulbyte_noloop(self, il): # integer algo for multi byte (not a hash but must be a hash with looping usage)
        x=self.intpr_mulbyte(il)
        i2 = int(str(x)[::-1])
        return ((self.p+i2)*(i2+1)*self.c+i2+sum(il))%self.intr
    def inthide(self, i): # integer algo hiding
        n=abs(int(i))or self.p+1;b=max(64,n.bit_length());m=(1<<b)-1;h2,h3=b>>1,b//3;s=(n^(n>>1)^(n+self.p))&m;o,t,x=0,n,0
        while t:
            h=t%10;t//=10;r=(h+x)%(b-1)+1;s=((s^((s>>r)|((s<<(b-r))&m)))*((n+h+1)|1))&m;s^=s>>h2;d=(s^(s>>h2)^(s>>h3))%10;o=o*10+(d if x else d%9+1);x+=1
        return o 
import random
import time
from collections import Counter

def full_mulbyte_noloop_audit(masksteps=90):
    q = LeCustomHash(masksteps=masksteps)
    print(f"=== LeCatchu intpr_mulbyte_noloop Kapsamlı Denetim (masksteps={masksteps}) ===\n")

    # 1. TEK BYTE DEĞİŞİMİ (Avalanche / Çığ Etkisi)
    rng = random.Random(42)
    diff_ratios = []
    for _ in range(1000):
        base = [rng.randint(0, 255) for _ in range(16)]
        mod = list(base)
        pos = rng.randint(0, 15)
        mod[pos] = (mod[pos] + 1) % 256
        s1 = str(q.intpr_mulbyte_noloop(base)).zfill(masksteps)
        s2 = str(q.intpr_mulbyte_noloop(mod)).zfill(masksteps)
        diff = sum(a != b for a, b in zip(s1, s2))
        diff_ratios.append(diff / masksteps)
    avg_avalanche = (sum(diff_ratios) / len(diff_ratios)) * 100
    print(f"[1] Çığ Etkisi (1 byte +1)    : %{avg_avalanche:.2f} hane değişti (İdeal: ~%90.0)")

    # 2. ANAGRAM / SIRA KÖRÜ TESTİ (Aynı elemanlar, farklı sıra)
    base = list(range(16))
    seen_perm = set()
    perm_col = 0
    for _ in range(10_000):
        p = list(base)
        rng.shuffle(p)
        h = q.intpr_mulbyte_noloop(p)
        if h in seen_perm:
            perm_col += 1
        else:
            seen_perm.add(h)
    print(f"[2] Sıra/Permütasyon Çakışması: {perm_col} / 10,000 (Aynı byte'lar, karışık sıra)")

    # 3. UZUNLUK VE SIFIR DOLDURMA (Padding) TESTİ
    zero_hashes = {q.intpr_mulbyte_noloop([0] * k) for k in range(1, 51)}
    print(f"[3] Sadece Sıfır ([0]*k) Testi: {len(zero_hashes)} / 50 benzersiz çıktı")

    # 4. METİN BENZERLİĞİ (Gerçek veri çakışma testi - 50.000 benzersiz string)
    seen_str = set()
    str_col = 0
    digit_counts = Counter()
    t0 = time.perf_counter()
    for i in range(50_000):
        data = f"user_{i}@lecatchu.dev".encode()
        h = q.intpr_mulbyte_noloop(data)
        digit_counts[h % 10] += 1
        if h in seen_str:
            str_col += 1
        else:
            seen_str.add(h)
    dt = time.perf_counter() - t0
    print(f"[4] 50.000 Gerçek Metin       : {str_col} çakışma | {50_000/dt:,.0f} hash/sn ({dt:.2f} sn)")
    print(f"    Son hane dağılımı (0-9)   : {dict(sorted(digit_counts.items()))}")

    # 5. İLK HANE ve ORTA HANE DAĞILIMI (10k)
    first_digits = Counter()
    mid_digits = Counter()
    for i in range(10_000):
        s = str(q.intpr_mulbyte_noloop(f"block-{i}".encode())).zfill(masksteps)
        first_digits[s[0]] += 1
        mid_digits[s[masksteps // 2]] += 1
    print(f"[5] İlk hane dağılımı (10k)   : {dict(sorted(first_digits.items()))}")
    print(f"    Orta hane dağılımı (10k)  : {dict(sorted(mid_digits.items()))}")

    # 6. KÜÇÜLTÜLMÜŞ UZAYDA (6 Hane) GERÇEK ÇAKIŞMA vs DOĞUM GÜNÜ PARADOKSU
    q6 = LeCustomHash(masksteps=6)
    seen6 = set()
    col6 = 0
    for i in range(10_000):
        h = q6.intpr_mulbyte_noloop(f"msg:{i}".encode())
        if h in seen6:
            col6 += 1
        else:
            seen6.add(h)
    expected6 = (10_000 * 9_999) / (2 * 10**6)
    print(f"[6] 6 Hane Yapısal Test       : {col6} çakışma (Teorik beklenen: {expected6:.1f})")

if __name__ == "__main__":
    full_mulbyte_noloop_audit(masksteps=90)
