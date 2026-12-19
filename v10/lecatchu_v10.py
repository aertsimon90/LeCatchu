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
    def intpr_onebyte_noloop(self, i): # integer algo for one byte (not a hash but must be a hash with looping usage)
        x = (self.p * (i + 1) + i * 3) * self.c + i
        i2 = int(str(x).zfill(self.masksteps)[::-1])
        return ((self.p + i2) * (i2 + 1) * self.c + i2 + i) % self.intr
    def intpr_mulbyte(self, il): # basic integer algo for multi byte (not a hash)
        c2 = len(il)
        for i in il:
            c2 = (c2 * 31 + (self.p + i) * (i + 1) * self.c + i) % self.intr
        return c2
    def intpr_mulbyte_noloop(self, il): # integer algo for multi byte (not a hash but must be a hash with looping usage) (created by human btw)
        x = self.intpr_mulbyte(il)
        i2 = int(str(x).zfill(self.masksteps)[::-1])
        return ((self.p + i2) * (i2 + 1) * self.c + i2 + sum(il)) % self.intr
    def mixstate(self,state,salt=0):
        s=(state+salt)%self.intr
        s=((s+(s>>self.s1))*self.c+salt)%self.intr
        return ((s+(s>>self.s2))*self.p)%self.intr
    def bytes_hash_low(self,bytes_target,digest_size=32,process_looping=1):
        muld=self.intpr_mulbyte(bytes_target)
        for i in range(process_looping):
            muld=self.intpr_onebyte(muld+i+digest_size+process_looping+len(bytes_target))
            muld=self.mixstate(muld,i*self.c+digest_size)
        out=bytearray(digest_size)
        for i in range(digest_size):
            muld=self.mixstate(muld,i*self.c+1)
            out[i]=(muld+(muld>>self.s1)+(muld>>self.s2)+(muld>>self.s3))%256
        return bytes(out)
    def bytes_hash_medium(self,bytes_target,digest_size=32,process_looping=1):
        muld=self.intpr_mulbyte_noloop(bytes_target)
        for i in range(process_looping):
            muld=self.intpr_onebyte_noloop(muld+i+digest_size+process_looping+len(bytes_target))
            muld=self.mixstate(muld,i*self.c+digest_size)
        out=bytearray(digest_size)
        for i in range(digest_size):
            muld=self.mixstate(muld,i*self.c+1)
            out[i]=(muld+(muld>>self.s1)+(muld>>self.s2)+(muld>>self.s3))%256
        return bytes(out)
    def bytes_hash_high(self,bytes_target,digest_size=32,process_looping=1):
        muld=self.intpr_mulbyte_noloop(bytes_target)
        for i in range(process_looping):
            muld=self.intpr_onebyte_noloop(muld+i+digest_size+process_looping+len(bytes_target))
            muld=self.mixstate(muld,i*self.c+digest_size)
        out=bytearray(digest_size)
        for i in range(digest_size):
            muld=self.intpr_onebyte_noloop(muld+i*self.c+1+digest_size+process_looping+len(bytes_target))
            muld=self.mixstate(muld,i*self.c+1)
            out[i]=(muld+(muld>>self.s1)+(muld>>self.s2)+(muld>>self.s3))%256
        return bytes(out)
    def bytes_hash_highx(self,bytes_target,digest_size=32,process_looping=1):
        muld=self.intpr_mulbyte_noloop(bytes_target)
        muldc=int(muld)
        for i in range(process_looping):
            muld=self.intpr_onebyte_noloop(muld+i+digest_size+process_looping+len(bytes_target)+sum(bytes_target)+muldc)
            muld=self.mixstate(muld,i*self.c+digest_size)
        out=bytearray(digest_size)
        for i in range(digest_size):
            muld=self.intpr_onebyte_noloop(muld+i*self.c+1+digest_size+process_looping+len(bytes_target)+sum(bytes_target)+muldc)
            muld=self.mixstate(muld,i*self.c+1)
            out[i]=(muld+(muld>>self.s1)+(muld>>self.s2)+(muld>>self.s3))%256
        return bytes(out)
import math
import random
import time
from collections import Counter

def deep_audit_all_tiers(masksteps=90,digest_size=32,process_looping=1):
    q=LeCustomHash(masksteps=masksteps)
    tiers=[
        ("low",lambda d,ds=digest_size:q.bytes_hash_low(d,ds,process_looping)),
        ("medium",lambda d,ds=digest_size:q.bytes_hash_medium(d,ds,process_looping)),
        ("high",lambda d,ds=digest_size:q.bytes_hash_high(d,ds,process_looping)),
        ("highx",lambda d,ds=digest_size:q.bytes_hash_highx(d,ds,process_looping)),
    ]

    print("="*96)
    print(f"LeCatchu v{version} | KAPSAMLI DERİN DENETİM (masksteps={masksteps}, size={digest_size}, loop={process_looping})")
    print("="*96)

    # Hazır test verileri
    rng=random.Random(2026)
    big_data=rng.randbytes(100_000) # 100 KB tek dosya
    zero_msgs=[b"\x00"*k for k in range(1,101)]
    ff_msgs=[b"\xff"*k for k in range(1,101)]
    sac_pairs=[]
    for _ in range(1_000):
        b=bytearray(rng.randbytes(32))
        m=bytearray(b)
        m[rng.randint(0,31)]^=1<<(rng.randint(0,7))
        sac_pairs.append((bytes(b),bytes(m)))

    print(f"{'Profil':<7} | {'100KB (ms)':<10} | {'SAC Ort%':<8} | {'SAC Min-Max%':<14} | {'Sıfır/FF Çak.':<13} | {'Size32≠33%':<10} | {'OtoKor.':<7} | {'Bias':<6}")
    print("-"*96)

    for name,fn in tiers:
        # 1. Büyük dosya (100 KB) hızı
        t0=time.perf_counter()
        _hbig=fn(big_data)
        dt_100k=(time.perf_counter()-t0)*1000

        # 2. Katı Çığ Etkisi (SAC): ortalama + en kötü sapmalar
        ratios=[]
        for a,b in sac_pairs:
            h1,h2=fn(a),fn(b)
            diff=sum((x^y).bit_count() for x,y in zip(h1,h2))
            ratios.append((diff/(digest_size*8))*100)
        sac_avg=sum(ratios)/len(ratios)
        sac_min,sac_max=min(ratios),max(ratios)

        # 3. Düşük entropili girdi testi (\x00*k ve \xff*k)
        low_ent_hashes=[fn(m) for m in zero_msgs]+[fn(m) for m in ff_msgs]
        low_ent_col=len(low_ent_hashes)-len(set(low_ent_hashes))

        # 4. Domain Separation: digest_size=32 vs digest_size=33 ilk 32 byte farkı
        # (İdeal: ~%50.0 farklı bit -> eski hashin uzantısı değil tamamen yeni özet)
        ds_diffs=[]
        for i in range(200):
            msg=f"domain_{i}".encode()
            h32=fn(msg,32)
            h33=fn(msg,33)[:32]
            diff=sum((x^y).bit_count() for x,y in zip(h32,h33))
            ds_diffs.append((diff/256)*100)
        ds_avg=sum(ds_diffs)/len(ds_diffs)

        # 5. Ardışık byte otokorelasyonu ve bit bias (2.000 rastgele özet)
        eq_adj=0
        total_adj=0
        ones=0
        total_bits=0
        for i in range(2_000):
            h=fn(f"cor_{i}_{i*7}".encode())
            ones+=sum(x.bit_count() for x in h)
            total_bits+=len(h)*8
            for x,y in zip(h,h[1:]):
                total_adj+=1
                if x==y:eq_adj+=1
        corr_pct=(eq_adj/total_adj)*100 # İdeal: ~%0.391
        bias_pct=abs((ones/total_bits)*100-50.0) # İdeal: ~0.00%

        print(f"{name:<7} | {dt_100k:>10.2f} | {sac_avg:>7.2f}% | {sac_min:5.1f}%-{sac_max:5.1f}% | {low_ent_col:>13} | {ds_avg:>9.2f}% | {corr_pct:>6.3f}% | {bias_pct:>5.2f}%")

    print("="*96)
    print("İdeal -> SAC Ort: ~50% | Min-Max: ~38%-62% | Sıfır/FF: 0 | Size32≠33: ~50% | OtoKor: ~0.391% | Bias: ~0.00%")

deep_audit_all_tiers(masksteps=90,digest_size=32,process_looping=1)

"""
================================================================================================
LeCatchu v10 | KAPSAMLI DERİN DENETİM (masksteps=90, size=32, loop=1)
================================================================================================
Profil  | 100KB (ms) | SAC Ort% | SAC Min-Max%   | Sıfır/FF Çak. | Size32≠33% | OtoKor. | Bias  
------------------------------------------------------------------------------------------------
low     |      57.80 |   49.87% |  40.2%- 62.1% |             0 |     49.67% |  0.377% |  0.14%
medium  |      56.96 |   49.97% |  40.2%- 62.1% |             0 |     49.90% |  0.374% |  0.03%
high    |      56.06 |   50.14% |  39.5%- 64.5% |             0 |     50.06% |  0.315% |  0.03%
highx   |      68.58 |   49.96% |  40.2%- 59.8% |             0 |     50.11% |  0.374% |  0.04%
================================================================================================
İdeal -> SAC Ort: ~50% | Min-Max: ~38%-62% | Sıfır/FF: 0 | Size32≠33: ~50% | OtoKor: ~0.391% | Bias: ~0.00%
"""
