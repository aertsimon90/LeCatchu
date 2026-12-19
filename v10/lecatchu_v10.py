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

import hashlib
import math
import random
from collections import Counter

def multi_run_compare(masksteps=90,digest_size=32,process_looping=1,N=15_000,runs=5):
    q=LeCustomHash(masksteps=masksteps)
    algos=[
        ("LeC low",lambda d:q.bytes_hash_low(d,digest_size,process_looping)),
        ("LeC medium",lambda d:q.bytes_hash_medium(d,digest_size,process_looping)),
        ("LeC high",lambda d:q.bytes_hash_high(d,digest_size,process_looping)),
        ("LeC highx",lambda d:q.bytes_hash_highx(d,digest_size,process_looping)),
        ("MD5 (16B)",lambda d:hashlib.md5(d).digest()),
        ("SHA-1 (20B)",lambda d:hashlib.sha1(d).digest()),
        ("SHA-256",lambda d:hashlib.sha256(d).digest()),
        ("SHA3-256",lambda d:hashlib.sha3_256(d).digest()),
        ("BLAKE2b-256",lambda d:hashlib.blake2b(d,digest_size=digest_size).digest()),
    ]
    exp_3b=(N*(N-1))/(2*(256**3))
    print("="*102)
    print(f"LeCatchu v{version} | ÇOKLU TEST ORTALAMASI (runs={runs}, her turda N={N:,}, masksteps={masksteps}, loop={process_looping})")
    print("="*102)
    print(f"{'Algoritma':<12} | {'Çak.':<4} | {'24b Ort.':<9} | {'SAC Ort%':<8} | {'SAC Min-Max%':<14} | {'Entropi Ort.':<12} | {'Chi2 Ort.':<9} | {'Bias%':<6}")
    print("-"*102)

    for name,fn in algos:
        sample_len=len(fn(b"x"))
        total_col=0
        col3_list,sac_list,ent_list,chi_list,bias_list=[],[],[],[],[]
        g_min,g_max=100.0,0.0

        for r in range(runs):
            rng=random.Random(1000+r*77)
            seen_full,seen_3b=set(),set()
            col_full=col_3b=0
            counts=Counter()
            ones=total_bits=0

            for i in range(N):
                h=fn(f"r{r}_bench_{i}".encode())
                if h in seen_full:col_full+=1
                else:seen_full.add(h)
                p3=h[:3]
                if p3 in seen_3b:col_3b+=1
                else:seen_3b.add(p3)
                counts.update(h)
                ones+=sum(x.bit_count() for x in h)
                total_bits+=sample_len*8

            total_col+=col_full
            col3_list.append(col_3b)
            total_bytes=N*sample_len
            ent_list.append(-sum((c/total_bytes)*math.log2(c/total_bytes) for c in counts.values()))
            exp_b=total_bytes/256
            chi_list.append(sum(((counts.get(k,0)-exp_b)**2)/exp_b for k in range(256)))
            bias_list.append(abs((ones/total_bits)*100-50.0))

            for _ in range(500):
                b=bytearray(rng.randbytes(32))
                m=bytearray(b)
                m[rng.randint(0,31)]^=1<<(rng.randint(0,7))
                h1,h2=fn(bytes(b)),fn(bytes(m))
                ratio=(sum((x^y).bit_count() for x,y in zip(h1,h2))/(sample_len*8))*100
                sac_list.append(ratio)
                if ratio<g_min:g_min=ratio
                if ratio>g_max:g_max=ratio

        avg_3b=sum(col3_list)/runs
        avg_sac=sum(sac_list)/len(sac_list)
        avg_ent=sum(ent_list)/runs
        avg_chi=sum(chi_list)/runs
        avg_bias=sum(bias_list)/runs
        print(f"{name:<12} | {total_col:>4} | {avg_3b:>4.1f}/{exp_3b:<4.1f} | {avg_sac:>7.3f}% | {g_min:5.1f}%-{g_max:5.1f}% | {avg_ent:>12.6f} | {avg_chi:>9.1f} | {avg_bias:>5.3f}%")

    print("="*102)
    print(f"İdeal -> Çak: 0 | 24b Ort: ~{exp_3b:.1f} | SAC Ort: ~50.000% | Entropi: ~8.000000 | Chi2 Ort: ~255 | Bias: ~0.000%")

multi_run_compare(masksteps=90,digest_size=32,process_looping=1,N=15_000,runs=5)

"""======================================================================================================
LeCatchu v10 | ÇOKLU TEST ORTALAMASI (runs=5, her turda N=15,000, masksteps=90, loop=1)
======================================================================================================
Algoritma    | Çak. | 24b Ort.  | SAC Ort% | SAC Min-Max%   | Entropi Ort. | Chi2 Ort. | Bias% 
------------------------------------------------------------------------------------------------------
LeC low      |    0 |  6.4/6.7  |  50.016% |  40.2%- 59.4% |     7.999632 |     244.8 | 0.011%
LeC medium   |    0 |  6.8/6.7  |  50.113% |  40.2%- 62.5% |     7.999609 |     260.0 | 0.011%
LeC high     |    0 |  5.8/6.7  |  49.964% |  39.5%- 61.3% |     7.999614 |     256.7 | 0.016%
LeC highx    |    0 |  3.8/6.7  |  49.917% |  41.4%- 60.9% |     7.999628 |     247.4 | 0.025%
MD5 (16B)    |    0 |  6.4/6.7  |  50.207% |  34.4%- 66.4% |     7.999244 |     251.7 | 0.021%
SHA-1 (20B)  |    0 |  7.2/6.7  |  50.064% |  35.0%- 63.7% |     7.999387 |     254.5 | 0.025%
SHA-256      |    0 |  7.2/6.7  |  49.965% |  35.5%- 62.1% |     7.999649 |     233.2 | 0.020%
SHA3-256     |    0 |  6.6/6.7  |  49.949% |  37.9%- 60.5% |     7.999620 |     252.5 | 0.020%
BLAKE2b-256  |    0 |  8.0/6.7  |  49.967% |  39.8%- 62.5% |     7.999613 |     257.4 | 0.017%
======================================================================================================
İdeal -> Çak: 0 | 24b Ort: ~6.7 | SAC Ort: ~50.000% | Entropi: ~8.000000 | Chi2 Ort: ~255 | Bias: ~0.000%

Not: Hepsi tokat manyağı oldu."""
