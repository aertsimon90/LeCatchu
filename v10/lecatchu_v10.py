# LeCatchu v10
# LehnCATH5 - Most lightweight and secure engine ever
# by aertsimon90 (github)
# Everything was built from scratch.
# The summit isn't crowded—there is only one path worthy of it. LeCatchu.
# COMING SOON.

# NOTE / PORTING GUIDE (LeCatchu v10 - LehnCATH5)
# Best BigInt backend for cross-language ports:
# - Fixed-width limb arrays (u64 limbs: u256 [4], u512 [8]) with mod 2^N wraparound (zero division/modulo cost).
# - C/C++/Rust: __uint128_t carry chains or MSVC _umul128; avoid string/decimal folding (use byte/word bswap/bitrev).
# - Optimization & speed: inline mul/add, hoist constants (p, c, shifts), avoid per-call heap allocs, release GIL only with non-Python allocs.

# NOTE / PERSPECTIVE (LeCatchu v10 - LehnCATH5):
# Designed not merely as a rigid cryptographic standard, but as a customizable, evolvable cryptography
# and mixing engine—built from zero dependencies as an artistic craft with mathematical intent.
# Do not mistake being non-standard for being inherently insecure; standards reflect historical consensus
# and institutional adoption, whereas novel architectures earn evaluation on their own mechanics, telemetry,
# and resistance to analysis. Read the system first, understand its parameters and trade-offs, and avoid
# knee-jerk judgment before testing it on its own terms.

import sys
import time
import math

sys.set_int_max_str_digits((2**31)-1)
version = 10

class LeCustomHash:
    def __init__(self, masksteps=80):
        self.masksteps = masksteps
        self.p = 26874162980237961996882280910979 # hash algo key (not a prime)
        self.intr = pow(10, masksteps) # integer steps count. (for hash security and speed) (high=security,low=fast)
        while self.p < self.intr:
            self.p = (self.p * self.p) | 1 # odd
        self.p = self.p%self.intr
        self.c = 6364136223846793007
        bits=self.intr.bit_length()
        self.s1=max(1,bits//4)
        self.s2=max(1,bits//2)
        self.s3=max(1,(bits*3)//4)
    def change_masksteps(self, masksteps=80):
        self.masksteps = masksteps
        self.intr = pow(10, masksteps) # integer digits count. (for hash security, key space and speed) (high=security,low=fast)
        while self.p < self.intr:
            self.p = (self.p * self.p) | 1 # odd
        self.p = self.p%self.intr
        bits=self.intr.bit_length()
        self.s1=max(1,bits//4)
        self.s2=max(1,bits//2)
        self.s3=max(1,(bits*3)//4)
    def intpr_onebyte(self, i): # basic integer algo for one byte (not a hash)
        return ((self.p * (i + 1) + i * 3) * self.c + i) % self.intr
    def intpr_onebyte_fold(self, i): # integer algo for one byte (not a hash but must be a hash with looping usage)
        x = (self.p * (i + 1) + i * 3) * self.c + i
        i2 = int(str(x)[::-1]) # data diffusion (not a security, just for balance)
        return ((self.p + i2) * (i2 + 1) * self.c + i2 + i) % self.intr
    def intpr_mulbyte(self, il): # basic integer algo for multi byte (not a hash)
        c2 = len(il)
        for i in il:
            c2 = (c2 * 31 + (self.p + i) * (i + 1) * self.c + i) % self.intr
        return c2
    def intpr_mulbyte_fold(self, il): # integer algo for multi byte (not a hash but must be a hash with looping usage) (created by human btw)
        x = self.intpr_mulbyte(il)
        i2 = int(str(x)[::-1]) # data diffusion (not a security, just for balance)
        return ((self.p + i2) * (i2 + 1) * self.c + i2 + sum(il)) % self.intr
    def mixstate(self,state,salt=0):
        s=(state+salt)%self.intr
        s=((s+(s>>self.s1))*self.c+salt)%self.intr
        return ((s+(s>>self.s2))*self.p)%self.intr
    def process(self,bytes_target,digest_size=32,pl=1,ff=True,pl_deep=True,gen_deep=True,gen_deep_fold=False): # bytes to bytes hashing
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
    def process_stream(self,bytes_target=b"",digest_size=32,pl=1,ff=True,pl_deep=True,gen_deep=True,gen_deep_fold=False): 
        obj = LeCustomHash_StreamObject_OneByte(self,digest_size=digest_size,pl=pl,ff=ff,pl_deep=pl_deep,gen_deep=gen_deep,gen_deep_fold=gen_deep_fold)
        obj.update(bytes_target)
        return obj
    def process_stream_block(self,bytes_target=b"",digest_size=32,pl=1,ff=True,pl_deep=True,gen_deep=True,gen_deep_fold=False,block_size=64): 
        obj = LeCustomHash_StreamObject_MultiByte(self,digest_size=digest_size,pl=pl,ff=ff,pl_deep=pl_deep,gen_deep=gen_deep,gen_deep_fold=gen_deep_fold,block_size=block_size)
        obj.update(bytes_target)
        return obj

class LeCustomHash_StreamObject_OneByte:
    def __init__(self, selfengine, digest_size=32, pl=1, ff=True, pl_deep=True, gen_deep=True, gen_deep_fold=False, byteshash=None, name="lecatchu-custom-hash-onebyte"):
        self.engine = selfengine
        self.digest_size = digest_size
        self.pl=pl
        self.ff=ff
        self.pl_deep=pl_deep
        self.gen_deep=gen_deep
        self.gen_deep_fold=gen_deep_fold
        self.byteshash=self.engine.process([0],digest_size=self.digest_size,pl=self.pl,ff=self.ff,pl_deep=self.pl_deep,gen_deep=self.gen_deep,gen_deep_fold=self.gen_deep_fold) if byteshash is None else byteshash
        self.name = name
    def update(self, bytes_target):
        if not bytes_target:
            return
        for h in bytes_target:
            self.byteshash=self.engine.process(self.byteshash+bytes([h]),digest_size=self.digest_size,pl=self.pl,ff=self.ff,pl_deep=self.pl_deep,gen_deep=self.gen_deep,gen_deep_fold=self.gen_deep_fold)
    def digest(self):
        return self.byteshash
    def hexdigest(self):
        return self.byteshash.hex()
    def copy(self):
        obj = LeCustomHash_StreamObject_OneByte(self.engine,digest_size=self.digest_size,pl=self.pl,ff=self.ff,pl_deep=self.pl_deep,gen_deep=self.gen_deep,gen_deep_fold=self.gen_deep_fold,byteshash=self.byteshash,name=self.name)
        return obj
    def reset(self):
        self.byteshash=self.engine.process([0],digest_size=self.digest_size,pl=self.pl,ff=self.ff,pl_deep=self.pl_deep,gen_deep=self.gen_deep,gen_deep_fold=self.gen_deep_fold)
    def clear(self):
        self.reset()

class LeCustomHash_StreamObject_MultiByte:
    def __init__(self,selfengine,digest_size=32,pl=1,ff=True,pl_deep=True,gen_deep=True,gen_deep_fold=False,block_size=64,hashmind=None,name="lecatchu-custom-hash-multibyte"):
        self.engine=selfengine
        self.digest_size=digest_size
        self.pl=pl
        self.ff=ff
        self.pl_deep=pl_deep
        self.gen_deep=gen_deep
        self.gen_deep_fold=gen_deep_fold
        self.hashmind=self.engine.process([0],digest_size=self.digest_size,pl=self.pl,ff=self.ff,pl_deep=self.pl_deep,gen_deep=self.gen_deep,gen_deep_fold=self.gen_deep_fold) if hashmind is None else hashmind
        self.digest_output=self.hashmind
        self.curbytes=b""
        self.block_size=block_size
        self.name=name
    def update_hashmind(self):
        while len(self.curbytes)>=self.block_size:
            self.hashmind=self.engine.process(self.hashmind+self.curbytes[:self.block_size],digest_size=self.digest_size,pl=self.pl,ff=self.ff,pl_deep=self.pl_deep,gen_deep=self.gen_deep,gen_deep_fold=self.gen_deep_fold)
            self.curbytes=self.curbytes[self.block_size:]
        self.digest_output=self.engine.process(self.hashmind+self.curbytes,digest_size=self.digest_size,pl=self.pl,ff=self.ff,pl_deep=self.pl_deep,gen_deep=self.gen_deep,gen_deep_fold=self.gen_deep_fold)
    def update(self,bytes_target):
        if not bytes_target:
            return
        self.curbytes+=bytes_target
        self.update_hashmind() 
    def digest(self):
        return self.digest_output
    def hexdigest(self):
        return self.digest_output.hex()
    def copy(self):
        obj=LeCustomHash_StreamObject_MultiByte(self.engine,digest_size=self.digest_size,pl=self.pl,ff=self.ff,pl_deep=self.pl_deep,gen_deep=self.gen_deep,gen_deep_fold=self.gen_deep_fold,block_size=self.block_size,hashmind=self.hashmind,name=self.name)
        obj.curbytes = self.curbytes
        obj.digest_output = self.digest_output
        return obj
    def reset(self):
        self.hashmind=self.engine.process([0],digest_size=self.digest_size,pl=self.pl,ff=self.ff,pl_deep=self.pl_deep,gen_deep=self.gen_deep,gen_deep_fold=self.gen_deep_fold)
        self.digest_output=self.hashmind
        self.curbytes=b""
    def clear(self):
        self.reset()

class LeRandom:
    def __init__(self,hashengine=None,digest_size=32,pl=1,ff=True,pl_deep=True,gen_deep=True,gen_deep_fold=False):
        self.hashengine=LeCustomHash(masksteps=20) if hashengine is None else hashengine
        self.digest_size=digest_size
        self.pl=pl
        self.ff=ff
        self.pl_deep=pl_deep
        self.gen_deep=gen_deep
        self.gen_deep_fold=gen_deep_fold
        self.start=time.time()
        self.customseed=False
        self.seed=0
        self.customusage=0
        self._buf=b""
        self._pos=0
    def set_profile(self,digest_size=None,pl=None,ff=None,pl_deep=None,gen_deep=None,gen_deep_fold=None):
        if digest_size is not None:self.digest_size=digest_size
        if pl is not None:self.pl=pl
        if ff is not None:self.ff=ff
        if pl_deep is not None:self.pl_deep=pl_deep
        if gen_deep is not None:self.gen_deep=gen_deep
        if gen_deep_fold is not None:self.gen_deep_fold=gen_deep_fold
        self._buf=b""
        self._pos=0
    def setseed(self,seed=None):
        if seed is None:
            self.customseed=False
            self.seed=0
            self.customusage=0
        else:
            self.customseed=True
            self.seed=int(seed)
            self.customusage=0
        self._buf=b""
        self._pos=0
    def getseed(self):
        return self.seed
    def _refill(self,n=None):
        step=self.digest_size if n is None else max(1,int(n))
        self.customusage+=1
        if self.customseed:
            src=f"{self.seed}:{self.customusage}".encode()
        else:
            t=time.time()+self.start
            src=f"{t}:{self.start}:{self.customusage}".encode()
        self._buf=self.hashengine.process(src,digest_size=step,pl=self.pl,ff=self.ff,pl_deep=self.pl_deep,gen_deep=self.gen_deep,gen_deep_fold=self.gen_deep_fold)
        self._pos=0
    def randbytes(self,n):
        if n<=0:return b""
        if self._pos+n<=len(self._buf):
            out=self._buf[self._pos:self._pos+n]
            self._pos+=n
            return out
        out=bytearray()
        rem=len(self._buf)-self._pos
        if rem>0:
            out.extend(self._buf[self._pos:])
            self._pos=len(self._buf)
        chunk_cap=max(1,int(self.digest_size))
        while len(out)<n:
            need=min(chunk_cap,n-len(out))
            self._refill(need)
            take=min(need,len(self._buf))
            out.extend(self._buf[:take])
            self._pos=take
        return bytes(out)
    def _next_int(self,bits):
        nbytes=(bits+7)//8
        v=int.from_bytes(self.randbytes(nbytes),"big")
        ex=nbytes*8-bits
        return v>>ex if ex else v
    def getrandbits(self,k):
        if k<0:raise ValueError("k>=0")
        return 0 if k==0 else self._next_int(k)
    def random(self):
        return self._next_int(53)/9007199254740992.0 # [0.0,1.0)
    def uniform(self,a,b):
        return a+(b-a)*self.random()
    def randint(self,a,b):
        a,b=int(a),int(b)
        if a>b:raise ValueError("a<=b")
        span=b-a+1
        bits=span.bit_length()
        r=self._next_int(bits)
        while r>=span:
            r=self._next_int(bits)
        return a+r
    def randrange(self,start,stop=None,step=1):
        start=int(start)
        if stop is None:
            if start<=0:raise ValueError("empty range")
            return self.randint(0,start-1)
        stop,step=int(stop),int(step)
        if step==0:raise ValueError("step!=0")
        if step>0:
            if start>=stop:raise ValueError("empty range")
            n=(stop-start+step-1)//step
            return start+step*self.randint(0,n-1)
        if start<=stop:raise ValueError("empty range")
        step=-step
        n=(start-stop+step-1)//step
        return start-step*self.randint(0,n-1)
    def choice(self,seq):
        if not seq:raise IndexError("empty")
        return seq[self.randint(0,len(seq)-1)]
    def choices(self,population,weights=None,k=1):
        n=len(population)
        if n==0:raise IndexError("empty")
        if weights is None:
            return [population[self.randint(0,n-1)] for _ in range(k)]
        cum=[]
        acc=0.0
        for w in weights:
            acc+=w
            cum.append(acc)
        total=cum[-1]
        out=[]
        for _ in range(k):
            x=self.random()*total
            lo,hi=0,n-1
            while lo<hi:
                mid=(lo+hi)//2
                if cum[mid]<x:lo=mid+1
                else:hi=mid
            out.append(population[lo])
        return out
    def sample(self,population,k):
        n=len(population)
        if k<0 or k>n:raise ValueError("bad k")
        pool=list(population)
        out=[]
        for i in range(k):
            j=self.randint(0,n-1-i)
            out.append(pool[j])
            pool[j]=pool[n-1-i]
        return out
    def shuffle(self,x):
        for i in range(len(x)-1,0,-1):
            j=self.randint(0,i)
            x[i],x[j]=x[j],x[i]
    def gauss(self,mu=0.0,sigma=1.0):
        u1=self.random()
        while u1<=0.0:
            u1=self.random()
        u2=self.random()
        z0=math.sqrt(-2.0*math.log(u1))*math.cos(2.0*math.pi*u2)
        return mu+sigma*z0
    def normalvariate(self,mu=0.0,sigma=1.0):
        return self.gauss(mu,sigma)
    def expovariate(self,lambd=1.0):
        if lambd<=0.0:raise ValueError("lambd must be positive")
        u=self.random()
        while u<=0.0:
            u=self.random()
        return -math.log(u)/lambd
    def triangular(self,low=0.0,high=1.0,mode=None):
        u=self.random()
        c=0.5 if mode is None else (mode-low)/(high-low) if high!=low else 0.0
        if u<=c:
            return low+(high-low)*math.sqrt(u*c) if high!=low else low
        return high-(high-low)*math.sqrt((1.0-u)*(1.0-c)) if high!=low else high
    def betavariate(self,alpha,beta):
        if alpha<=0.0 or beta<=0.0:raise ValueError("alpha and beta must be > 0")
        def _gamma(k):
            if k<1.0:
                u=self.random()
                while u<=0.0:u=self.random()
                return _gamma(k+1.0)*(u**(1.0/k))
            d=k-1.0/3.0
            c=1.0/math.sqrt(9.0*d)
            while True:
                x=self.gauss(0.0,1.0)
                v=1.0+c*x
                if v<=0.0:continue
                v=v*v*v
                u=self.random()
                if u<1.0-0.0331*(x*x)*(x*x):return d*v
                if math.log(u)<0.5*x*x+d*(1.0-v+math.log(v)):return d*v
        ga=_gamma(alpha)
        gb=_gamma(beta)
        return 0.0 if (ga+gb)==0.0 else ga/(ga+gb)
    def paretovariate(self,alpha):
        if alpha<=0.0:raise ValueError("alpha must be > 0")
        u=self.random()
        while u<=0.0:
            u=self.random()
        return 1.0/(u**(1.0/alpha))
    def vonmisesvariate(self,mu,kappa):
        if kappa<=1e-6:
            return self.uniform(0.0,2.0*math.pi)
        s=0.5/kappa
        r=s+math.sqrt(1.0+s*s)
        while True:
            u1=self.random()
            z=math.cos(math.pi*u1)
            d=z/(r+z)
            u2=self.random()
            if u2<1.0-d*d or u2<=0.0:
                q=1.0/r
                f=(q+z)/(1.0+q*z)
                break
        u3=self.random()
        sign=1.0 if u3>0.5 else -1.0
        return (mu+sign*math.acos(max(-1.0,min(1.0,f))))%(2.0*math.pi)
    def randbytes_hex(self,n):
        return self.randbytes(n).hex()
    def token_bytes(self,n=32):
        return self.randbytes(n)
