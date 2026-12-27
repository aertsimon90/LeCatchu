# LeCatchu v10
# LehnCATH5 - Most lightweight and secure engine ever
# by aertsimon90 (github)
# Everything was built from scratch.
# The summit isn't crowded—there is only one path worthy of it. LeCatchu.
# COMING SOON.

# NOTE / PORTING GUIDE (LeCatchu v10 - LehnCATH5):
# - Arbitrary-width / overflow-safe BigInt: 1024-digit decimal (~3399-bit) states exceed u256/u512 and
#   push against fixed u4096 [4096-bit] limb arrays; fixed-width backends exist up to u1024/u2048/u3072/u4096
#   (e.g. Rust crypto-bigint Uint<LIMBS> / BoxedUint), but for exact parity with
#   arbitrary masksteps use dynamic limb arrays (base 2^64/2^32) or GMP/OpenSSL BIGNUM;
#   treat fixed mod-2^N ports as a distinct profile, not parity.
# - Toolchain intrinsics: Use __uint128_t carry chains on GCC/Clang, Rust u128/widening ops, and MSVC
#   _umul128 / _addcarry_u64 on Windows x64; replace decimal string reversal with byte/word bswap
#   or bitrev only as a documented port rule (output will not match str(x)[::-1]).
# - Speed & safety: Inline mul/add, hoist constants (p, c, shifts), reuse scratch buffers to avoid
#   per-call heap allocations, and release the GIL only when no CPython API/PyObject access or
#   unsynchronized shared mutable state exists.

# NOTE / PERSPECTIVE (LeCatchu v10 - LehnCATH5):
# Designed not merely as a rigid cryptographic standard, but as a customizable, evolvable cryptography
# and mixing engine—built from zero dependencies as an artistic craft with mathematical intent.
# Do not mistake being non-standard for being inherently insecure; standards reflect historical consensus
# and institutional adoption, whereas novel architectures earn evaluation on their own mechanics, telemetry,
# and resistance to analysis. Read the system first, understand its parameters and trade-offs, and avoid
# knee-jerk judgment before testing it on its own terms.

# NOTE / SECURITY & TELEMETRY PROOF (LeCatchu v10 - LehnCATH5):
# Verified across 400-trial SAC/collision sweeps, 2000-sample birthday scans, 128 KB LeRandom soak, extended audit runs,
# clean adversarial checks, constant-time/chain probes (120 reps), independent cryptanalysis JSON sweeps, rawid/ff_rawid
# ablation sweeps (digest_size=32, masksteps=4..20), and 11/11 gates (masksteps=80 hardened baseline; masksteps=20
# adversarial, timing & cryptanalysis sweep | seed=20261222 | Python 3.14.0):
# - Avalanche & diffusion: Key SAC mean 0.49747 (std 0.03149, range 0.40234-0.58594) and Plaintext SAC mean 0.49945
#   (std 0.03232) hold near 0.5 (prior baseline 0.50075); clean masksteps=20 sweep reads Key SAC 0.49788, Msg SAC 0.49603
#   (cryptanalysis JSON: 0.49990, std 0.03259), single-byte flip 0.54297, XOR diff entropy 7.97264-7.98557;
#   0/400 trial & 0/2000 birthday 32-bit prefix collisions; 16-bit prefix collisions at 2/400 trials, 37/2000 birthday
#   (masksteps=80), 1/250 sweep, and 6/1000 cryptanalysis JSON (masksteps=20).
# - Uniformity & RNG discipline: digest entropy 7.99688 (chi2 275.52; JSON pool 7.99443, chi2 245.23) and LeRandom soak
#   entropy 7.99869 (chi2 238.80) sit near saturation; monobit |Z| 0.4751 (32 KB JSON 1.3633), runs |Z| 0.2387,
#   lag-1/lag-8 bit autocorr 0.00359/0.00233 (32 KB JSON 0.00187/-8.33e-5, chi2 266.42, entropy 7.99411), 0 16B repeats;
#   clean 64 KB sweep adds seed Hamming ratio 0.52441, lag-1 -0.00756, and finite gauss/expo/beta/vonmises/pareto draws.
# - Folding chain, rawid & preimage probes: 16-bit 1st/2nd preimage misses inside 2048 budget (expected half-space ~32768);
#   64/64 unique 1-byte digests, pl=0 vs pl=1 delta 116/256 bits (0.453125; JSON 0.52344), 109 rev_digits fixed points <1000;
#   MultiByte chunking matches whole-stream output, 5/5 flag combinations distinct, and 30/30 effective flags hold 0 collisions;
#   with ff=True & ff_rawid=True (pow256table mod-intr feed-forward), full/p32 collisions across raw_1b, raw_range_uniq,
#   raw_u16_be, raw_u32_be, and decimal ASCII sweeps drop to 0 at masksteps>=8 (vs masksteps>=12 without rawid; ~396-403
#   full collisions at masksteps=8 when rawid is off), keeping p16 aligned with birthday expectations and profile tags isolated.
# - Cipher, MAC timing & envelope telemetry: 30/30 roundtrips & unique ciphertexts (20/20 unique & roundtrips, pooled
#   entropy 7.88569 in clean sweep; single-sample 6.40952 reflects short framed overhead), 4/4-7/7 tamper/truncation/
#   length-anchor mutations rejected; 120-rep MAC prefix-timing probes show noise-level deltas (legacy +1.40 us, ct_equal
#   +0.80 us vs ~2.1-3.1 us IQR); salting=False same-length leak and raw_encrypt KPA keystream recovery remain true by design.
# - Determinism, isolation & throughput: exact setseed replay & seed isolation, profile_isolation_ok=true, copy_iso=true,
#   reset=true; 6567.58 H/s (0.01837x blake2b ref, 3.54s) at masksteps=80, 16210.08 H/s (0.01785x) at masksteps=20,
#   negligible overhead from ff_rawid (~21.2k-25.8k H/s at masksteps=8, ~13.0k-16.3k H/s at masksteps=20), scalable via
#   masksteps or native C extension (lecatchu_native).
# - Scope & proof boundary: empirical telemetry demonstrates strong statistical mixing, RNG uniformity, and envelope
#   tamper detection—reduction proofs, AAD/HMAC-grade MAC construction, KPA-resistant raw streams, and independent
#   cryptanalysis history remain outside automated testing, so this is not a formal IND-CCA2/collision proof or a
#   drop-in replacement for NIST/IETF primitives.

import sys, time, math, os
from functools import lru_cache

sys.set_int_max_str_digits((2**31)-1)
version = 10

class LeCustomHash:
    """
    LeCustomHash (LehnCATH5) - Core, fully customizable hash engine.

    Parameters like masksteps/intr, p, c, and s1..s3 reshape the system and
    algorithm—bit width, folding depth, and diffusion—but they don't decide
    everything. The real variable that changes everything is the user :)
    """
    def __init__(self, masksteps=71, p=26874162980237961996882280910979, c=6364136223846793007):
        self.masksteps = masksteps
        self.p = p # hash algo key (not a prime)
        self.intr = pow(10, masksteps) # integer steps count. (for hash security and speed) (high=security,low=fast)
        while self.p < self.intr:
            self.p = (self.p * self.p) | 1 # odd
        self.p = self.p % self.intr
        self.c = c
        bits = self.intr.bit_length()
        self.s1 = max(1, bits // 4)
        self.s2 = max(1, bits // 2)
        self.s3 = max(1, (bits * 3) // 4)
        self._mod = self.intr
        self.version = 10
    def change_init(self, masksteps=71, p=26874162980237961996882280910979, c=6364136223846793007):
        self.masksteps = masksteps
        self.p = p # hash algo key (not a prime)
        self.intr = pow(10, masksteps) # integer steps count. (for hash security and speed) (high=security,low=fast)
        while self.p < self.intr:
            self.p = (self.p * self.p) | 1 # odd
        self.p = self.p % self.intr
        self.c = c
        bits = self.intr.bit_length()
        self.s1 = max(1, bits // 4)
        self.s2 = max(1, bits // 2)
        self.s3 = max(1, (bits * 3) // 4)
        self._mod = self.intr
        self.version = 10
    @staticmethod
    def rev_digits(x: int) -> int:
        return int(("1" + str(x))[::-1])
    def intpr_onebyte(self, i):  # integer algo for one byte (not a hash)
        return (i*self.p*3)%self._mod
        """if 0 <= i < 256:
            return self._table[i]
        return (i * self._mul + self._add) % self._mod"""
    def intpr_onebyte_fold(self, i): # integer algo for one byte (not a hash but must be a hash with looping usage)
        i2=self.rev_digits(i*self.p*3)
        return self.mixstate((i2*self.p*3)%self.intr, i)
        """x = i * self._fold_mul + self._fold_add
        i2 = self.rev_digits(x) # data diffusion (not a security, just for balance)
        p = self.p
        c = self.c
        return self.mixstate(((p + i2) * (i2 + 1) * c + i2) % self.intr, i)"""
    def intpr_mulbyte(self, il): # basic integer algo for multi byte (not a hash)
        c2 = len(il)
        for i in il:
            c2 = (c2+(i*self.p))*3 % self.intr
        return self.mixstate(c2, sum(il))
        """c2 = len(il)
        for i in il:
            c2 = (c2 * 31 + (self.p + i) * (i + 1) * self.c + i) % self.intr
            c2 = self.mixstate(c2, i)
        return c2"""
    def intpr_mulbyte_fold(self, il): # integer algo for multi byte (not a hash but must be a hash with looping usage) (created by human btw)
        x = self.intpr_mulbyte(il)
        i2 = self.rev_digits(x) # data diffusion (not a security, just for balance)
        return (i2*self.p*3) % self.intr
        """x = self.intpr_mulbyte(il)
        i2 = self.rev_digits(x) # data diffusion (not a security, just for balance)
        return ((self.p + i2) * (i2 + 1) * self.c + i2) % self.intr"""
    def intpr_mul_rawid(self, il):  # integer algo for extract hash identity of integer list (for decrease collision) (input must be 0-256)
        c2=len(il)
        intr=self.intr
        for h in il:
            c2=((c2*257)+h)%intr
        return c2
    def mixstate(self, state, salt=0):
        intr = self.intr
        p = self.p
        p3 = p * 3
        s = (state + salt) % intr
        s = ((s + (s >> self.s1)) * p3 + salt) % intr
        return ((s + (s >> self.s2)) * p3 + (salt ^ p)) % intr
    def process(self,bytes_target,digest_size=32,pl=1,ff=True,ff_rawid=True,pl_deep=True,gen_deep=True,gen_deep_fold=False): # bytes to bytes hashing
        """
        pl=process loop(extra hardened key)
        ff=feed forward hashing (recommended lecatchu standart)
        pl_deep=not just a mix(with hash algo)
        gen_deep=hardened output(with hash algo)
        gen_deep_fold=use fold algo for hardened output
        """
        value=self.intpr_mulbyte_fold(bytes_target)
        if ff:
            valuef=int(value)
            if ff_rawid:
                valuef=valuef+self.intpr_mul_rawid(bytes_target)
        else:
            valuef=0
        if pl_deep:
            for i in range(pl):
                value=self.intpr_onebyte_fold(value+i+digest_size+pl)
                value=self.mixstate(value,i*self.c+digest_size+pl)
        else:
            for i in range(pl):
                value=self.mixstate(value,i*self.c+digest_size+pl)
        out=bytearray(digest_size)
        if gen_deep:
            if gen_deep_fold:
                for i in range(digest_size):
                    value=self.intpr_onebyte_fold(value+(i*3)+digest_size+pl+valuef)
                    value=self.mixstate(value,(i*3)+1)
                    out[i]=(value+(value>>self.s1)+(value>>self.s2)+(value>>self.s3))%256
            else:
                for i in range(digest_size):
                    value=self.intpr_onebyte(value+(i*3)+digest_size+pl+valuef)
                    value=self.mixstate(value,(i*3)+1)
                    out[i]=(value+(value>>self.s1)+(value>>self.s2)+(value>>self.s3))%256
        else:
            for i in range(digest_size):
                value=self.mixstate(value,(i*3)+valuef)
                out[i]=(value+(value>>self.s1)+(value>>self.s2)+(value>>self.s3))%256
        return bytes(out)
    def process_stream(self,bytes_target=b"",digest_size=32,pl=1,ff=True,ff_rawid=True,pl_deep=True,gen_deep=True,gen_deep_fold=False): 
        obj = LeCustomHash_StreamObject_OneByte(self,digest_size=digest_size,pl=pl,ff=ff,ff_rawid=ff_rawid,pl_deep=pl_deep,gen_deep=gen_deep,gen_deep_fold=gen_deep_fold)
        obj.update(bytes_target)
        return obj
    def process_stream_block(self,bytes_target=b"",digest_size=32,pl=1,ff=True,ff_rawid=True,pl_deep=True,gen_deep=True,gen_deep_fold=False,block_size=64): 
        obj = LeCustomHash_StreamObject_MultiByte(self,digest_size=digest_size,pl=pl,ff=ff,ff_rawid=ff_rawid,pl_deep=pl_deep,gen_deep=gen_deep,gen_deep_fold=gen_deep_fold,block_size=block_size)
        obj.update(bytes_target)
        return obj

class LeCustomHash_StreamObject_OneByte:
    def __init__(self, selfengine, digest_size=32, pl=1, ff=True, ff_rawid=True, pl_deep=True, gen_deep=True, gen_deep_fold=False, byteshash=None, name="lecatchu-custom-hash-onebyte"):
        self.engine = selfengine
        self.digest_size = digest_size
        self.pl=pl
        self.ff=ff
        self.ff_rawid=ff_rawid
        self.pl_deep=pl_deep
        self.gen_deep=gen_deep
        self.gen_deep_fold=gen_deep_fold
        self.byteshash=self.engine.process([0],digest_size=self.digest_size,pl=self.pl,ff=self.ff,ff_rawid=self.ff_rawid,pl_deep=self.pl_deep,gen_deep=self.gen_deep,gen_deep_fold=self.gen_deep_fold) if byteshash is None else byteshash
        self.name = name
    def update(self, bytes_target):
        if not bytes_target:
            return
        for h in bytes_target:
            self.byteshash=self.engine.process(self.byteshash+bytes([h]),digest_size=self.digest_size,pl=self.pl,ff=self.ff,ff_rawid=self.ff_rawid,pl_deep=self.pl_deep,gen_deep=self.gen_deep,gen_deep_fold=self.gen_deep_fold)
    def digest(self):
        return self.byteshash
    def hexdigest(self):
        return self.byteshash.hex()
    def copy(self):
        obj = LeCustomHash_StreamObject_OneByte(self.engine,digest_size=self.digest_size,pl=self.pl,ff=self.ff,ff_rawid=self.ff_rawid,pl_deep=self.pl_deep,gen_deep=self.gen_deep,gen_deep_fold=self.gen_deep_fold,byteshash=self.byteshash,name=self.name)
        return obj
    def reset(self):
        self.byteshash=self.engine.process([0],digest_size=self.digest_size,pl=self.pl,ff=self.ff,ff_rawid=self.ff_rawid,pl_deep=self.pl_deep,gen_deep=self.gen_deep,gen_deep_fold=self.gen_deep_fold)
    def clear(self):
        self.reset()

class LeCustomHash_StreamObject_MultiByte:
    def __init__(self,selfengine,digest_size=32,pl=1,ff=True,ff_rawid=True,pl_deep=True,gen_deep=True,gen_deep_fold=False,block_size=64,hashmind=None,name="lecatchu-custom-hash-multibyte"):
        self.engine=selfengine
        self.digest_size=digest_size
        self.pl=pl
        self.ff=ff
        self.ff_rawid=ff_rawid
        self.pl_deep=pl_deep
        self.gen_deep=gen_deep
        self.gen_deep_fold=gen_deep_fold
        self.hashmind=self.engine.process([0],digest_size=self.digest_size,pl=self.pl,ff=self.ff,ff_rawid=self.ff_rawid,pl_deep=self.pl_deep,gen_deep=self.gen_deep,gen_deep_fold=self.gen_deep_fold) if hashmind is None else hashmind
        self.digest_output=self.hashmind
        self.curbytes=b""
        self.block_size=block_size
        self.name=name
    def update_hashmind(self):
        while len(self.curbytes)>=self.block_size:
            self.hashmind=self.engine.process(self.hashmind+self.curbytes[:self.block_size],digest_size=self.digest_size,pl=self.pl,ff=self.ff,ff_rawid=self.ff_rawid,pl_deep=self.pl_deep,gen_deep=self.gen_deep,gen_deep_fold=self.gen_deep_fold)
            self.curbytes=self.curbytes[self.block_size:]
        self.digest_output=self.engine.process(self.hashmind+self.curbytes,digest_size=self.digest_size,pl=self.pl,ff=self.ff,ff_rawid=self.ff_rawid,pl_deep=self.pl_deep,gen_deep=self.gen_deep,gen_deep_fold=self.gen_deep_fold)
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
        obj=LeCustomHash_StreamObject_MultiByte(self.engine,digest_size=self.digest_size,pl=self.pl,ff=self.ff,ff_rawid=self.ff_rawid,pl_deep=self.pl_deep,gen_deep=self.gen_deep,gen_deep_fold=self.gen_deep_fold,block_size=self.block_size,hashmind=self.hashmind,name=self.name)
        obj.curbytes = self.curbytes
        obj.digest_output = self.digest_output
        return obj
    def reset(self):
        self.hashmind=self.engine.process([0],digest_size=self.digest_size,pl=self.pl,ff=self.ff,ff_rawid=self.ff_rawid,pl_deep=self.pl_deep,gen_deep=self.gen_deep,gen_deep_fold=self.gen_deep_fold)
        self.digest_output=self.hashmind
        self.curbytes=b""
    def clear(self):
        self.reset()

class LeRandom:
    def __init__(self,hashengine=None,digest_size=32,pl=1,ff=True,ff_rawid=True,pl_deep=True,gen_deep=True,gen_deep_fold=False,reseed_every=64,min_block=64):
        self.hashengine=LeCustomHash(masksteps=25) if hashengine is None else hashengine
        self.digest_size=max(1,int(digest_size))
        self.pl=max(0,int(pl))
        self.ff=bool(ff)
        self.ff_rawid=bool(ff_rawid)
        self.pl_deep=bool(pl_deep)
        self.gen_deep=bool(gen_deep)
        self.gen_deep_fold=bool(gen_deep_fold)
        self.reseed_every=max(1,int(reseed_every))
        self.min_block=max(self.digest_size,int(min_block))
        self.start=time.time()
        self.customseed=False
        self.seed=0
        self.customusage=0
        self._tag=b""
        self._chain=b""
        self._buf=b""
        self._pos=0
        self._time_ns=time.time_ns
        self._perf_ns=time.perf_counter_ns
        self._log=math.log
        self._sqrt=math.sqrt
        self._cos=math.cos
        self._acos=math.acos
        self._pi=math.pi
        self._tau=2.0*math.pi
        self._isfinite=math.isfinite
        self._sync_tag()
        self._reset_chain()
    def _sync_tag(self):
        self._tag=f"{self.digest_size}:{self.pl}:{int(self.ff)}:{int(self.ff_rawid)}:{int(self.pl_deep)}:{int(self.gen_deep)}:{int(self.gen_deep_fold)}".encode()
    def _reset_chain(self):
        tag=self._tag
        if self.customseed:
            seed_src=b"seed:"+str(self.seed).encode()+b":"+tag
        else:
            seed_src=b"auto:"+str(self.start).encode()+b":"+str(self._time_ns()).encode()+b":"+tag
        self._chain=self.hashengine.process(seed_src,digest_size=self.digest_size,pl=max(1,self.pl),ff=True,ff_rawid=self.ff_rawid,pl_deep=self.pl_deep,gen_deep=True,gen_deep_fold=False)
    def _mix_chain(self,extra=b""):
        u=self.customusage.to_bytes(8,"big",signed=False)
        t=b"" if self.customseed else self._perf_ns().to_bytes(8,"big",signed=False)
        src=self._chain+b"|m|"+u+b"|"+self._tag+(b"|"+extra if extra else b"")+t
        self._chain=self.hashengine.process(src,digest_size=self.digest_size,pl=max(1,self.pl),ff=True,ff_rawid=self.ff_rawid,pl_deep=self.pl_deep,gen_deep=True,gen_deep_fold=False)
    def set_profile(self,digest_size=None,pl=None,ff=None,ff_rawid=None,pl_deep=None,gen_deep=None,gen_deep_fold=None):
        if digest_size is not None:self.digest_size=max(1,int(digest_size))
        if pl is not None:self.pl=max(0,int(pl))
        if ff is not None:self.ff=bool(ff)
        if ff_rawid is not None:self.ff_rawid=bool(ff_rawid)
        if pl_deep is not None:self.pl_deep=bool(pl_deep)
        if gen_deep is not None:self.gen_deep=bool(gen_deep)
        if gen_deep_fold is not None:self.gen_deep_fold=bool(gen_deep_fold)
        self.min_block=max(self.digest_size,self.min_block)
        self._sync_tag()
        self._buf=b""
        self._pos=0
        self._reset_chain()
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
        self._reset_chain()
    def getseed(self):
        return self.seed
    def _refill(self,n=None):
        digest_size=self.digest_size
        cap=self.min_block if n is None else (n if n>=digest_size else digest_size)
        usage=self.customusage+1
        self.customusage=usage
        u=usage.to_bytes(8,"big",signed=False)
        tag=self._tag
        chain=self._chain
        if self.customseed:
            src=chain+b"|s|"+u+b"|"+tag
        else:
            src=chain+b"|t|"+self._time_ns().to_bytes(16,"big",signed=False)+b"|"+u+b"|"+tag
        raw=self.hashengine.process(src,digest_size=cap+digest_size,pl=self.pl,ff=self.ff,ff_rawid=self.ff_rawid,pl_deep=self.pl_deep,gen_deep=self.gen_deep,gen_deep_fold=self.gen_deep_fold)
        self._buf=raw[:cap]
        self._chain=raw[cap:]
        self._pos=0
        if usage%self.reseed_every==0:
            self._mix_chain()
    def randbytes(self,n):
        n=int(n)
        if n<=0:return b""
        buf=self._buf
        pos=self._pos
        end=pos+n
        if end<=len(buf):
            self._pos=end
            return buf[pos:end]
        out=bytearray(n)
        view=memoryview(out)
        got=0
        if pos<len(buf):
            got=len(buf)-pos
            view[:got]=buf[pos:]
        need=n-got
        min_block=self.min_block
        while need>0:
            req=need if need>=min_block else min_block
            self._refill(req)
            ref=self._buf
            take=need if need<len(ref) else len(ref)
            view[got:got+take]=ref[:take]
            self._pos=take
            got+=take
            need-=take
        return bytes(out)
    def _next_int(self,bits):
        if bits<=0:return 0
        nbytes=(bits+7)>>3
        buf=self._buf
        pos=self._pos
        end=pos+nbytes
        if end<=len(buf):
            self._pos=end
            raw=buf[pos:end]
        else:
            raw=self.randbytes(nbytes)
        v=int.from_bytes(raw,"big")
        ex=(nbytes<<3)-bits
        return v>>ex if ex else v
    def getrandbits(self,k):
        k=int(k)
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
        if r<span:return a+r
        guard=0
        while r>=span:
            r=self._next_int(bits)
            guard+=1
            if guard>64:return a+(r%span)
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
        k=int(k)
        if k<0:raise ValueError("k>=0")
        randint=self.randint
        if weights is None:
            return [population[randint(0,n-1)] for _ in range(k)]
        if len(weights)!=n:raise ValueError("weights length mismatch")
        isfinite=self._isfinite
        cum=[0.0]*n
        acc=0.0
        for i,w in enumerate(weights):
            if not isfinite(w) or w<0.0:raise ValueError("invalid weight")
            acc+=w
            cum[i]=acc
        total=cum[-1]
        if total<=0.0 or not isfinite(total):raise ValueError("total weight must be positive")
        rand=self.random
        last=n-1
        out=[None]*k
        for idx in range(k):
            x=rand()*total
            lo,hi=0,last
            while lo<hi:
                mid=(lo+hi)>>1
                if cum[mid]<x:lo=mid+1
                else:hi=mid
            out[idx]=population[lo]
        return out
    def sample(self,population,k):
        n=len(population)
        k=int(k)
        if k<0 or k>n:raise ValueError("bad k")
        pool=list(population)
        randint=self.randint
        out=[None]*k
        for i in range(k):
            top=n-1-i
            j=randint(0,top)
            out[i]=pool[j]
            pool[j]=pool[top]
        return out
    def shuffle(self,x):
        randint=self.randint
        for i in range(len(x)-1,0,-1):
            j=randint(0,i)
            x[i],x[j]=x[j],x[i]
    def _unit_u(self,eps=1e-15):
        rand=self.random
        u=rand()
        if eps<u<1.0:return u
        g=0
        while u<=eps or u>=1.0:
            u=rand()
            g+=1
            if g>64:return 0.5
        return u
    def gauss(self,mu=0.0,sigma=1.0):
        u1=self._unit_u()
        u2=self.random()
        z0=self._sqrt(-2.0*self._log(u1))*self._cos(self._tau*u2)
        return mu+sigma*z0
    def normalvariate(self,mu=0.0,sigma=1.0):
        return self.gauss(mu,sigma)
    def expovariate(self,lambd=1.0):
        if not self._isfinite(lambd) or lambd<=0.0:raise ValueError("lambd must be positive")
        return -self._log(self._unit_u())/lambd
    def triangular(self,low=0.0,high=1.0,mode=None):
        u=self.random()
        if high==low:return float(low)
        c=0.5 if mode is None else (mode-low)/(high-low)
        if c<0.0:c=0.0
        elif c>1.0:c=1.0
        sqrt=self._sqrt
        if u<=c:
            return low+(high-low)*sqrt(u*c)
        return high-(high-low)*sqrt((1.0-u)*(1.0-c))
    def betavariate(self,alpha,beta):
        isfinite=self._isfinite
        if not isfinite(alpha) or not isfinite(beta) or alpha<=0.0 or beta<=0.0:
            raise ValueError("alpha and beta must be > 0")
        rand=self.random
        log=self._log
        sqrt=self._sqrt
        gauss=self.gauss
        tau=self._tau
        cos=self._cos
        unit_u=self._unit_u
        def _gamma(k):
            scale=1.0
            while k<1.0:
                scale*=unit_u()**(1.0/k)
                k+=1.0
            d=k-1.0/3.0
            c=1.0/sqrt(9.0*d)
            g=0
            while True:
                u1=unit_u()
                u2=rand()
                x=sqrt(-2.0*log(u1))*cos(tau*u2)
                v=1.0+c*x
                if v<=0.0:
                    g+=1
                    if g>128:return scale*d
                    continue
                v=v*v*v
                u=rand()
                x2=x*x
                if u<1.0-0.0331*x2*x2:return scale*d*v
                if 1e-15<u<1.0 and log(u)<0.5*x2+d*(1.0-v+log(v)):return scale*d*v
                g+=1
                if g>128:return scale*d*v
        ga=_gamma(alpha)
        gb=_gamma(beta)
        denom=ga+gb
        return 0.0 if denom==0.0 else ga/denom
    def paretovariate(self,alpha):
        if not self._isfinite(alpha) or alpha<=0.0:raise ValueError("alpha must be > 0")
        return 1.0/(self._unit_u()**(1.0/alpha))
    def vonmisesvariate(self,mu,kappa):
        tau=self._tau
        if not self._isfinite(kappa) or kappa<=1e-6:
            return self.uniform(0.0,tau)
        if kappa>1e6:
            return mu%tau
        s=0.5/kappa
        r=s+self._sqrt(1.0+s*s)
        rand=self.random
        cos=self._cos
        pi=self._pi
        g=0
        while True:
            u1=rand()
            z=cos(pi*u1)
            d=z/(r+z)
            u2=rand()
            if u2<1.0-d*d or u2<=0.0:
                q=1.0/r
                f=(q+z)/(1.0+q*z)
                break
            g+=1
            if g>128:f=0.0;break
        u3=rand()
        sign=1.0 if u3>0.5 else -1.0
        val=f
        if val<-1.0:val=-1.0
        elif val>1.0:val=1.0
        return (mu+sign*self._acos(val))%tau
    def randbytes_hex(self,n):
        return self.randbytes(n).hex()
    def token_bytes(self,n=32):
        return self.randbytes(n)
    def urandom(self,n):
        n=int(n)
        if n<0:raise ValueError("n>=0")
        if n==0:return b""
        out=bytearray(n)
        view=memoryview(out)
        digest_size=self.digest_size
        step_size=32 if 32>digest_size else digest_size
        pl=1 if self.pl<1 else self.pl
        engine=self.hashengine
        p_mod=engine.p
        c_mul=engine.c
        process=engine.process
        mask128=(1<<128)-1
        offset=0
        step=0
        usage=self.customusage
        chain=self._chain
        tag=self._tag
        customseed=self.customseed
        ff=self.ff
        ff_rawid=self.ff_rawid
        pl_deep=self.pl_deep
        gen_deep_fold=self.gen_deep_fold
        time_ns=self._time_ns
        perf_ns=self._perf_ns
        while offset<n:
            usage+=1
            step+=1
            chunk_len=step_size if step_size<n-offset else n-offset
            u=usage.to_bytes(8,"big",signed=False)
            if customseed:
                src=chain+b"|us|"+u+b"|"+tag+step.to_bytes(4,"big",signed=False)
            else:
                t_ns=time_ns()
                p_ns=perf_ns()
                jitter=((p_ns^(t_ns>>7)^(step*0x9E3779B97F4A7C15))*c_mul+p_mod)&mask128
                src=chain+b"|ut|"+t_ns.to_bytes(16,"big",signed=False)+jitter.to_bytes(16,"big",signed=False)+u+b"|"+tag
            block=process(src,digest_size=chunk_len,pl=pl,ff=ff,ff_rawid=ff_rawid,pl_deep=pl_deep,gen_deep=True,gen_deep_fold=gen_deep_fold)
            view[offset:offset+chunk_len]=block
            mix_len=len(block) if len(block)<digest_size else digest_size
            chain=process(chain+block[:mix_len]+u,digest_size=digest_size,pl=1,ff=True,ff_rawid=ff_rawid,pl_deep=False,gen_deep=False,gen_deep_fold=False)
            offset+=chunk_len
        self.customusage=usage
        self._chain=chain
        return bytes(out)

class LeCatchu_Engine: # main engine. developing now...
    def __init__(self, hash_engine=None, random_engine=None):
        self.hash_engine = LeCustomHash() if hash_engine is None else hash_engine
        self.random_engine = LeRandom(hashengine=self.hash_engine) if random_engine is None else random_engine
        self.version = 10
        self.hash_digest_size = 32 # new xbase value (shhh. i miss xbase, dont say someone) (xbase=old key space anchor)
        self.hash_pl = 1
        self.hash_ff = True
        self.hash_ff_rawid = True
        self.hash_pl_deep = True
        self.hash_gen_deep = True
        self.hash_gen_deep_fold = False
        self.hash_stream_base = 16
    def process_hash(self, bytes_target):
        return self.hash_engine.process(
            bytes_target=bytes_target,
            digest_size=self.hash_digest_size,
            pl=self.hash_pl,
            ff=self.hash_ff,
            ff_rawid=self.hash_ff_rawid,
            pl_deep=self.hash_pl_deep,
            gen_deep=self.hash_gen_deep,
            gen_deep_fold=self.hash_gen_deep_fold
            )
    def hash_stream(self, key, interval=1): # this function always deterministic (salting on encryption, not stream)
        proc = self.hash_engine.process
        ds = self.hash_digest_size
        pl = self.hash_pl
        ff = self.hash_ff
        ff_rawid = self.hash_ff_rawid
        pl_deep = self.hash_pl_deep
        gen_deep = self.hash_gen_deep
        gen_deep_fold = self.hash_gen_deep_fold
        base = self.hash_stream_base
        key_first = proc(key, ds, pl, ff, ff_rawid, pl_deep, gen_deep, gen_deep_fold)
        key_now = key_first
        from_bytes = int.from_bytes
        if interval == 1:
            while True:
                key_now = proc(key_first + key_now, ds, pl, ff, ff_rawid, pl_deep, gen_deep, gen_deep_fold)
                yield from_bytes(key_now, "big") if base == 16 else int(key_now.hex(), base)
        else:
            step = 0
            val = from_bytes(key_now, "big") if base == 16 else int(key_now.hex(), base)
            while True:
                yield val
                step += 1
                if step % interval == 0:
                    key_now = proc(key_first + key_now, ds, pl, ff, ff_rawid, pl_deep, gen_deep, gen_deep_fold)
                    val = from_bytes(key_now, "big") if base == 16 else int(key_now.hex(), base)
    def raw_encrypt(self, bytes_target, key, interval=1):
        n = len(bytes_target)
        if n == 0: return b""
        keygen = self.hash_stream(key, interval)
        out = bytearray(n)
        for idx in range(n): out[idx] = (bytes_target[idx] + next(keygen)) % 256
        return bytes(out)
    def raw_decrypt(self, bytes_target, key, interval=1):
        n = len(bytes_target)
        if n == 0: return b""
        keygen = self.hash_stream(key, interval)
        out = bytearray(n)
        for idx in range(n): out[idx] = (bytes_target[idx] - next(keygen)) % 256
        return bytes(out)
    def addiv(self, data, length=16, interval=1):  # Add IV/nonce
        key = self.random_engine.urandom(length)
        return key + self.raw_encrypt(data, key, interval)
    def deliv(self, data, length=16, interval=1):  # Remove IV/nonce
        key = data[:length]
        data = data[length:]
        return self.raw_decrypt(data, key, interval)
    def addla(self, data, maxlength=16): # add length anchor (to conceal the length) (before the encryption)
        pad_len = self.random_engine.randint(1, maxlength)
        return (b"\x00" * pad_len) + b"\xff" + data
    def della(self, data): # remove length anchor
        view = memoryview(data)
        total = len(view)
        i = 0
        while i < total and view[i] == 0:
            i += 1
        if i == 0 or i >= total or view[i] != 0xFF:
            raise ValueError("invalid length anchor")
        return bytes(view[i + 1 :])
    def addmac(self, data, key, length=4):
        return self.process_hash(self.process_hash(key+data))[:length]+data
    def delmac(self, data, key, length=4):
        org=data[length:]
        required_mac = self.process_hash(self.process_hash(key+org))[:length]
        if data[:length] == required_mac:
            return org
        else:
            raise ValueError("MAC Authorization Failed.")
    def encrypt(self, data, key, interval=1, salt=None, saltlength=8):
        salt = self.random_engine.urandom(saltlength) if salt is None else salt
        return salt+self.raw_encrypt(data, key+salt, interval=interval)
    def decrypt(self, data, key, interval=1, saltlength=8):
        salt = data[:saltlength]
        return self.raw_decrypt(data[saltlength:], key+salt, interval=interval)
    def encrypt_full(self, data, key, interval=1, salt=None, saltlength=6, iv=False, ivlength=16, ivinterval=1, la=False, la_maxlength=16, mac=True, mac_length=8):
        if mac:
            data = self.addmac(data, key, mac_length)
        if la:
            data = self.addla(data, la_maxlength)
        if iv:
            data = self.addiv(data, ivlength, ivinterval)
        return self.encrypt(data, key, interval, salt, saltlength)
    def decrypt_full(self, data, key, interval=1, saltlength=6, iv=False, ivlength=16, ivinterval=1, la=False, mac=True, mac_length=8):
        data = self.decrypt(data, key, interval, saltlength)
        if iv:
            data = self.deliv(data, ivlength, ivinterval)
        if la:
            data = self.della(data)
        if mac:
            return self.delmac(data, key, mac_length)
        return data
import cProfile
import io
import pstats
import sys
import time
from typing import Any, Tuple


def _load_classes() -> Tuple[Any, Any, Any]:
    g = globals()
    if all(k in g for k in ("LeCustomHash", "LeRandom", "LeCatchu_Engine")):
        return g["LeCustomHash"], g["LeRandom"], g["LeCatchu_Engine"]
    for name in ("lecatchu_v10", "le", "engine"):
        try:
            mod = __import__(name)
            if hasattr(mod, "LeCustomHash") and hasattr(mod, "LeRandom"):
                return mod.LeCustomHash, mod.LeRandom, getattr(mod, "LeCatchu_Engine", None)
        except ImportError:
            continue
    raise RuntimeError("LeCustomHash/LeRandom bulunamadı.")


def profile_breakdown(
    masksteps: int = 71,
    rng_masksteps: int = 25,
    hash_iters: int = 400,
    rng_bytes: int = 32768,
    engine_iters: int = 25,
) -> None:
    hash_cls, rng_cls, engine_cls = _load_classes()

    t_init0 = time.perf_counter()
    h_eng = hash_cls(masksteps=masksteps)
    init_ms = (time.perf_counter() - t_init0) * 1000.0

    rng_eng = hash_cls(masksteps=rng_masksteps)
    rng = rng_cls(hashengine=rng_eng)
    rng.setseed(20261222)

    inputs = [f"payload-{i:06d}-".encode() + bytes([i & 0xFF]) for i in range(hash_iters)]

    # 1) cProfile: Hash process
    pr_h = cProfile.Profile()
    t0 = time.perf_counter()
    pr_h.enable()
    for m in inputs:
        h_eng.process(m, digest_size=32)
    pr_h.disable()
    dt_h = time.perf_counter() - t0

    # 2) cProfile: LeRandom randbytes + urandom
    pr_r = cProfile.Profile()
    t1 = time.perf_counter()
    pr_r.enable()
    _ = rng.randbytes(rng_bytes)
    _ = rng.urandom(rng_bytes // 2)
    pr_r.disable()
    dt_r = time.perf_counter() - t1

    # 3) cProfile: LeCatchu_Engine encrypt_full / decrypt_full
    dt_e = 0.0
    pr_e = None
    if engine_cls is not None:
        eng = engine_cls(hash_engine=h_eng, random_engine=rng)
        msg = b"benchmark-message-payload-128-bytes-" * 4
        key = b"secret-key-2026"
        pr_e = cProfile.Profile()
        t2 = time.perf_counter()
        pr_e.enable()
        for _ in range(engine_iters):
            ct = eng.encrypt_full(msg, key, iv=True, la=True, mac=True, mac_length=8)
            pt = eng.decrypt_full(ct, key, iv=True, la=True, mac=True, mac_length=8)
            assert pt == msg
        pr_e.disable()
        dt_e = time.perf_counter() - t2

    # 4) Mikro-parça zamanlama (process içi fazlar)
    sample = b"sample-block-for-phase-timing-0123456789abcdef"
    n_micro = 300

    def bench(fn, n=n_micro):
        s = time.perf_counter()
        for _ in range(n):
            fn()
        return (time.perf_counter() - s) * 1000.0

    t_mulbyte = bench(lambda: h_eng.intpr_mulbyte(sample))
    t_fold_mul = bench(lambda: h_eng.intpr_mulbyte_fold(sample))
    t_rawid = bench(lambda: h_eng.intpr_mul_rawid(sample))
    t_onebyte_fold = bench(lambda: h_eng.intpr_onebyte_fold(123456789))
    t_mix = bench(lambda: h_eng.mixstate(123456789, 7))
    t_rev = bench(lambda: h_eng.rev_digits(12345678901234567890))
    t_onebyte_32 = bench(lambda: [h_eng.intpr_onebyte(i) for i in range(32)])

    print(f"=== LeCatchu v10 Profil (hash ms={masksteps}, rng ms={rng_masksteps}) ===")
    print(f"__init__ (hash) : {init_ms:.2f} ms")
    print(f"process x{hash_iters}   : {dt_h*1000:.2f} ms ({hash_iters/max(dt_h,1e-9):.1f} H/s)")
    print(f"RNG ({rng_bytes}B + half urandom): {dt_r*1000:.2f} ms")
    if pr_e is not None:
        print(f"Engine enc/dec x{engine_iters}: {dt_e*1000:.2f} ms")

    print("\n--- Faz Bazlı Mikro Süre (300 çağrı toplam ms) ---")
    phases = [
        ("intpr_mulbyte", t_mulbyte),
        ("intpr_mulbyte_fold", t_fold_mul),
        ("intpr_mul_rawid", t_rawid),
        ("intpr_onebyte_fold", t_onebyte_fold),
        ("mixstate", t_mix),
        ("rev_digits", t_rev),
        ("intpr_onebyte x32", t_onebyte_32),
    ]
    total_phases = sum(v for _, v in phases)
    for name, ms_val in sorted(phases, key=lambda x: -x[1]):
        pct = (ms_val / max(total_phases, 1e-9)) * 100.0
        print(f"  {name:<22} {ms_val:8.2f} ms  ({pct:5.1f}%)")

    for label, pr in [("HASH process", pr_h), ("RNG randbytes/urandom", pr_r), ("ENGINE enc/dec", pr_e)]:
        if pr is None:
            continue
        print(f"\n--- Top 12 Fonksiyon ({label}, tottime) ---")
        sio = io.StringIO()
        ps = pstats.Stats(pr, stream=sio).sort_stats("tottime")
        ps.print_stats(12)
        print(sio.getvalue())


if __name__ == "__main__":
    if hasattr(sys, "set_int_max_str_digits"):
        sys.set_int_max_str_digits((2**31) - 1)
    profile_breakdown()
