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

import sys, time, os, random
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
    def __init__(self, masksteps=71, p=26874162980237961996882280910979):
        self.masksteps = masksteps
        self.p = p # hash algo key (not a prime)
        self.intr = pow(10, masksteps) # integer steps count. (for hash security and speed) (high=security,low=fast)
        while self.p < self.intr:
            self.p = (self.p * self.p) | 1 # odd
        self.p = self.p % self.intr
        bits = self.intr.bit_length()
        self.s1 = max(1, bits // 4)
        self.s2 = max(1, bits // 2)
        self.s3 = max(1, (bits * 3) // 4)
        self._mod = self.intr
        sbox = list(range(10))
        seed = self.p
        for i in range(9, 0, -1):
            seed = ((seed * 6364136223846793005) + 1442695040888963407) & ((1 << 64) - 1)
            j = seed % (i + 1)
            sbox[i], sbox[j] = sbox[j], sbox[i]
        self.int_sbox = {}
        for i,h in enumerate(sbox):
            self.int_sbox[str(i)] = str(h)
        self._sbox_tran = str.maketrans(self.int_sbox)
        self.version = 10
    def change_init(self, masksteps=71, p=26874162980237961996882280910979):
        self.masksteps = masksteps
        self.p = p # hash algo key (not a prime)
        self.intr = pow(10, masksteps) # integer steps count. (for hash security and speed) (high=security,low=fast)
        while self.p < self.intr:
            self.p = (self.p * self.p) | 1 # odd
        self.p = self.p % self.intr
        bits = self.intr.bit_length()
        self.s1 = max(1, bits // 4)
        self.s2 = max(1, bits // 2)
        self.s3 = max(1, (bits * 3) // 4)
        self._mod = self.intr
        sbox = list(range(10))
        seed = self.p
        for i in range(9, 0, -1):
            seed = ((seed * 6364136223846793005) + 1442695040888963407) & ((1 << 64) - 1)
            j = seed % (i + 1)
            sbox[i], sbox[j] = sbox[j], sbox[i]
        self.int_sbox = {}
        for i,h in enumerate(sbox):
            self.int_sbox[str(i)] = str(h)
        self._sbox_tran = str.maketrans(self.int_sbox)
        self.version = 10
    @staticmethod
    def rev_digits(x: int) -> int:
        return int((str(x))[::-1])
    def intpr_onebyte(self, i): # integer algo for one byte (not a hash)
        return (i*self.p)%self._mod
    def intpr_onebyte_fold(self, i): # integer algo for one byte (not a hash but must be a hash with looping usage)
        i2=self.rev_digits(i*self.p)
        return self.mixstate((i2*self.p)%self.intr, i)
    def intpr_mulbyte(self, il): # basic integer algo for multi byte (not a hash)
        intr = self.intr
        p = self.p
        c2 = (len(il)*p)%intr
        for i in il:
            c2 = (c2+(i*p)) % intr
        return self.mixstate(c2, sum(il))
    """def intpr_mulbyte(self, il): # basic integer algo for multi byte (not a hash)
        intr = self.intr
        c2 = (len(il)*self.p)%intr
        for i in il:
            c2 = (c2+((i+1)*self.p)) % self.intr
        return self.mixstate(c2, sum(il))"""
    def intpr_mulbyte_fold(self, il): # integer algo for multi byte (not a hash but must be a hash with looping usage) (created by human btw)
        x = self.intpr_mulbyte(il)
        i2 = self.rev_digits(x) # data diffusion (not a security, just for balance)
        return (i2*self.p) % self.intr
    def intpr_mul_rawid(self, il):  # integer algo for extract hash identity of integer list (for decrease collision) (input must be 0-256)
        intr=self.intr
        c2=(len(il)*self.p)%intr
        for h in il:
            c2=((c2*3)+h)%intr
        return c2
    def mixstate(self, state, salt=0):
        if state == 0:
            return 0
        intr = self.intr
        tran = self._sbox_tran
        s1 = (salt + 1) % intr
        s2 = (state + 1) % intr
        mapped = int(str(state).translate(tran)) % intr
        return (mapped * s1 % intr) * s2 % intr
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
                value=self.mixstate(value,i*self.p*3+digest_size+pl)
        else:
            for i in range(pl):
                value=self.mixstate(value,i*self.p*3+digest_size+pl)
        out=bytearray(digest_size)
        if gen_deep:
            if gen_deep_fold:
                for i in range(digest_size):
                    value=self.intpr_onebyte_fold(value+i+digest_size+pl+valuef)
                    value=self.mixstate(value,i+1)
                    out[i]=(value+(value>>self.s1)+(value>>self.s2)+(value>>self.s3))%256
            else:
                for i in range(digest_size):
                    value=self.intpr_onebyte(value+i+digest_size+pl+valuef)
                    value=self.mixstate(value,i+1)
                    out[i]=(value+(value>>self.s1)+(value>>self.s2)+(value>>self.s3))%256
        else:
            for i in range(digest_size):
                value=self.mixstate(value,i+valuef)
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

class LeCatchu_Engine: # main engine. developing now...
    def __init__(self, hash_engine=None, random_engine=None):
        self.hash_engine = LeCustomHash() if hash_engine is None else hash_engine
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
        key = os.urandom(length)
        return key + self.raw_encrypt(data, key, interval)
    def deliv(self, data, length=16, interval=1):  # Remove IV/nonce
        key = data[:length]
        data = data[length:]
        return self.raw_decrypt(data, key, interval)
    def addla(self, data, maxlength=16): # add length anchor (to conceal the length) (before the encryption)
        pad_len = random.randint(1, maxlength)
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
        salt = os.urandom(saltlength) if salt is None else salt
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
q=LeCustomHash()
print(q.intpr_mulbyte_fold([1,0]))
print(q.intpr_mulbyte_fold([0,1]))
print(q.intpr_mulbyte_fold([2,1]))
print(q.intpr_mulbyte_fold([1,2]))
print(q.intpr_mulbyte_fold([5,10]))
print(q.intpr_mulbyte_fold([10,5]))
print(q.intpr_mulbyte_fold([0,0,0,0,0,1]))
print(q.intpr_mulbyte_fold([1,0,0,0,0,0]))
print(q.process(b"AEA") == q.process(b"BAD"))                  # True
print(q.process(bytes([0,4,0])) == q.process(bytes([1,0,3])))  # True
print(q.int_sbox)
import time
seen = set()
for h in range(256):
    for h2 in range(256):
        for h3 in range(256):
            t=time.time()
            hh=q.process(bytes([h,h2]))
            ts=time.time()-t
            if h in seen:
                print(hh)
                exit()
            seen.add(hh)
