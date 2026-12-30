# LeCatchu v10
# LehnCATH5 - Most lightweight and secure engine ever
# by aertsimon90 (github)
# Everything was built from scratch.
# The summit isn't crowded—there is only one path worthy of it. LeCatchu.
# COMING SOON.

# NOTE / PORTING GUIDE (LeCatchu v10 - Standalone Engine):
# - Arbitrary-width / decimal-modulus parity: LeCustomHash uses exact base-10 modulus self.intr = 10**masksteps
#   (default masksteps=32 -> ~107-bit; masksteps=80 -> ~266-bit; 1024-digit decimal ~3399-bit exceeds fixed u256/u512
#   and approaches u4096 limb ceilings). Fixed-width backends (e.g. Rust crypto-bigint Uint<LIMBS>/BoxedUint,
#   u1024..u4096) are distinct non-parity profiles; exact parity requires dynamic limbs (base 2^32/2^64), GMP/BIGNUM,
#   or decimal-digit/S-box translation parity.
# - S-box & digit translation: _build_sbox() builds a Z10 permutation (_sbox_ok: no fixed points, diff<=3) and
#   mixstate()/ip_onebyte_fold() apply str(h).translate(self._tran) over decimal digits. Native ports without decimal
#   translation must document this divergence explicitly (output will not match Python str().translate()).
# - Chunking & stream framing: mulbyte() prefixes b"\x01" per chunk_size = max(1, (intr.bit_length()-1)//8)
#   before big-endian int conversion; hash_stream() feeds first_bytes + key_now_bytes with interval stepping;
#   addla()/della() use 1..maxlength 0x00 runs + 0xFF anchor; addmac()/delmac() use dual-pass mulbyte_digest.
# - Toolchain intrinsics & concurrency: GCC/Clang __uint128_t, Rust widening/u128 ops, MSVC _umul128/_addcarry_u64
#   on Windows x64; inline mul/add, hoist (p, intr, sh, _tran), reuse scratch buffers, replace delmac `==` with
#   constant-time compare in ports, and release GIL only outside CPython API/PyObject and unsynchronized mutable state.

# NOTE / PERSPECTIVE (LeCatchu v10 - LehnCATH5):
# Designed not merely as a rigid cryptographic standard, but as a customizable, evolvable cryptography
# and mixing engine—built from zero dependencies as an artistic craft with mathematical intent.
# Do not mistake being non-standard for being inherently insecure; standards reflect historical consensus
# and institutional adoption, whereas novel architectures earn evaluation on their own mechanics, telemetry,
# and resistance to analysis. Read the system first, understand its parameters and trade-offs, and avoid
# knee-jerk judgment before testing it on its own terms.

# NOTE / SECURITY & TELEMETRY PROOF (LeCatchu v10):
# SAC key=0.49848±0.02849 msg=0.50045±0.02793 xor_pool=7.98238 xor_32B=4.88340
# col(1200) full=0 p32=0 p16=12 1B=256/256
# pool ent=7.99458 chi2=245.62 mono=1.1992 runs=0.6692 ac1=0.00184 ac8=0.00163 rep16=0
# env 30/30 uniq=30/30 ent=7.93510 rej=5/5 mac_dt=-1.30us
# speed m20=11275.52H/s (0.01558x c_blake2b) m80=6681.25H/s (0.00923x c_blake2b) ref_c_blake2b=723938.2H/s
# pure_py_blake2b(400-col/4KB parity, seed=20261230): SAC key=0.49926±0.02857 msg=0.49879±0.03150 xor_pool=7.93889 xor_32B=4.86913 p16=2 1B=256/256 ent=7.95083 chi2=275.12 mono=1.6683 runs=0.1906 ac1=-0.00152 ac8=-0.00558 rep16=0 mac_dt=-2.15us speed=5345.71H/s (v10 m20 ~2.11x, m80 ~1.25x faster)
# audit: delmac uses `==` (not constant-time hmac.compare_digest); addmac/delmac is a custom digest-MAC, not HMAC;
# raw_encrypt KPA keystream recovery and fixed-salt same-length diff leak remain true by design;
# scope: empirical telemetry only; no formal IND-CCA2/collision/PRF proof or NIST/IETF drop-in claim.

import sys, time, os, secrets
from functools import lru_cache

sys.set_int_max_str_digits((2**31)-1)
version = 10

class LeCustomHash:
    def __init__(self, masksteps=32, p=26874162980237961996882280910979):
        self.masksteps = masksteps
        self.p = p # hash algo key (not a prime)
        self.intr = pow(10, masksteps) # integer steps count. (for hash security and speed) (high=security,low=fast)
        while self.p < self.intr:
            self.p = (self.p * self.p)
        self.p = self.p % self.intr
        self.sbox = self._build_sbox()
        self._tran = str.maketrans("0123456789", self.sbox) # fast digit substitution table
        self.chunk_size = max(1, (self.intr.bit_length() - 1) // 8)
        self.version = 10
    def change_init(self, masksteps=32, p=26874162980237961996882280910979):
        self.masksteps = masksteps
        self.p = p # hash algo key (not a prime)
        self.intr = pow(10, masksteps) # integer steps count. (for hash security and speed) (high=security,low=fast)
        while self.p < self.intr:
            self.p = (self.p * self.p)
        self.p = self.p % self.intr
        self.sbox = self._build_sbox()
        self._tran = str.maketrans("0123456789", self.sbox)
        self.chunk_size = max(1, (self.intr.bit_length() - 1) // 8)
        self.version = 10
    def _build_sbox(self) -> str:
        p = self.p
        intr = self.intr
        sh = intr.bit_length() >> 1 # use upper bits (low bits are weak under mod 10^m)
        ip = self.ip_onebyte
        state = (p ^ (p * 3 + 7) ^ (p * 0x9E3779B9)) % intr
        n = 0
        for _ in range(128): # retry until the sbox passes the quality gate
            digits = list("0123456789")
            for i in range(9, 0, -1):
                n += 1
                state = ip(state, salt=n)
                mix = ip(i, salt=state ^ p)
                j = ((mix ^ state) >> sh) % (i + 1)
                digits[i], digits[j] = digits[j], digits[i]
            if self._sbox_ok(digits):
                break
        return "".join(digits)
    @staticmethod
    def _sbox_ok(d): # no fixed points, max differential <= 3 (over Z10)
        f = [int(c) for c in d]
        for x in range(10):
            if f[x] == x:
                return False
        for k in range(1, 10):
            cnt = [0] * 10
            for x in range(10):
                cnt[(f[(x + k) % 10] - f[x]) % 10] += 1
            if max(cnt) > 3:
                return False
        return True
    def ip_onebyte(self, h, salt=0): # not a hash
        h = h + 1
        salt = salt + 1
        out = (h * (self.p * salt)) 
        return (out ^ (out >> 1) ^ salt) % self.intr
        """h=h+1
        salt=salt+1
        out=((h*(self.p*salt))+(self.p2*h))%self.intr
        return (out^(out>>1)^salt)%self.intr"""
    def mixstate(self, h, salt=0):
        return (int(str(h).translate(self._tran)) ^ (salt*self.p)) % self.intr
    def ip_onebyte_fold(self, h, salt=0): # not a hash
        m = self.intr
        p = self.p
        sh = m.bit_length() >> 1
        # 1. (ip_onebyte)
        s = salt + 1
        out = (h + 1) * (p * s)
        hh = (out ^ (out >> 1) ^ s) % m
        hh ^= hh >> sh
        # mixstate
        s2 = s ^ hh
        x = (int(str(hh).translate(self._tran)) ^ (s2 * p)) % m
        # 2. (ip_onebyte)
        s = s2 + 1
        out = (x + 1) * (p * s)
        out = (out ^ (out >> 1) ^ s) % m
        return (out ^ (out >> sh)) % m
        """hh=self.ip_onebyte(h,salt=salt)
        s2=(salt+1)^hh
        out=self.ip_onebyte(self.mixstate(hh,salt=s2),salt=s2)
        return (out^(out>>1)^s2)%self.intr"""
    def mulbyte(self, data, fold=True, endfold=True):
        if not data:
            raise ValueError("No inputs.")
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise TypeError(f"mulbyte expects bytes-like data, got {type(data).__name__}")
        chunk_size = self.chunk_size
        chunks = [
            int.from_bytes(b"\x01" + data[i:i + chunk_size], "big")
            for i in range(0, len(data), chunk_size)
        ]
        data=chunks
        if fold:
            c=self.ip_onebyte_fold(data[0])
            for h in data[1:]:
                c=(self.ip_onebyte_fold(h,salt=c)+c)
        else:
            c=self.ip_onebyte(data[0])
            for h in data[1:]:
                c=(self.ip_onebyte(h,salt=c)+c)
        if endfold:
            return self.ip_onebyte_fold(c,salt=c)
        else:
            return c
    def mulbyte_digest(self, data, fold=True, endfold=True, size=32, ff=True): # just for you (we don't use this in encryption, if you want to hash something, you can use this)
        c=self.mulbyte(data,fold,endfold)
        co=int(c) if ff else 0
        out=[]
        for i in range(size):
            c=self.ip_onebyte_fold(c,salt=co+i)
            out.append(c%256)
        return bytes(out)

class LeCatchu_Engine: # main engine. developing now...
    def __init__(self, hash_engine=None):
        self.hash_engine = LeCustomHash() if hash_engine is None else hash_engine
        self.version = 10
        self.hash_fold = True
        self.hash_endfold = True
        self.hash_ff = True
    def hash_stream(self, key, interval=1): # deterministic key stream
        proc = self.hash_engine.mulbyte
        fold = self.hash_fold
        endfold = self.hash_endfold
        byte_len = max(1, (self.hash_engine.intr.bit_length() + 7) // 8)
        key_first = proc(key, fold, endfold)
        key_now = key_first
        first_bytes = key_first.to_bytes(byte_len, "big")
        if interval == 1:
            while True:
                pair_bytes = first_bytes + key_now.to_bytes(byte_len, "big")
                key_now = proc(pair_bytes, fold, endfold)
                yield key_now
        else:
            step = 0
            while True:
                yield key_now
                step += 1
                if step % interval == 0:
                    pair_bytes = first_bytes + key_now.to_bytes(byte_len, "big")
                    key_now = proc(pair_bytes, fold, endfold)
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
        pad_len = secrets.randbelow(maxlength) + 1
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
        inner = self.hash_engine.mulbyte_digest(
            key + data,
            fold=self.hash_fold,
            endfold=self.hash_endfold,
            size=32,
            ff=self.hash_ff,
        )
        tag = self.hash_engine.mulbyte_digest(
            key + inner,
            fold=self.hash_fold,
            endfold=self.hash_endfold,
            size=length,
            ff=self.hash_ff,
        )
        return tag + data
    def delmac(self, data, key, length=4):
        org = data[length:]
        inner = self.hash_engine.mulbyte_digest(
            key + org,
            fold=self.hash_fold,
            endfold=self.hash_endfold,
            size=32,
            ff=self.hash_ff,
        )
        required_mac = self.hash_engine.mulbyte_digest(
            key + inner,
            fold=self.hash_fold,
            endfold=self.hash_endfold,
            size=length,
            ff=self.hash_ff,
        )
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
