# LeCatchu v10
# LehnCATH5 - Most lightweight and secure engine ever made with LeCatchu
# by aertsimon90 (github)
# Everything was built from scratch.
# The summit isn't crowded—there is only one path worthy of it. LeCatchu.
# COMING SOON.

# NOTE / PERSPECTIVE (LeCatchu v10 - LehnCATH5):
# Designed not merely as a rigid cryptographic standard, but as a customizable, evolvable cryptography
# and mixing engine—built from zero dependencies as an artistic craft with mathematical intent.
# Do not mistake being non-standard for being inherently insecure; standards reflect historical consensus
# and institutional adoption, whereas novel architectures earn evaluation on their own mechanics, telemetry,
# and resistance to analysis. Read the system first, understand its parameters and trade-offs, and avoid
# knee-jerk judgment before testing it on its own terms.

# PORTING: Sym/Hash u512 (8x u64) | DH/AC u2048 (32x u64, DH_LEN=256)
# 1. Split-width: u512 wrap/trunc (no Python 10^masksteps parity); DH_P stays u2048.
# 2. Hash/S-Box: norm p, 0x01 chunk prefix, Z10 S-box, light/max fold.
# 3. KS: (pt +/- ks) mod 256; interval 1 vs >1 parity.
# 4. Wire: [salt]||raw, [iv]||raw, [0x00*n][0xFF]data, [tag]||data, [eph_pub256]||ct.
# 5. AC: u2048 pub check + "LC10-KP|" / "LC10-ASYM-KDF|" -> u512 sym; uniform err.
# 6. Bench (u512, C -O3 vs Py 3.14): dig 1.44M vs 13.4k ops/s (~107x); 64KB 4.03MB/s vs 36.3KB/s (~111x).

import sys, os, secrets

sys.set_int_max_str_digits((2**31)-1)
version = 10

class LeCustomHash:
    def __init__(self, masksteps=24, p=26874162980237961996882280910979, chunkbytes=None, fold_mode="light"):
        self.change_init(masksteps, p, chunkbytes, fold_mode)
    def change_init(self, masksteps=24, p=26874162980237961996882280910979, chunkbytes=None, fold_mode="light"):
        if chunkbytes is not None:
            if not isinstance(chunkbytes, int) or not 1 <= chunkbytes <= 29:
                raise ValueError("chunkbytes must be an int in 1..29")
            while (pow(10, masksteps).bit_length() - 1) // 8 < chunkbytes: # state grows with chunk (never chunk > state)
                masksteps += 1
        if 1 > masksteps or masksteps > 74:
            raise ValueError("masksteps must be min 1 max 74")
        self.masksteps = masksteps
        self.chunkbytes = chunkbytes # None=classic v10 output
        self.p = p # hash algo key (not a prime)
        self.intr = pow(10, masksteps) # integer steps count. (for hash security and speed) (high=security,low=fast)
        while self.p < self.intr:
            self.p = (self.p * self.p)
        self.p = self.p % self.intr
        self.sbox = self._build_sbox()
        self._tran = str.maketrans("0123456789", self.sbox) # fast digit substitution table
        self.chunk_size = max(1, (self.intr.bit_length() - 1) // 8)
        if fold_mode == "light":
            self.ip_onebyte_fold = self._ip_onebyte_fold_light
        elif fold_mode == "max":
            self.ip_onebyte_fold = self._ip_onebyte_fold_max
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
        out = (h * (self.p + salt)) 
        return (out ^ (out >> 1) ^ salt) % self.intr
    def mixstate(self, h, salt=0):
        return (int(str(h).translate(self._tran)) ^ (salt*self.p)) % self.intr
    def _ip_onebyte_fold_light(self, h, salt=0):
        m = self.intr
        p = self.p
        sh = m.bit_length() >> 1
        # 1. (ip_onebyte)
        s = salt + 1
        out = (h + 1) * (p + s)
        hh = (out ^ (out >> 1) ^ s) % m
        hh ^= hh >> sh
        # mixstate
        s2 = s ^ hh
        x = (int(str(hh).translate(self._tran)) ^ (s2 * p)) % m
        return (x ^ (x >> sh)) % m
    def _ip_onebyte_fold_max(self, h, salt=0):
        m = self.intr
        p = self.p
        sh = m.bit_length() >> 1
        # 1. (ip_onebyte)
        s = salt + 1
        out = (h + 1) * (p + s)
        hh = (out ^ (out >> 1) ^ s) % m
        hh ^= hh >> sh
        # mixstate
        s2 = s ^ hh
        x = (int(str(hh).translate(self._tran)) ^ (s2 * p)) % m
        # 2. (ip_onebyte)
        s = s2 + 1
        out = (x + 1) * (p + s)
        out = (out ^ (out >> 1) ^ s) % m
        return (out ^ (out >> sh)) % m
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
    def mulbyte_digest_block(self, data, fold=True, endfold=True, size=32, ff=True):
        c = self.mulbyte(data, fold, endfold)
        co = int(c) if ff else 0
        step_bytes = max(1, (self.intr.bit_length() - 1) // 8)
        out = bytearray()
        i = 0
        while len(out) < size:
            c = self.ip_onebyte_fold(c, salt=co + i)
            take = min(size - len(out), step_bytes)
            out.extend((c % (1 << (take * 8))).to_bytes(take, "big"))
            i += 1
        return bytes(out)
    

class LeCatchu_Engine: # main engine. developing now...
    def __init__(self, hash_engine=None):
        self.hash_engine = LeCustomHash() if hash_engine is None else hash_engine
        self.version = 10
        self.hash_fold = True
        self.hash_endfold = True
        self.hash_ff = True
        self.DH_P = int(
            "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
            "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
            "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
            "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
            "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
            "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
            "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
            "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
            "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
            "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
            "15728E5A8AACAA68FFFFFFFFFFFFFFFF",
            16,
        )
        self.DH_G = 2
        self.DH_LEN = (self.DH_P.bit_length() + 7) // 8
    def key_stream(self, key, interval=8): # deterministic key stream (allows feed-forwarding, collision 0)
        proc = self.hash_engine.mulbyte
        proclight = self.hash_engine.ip_onebyte_fold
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
            key_out = key_now
            while True:
                yield key_out # we can't let the same key for you
                step += 1
                if step % interval == 0:
                    pair_bytes = first_bytes + key_now.to_bytes(byte_len, "big")
                    key_now = proc(pair_bytes, fold, endfold)
                    key_out = key_now
                key_out = proclight(key_out, key_now)
    def raw_encrypt(self, bytes_target, key, interval=8):
        n = len(bytes_target)
        if n == 0: return b""
        keygen = self.key_stream(key, interval)
        out = bytearray(n)
        for idx in range(n): out[idx] = (bytes_target[idx] + next(keygen)) % 256
        return bytes(out)
    def raw_decrypt(self, bytes_target, key, interval=8):
        n = len(bytes_target)
        if n == 0: return b""
        keygen = self.key_stream(key, interval)
        out = bytearray(n)
        for idx in range(n): out[idx] = (bytes_target[idx] - next(keygen)) % 256
        return bytes(out)
    def addiv(self, data, length=16, interval=8):  # Add IV/nonce
        key = os.urandom(length)
        return key + self.raw_encrypt(data, key, interval)
    def deliv(self, data, length=16, interval=8):  # Remove IV/nonce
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
    def encrypt(self, data, key, interval=8, salt=None, saltlength=8): # simple and secure encryption
        salt = os.urandom(saltlength) if salt is None else salt
        return salt+self.raw_encrypt(data, key+salt, interval=interval)
    def decrypt(self, data, key, interval=8, saltlength=8): # simple and secure encryption
        salt = data[:saltlength]
        return self.raw_decrypt(data[saltlength:], key+salt, interval=interval)

    # Symmetric Cipher LeCatchu:
    def generate_key(self, key, size=256): # key size is not a problem
        return self.hash_engine.mulbyte_digest(
            key,
            fold=self.hash_fold,
            endfold=self.hash_endfold,
            size=size,
            ff=self.hash_ff,
        )
    def encrypt_full(self, data, key, interval=8, salt=None, saltlength=6, iv=False, ivlength=16, ivinterval=8, la=False, la_maxlength=16, mac=True, mac_length=8):
        """
        Note: If you use interval=1, you obtain a symmetric stream cipher. If the interval is greater than 1, you obtain a symmetric block cipher.
        """
        if mac:
            data = self.addmac(data, key, mac_length)
        if la:
            data = self.addla(data, la_maxlength)
        if iv:
            data = self.addiv(data, ivlength, ivinterval)
        return self.encrypt(data, key, interval, salt, saltlength)
    def decrypt_full(self, data, key, interval=8, saltlength=6, iv=False, ivlength=16, ivinterval=8, la=False, mac=True, mac_length=8):
        data = self.decrypt(data, key, interval, saltlength)
        if iv:
            data = self.deliv(data, ivlength, ivinterval)
        if la:
            data = self.della(data)
        if mac:
            return self.delmac(data, key, mac_length)
        return data
    
    # Asymmetric Cipher LeCatchu:
    def generate_keypair(self, seed=None, size=256):
        if seed is None:
            priv = secrets.randbelow(self.DH_P - 3) + 2
        else:
            material = seed if isinstance(seed, (bytes, bytearray, memoryview)) else str(seed).encode("utf-8")
            digest = self.generate_key(b"LC10-KP|" + material, size=size)
            priv = (int.from_bytes(digest, "big") % (self.DH_P - 3)) + 2
        pub = pow(self.DH_G, priv, self.DH_P).to_bytes(self.DH_LEN, "big")
        return pub, priv
    def _derive_session_key(self, shared_bytes, eph_pub, pub_bytes):
        return self.generate_key(b"LC10-ASYM-KDF|" + shared_bytes + eph_pub + pub_bytes, size=32)
    def _valid_dh_pub(self, pub_bytes):
        if not isinstance(pub_bytes, (bytes, bytearray, memoryview)) or len(pub_bytes) != self.DH_LEN:
            return None
        pub_int = int.from_bytes(pub_bytes, "big")
        if not (1 < pub_int < self.DH_P - 1):
            return None
        q = (self.DH_P - 1) // 2
        if pow(pub_int, q, self.DH_P) != 1:
            return None
        return pub_int
    def encrypt_ac(self, data, pub, interval=8, salt=None, saltlength=6, iv=False, ivlength=16, ivinterval=8, la=False, la_maxlength=16, mac=True, mac_length=8):
        pub_bytes = bytes(pub) if isinstance(pub, (bytes, bytearray, memoryview)) else b""
        pub_int = self._valid_dh_pub(pub_bytes)
        if pub_int is None: raise ValueError("invalid public key")
        eph_pub, eph_priv = self.generate_keypair()
        shared_bytes = pow(pub_int, eph_priv, self.DH_P).to_bytes(self.DH_LEN, "big")
        session_key = self._derive_session_key(shared_bytes, eph_pub, pub_bytes)
        ct = self.encrypt_full(data, session_key, interval=interval, salt=salt, saltlength=saltlength, iv=iv, ivlength=ivlength, ivinterval=ivinterval, la=la, la_maxlength=la_maxlength, mac=True if mac is None else mac, mac_length=mac_length)
        return eph_pub + ct
    def decrypt_ac(self, data, priv, pub=None, interval=8, saltlength=6, iv=False, ivlength=16, ivinterval=8, la=False, mac=True, mac_length=8):
        if len(data) <= self.DH_LEN: raise ValueError("invalid packet")
        eph_pub = data[:self.DH_LEN]
        ct = data[self.DH_LEN:]
        eph_int = self._valid_dh_pub(eph_pub)
        if eph_int is None: raise ValueError("invalid ephemeral public key")
        pub_bytes = pow(self.DH_G, priv, self.DH_P).to_bytes(self.DH_LEN, "big") if pub is None else bytes(pub)
        shared_bytes = pow(eph_int, priv, self.DH_P).to_bytes(self.DH_LEN, "big")
        session_key = self._derive_session_key(shared_bytes, eph_pub, pub_bytes)
        try:
            return self.decrypt_full(ct, session_key, interval=interval, saltlength=saltlength, iv=iv, ivlength=ivlength, ivinterval=ivinterval, la=la, mac=mac, mac_length=mac_length)
        except Exception as exc:
            raise ValueError("decryption failed") from exc

import hashlib
import os
import secrets
import sys
import time

sys.set_int_max_str_digits((2**31) - 1)
version = 10


class LeCustomHash:
    def __init__(self, masksteps=24, p=26874162980237961996882280910979, chunkbytes=None, fold_mode="light"):
        self.change_init(masksteps, p, chunkbytes, fold_mode)

    def change_init(self, masksteps=24, p=26874162980237961996882280910979, chunkbytes=None, fold_mode="light"):
        if chunkbytes is not None:
            if not isinstance(chunkbytes, int) or not 1 <= chunkbytes <= 29:
                raise ValueError("chunkbytes must be an int in 1..29")
            while (pow(10, masksteps).bit_length() - 1) // 8 < chunkbytes:
                masksteps += 1
        if 1 > masksteps or masksteps > 74:
            raise ValueError("masksteps must be min 1 max 74")
        self.masksteps = masksteps
        self.chunkbytes = chunkbytes
        self.p = p
        self.intr = pow(10, masksteps)
        while self.p < self.intr:
            self.p = self.p * self.p
        self.p = self.p % self.intr
        self.sbox = self._build_sbox()
        self._tran = str.maketrans("0123456789", self.sbox)
        self.chunk_size = max(1, (self.intr.bit_length() - 1) // 8)
        if fold_mode == "light":
            self.ip_onebyte_fold = self._ip_onebyte_fold_light
        elif fold_mode == "max":
            self.ip_onebyte_fold = self._ip_onebyte_fold_max
        self.version = 10

    def _build_sbox(self) -> str:
        p = self.p
        intr = self.intr
        sh = intr.bit_length() >> 1
        ip = self.ip_onebyte
        state = (p ^ (p * 3 + 7) ^ (p * 0x9E3779B9)) % intr
        n = 0
        for _ in range(128):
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
    def _sbox_ok(d):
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

    def ip_onebyte(self, h, salt=0):
        h = h + 1
        salt = salt + 1
        out = h * (self.p + salt)
        return (out ^ (out >> 1) ^ salt) % self.intr

    def mixstate(self, h, salt=0):
        return (int(str(h).translate(self._tran)) ^ (salt * self.p)) % self.intr

    def _ip_onebyte_fold_light(self, h, salt=0):
        m = self.intr
        p = self.p
        sh = m.bit_length() >> 1
        s = salt + 1
        out = (h + 1) * (p + s)
        hh = (out ^ (out >> 1) ^ s) % m
        hh ^= hh >> sh
        s2 = s ^ hh
        x = (int(str(hh).translate(self._tran)) ^ (s2 * p)) % m
        return (x ^ (x >> sh)) % m

    def _ip_onebyte_fold_max(self, h, salt=0):
        m = self.intr
        p = self.p
        sh = m.bit_length() >> 1
        s = salt + 1
        out = (h + 1) * (p + s)
        hh = (out ^ (out >> 1) ^ s) % m
        hh ^= hh >> sh
        s2 = s ^ hh
        x = (int(str(hh).translate(self._tran)) ^ (s2 * p)) % m
        s = s2 + 1
        out = (x + 1) * (p + s)
        out = (out ^ (out >> 1) ^ s) % m
        return (out ^ (out >> sh)) % m

    def mulbyte(self, data, fold=True, endfold=True):
        if not data:
            raise ValueError("No inputs.")
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise TypeError(f"mulbyte expects bytes-like data, got {type(data).__name__}")
        chunk_size = self.chunk_size
        chunks = [
            int.from_bytes(b"\x01" + data[i : i + chunk_size], "big")
            for i in range(0, len(data), chunk_size)
        ]
        if fold:
            c = self.ip_onebyte_fold(chunks[0])
            for h in chunks[1:]:
                c = self.ip_onebyte_fold(h, salt=c) + c
        else:
            c = self.ip_onebyte(chunks[0])
            for h in chunks[1:]:
                c = self.ip_onebyte(h, salt=c) + c
        if endfold:
            return self.ip_onebyte_fold(c, salt=c)
        return c

    def mulbyte_digest(self, data, fold=True, endfold=True, size=32, ff=True):
        c = self.mulbyte(data, fold, endfold)
        co = int(c) if ff else 0
        out = []
        for i in range(size):
            c = self.ip_onebyte_fold(c, salt=co + i)
            out.append(c % 256)
        return bytes(out)

    def mulbyte_digest_block(self, data, fold=True, endfold=True, size=32, ff=True):
        c = self.mulbyte(data, fold, endfold)
        co = int(c) if ff else 0
        step_bytes = max(1, (self.intr.bit_length() - 1) // 8)
        out = bytearray()
        i = 0
        while len(out) < size:
            c = self.ip_onebyte_fold(c, salt=co + i)
            take = min(size - len(out), step_bytes)
            out.extend((c % (1 << (take * 8))).to_bytes(take, "big"))
            i += 1
        return bytes(out)


class LeCatchu_Engine:
    def __init__(self, hash_engine=None):
        self.hash_engine = LeCustomHash() if hash_engine is None else hash_engine
        self.version = 10
        self.hash_fold = True
        self.hash_endfold = True
        self.hash_ff = True
        self.DH_P = int(
            "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
            "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
            "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
            "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
            "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
            "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
            "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
            "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
            "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
            "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
            "15728E5A8AACAA68FFFFFFFFFFFFFFFF",
            16,
        )
        self.DH_G = 2
        self.DH_LEN = (self.DH_P.bit_length() + 7) // 8

    def key_stream(self, key, interval=8):
        proc = self.hash_engine.mulbyte
        proclight = self.hash_engine.ip_onebyte_fold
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
            key_out = key_now
            while True:
                yield key_out
                step += 1
                if step % interval == 0:
                    pair_bytes = first_bytes + key_now.to_bytes(byte_len, "big")
                    key_now = proc(pair_bytes, fold, endfold)
                    key_out = key_now
                key_out = proclight(key_out, key_now)

    def raw_encrypt(self, bytes_target, key, interval=8):
        n = len(bytes_target)
        if n == 0:
            return b""
        keygen = self.key_stream(key, interval)
        out = bytearray(n)
        for idx in range(n):
            out[idx] = (bytes_target[idx] + next(keygen)) % 256
        return bytes(out)

    def raw_decrypt(self, bytes_target, key, interval=8):
        n = len(bytes_target)
        if n == 0:
            return b""
        keygen = self.key_stream(key, interval)
        out = bytearray(n)
        for idx in range(n):
            out[idx] = (bytes_target[idx] - next(keygen)) % 256
        return bytes(out)

    def addiv(self, data, length=16, interval=8):
        key = os.urandom(length)
        return key + self.raw_encrypt(data, key, interval)

    def deliv(self, data, length=16, interval=8):
        key = data[:length]
        data = data[length:]
        return self.raw_decrypt(data, key, interval)

    def addla(self, data, maxlength=16):
        pad_len = secrets.randbelow(maxlength) + 1
        return (b"\x00" * pad_len) + b"\xff" + data

    def della(self, data):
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
        raise ValueError("MAC Authorization Failed.")

    def encrypt(self, data, key, interval=8, salt=None, saltlength=8):
        salt = os.urandom(saltlength) if salt is None else salt
        return salt + self.raw_encrypt(data, key + salt, interval=interval)

    def decrypt(self, data, key, interval=8, saltlength=8):
        salt = data[:saltlength]
        return self.raw_decrypt(data[saltlength:], key + salt, interval=interval)

    def generate_key(self, key, size=256):
        return self.hash_engine.mulbyte_digest(
            key,
            fold=self.hash_fold,
            endfold=self.hash_endfold,
            size=size,
            ff=self.hash_ff,
        )

    def encrypt_full(self, data, key, interval=8, salt=None, saltlength=6, iv=False, ivlength=16, ivinterval=8, la=False, la_maxlength=16, mac=True, mac_length=8):
        if mac:
            data = self.addmac(data, key, mac_length)
        if la:
            data = self.addla(data, la_maxlength)
        if iv:
            data = self.addiv(data, ivlength, ivinterval)
        return self.encrypt(data, key, interval, salt, saltlength)

    def decrypt_full(self, data, key, interval=8, saltlength=6, iv=False, ivlength=16, ivinterval=8, la=False, mac=True, mac_length=8):
        data = self.decrypt(data, key, interval, saltlength)
        if iv:
            data = self.deliv(data, ivlength, ivinterval)
        if la:
            data = self.della(data)
        if mac:
            return self.delmac(data, key, mac_length)
        return data

    def generate_keypair(self, seed=None, size=256):
        if seed is None:
            priv = secrets.randbelow(self.DH_P - 3) + 2
        else:
            material = seed if isinstance(seed, (bytes, bytearray, memoryview)) else str(seed).encode("utf-8")
            digest = self.generate_key(b"LC10-KP|" + material, size=size)
            priv = (int.from_bytes(digest, "big") % (self.DH_P - 3)) + 2
        pub = pow(self.DH_G, priv, self.DH_P).to_bytes(self.DH_LEN, "big")
        return pub, priv

    def _derive_session_key(self, shared_bytes, eph_pub, pub_bytes):
        return self.generate_key(b"LC10-ASYM-KDF|" + shared_bytes + eph_pub + pub_bytes, size=32)

    def _valid_dh_pub(self, pub_bytes):
        if not isinstance(pub_bytes, (bytes, bytearray, memoryview)) or len(pub_bytes) != self.DH_LEN:
            return None
        pub_int = int.from_bytes(pub_bytes, "big")
        if not (1 < pub_int < self.DH_P - 1):
            return None
        q = (self.DH_P - 1) // 2
        if pow(pub_int, q, self.DH_P) != 1:
            return None
        return pub_int

    def encrypt_ac(self, data, pub, interval=8, salt=None, saltlength=6, iv=False, ivlength=16, ivinterval=8, la=False, la_maxlength=16, mac=True, mac_length=8):
        pub_bytes = bytes(pub) if isinstance(pub, (bytes, bytearray, memoryview)) else b""
        pub_int = self._valid_dh_pub(pub_bytes)
        if pub_int is None:
            raise ValueError("invalid public key")
        eph_pub, eph_priv = self.generate_keypair()
        shared_bytes = pow(pub_int, eph_priv, self.DH_P).to_bytes(self.DH_LEN, "big")
        session_key = self._derive_session_key(shared_bytes, eph_pub, pub_bytes)
        ct = self.encrypt_full(data, session_key, interval=interval, salt=salt, saltlength=saltlength, iv=iv, ivlength=ivlength, ivinterval=ivinterval, la=la, la_maxlength=la_maxlength, mac=True if mac is None else mac, mac_length=mac_length)
        return eph_pub + ct

    def decrypt_ac(self, data, priv, pub=None, interval=8, saltlength=6, iv=False, ivlength=16, ivinterval=8, la=False, mac=True, mac_length=8):
        if len(data) <= self.DH_LEN:
            raise ValueError("invalid packet")
        eph_pub = data[: self.DH_LEN]
        ct = data[self.DH_LEN :]
        eph_int = self._valid_dh_pub(eph_pub)
        if eph_int is None:
            raise ValueError("invalid ephemeral public key")
        pub_bytes = pow(self.DH_G, priv, self.DH_P).to_bytes(self.DH_LEN, "big") if pub is None else bytes(pub)
        shared_bytes = pow(eph_int, priv, self.DH_P).to_bytes(self.DH_LEN, "big")
        session_key = self._derive_session_key(shared_bytes, eph_pub, pub_bytes)
        try:
            return self.decrypt_full(ct, session_key, interval=interval, saltlength=saltlength, iv=iv, ivlength=ivlength, ivinterval=ivinterval, la=la, mac=mac, mac_length=mac_length)
        except Exception as exc:
            raise ValueError("decryption failed") from exc
