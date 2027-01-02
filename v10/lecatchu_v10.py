# LeCatchu v10 (10.0.10)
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

# 10.0.9 changes (LehnCATH5 core):
# - Replaced digit-translate S-box path with fast 64-bit SplitMix-style mixing
# - Added mixstate + class constants (_M64, _K1/_K2/_K3)
# - Faster light/max fold paths, memoryview-aware mulbyte
# - Fold uses live intr.bit_length() for sh (safe under state mutation)
# - C core (u512) mirrors pure SplitMix; ACCELERATED path has full parity
# - Full API compatibility with previous v10 public surface

# PyPI: https://pypi.org/project/LeCatchuLib/
# Github (Main): https://github.com/aertsimon90/LeCatchu/
# Github (Lib): https://github.com/aertsimon90/LeCatchuLib/

import sys, os, secrets, math

# Compatible with Python 3.9+ (set_int_max_str_digits is 3.11+)
try:
    sys.set_int_max_str_digits((2**31) - 1)
except AttributeError:
    pass
version = 10

class LeCustomHash:
    _M64 = 0xFFFFFFFFFFFFFFFF
    _K1 = 0x9E3779B97F4A7C15
    _K2 = 0xBF58476D1CE4E5B9
    _K3 = 0x94D049BB133111EB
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
        if fold_mode not in ("light", "max"):
            raise ValueError("fold_mode must be 'light' or 'max'")
        self.masksteps = masksteps
        self.chunkbytes = chunkbytes # None=classic v10 output
        self.intr = pow(10, masksteps) # integer steps count. (for hash security and speed) (high=security,low=fast)
        self.p = self._derive_p(p, self.intr, fold_mode, chunkbytes) # hash algo key (not a prime)
        self._p64 = self.p & self._M64
        self._sh = self.intr.bit_length() >> 1
        self.chunk_size = max(1, (self.intr.bit_length() - 1) // 8)
        if fold_mode == "light":
            self.ip_onebyte_fold = self._ip_onebyte_fold_light
        elif fold_mode == "max":
            self.ip_onebyte_fold = self._ip_onebyte_fold_max
        self.version = 10
    def _derive_p(self, p, intr: int, fold_mode: str, chunkbytes):
        if intr <= 1:
            return 1
        if p is None:
            seed = secrets.randbelow(intr - 1) + 1
        elif isinstance(p, (bytes, bytearray, memoryview)):
            seed = int.from_bytes(p, "big") or 1
        else:
            seed = abs(int(p)) or 1
        ctx = (
            (self.masksteps * self._K1)
            ^ ((0 if chunkbytes is None else chunkbytes + 1) * self._K2)
            ^ (0xA5A5A5A5A5A5A5A5 if fold_mode == "max" else 0x5A5A5A5A5A5A5A5A)
        )
        mask64 = self._M64
        state = (seed ^ ctx) & ((1 << max(64, intr.bit_length() + 64)) - 1)
        if state == 0:
            state = 0xD1B54A32D192ED03
        acc = 0
        rounds = (intr.bit_length() // 64) + 3
        for r in range(rounds):
            x = (state + r * self._K1) & mask64
            x = ((x ^ (x >> 30)) * self._K2) & mask64
            x = ((x ^ (x >> 27)) * self._K3) & mask64
            x ^= x >> 31
            state = ((state << 64) ^ (x * 0x100000001B3) ^ (seed >> (r % 32))) & (
                (1 << max(128, intr.bit_length() + 64)) - 1
            )
            acc = (acc << 64) ^ x
        val = (acc % (intr - 1)) + 1
        if intr > 10:
            if val % 2 == 0:
                val = (val + 1) if val + 1 < intr else (val - 1)
            while math.gcd(val, 10) != 1:
                val = (val + 2) % intr
                if val == 0:
                    val = 1
        return val
    def ip_onebyte(self, h, salt=0): # not a hash
        h = h + 1
        salt = salt + 1
        out = h * (self.p + salt)
        return (out ^ (out >> 1) ^ salt) % self.intr
    def mixstate(self, h, salt=0):
        m64 = self._M64
        p64 = self._p64
        sp = salt * p64
        a = (h + sp + self._K1) & m64
        a ^= a >> 30
        a = (a * self._K2) & m64
        a ^= a >> 27
        return (((a * self._K3) & m64) ^ sp) % self.intr
    def _ip_onebyte_fold_light(self, h, salt=0):
        m = self.intr
        p = self.p
        sh = self._sh
        m64 = self._M64
        # 1. (ip_onebyte)
        s = salt + 1
        out = (h + 1) * (p + s)
        hh = (out ^ (out >> 1) ^ s) % m
        hh ^= hh >> sh
        # inline 64-bit xorshift-add (SplitMix-style single pass, no call overhead)
        s2 = s ^ hh
        a = (hh + (s2 & m64) + self._K1) & m64
        a ^= a >> 30
        a = (a * self._K2) & m64
        a ^= a >> 27
        x = (hh ^ ((a * self._K3) & m64)) % m
        return (x ^ (x >> sh)) % m
    def _ip_onebyte_fold_max(self, h, salt=0):
        m = self.intr
        p = self.p
        sh = self._sh
        m64 = self._M64
        # 1. (ip_onebyte)
        s = salt + 1
        out = (h + 1) * (p + s)
        hh = (out ^ (out >> 1) ^ s) % m
        hh ^= hh >> sh
        # inline 64-bit xorshift-add
        s2 = s ^ hh
        a = (hh + (s2 & m64) + self._K1) & m64
        a ^= a >> 30
        a = (a * self._K2) & m64
        a ^= a >> 27
        x = (hh ^ ((a * self._K3) & m64)) % m
        # 2. (ip_onebyte)
        s = s2 + 1
        out = (x + 1) * (p + s)
        out = (out ^ (out >> 1) ^ s) % m
        return (out ^ (out >> sh)) % m
    def mulbyte(self, data):
        if not data:
            raise ValueError("No inputs.")
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise TypeError(f"mulbyte expects bytes-like data, got {type(data).__name__}")
        mv = memoryview(data)
        chunk_size = self.chunk_size
        chunks = [
            int.from_bytes(b"\x01" + mv[i:i + chunk_size], "big")
            for i in range(0, len(mv), chunk_size)
        ]
        c = self.ip_onebyte_fold(chunks[0])
        for h in chunks[1:]:
            c = (self.ip_onebyte_fold(h, salt=c) + c)
        return self.ip_onebyte_fold(c, salt=c)
    def mulbyte_muldest(self, data, xbase=1, firstint=None):
        n = (self.intr.bit_length() + 7) // 8
        first = self.mulbyte(data) if firstint is None else firstint
        first = first.to_bytes(n, "big")
        last = first
        outs = [first]
        for _ in range(xbase):
            last = self.mulbyte(last + first + data).to_bytes(n, "big")
            outs.append(last)
        return outs
    def mulbyte_digest(self, data, size=32, ff=True, xbase=1):
        if size < 0:
            raise ValueError("size must be non-negative")
        c=self.mulbyte(data)
        rc = [int.from_bytes(h, "big") for h in self.mulbyte_muldest(data, xbase=xbase, firstint=c)] if ff else [0]
        out = []
        for i in range(size):
            for co in rc:
                c = self.ip_onebyte_fold(c, salt=co + i)
            out.append(c % 256)
        return bytes(out)
    def mulbyte_digest_block(self, data, size=32, ff=True, xbase=1):
        if size < 0:
            raise ValueError("size must be non-negative")
        c = self.mulbyte(data)
        rc = [int.from_bytes(h, "big") for h in self.mulbyte_muldest(data, xbase=xbase, firstint=c)] if ff else [0]
        step_bytes = max(1, (self.intr.bit_length() - 1) // 8)
        out = bytearray()
        i = 0
        while len(out) < size:
            for co in rc:
                c = self.ip_onebyte_fold(c, salt=co + i)
            take = min(size - len(out), step_bytes)
            out.extend((c % (1 << (take * 8))).to_bytes(take, "big"))
            i += 1
        return bytes(out)

class LeCatchu_Engine: # main engine. developing now...
    def __init__(self, hash_engine=None):
        self.hash_engine = LeCustomHash() if hash_engine is None else hash_engine
        self.version = 10
        self.hash_ff = True
        self.hash_xbase = 1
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
        proclight = self.hash_engine.ip_onebyte_fold
        xbase = self.hash_xbase
        dest_list = self.hash_engine.mulbyte_muldest(key, xbase=xbase)
        dest_ints = [int.from_bytes(h, "big") for h in dest_list] if isinstance(dest_list, (list, tuple)) else [int.from_bytes(dest_list, "big")]
        key_now = self.hash_engine.mulbyte(key)
        for idx, co in enumerate(dest_ints):
            key_now = proclight(key_now, salt=co + idx)
        if interval == 1:
            step = 0
            while True:
                for idx, co in enumerate(dest_ints):
                    key_now = proclight(key_now, salt=co + step + idx)
                step += 1
                yield key_now
        else:
            step = 0
            key_out = key_now
            while True:
                yield key_out # we can't let the same key for you
                step += 1
                if step % interval == 0:
                    for idx, co in enumerate(dest_ints):
                        key_now = proclight(key_now, salt=co + step + idx)
                    key_out = key_now
                key_out = proclight(key_out, key_now)
    # NOTE (LeCatchu v10 / LehnCATH5 — raw_encrypt & raw_decrypt):
    # `raw_encrypt` and `raw_decrypt` must NEVER be used directly to encrypt or decrypt data.
    # They are low-level architectural building blocks used to assemble salt/IV framing, length anchoring
    # (addla/della), and authentication (MAC) layers (alone they remain vulnerable to malleability and
    # keystream reuse). Always use `encrypt`, `encrypt_ac`, or `encrypt_full` (with mac=True) for payloads.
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
    def addmac(self, data, key, length=4, addition=b""): # We use our own built-in verification.
        if length < 1:
            raise ValueError("MAC length can't be a zero.")
        inner = self.hash_engine.mulbyte_digest(
            key + data + addition,
            size=32,
            ff=self.hash_ff,
            xbase=self.hash_xbase,
        )
        tag = self.hash_engine.mulbyte_digest(
            key + inner,
            size=length,
            ff=self.hash_ff,
            xbase=self.hash_xbase,
        )
        return tag + data
    def delmac(self, data, key, length=4, addition=b""):
        if length < 1:
            raise ValueError("MAC length can't be a zero.")
        org = data[length:]
        inner = self.hash_engine.mulbyte_digest(
            key + org + addition,
            size=32,
            ff=self.hash_ff,
            xbase=self.hash_xbase,
        )
        required_mac = self.hash_engine.mulbyte_digest(
            key + inner,
            size=length,
            ff=self.hash_ff,
            xbase=self.hash_xbase,
        )
        if data[:length] == required_mac:
            return org
        else:
            raise ValueError("MAC Authorization Failed.")
    def encrypt(self, data, key, interval=8, salt=None, saltlength=12): # simple and secure encryption
        salt = os.urandom(saltlength) if salt is None else salt
        return salt+self.raw_encrypt(data, key+salt, interval=interval)
    def decrypt(self, data, key, interval=8, saltlength=12): # simple and secure encryption
        salt = data[:saltlength]
        return self.raw_decrypt(data[saltlength:], key+salt, interval=interval)

    # Symmetric Cipher LeCatchu:
    def generate_key(self, key, size=256): # key size is not a problem
        return self.hash_engine.mulbyte_digest(
            key,
            size=size,
            ff=self.hash_ff,
            xbase=self.hash_xbase,
        )
    def encrypt_full(self, data, key, interval=8, salt=None, saltlength=12, iv=False, ivlength=16, ivinterval=8, la=False, la_maxlength=16, mac=True, mac_length=8):
        """
        Note: If you use interval=1, you obtain a symmetric stream cipher. If the interval is greater than 1, you obtain a symmetric block cipher.
        """
        if la:
            data = self.addla(data, la_maxlength)
        if iv:
            data = self.addiv(data, ivlength, ivinterval)
        data = self.encrypt(data, key, interval, salt, saltlength)
        if mac:
            mac_addition = (str(interval)+"|"+str(saltlength)+"|"+str(iv)+"|"+str(ivlength)+"|"+str(ivinterval)+"|"+str(la)+"|"+str(mac_length)).encode()
            data = self.addmac(data, key, mac_length, addition=mac_addition)
        return data
    def decrypt_full(self, data, key, interval=8, saltlength=12, iv=False, ivlength=16, ivinterval=8, la=False, mac=True, mac_length=8):
        if mac:
            mac_addition = (str(interval)+"|"+str(saltlength)+"|"+str(iv)+"|"+str(ivlength)+"|"+str(ivinterval)+"|"+str(la)+"|"+str(mac_length)).encode()
            data = self.delmac(data, key, mac_length, addition=mac_addition)
        data = self.decrypt(data, key, interval, saltlength)
        if iv:
            data = self.deliv(data, ivlength, ivinterval)
        if la:
            data = self.della(data)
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
    def encrypt_ac(self, data, pub, interval=8, salt=None, saltlength=12, iv=False, ivlength=16, ivinterval=8, la=False, la_maxlength=16, mac=True, mac_length=8):
        pub_bytes = bytes(pub) if isinstance(pub, (bytes, bytearray, memoryview)) else b""
        pub_int = self._valid_dh_pub(pub_bytes)
        if pub_int is None: raise ValueError("invalid public key")
        eph_pub, eph_priv = self.generate_keypair()
        shared_bytes = pow(pub_int, eph_priv, self.DH_P).to_bytes(self.DH_LEN, "big")
        session_key = self._derive_session_key(shared_bytes, eph_pub, pub_bytes)
        ct = self.encrypt_full(data, session_key, interval=interval, salt=salt, saltlength=saltlength, iv=iv, ivlength=ivlength, ivinterval=ivinterval, la=la, la_maxlength=la_maxlength, mac=True if mac is None else mac, mac_length=mac_length)
        return eph_pub + ct
    def decrypt_ac(self, data, priv, pub=None, interval=8, saltlength=12, iv=False, ivlength=16, ivinterval=8, la=False, mac=True, mac_length=8):
        if len(data) <= self.DH_LEN: raise ValueError("invalid packet")
        eph_pub = data[:self.DH_LEN]
        ct = data[self.DH_LEN:]
        eph_int = self._valid_dh_pub(eph_pub)
        if eph_int is None: raise ValueError("invalid ephemeral public key")
        pub_bytes = pow(self.DH_G, priv, self.DH_P).to_bytes(self.DH_LEN, "big") if pub is None else bytes(pub)
        shared_bytes = pow(eph_int, priv, self.DH_P).to_bytes(self.DH_LEN, "big")
        session_key = self._derive_session_key(shared_bytes, eph_pub, pub_bytes)
        try:
            return self.decrypt_full(ct, session_key, interval=interval, saltlength=saltlength, iv=iv, ivlength=ivinterval, ivinterval=ivinterval, la=la, mac=mac, mac_length=mac_length)
        except Exception as exc:
            raise ValueError("decryption failed") from exc
