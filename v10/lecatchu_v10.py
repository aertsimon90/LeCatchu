#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
LeCatchu v10 - LehnCATH4 Engine

NOTE
----
This version (v10) was developed WITH THE HELP OF AI (Claude, Anthropic).
Earlier versions (v1 - v9) were written without AI.

Design principle
----------------
Independence: Python standard library only. The core primitive is blake2b
(hashlib), optionally replaceable with your own sponge hash (LeCustomHash).
No external cryptography library is used.

WARNING: This is an independent research/learning project and has not been
audited by third parties. For critical real-world data, prefer audited,
standard algorithms.

v9 -> v10 changes (fixes for unintentional weaknesses)
------------------------------------------------------
 * Key canonicalization: 123 / "123" / b"123" now produce different streams.
 * Domain separation; ambiguity in multi-key combination removed.
 * interval > 1 no longer REPEATS the keystream (counter-derived instead).
 * All 32 bytes of each digest are used (instead of 1 byte per hash).
 * The chain layer is now KEYED and O(n) (it used to be keyless and O(block^2)).
 * Real authentication: encrypt-then-MAC (keyed blake2b), constant-time
   comparison, uniform error messages. The TAC tag is now a real MAC.
 * Password derivation: salted, memory-hard (scrypt/ROMix-like) derive_key().
 * IV is now a public nonce; salted, self-describing headers.
 * The SDE layer is the outermost layer (wrong-password guesses really get
   slower) and uses a cryptographic RNG (secrets).
 * Sbox: global `random` is no longer seeded; uses its own DRBG; ~1 GB memory
   use replaced by lazy computation.
 * save()/load(): hard-coded range(3) bug fixed; secret (special_exchange) optional.
 * ParallelStreamCipher: direction-separated keys, mutual authentication,
   random nonces, per-record MAC + sequence number (replay protection),
   recvall, timeouts, no recursion, no socket leaks.
 * LeCustomHash: the collapsing additive hash was replaced by a ChaCha-permutation
   SPONGE (experimental).
 * LeRandom: os.urandom seeding; sample()/randrange()/gauss()/seed(0) bugs fixed.
 * Removed the sys.set_int_max_str_digits(...) side effect.
 * Removed lru_cache (leaked secrets, gave no benefit).

Backward compatibility: the ciphertext format is NOT compatible with v9.
save() files from v9 can still be loaded (load() reads the v9 format).
"""

import os
import sys
import json
import math
import time
import hmac
import struct
import secrets
import threading
from hashlib import blake2b
from itertools import product
from collections import Counter

version = 10
__version__ = "10"

_PERSON = b"LeCatchu10"
_MAGIC_SEAL = b"LC10"
_MAGIC_ARMOR = b"LCA1"
_MAGIC_HARD = b"LCH1"
_TAGLEN = 32

__all__ = ["LeCatchu_Engine", "LeCatchu_Extra", "ParallelStreamCipher",
           "LeChannel", "LeCustomHash", "LeRandom", "version"]


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------
def _canon(key):
    """Turn a key into type-tagged canonical text (123, "123", b"123" stay distinct)."""
    if isinstance(key, (bytes, bytearray, memoryview)):
        return "b:" + bytes(key).hex()
    if isinstance(key, bool):
        return "o:" + repr(key)
    if isinstance(key, int):
        return "i:" + hex(key)
    if isinstance(key, str):
        return "s:" + key
    if isinstance(key, float):
        return "f:" + repr(key)
    raise TypeError("Unsupported key type: %s" % type(key).__name__)


def _bytes(x):
    if isinstance(x, (bytes, bytearray, memoryview)):
        return bytes(x)
    raise TypeError("bytes-like object expected (use engine.encode / encode_direct for str)")


def _frame(parts):
    return "|".join("%d:%s" % (len(p), p) for p in parts)


class _KeyStream:
    """Hash-chain keystream. Produces bytes via read(n)."""

    def __init__(self, engine, key, xbase=1, interval=1):
        if not isinstance(xbase, int) or xbase < 1:
            raise ValueError("xbase must be >= 1")
        if not isinstance(interval, int) or interval < 1:
            raise ValueError("interval must be >= 1")
        self.e = engine
        self.okey = _canon(key)
        self.xbase = xbase
        self.interval = interval
        self.state = self.okey
        self.i = 0
        self.buf = bytearray()

    def digests(self):
        H = self.e.cached_hash
        i = self.i
        self.i += 1
        if self.interval > 1 and i % self.interval:
            # In-between outputs are counter-derived (v9 repeated the same value)
            return [H("I|%s|%d|%s" % (self.state, i % self.interval, self.okey))]
        tkey = self.state
        st = tkey
        out = []
        for _ in range(self.xbase):
            st = H(st + "|" + self.okey + "|" + tkey)
            out.append(st)
        self.state = st
        return out

    def read(self, n):
        buf = self.buf
        if len(buf) < n:
            parts = [bytes(buf)]
            have = len(buf)
            while have < n:
                d = bytes.fromhex(self.digests()[-1])
                parts.append(d)
                have += len(d)
            buf = bytearray(b"".join(parts))
            self.buf = buf
        out = bytes(buf[:n])
        del buf[:n]
        return out

    def randbelow(self, n):
        if n <= 0:
            raise ValueError("n must be > 0")
        if n == 1:
            return 0
        k = (n - 1).bit_length()
        nb = (k + 7) // 8
        mask = (1 << k) - 1
        while True:
            r = int.from_bytes(self.read(nb), "big") & mask
            if r < n:
                return r


class _MultiKeyStream:
    """Keystream from several keys (byte-wise sum mod 256)."""

    def __init__(self, engine, keys, xbase=1, interval=1):
        keys = list(keys)
        if not keys:
            raise ValueError("keys must not be empty")
        cs = [_canon(k) for k in keys]
        okey = _frame(cs)
        self.streams = [_KeyStream(engine, "k%d|%s|%s" % (i, c, okey), xbase, interval)
                        for i, c in enumerate(cs)]
        self.streams.append(_KeyStream(engine, "all|" + okey, xbase, interval))

    def read(self, n):
        parts = [s.read(n) for s in self.streams]
        out = parts[0]
        for p in parts[1:]:
            out = bytes([(a + b) & 255 for a, b in zip(out, p)])
        return out


# --------------------------------------------------------------------------
# Core engine
# --------------------------------------------------------------------------
class LeCatchu_Engine:  # LeCatchu LehnCATH4 Engine
    def __init__(self, sboxseed="Lehncrypt", sboxseedxbase=1, encoding_type="packet", data="",
                 shufflesbox=False, seperatorprov=True, encoding=False,
                 unicodesupport=1114112, perlength=3, special_exchange=None):
        self._hkey = b""
        self._special_exchange = None
        self.special_exchange = special_exchange   # set first so it also mixes into the sbox seed
        self.sbox = {}
        self.resbox = {}
        self._lazy = False
        self._ecache = {}
        self._dcache = {}
        self.encoding = False
        et = "seperator" if encoding_type == "separator" else encoding_type
        if et not in ("packet", "seperator"):
            raise ValueError("encoding_type must be 'packet' or 'seperator'")
        self.encoding_type = et
        self.perlength = perlength
        self.unicodesupport = unicodesupport
        self.shufflesbox = shufflesbox
        self.seperatorprov = seperatorprov
        if len(data) > 0:
            self.load(data, special_exchange)
        elif encoding:
            self._build_sbox(sboxseed, sboxseedxbase)

    # ----- secret (pepper) -----
    @property
    def special_exchange(self):
        return self._special_exchange

    @special_exchange.setter
    def special_exchange(self, v):
        if v is not None and not isinstance(v, str):
            raise TypeError("special_exchange must be str or None")
        self._special_exchange = v
        if v:
            self._hkey = blake2b(_canon(v).encode("utf-8", "surrogatepass"),
                                 digest_size=32, person=b"LeCatchu10-pep").digest()
        else:
            self._hkey = b""

    # ----- sbox geometry -----
    def _geometry(self):
        pl = self.perlength
        if not isinstance(pl, int) or not 1 <= pl <= 8:
            raise ValueError("perlength must be in 1..8")
        self._base = 256 if self.encoding_type == "packet" else 255
        self._var = (self.encoding_type == "seperator" and bool(self.seperatorprov))
        b = self._base
        self._offs = [0]
        for l in range(1, pl + 1):
            self._offs.append(self._offs[-1] + b ** l)
        self._cap = self._offs[-1] if self._var else b ** pl

    @staticmethod
    def _digits(idx, b, l):
        if b == 256:
            return idx.to_bytes(l, "big")
        out = bytearray(l)
        for p in range(l - 1, -1, -1):
            idx, out[p] = divmod(idx, b)
        return bytes(out)

    def _idx_to_code(self, idx):
        b = self._base
        if self._var:
            for l in range(1, self.perlength + 1):
                n = b ** l
                if idx < n:
                    return self._digits(idx, b, l)
                idx -= n
            raise ValueError("index out of range")
        return self._digits(idx, b, self.perlength)

    def _code_to_idx(self, code):
        b = self._base
        l = len(code)
        if self._var:
            if not 1 <= l <= self.perlength:
                raise ValueError("Invalid code length")
            off = self._offs[l - 1]
        else:
            if l != self.perlength:
                raise ValueError("Invalid code length")
            off = 0
        if b == 256:
            return off + int.from_bytes(code, "big")
        v = 0
        for d in code:
            if d >= b:
                raise ValueError("Invalid byte")
            v = v * b + d
        return off + v

    def _build_sbox(self, sboxseed, xbase):
        self._geometry()
        us = self.unicodesupport
        if not isinstance(us, int) or not 1 <= us <= 0x110000:
            raise ValueError("unicodesupport must be in 1..1114112")
        if us > self._cap:
            raise ValueError("unicodesupport exceeds the code space")
        self.sbox, self.resbox = {}, {}
        self._ecache, self._dcache = {}, {}
        if not self.shufflesbox:
            self._lazy = True        # computed arithmetically, no table (same mapping as v9)
        else:
            self._lazy = False
            ks = _KeyStream(self, "sbox|%s|%d|%d" % (_canon(sboxseed), self.perlength, us), xbase, 1)
            N = self._cap
            swap = {}
            for i in range(us):                 # virtual partial Fisher-Yates
                j = i + ks.randbelow(N - i)
                vj = swap.get(j, j)
                swap[j] = swap.get(i, i)
                code = self._idx_to_code(vj)
                ch = chr(i)
                self.sbox[ch] = code
                self.resbox[code] = ch
        self.encoding = True

    # ----- encoding -----
    def encode(self, string):
        if not isinstance(string, str):
            raise TypeError("encode() expects str")
        if not (self._lazy or self.sbox):
            raise RuntimeError("No sbox: create with encoding=True or call load()")
        sep = b"\xff" if self.encoding_type == "seperator" else b""
        if self._lazy:
            cache = self._ecache
            parts = []
            for ch in string:
                c = cache.get(ch)
                if c is None:
                    o = ord(ch)
                    if o >= self.unicodesupport:
                        raise ValueError("Character outside sbox: %r" % ch)
                    c = self._idx_to_code(o)
                    cache[ch] = c
                parts.append(c)
        else:
            try:
                parts = [self.sbox[c] for c in string]
            except KeyError as ex:
                raise ValueError("Character outside sbox: %r" % (ex.args[0],))
        return sep.join(parts)

    def decode(self, bytestext):
        bytestext = _bytes(bytestext)
        if not bytestext:
            return ""
        if not (self._lazy or self.sbox):
            raise RuntimeError("No sbox")
        if self.encoding_type == "seperator":
            pieces = bytestext.split(b"\xff")
        else:
            pl = self.perlength
            if len(bytestext) % pl:
                raise ValueError("Byte length is not a multiple of perlength")
            pieces = [bytestext[i:i + pl] for i in range(0, len(bytestext), pl)]
        out = []
        if self._lazy:
            cache = self._dcache
            for p in pieces:
                ch = cache.get(p)
                if ch is None:
                    idx = self._code_to_idx(p)
                    if idx >= self.unicodesupport:
                        raise ValueError("Invalid code")
                    ch = chr(idx)
                    cache[p] = ch
                out.append(ch)
        else:
            try:
                out = [self.resbox[p] for p in pieces]
            except KeyError:
                raise ValueError("Invalid code")
        return "".join(out)

    def encode_direct(self, text):
        return bytes([ord(i) for i in text])

    def decode_direct(self, bytestext):
        return "".join([chr(b) for b in _bytes(bytestext)])

    # ----- hash -----
    def cached_hash(self, combk):
        """blake2b-256 (hex). The pepper goes into blake2b's native key field; 'person'
        provides domain separation. (Name kept for compatibility; there is no cache
        anymore, so no secret leakage.)"""
        if isinstance(combk, str):
            combk = combk.encode("utf-8", "surrogatepass")
        return blake2b(combk, digest_size=32, key=self._hkey, person=_PERSON).hexdigest()

    def process_hash(self, key, xbase=1):
        okey = _canon(key)
        st = okey
        parts = []
        H = self.cached_hash
        for _ in range(xbase):
            st = H(st + "|" + okey)
            parts.append(st)
        return int("".join(parts), 16)

    def _ext_bytes(self, ext, extxbase=1):
        return self.process_hash(ext, extxbase).to_bytes(32 * extxbase, "big")

    def hash_stream(self, key, xbase=1, interval=1):
        ks = _KeyStream(self, key, xbase, interval)
        while True:
            yield int("".join(ks.digests()), 16)

    def hash_streams(self, keys, xbase=1, interval=1):
        cs = [_canon(k) for k in keys]
        if not cs:
            raise ValueError("keys must not be empty")
        okey = _frame(cs)
        gens = [self.hash_stream("k%d|%s|%s" % (i, c, okey), xbase, interval) for i, c in enumerate(cs)]
        gens.append(self.hash_stream("all|" + okey, xbase, interval))
        while True:
            yield sum([next(g) for g in gens])

    # ----- MAC / KDF -----
    def mac(self, key, *parts):
        """Keyed blake2b-based MAC (32 bytes). Parts are length-prefixed."""
        kb = _canon(key).encode("utf-8", "surrogatepass")
        msg = bytearray(b"LC10-MAC|")
        msg += len(kb).to_bytes(8, "big") + kb
        for p in parts:
            p = _bytes(p)
            msg += len(p).to_bytes(8, "big") + p
        return bytes.fromhex(self.cached_hash(bytes(msg)))

    def verify_mac(self, tag, key, *parts):
        return hmac.compare_digest(_bytes(tag), self.mac(key, *parts))

    def derive_key(self, password, salt=b"", cost=2 ** 15):
        """Salted, memory-hard (ROMix-like) key derivation. Returns 32 bytes.
        cost = number of 32-byte entries held in memory (time and memory ~ cost)."""
        H = self.cached_hash
        x = H("KDF|%s|%s|%d" % (_canon(password), _canon(salt), cost))
        if cost >= 2:
            V = [None] * cost
            for i in range(cost):
                V[i] = x
                x = H(x)
            for _ in range(cost):
                j = int(x[:8], 16) % cost
                x = H(x + V[j])
        return bytes.fromhex(x)

    def _master(self, password, salt, cost):
        return self.derive_key(password, salt, cost).hex()

    def _mackey(self, master_hex):
        return self.cached_hash("MACKEY|" + master_hex)

    # ----- encryption core -----
    @staticmethod
    def _add(data, ks):
        return bytes([(a + b) & 255 for a, b in zip(data, ks)])

    @staticmethod
    def _sub(data, ks):
        return bytes([(a - b) & 255 for a, b in zip(data, ks)])

    def encrypt(self, bytestarget, key, xbase=1, interval=1):
        """WARNING: no IV. Do not encrypt two messages with the same key (keystream reuse)."""
        bt = _bytes(bytestarget)
        return self._add(bt, _KeyStream(self, key, xbase, interval).read(len(bt)))

    def decrypt(self, bytestarget, key, xbase=1, interval=1):
        bt = _bytes(bytestarget)
        return self._sub(bt, _KeyStream(self, key, xbase, interval).read(len(bt)))

    def encrypts(self, bytestarget, keys, xbase=1, interval=1):
        bt = _bytes(bytestarget)
        return self._add(bt, _MultiKeyStream(self, keys, xbase, interval).read(len(bt)))

    def decrypts(self, bytestarget, keys, xbase=1, interval=1):
        bt = _bytes(bytestarget)
        return self._sub(bt, _MultiKeyStream(self, keys, xbase, interval).read(len(bt)))

    def _iv_subkey(self, key, iv, ivxbase, ivinterval):
        return next(self.hash_stream("iv|%s|%s" % (_canon(key), iv.hex()), ivxbase, ivinterval))

    def encrypt_with_iv(self, bytestarget, key, xbase=1, interval=1, ivlength=32, ivxbase=1, ivinterval=1):
        """Recommended mode: public random nonce + nonce-bound subkey."""
        if ivlength < 1:
            raise ValueError("ivlength must be >= 1")
        iv = os.urandom(ivlength)
        sub = self._iv_subkey(key, iv, ivxbase, ivinterval)
        return iv + self.encrypt(bytestarget, sub, xbase, interval)

    def decrypt_with_iv(self, bytestarget, key, xbase=1, interval=1, ivlength=32, ivxbase=1, ivinterval=1):
        bt = _bytes(bytestarget)
        if len(bt) < ivlength:
            raise ValueError("Data is shorter than the IV")
        iv, body = bt[:ivlength], bt[ivlength:]
        sub = self._iv_subkey(key, iv, ivxbase, ivinterval)
        return self.decrypt(body, sub, xbase, interval)

    def addiv(self, data, length=256, xbase=1, interval=1):
        """Raw IV layer: the IV is this layer's key. It gives no confidentiality on its own
        and must be combined with an outer keyed layer."""
        key = os.urandom(length)
        return key + self.encrypt(data, key, xbase, interval)

    def deliv(self, data, length=256, xbase=1, interval=1):
        data = _bytes(data)
        if len(data) < length:
            raise ValueError("Data is shorter than the IV")
        return self.decrypt(data[length:], data[:length], xbase, interval)

    # ----- TAC tag (now a real MAC) -----
    def add_tactag(self, bytestext, key=b"", ext=b"MTG", extxbase=1):
        """Append a keyed MAC to the data. With an empty key it only catches accidental corruption."""
        bt = _bytes(bytestext)
        return bt + self.mac(key, b"TAC", self._ext_bytes(ext, extxbase), bt)

    def check_tactag(self, bytestext, key=b"", ext=b"MTG", extxbase=1):
        bt = _bytes(bytestext)
        if len(bt) < _TAGLEN:
            raise ValueError("Check failed: TAC tag not found or invalid.")
        body, tag = bt[:-_TAGLEN], bt[-_TAGLEN:]
        if not self.verify_mac(tag, key, b"TAC", self._ext_bytes(ext, extxbase), body):
            raise ValueError("Check failed: TAC tag not found or invalid.")
        return body

    # ----- Password-based authenticated seal (recommended simple API) -----
    def seal(self, data, password, kdf_cost=2 ** 15, ext=b"", xbase=1, interval=1):
        """Recommended: salt + nonce + memory-hard KDF + encrypt-then-MAC."""
        data = _bytes(data)
        ext = _bytes(ext)
        salt, nonce = os.urandom(16), os.urandom(24)
        hdr = _MAGIC_SEAL + struct.pack(">IHH", kdf_cost, xbase, interval) + salt + nonce
        master = self._master(password, salt, kdf_cost)
        ek = self.cached_hash("ENCKEY|" + master)
        ct = self._add(data, _KeyStream(self, "%s|%s" % (ek, nonce.hex()), xbase, interval).read(len(data)))
        return hdr + ct + self.mac(self._mackey(master), hdr, ext, ct)

    def unseal(self, blob, password, ext=b"", max_kdf_cost=2 ** 20):
        blob = _bytes(blob)
        ext = _bytes(ext)
        hl = 4 + 8 + 16 + 24
        if len(blob) < hl + _TAGLEN or blob[:4] != _MAGIC_SEAL:
            raise ValueError("Authentication failed")
        cost, xbase, interval = struct.unpack(">IHH", blob[4:12])
        if cost > max_kdf_cost or xbase < 1 or interval < 1:
            raise ValueError("Authentication failed")
        hdr, ct, tag = blob[:hl], blob[hl:-_TAGLEN], blob[-_TAGLEN:]
        salt, nonce = hdr[12:28], hdr[28:52]
        master = self._master(password, salt, cost)
        if not self.verify_mac(tag, self._mackey(master), hdr, ext, ct):
            raise ValueError("Authentication failed")
        ek = self.cached_hash("ENCKEY|" + master)
        return self._sub(ct, _KeyStream(self, "%s|%s" % (ek, nonce.hex()), xbase, interval).read(len(ct)))

    # ----- save / load -----
    def save(self, include_secret=True):
        """include_secret=False: special_exchange is not written to the file
        (it must then be supplied to load())."""
        d = {"version": 10, "encoding_type": self.encoding_type, "perlength": self.perlength,
             "seperatorprov": bool(self.seperatorprov), "unicodesupport": self.unicodesupport,
             "has_secret": bool(self.special_exchange),
             "special_exchange": self.special_exchange if include_secret else None}
        if self._lazy:
            d["mode"] = "lazy"
        else:
            d["mode"] = "table"
            d["sbox"] = {k: v.hex() for k, v in self.sbox.items()}
        return json.dumps(d)

    def _load_core(self, data):
        d = json.loads(data)
        ver = d.get("version")
        if ver not in (9, 10):
            raise ValueError("Invalid version.")
        et = d["encoding_type"]
        if et not in ("packet", "seperator"):
            raise ValueError("Invalid encoding_type.")
        self.encoding_type = et
        self.perlength = d["perlength"]
        if not isinstance(self.perlength, int) or not 1 <= self.perlength <= 8:
            raise ValueError("Invalid perlength.")
        self._ecache, self._dcache = {}, {}
        self.sbox, self.resbox = {}, {}
        self._lazy = False
        if ver == 9 or d.get("mode") == "table":
            for ch, bl in d["sbox"].items():
                code = bytes(int(i) for i in bl.split(",")) if ver == 9 else bytes.fromhex(bl)
                if len(code) == 0:
                    raise ValueError("Invalid sbox entry.")
                self.sbox[ch] = code
                self.resbox[code] = ch
            self.unicodesupport = len(self.sbox)
            self.shufflesbox = True
        else:
            self.seperatorprov = bool(d.get("seperatorprov", True))
            self.unicodesupport = d["unicodesupport"]
            self.shufflesbox = False
            self._geometry()
            if not 1 <= self.unicodesupport <= min(0x110000, self._cap):
                raise ValueError("Invalid unicodesupport.")
            self._lazy = True
        self.encoding = True
        return d

    def load(self, data, special_exchange=None):
        d = self._load_core(data)
        if special_exchange is not None:
            self.special_exchange = special_exchange
        elif d.get("special_exchange"):
            self.special_exchange = d["special_exchange"]
        elif d.get("has_secret"):
            raise ValueError("This file does not contain special_exchange; "
                             "call load(data, special_exchange=...).")
        else:
            self.special_exchange = None

    def load_only_encoding(self, data):
        self._load_core(data)


# --------------------------------------------------------------------------
# Extra modules
# --------------------------------------------------------------------------
class LeCatchu_Extra:  # Additional modules (Optional)
    _EXPORTS = ("encrypt_chain", "decrypt_chain", "encrypt_hard", "decrypt_hard", "encrypt_sde",
                "decrypt_sde", "encrypt_raw", "decrypt_raw", "encrypt_armor", "decrypt_armor",
                "entropy_score", "process_hashard")

    def __init__(self, engine):
        self.engine = engine
        for name in self._EXPORTS:
            setattr(engine, name, getattr(self, name))

    # ECB / single block: a deliberately simple mode (Caesar-like). Do not use for real data.
    def encrypt_raw(self, data, key, xbase=1):
        k = self.engine.process_hash(key, xbase) % 256
        return bytes([(b + k) & 255 for b in _bytes(data)])

    def decrypt_raw(self, data, key, xbase=1):
        k = self.engine.process_hash(key, xbase) % 256
        return bytes([(b - k) & 255 for b in _bytes(data)])

    # ----- SDE (Slow Decryption) -----
    def encrypt_sde(self, data, key, xbase=1, interval=1, slowlevel=2, bytesrange=256, tag=b"SDETAG"):
        if not 1 <= bytesrange <= 0x110000 or slowlevel < 0:
            raise ValueError("Invalid SDE parameter")
        sdekey = "".join(chr(secrets.randbelow(bytesrange)) for _ in range(slowlevel))
        return self.engine.encrypts(tag + _bytes(data), [sdekey, key], xbase=xbase, interval=interval)

    def decrypt_sde(self, data, key, xbase=1, interval=1, slowlevel=2, bytesrange=256, tag=b"SDETAG"):
        e = self.engine
        data = _bytes(data)
        n = len(tag)
        if len(data) < n:
            raise ValueError("Invalid Key.")
        head, rest = data[:n], data[n:]
        for combo in product(range(bytesrange), repeat=slowlevel):
            sdekey = "".join(map(chr, combo))
            ms = _MultiKeyStream(e, [sdekey, key], xbase, interval)
            if hmac.compare_digest(e._sub(head, ms.read(n)), tag):
                return e._sub(rest, ms.read(len(rest)))
        raise ValueError("Invalid Key.")

    # ----- Chain (CBC-like, KEYED) -----
    def _chain_run(self, data, key, xbase, chainxbase, interval, blocks, decrypt):
        if chainxbase < 1 or blocks < 1:
            raise ValueError("chainxbase and blocks must be >= 1")
        data = _bytes(data)
        e = self.engine
        H = e.cached_hash
        ks = _KeyStream(e, key, xbase, interval)
        out = bytearray()
        for s in range(0, len(data), blocks):
            blk = data[s:s + blocks]
            k = ks.read(len(blk))
            st = ks.read(32).hex()          # key-bound block seed (keyless in v9)
            f = int(st[:2], 16)
            for i, cb in enumerate(blk):
                if decrypt:
                    p = (cb - k[i] - f) & 255
                    out.append(p)
                else:
                    p = cb
                    out.append((cb + k[i] + f) & 255)
                st = H(st + "%02x" % p)
                for _ in range(chainxbase - 1):
                    st = H(st)
                f = int(st[:2], 16)
        return bytes(out)

    def encrypt_chain(self, maindata, key, xbase=1, chainxbase=1, interval=1, blocks=512):
        return self._chain_run(maindata, key, xbase, chainxbase, interval, blocks, False)

    def decrypt_chain(self, maindata, key, xbase=1, chainxbase=1, interval=1, blocks=512):
        return self._chain_run(maindata, key, xbase, chainxbase, interval, blocks, True)

    # ----- LCA: authenticated armor -----
    _ARMOR_FMT = ">4sIHHHHHHIB16s"

    def encrypt_armor(self, data, key, xbase=1, interval=1, ivinterval=1, ivlength=32, ivxbase=1,
                      ext=b"MTG", extxbase=1, chainleft=True, chainright=True, chainxbase=1,
                      chainblocks=512, kdf_cost=2 ** 15):
        e = self.engine
        data = _bytes(data)
        salt = os.urandom(16)
        flags = (1 if chainleft else 0) | (2 if chainright else 0)
        try:
            hdr = struct.pack(self._ARMOR_FMT, _MAGIC_ARMOR, kdf_cost, xbase, interval, ivinterval,
                              ivlength, ivxbase, chainxbase, chainblocks, flags, salt)
        except struct.error:
            raise ValueError("Parameter out of range")
        master = e._master(key, salt, kdf_cost)
        ks = e.hash_stream("ARMOR|" + master, xbase, interval)
        lk, rk, ivk = next(ks), next(ks), next(ks)
        if chainleft:
            data = self.encrypt_chain(data, lk, xbase, chainxbase, interval, chainblocks)
        if chainright:
            data = self.encrypt_chain(data[::-1], rk, xbase, chainxbase, interval, chainblocks)[::-1]
        body = e.encrypt_with_iv(data, ivk, xbase, interval, ivlength, ivxbase, ivinterval)
        return hdr + body + e.mac(e._mackey(master), hdr, e._ext_bytes(ext, extxbase), body)

    def decrypt_armor(self, data, key, *args, ext=b"MTG", extxbase=1, max_kdf_cost=2 ** 20, **_legacy):
        """Parameters are read from the header (wrong parameters never yield silent garbage)."""
        e = self.engine
        data = _bytes(data)
        hl = struct.calcsize(self._ARMOR_FMT)
        if len(data) < hl + _TAGLEN:
            raise ValueError("Authentication failed")
        (magic, cost, xbase, interval, ivinterval, ivlength, ivxbase, chainxbase, chainblocks,
         flags, salt) = struct.unpack(self._ARMOR_FMT, data[:hl])
        if magic != _MAGIC_ARMOR or cost > max_kdf_cost or xbase < 1 or interval < 1:
            raise ValueError("Authentication failed")
        hdr, body, tag = data[:hl], data[hl:-_TAGLEN], data[-_TAGLEN:]
        master = e._master(key, salt, cost)
        if not e.verify_mac(tag, e._mackey(master), hdr, e._ext_bytes(ext, extxbase), body):
            raise ValueError("Authentication failed")
        ks = e.hash_stream("ARMOR|" + master, xbase, interval)
        lk, rk, ivk = next(ks), next(ks), next(ks)
        out = e.decrypt_with_iv(body, ivk, xbase, interval, ivlength, ivxbase, ivinterval)
        if flags & 2:
            out = self.decrypt_chain(out[::-1], rk, xbase, chainxbase, interval, chainblocks)[::-1]
        if flags & 1:
            out = self.decrypt_chain(out, lk, xbase, chainxbase, interval, chainblocks)
        return out

    # ----- HARD: layered, with key-derived parameters -----
    _HARD_FMT = ">4sI16s"

    def _hard_plan(self, master, salt, a):
        pk = self.engine.hash_stream(a["special_exchange_annex"] + master + "|" + salt.hex(),
                                     a["xbase"], a["interval"])

        def R(lo, hi):
            if hi < lo:
                raise ValueError("Invalid range (max < min)")
            return lo + next(pk) % (hi - lo + 1)

        def xr():
            return R(a["xbase_min"], a["xbase_max"])

        p = {}
        if a["multikeys"]:
            n = R(a["keys_min"], a["keys_max"])
            p["multi"] = ([next(pk) for _ in range(n)], xr())
        if a["sde"]:
            p["sde"] = (next(pk), xr())
        if a["chain"]:
            if a["chainleft"]:
                p["cl"] = (next(pk), xr(), R(a["chainxbase_min"], a["chainxbase_max"]),
                           R(a["chainblocks_min"], a["chainblocks_max"]))
            if a["chainright"]:
                p["cr"] = (next(pk), xr(), R(a["chainxbase_min"], a["chainxbase_max"]),
                           R(a["chainblocks_min"], a["chainblocks_max"]))
        nl = R(a["dolist_min"], a["dolist_max"])
        layers = []
        for _ in range(nl):
            layers.append((next(pk), xr(), R(a["ivxbase_min"], a["ivxbase_max"]),
                           R(a["ivlength_min"], a["ivlength_max"])))
        p["layers"] = layers
        return p

    def encrypt_hard(self, data, key, xbase=9, interval=1, ivinterval=1, dolist_min=6, dolist_max=12,
                     ivlength_min=128, ivlength_max=256, ivxbase_min=6, ivxbase_max=16, xbase_min=6,
                     xbase_max=16, ext=b"MTG", keys_min=6, keys_max=12, multikeys=True, tactag=True,
                     special_exchange_annex="Lehncrypt", chain=True, chainleft=True, chainright=True,
                     chainxbase_min=6, chainxbase_max=16, chainblocks_min=256, chainblocks_max=1024,
                     sde=True, sde_slowlevel=1, sde_bytesrange=256, kdf_cost=2 ** 15):
        """`tactag` is kept for compatibility: authentication (MAC) is now ALWAYS on."""
        a = dict(locals())
        a.pop("self")
        e = self.engine
        data = _bytes(data)
        salt = os.urandom(16)
        hdr = struct.pack(self._HARD_FMT, _MAGIC_HARD, kdf_cost, salt)
        master = e._master(key, salt, kdf_cost)
        p = self._hard_plan(master, salt, a)
        if "multi" in p:
            data = e.encrypts(data, p["multi"][0], xbase=p["multi"][1], interval=interval)
        if "cl" in p:
            k, xb, cx, cb = p["cl"]
            data = self.encrypt_chain(data, k, xbase=xb, chainxbase=cx, interval=interval, blocks=cb)
        if "cr" in p:
            k, xb, cx, cb = p["cr"]
            data = self.encrypt_chain(data[::-1], k, xbase=xb, chainxbase=cx, interval=interval, blocks=cb)[::-1]
        for k, xb, ivx, ivl in p["layers"]:
            data = e.encrypt_with_iv(data, k, xbase=xb, interval=interval, ivlength=ivl,
                                     ivxbase=ivx, ivinterval=ivinterval)
        tag = e.mac(e._mackey(master), hdr, e._ext_bytes(ext), data)
        inner = data + tag
        if "sde" in p:   # outermost layer: wrong-password guesses really get slower
            inner = self.encrypt_sde(inner, p["sde"][0], xbase=p["sde"][1], interval=interval,
                                     slowlevel=sde_slowlevel, bytesrange=sde_bytesrange)
        return hdr + inner

    def decrypt_hard(self, data, key, xbase=9, interval=1, ivinterval=1, dolist_min=6, dolist_max=12,
                     ivlength_min=128, ivlength_max=256, ivxbase_min=6, ivxbase_max=16, xbase_min=6,
                     xbase_max=16, ext=b"MTG", keys_min=6, keys_max=12, multikeys=True, tactag=True,
                     special_exchange_annex="Lehncrypt", chain=True, chainleft=True, chainright=True,
                     chainxbase_min=6, chainxbase_max=16, chainblocks_min=256, chainblocks_max=1024,
                     sde=True, sde_slowlevel=1, sde_bytesrange=256, kdf_cost=2 ** 15,
                     max_kdf_cost=2 ** 20):
        a = dict(locals())
        a.pop("self")
        e = self.engine
        data = _bytes(data)
        hl = struct.calcsize(self._HARD_FMT)
        fail = ValueError("Authentication failed or invalid key")
        if len(data) < hl:
            raise fail
        magic, cost, salt = struct.unpack(self._HARD_FMT, data[:hl])
        if magic != _MAGIC_HARD or cost > max_kdf_cost:
            raise fail
        hdr, rest = data[:hl], data[hl:]
        master = e._master(key, salt, cost)
        p = self._hard_plan(master, salt, a)
        if "sde" in p:
            try:
                rest = self.decrypt_sde(rest, p["sde"][0], xbase=p["sde"][1], interval=interval,
                                        slowlevel=sde_slowlevel, bytesrange=sde_bytesrange)
            except ValueError:
                raise fail
        if len(rest) < _TAGLEN:
            raise fail
        body, tag = rest[:-_TAGLEN], rest[-_TAGLEN:]
        if not e.verify_mac(tag, e._mackey(master), hdr, e._ext_bytes(ext), body):
            raise fail
        data = body
        for k, xb, ivx, ivl in reversed(p["layers"]):
            data = e.decrypt_with_iv(data, k, xbase=xb, interval=interval, ivlength=ivl,
                                     ivxbase=ivx, ivinterval=ivinterval)
        if "cr" in p:
            k, xb, cx, cb = p["cr"]
            data = self.decrypt_chain(data[::-1], k, xbase=xb, chainxbase=cx, interval=interval, blocks=cb)[::-1]
        if "cl" in p:
            k, xb, cx, cb = p["cl"]
            data = self.decrypt_chain(data, k, xbase=xb, chainxbase=cx, interval=interval, blocks=cb)
        if "multi" in p:
            data = e.decrypts(data, p["multi"][0], xbase=p["multi"][1], interval=interval)
        return data

    # ----- utilities -----
    def entropy_score(self, data):
        """Shannon entropy / 8. NOT a security metric (even a Caesar cipher can score high)."""
        if not data:
            return 0
        n = len(data)
        H = 0.0
        for c in Counter(data).values():
            pr = c / n
            H -= pr * math.log2(pr)
        return H / 8

    def process_hashard(self, target, xbase=9, lengthinc=True, lengthforce=0.5):
        """HashHard: process_hash extended by a number of extra rounds that depends on the input."""
        e = self.engine
        base = e.process_hash(target, xbase)
        if not lengthinc:
            return base
        rounds = (base % (int(len(_canon(target)) * lengthforce) + 1)) + 1
        st = "%x" % base
        parts = [st]
        for i in range(rounds):
            st = e.cached_hash("HH|%d|%s" % (i, st))
            parts.append(st)
        return int("".join(parts), 16)


# --------------------------------------------------------------------------
# Parallel stream cipher + authenticated channel
# --------------------------------------------------------------------------
def _recvall(sock, n):
    chunks = []
    while n > 0:
        c = sock.recv(n)
        if not c:
            raise ConnectionError("Connection closed")
        chunks.append(c)
        n -= len(c)
    return b"".join(chunks)


class LeChannel:
    """Secure channel: per-record MAC + sequence number + direction-separated streams."""

    def __init__(self, engine, sock, send_ks, recv_ks, send_mk, recv_mk, max_record):
        self.e, self.sock = engine, sock
        self._sks, self._rks = send_ks, recv_ks
        self._smk, self._rmk = send_mk, recv_mk
        self._sseq = self._rseq = 0
        self.max_record = max_record
        self._slock, self._rlock = threading.Lock(), threading.Lock()

    def send(self, data):
        data = _bytes(data)
        with self._slock:
            for off in range(0, max(len(data), 1), self.max_record):
                chunk = data[off:off + self.max_record]
                ct = self.e._add(chunk, self._sks.read(len(chunk)))
                hdr = struct.pack(">I", len(ct))
                tag = self.e.mac(self._smk, self._sseq.to_bytes(8, "big"), hdr, ct)
                self._sseq += 1
                self.sock.sendall(hdr + ct + tag)

    def recv(self):
        with self._rlock:
            hdr = _recvall(self.sock, 4)
            n = struct.unpack(">I", hdr)[0]
            if n > self.max_record:
                self.close()
                raise ValueError("Record too large")
            body = _recvall(self.sock, n + _TAGLEN)
            ct, tag = body[:n], body[n:]
            if not self.e.verify_mac(tag, self._rmk, self._rseq.to_bytes(8, "big"), hdr, ct):
                self.close()
                raise ValueError("Authentication failed")
            self._rseq += 1
            return self.e._sub(ct, self._rks.read(n))

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


class ParallelStreamCipher:  # Parallel and two-side encryption
    def __init__(self, engine=None, key="Lehncrypt", xbase=1, interval=1, iv=True, ivlength=256,
                 ivxbase=1, ivinterval=1, role=None, kdf_cost=2 ** 12, timeout=30.0,
                 max_record=1 << 20):
        if engine is None:
            engine = LeCatchu_Engine(encoding=False)
        if role not in (None, "client", "server"):
            raise ValueError("role must be None, 'client' or 'server'")
        self.engine = engine
        self.xbase, self.interval = xbase, interval
        self.iv, self.ivlength, self.ivxbase, self.ivinterval = iv, ivlength, ivxbase, ivinterval
        self.role, self.timeout, self.max_record = role, timeout, max_record
        if kdf_cost >= 2:
            self.master = engine.derive_key(key, b"LeCatchu-PSC", kdf_cost).hex()
        else:
            self.master = engine.cached_hash("PSC|" + _canon(key))
        # Direction separation: client->server and server->client use different streams
        # (no two-time-pad)
        if role == "client":
            self._el, self._dl = "c2s", "s2c"
        elif role == "server":
            self._el, self._dl = "s2c", "c2s"
        else:
            self._el = self._dl = "loop"      # one-way / local use only
        self._init_streams(b"")

    def _main(self, label):
        return _KeyStream(self.engine, "PSC|%s|main|%s" % (self.master, label), self.xbase, self.interval)

    def _ivs(self, label, iv):
        return _KeyStream(self.engine, "PSC|%s|iv|%s|%s" % (self.master, label, iv.hex()),
                          self.ivxbase, self.ivinterval)

    def _init_streams(self, iv):
        self.enkey, self.dekey = self._main(self._el), self._main(self._dl)
        if self.iv:
            self.ivenkey, self.ivdekey = self._ivs(self._el, iv), self._ivs(self._dl, iv)

    def generate_ivkey(self):
        return os.urandom(self.ivlength)

    def ivload(self, key):
        if self.iv:
            if len(key) == self.ivlength:
                self._init_streams(bytes(key))
            else:
                raise ValueError("Invalid IV key.")

    def encrypt(self, bytestarget):
        bt = _bytes(bytestarget)
        if self.iv:
            bt = self.engine._add(bt, self.ivenkey.read(len(bt)))
        return self.engine._add(bt, self.enkey.read(len(bt)))

    def decrypt(self, bytestarget):
        bt = _bytes(bytestarget)
        if self.iv:
            bt = self.engine._sub(bt, self.ivdekey.read(len(bt)))
        return self.engine._sub(bt, self.dekey.read(len(bt)))

    # ----- socket channel -----
    def _auth(self):
        return self.engine.cached_hash("AUTH|" + self.master)

    def _channel(self, sock, cn, sn, client):
        e = self.engine
        base = e.cached_hash("SESS|%s|%s|%s" % (self.master, cn.hex(), sn.hex()))
        send, recv = ("c2s", "s2c") if client else ("s2c", "c2s")

        def ks(lbl):
            return _KeyStream(e, "CH|%s|%s" % (base, lbl), self.xbase, self.interval)

        def mk(lbl):
            return e.cached_hash("CHMAC|%s|%s" % (base, lbl))

        return LeChannel(e, sock, ks(send), ks(recv), mk(send), mk(recv), self.max_record)

    def connect_socket(self, s, addr):
        e = self.engine
        if self.timeout is not None:
            s.settimeout(self.timeout)
        s.connect(addr)
        cn = os.urandom(16)
        s.sendall(_MAGIC_SEAL + cn)
        data = _recvall(s, 16 + _TAGLEN)
        sn, sp = data[:16], data[16:]
        if not e.verify_mac(sp, self._auth(), b"S", cn, sn):
            raise ValueError("Invalid key or invalid protocol.")
        s.sendall(e.mac(self._auth(), b"C", cn, sn))
        return self._channel(s, cn, sn, True)

    def _server_handshake(self, c):
        e = self.engine
        if self.timeout is not None:
            c.settimeout(self.timeout)
        hello = _recvall(c, 4 + 16)
        if hello[:4] != _MAGIC_SEAL:
            raise ValueError("Invalid protocol.")
        cn = hello[4:]
        sn = os.urandom(16)
        c.sendall(sn + e.mac(self._auth(), b"S", cn, sn))
        cp = _recvall(c, _TAGLEN)
        if not e.verify_mac(cp, self._auth(), b"C", cn, sn):
            raise ValueError("Invalid key.")
        return self._channel(c, cn, sn, False)

    def accept_socket(self, s, errors=False, retry=True):
        while True:                              # no recursion
            c, addr = s.accept()
            try:
                return self._server_handshake(c), addr
            except (ValueError, OSError) as ex:
                try:
                    c.close()                    # no fd leak
                except OSError:
                    pass
                if errors:
                    raise ValueError("Connection error: %s" % ex)
                if not retry:
                    return None, None

    def send_socket(self, ch, content):
        if not isinstance(ch, LeChannel):
            raise TypeError("Pass the LeChannel returned by connect_socket/accept_socket")
        ch.send(content)

    def recv_socket(self, ch, buffer=None):
        if not isinstance(ch, LeChannel):
            raise TypeError("Pass the LeChannel returned by connect_socket/accept_socket")
        return ch.recv()


# --------------------------------------------------------------------------
# Independent hash (experimental): ChaCha-permutation sponge
# --------------------------------------------------------------------------
class LeCustomHash:  # Full Independence - LeCatchu Special Encryption Algorithm
    """EXPERIMENTAL. Replaces the additive hash of v9 (whose output space collapsed)
    with a sponge built on the ChaCha permutation (rate 256 bits, capacity 256 bits).
    Not audited by third parties. `perpart`, `mul` and `inthashsum` are kept only for
    compatibility with the old signature."""

    _C = (0x61707865, 0x3320646e, 0x79622d32, 0x6b206574)
    _QR = ((0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15),
           (0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14))

    def __init__(self, engine, perpart=128, mul=1, mulkey="Lehncrypt", inthashsum=True, rounds=20):
        if rounds < 8 or rounds % 2:
            raise ValueError("rounds must be even and >= 8")
        self.engine = engine
        self.perpart, self.mul, self.inthashsum = perpart, mul, inthashsum
        self.mulkey = mulkey
        self.rounds = rounds
        engine.cached_hash = self.cached_hash

    def _perm(self, s):
        M = 0xFFFFFFFF
        x = list(s)
        for _ in range(self.rounds // 2):
            for a, b, c, d in self._QR:
                xa = (x[a] + x[b]) & M
                xd = x[d] ^ xa
                xd = ((xd << 16) | (xd >> 16)) & M
                xc = (x[c] + xd) & M
                xb = x[b] ^ xc
                xb = ((xb << 12) | (xb >> 20)) & M
                xa = (xa + xb) & M
                xd ^= xa
                xd = ((xd << 8) | (xd >> 24)) & M
                xc = (xc + xd) & M
                xb ^= xc
                xb = ((xb << 7) | (xb >> 25)) & M
                x[a], x[b], x[c], x[d] = xa, xb, xc, xd
        return x

    def _sponge(self, data, digest_size):
        s = [0] * 8 + list(self._C) + [digest_size, self.rounds, 0x4C654361, 0x74636875]
        m = bytearray(data)
        m.append(1)
        while len(m) % 32:
            m.append(0)
        m[-1] |= 0x80
        for off in range(0, len(m), 32):
            w = struct.unpack("<8I", bytes(m[off:off + 32]))
            for i in range(8):
                s[i] ^= w[i]
            s = self._perm(s)
        out = bytearray()
        while True:
            out += struct.pack("<8I", *s[:8])
            if len(out) >= digest_size:
                break
            s = self._perm(s)
        return bytes(out[:digest_size])

    def cached_hash(self, combk, digest_size=32):
        if isinstance(combk, str):
            combk = combk.encode("utf-8", "surrogatepass")
        k = str(self.mulkey).encode("utf-8", "surrogatepass")
        sp = (self.engine.special_exchange or "").encode("utf-8", "surrogatepass")
        return self._sponge(struct.pack("<II", len(k), len(sp)) + k + sp + bytes(combk), digest_size).hex()

    special_exchanged_cached_hash = cached_hash   # old name (the pepper now goes through one path)


# --------------------------------------------------------------------------
# Deterministic random number generator (DRNG)
# --------------------------------------------------------------------------
class LeRandom:  # Deterministic Random Number Generator (DRNG).
    """Unseeded: seeded from os.urandom (unpredictable). Seeded: reproducible."""

    def __init__(self, engine, xbase=1, interval=1, extra_randomize=True):
        self.engine, self.xbase, self.interval = engine, xbase, interval
        self.extra_randomize = extra_randomize    # periodic reseeding in unseeded mode
        self._lock = threading.RLock()
        self.seed(None)

    def seed(self, seed=None):
        with self._lock:
            self.seedused = seed is not None
            mat = seed if seed is not None else os.urandom(32)   # seed(0) is a valid seed
            self._ks = _KeyStream(self.engine, "LeRandom|" + _canon(mat), self.xbase, self.interval)
            self._count = 0

    def _read(self, n):
        with self._lock:
            if self.extra_randomize and not self.seedused and self._count >= 65536:
                self.seed(None)
            self._count += 1
            return self._ks.read(n)

    def random(self):
        return (int.from_bytes(self._read(7), "big") >> 3) / float(1 << 53)

    def _urandom(self, size=1):
        return self._read(size)

    def _below(self, n):
        with self._lock:
            return self._ks.randbelow(n)

    def getrandbits(self, k):
        if k <= 0:
            return 0
        return int.from_bytes(self._read((k + 7) // 8), "big") & ((1 << k) - 1)

    def randint(self, a, b):
        if a > b:
            a, b = b, a
        return a + self._below(b - a + 1)

    def randrange(self, start, stop=None, step=1):
        if stop is None:
            start, stop = 0, start
        if step == 0:
            raise ValueError("step cannot be zero")
        n = len(range(start, stop, step))
        if n <= 0:
            raise ValueError("empty range for randrange()")
        return start + step * self._below(n)

    def uniform(self, a, b):
        return a + (b - a) * self.random()

    def gauss(self, mu=0.0, sigma=1.0):
        u1 = 1.0 - self.random()            # (0, 1]  -> no log(0)
        u2 = self.random()
        return math.sqrt(-2.0 * math.log(u1)) * math.cos(2.0 * math.pi * u2) * sigma + mu

    def shuffle(self, target):
        for i in range(len(target) - 1, 0, -1):
            j = self._below(i + 1)
            target[i], target[j] = target[j], target[i]

    def choice(self, seq):
        if not seq:
            raise IndexError("Cannot choose from an empty sequence")
        return seq[self._below(len(seq))]

    def choices(self, seq, k=1):
        if not seq:
            raise IndexError("Cannot choose from an empty sequence")
        return [self.choice(seq) for _ in range(k)]

    def sample(self, population, k):
        pop = list(population)
        n = len(pop)
        if not 0 <= k <= n:
            raise ValueError("Sample size k must be non-negative and <= population size.")
        for i in range(k):
            j = i + self._below(n - i)
            pop[i], pop[j] = pop[j], pop[i]
        return pop[:k]


# --------------------------------------------------------------------------
# Self-test:  python lecatchu_v10.py
# --------------------------------------------------------------------------
def _selftest():
    import socket
    ok = []

    def check(name, cond):
        ok.append(cond)
        print(("  [OK]   " if cond else "  [FAIL] ") + name)

    def raises(fn, exc=ValueError):
        try:
            fn()
        except exc:
            return True
        except Exception:
            return False
        return False

    print("LeCatchu v%s self-test" % version)
    e = LeCatchu_Engine(encoding=True)
    LeCatchu_Extra(e)
    text = "Hello world! éñüß 😀 \u0000"
    check("encode/decode (lazy packet)", e.decode(e.encode(text)) == text)
    check("same mapping as v9", e.encode("A") == b"\x00\x00A")
    es = LeCatchu_Engine(encoding=True, encoding_type="seperator")
    check("encode/decode (separator)", es.decode(es.encode(text)) == text)
    esh = LeCatchu_Engine(encoding=True, shufflesbox=True, unicodesupport=400, special_exchange="pep")
    t2 = "abc éñü"
    check("shuffled sbox", esh.decode(esh.encode(t2)) == t2 and esh.encode("a") != b"\x00\x00a")
    e2 = LeCatchu_Engine(data=esh.save())
    check("save/load (table)", e2.decode(esh.encode(t2)) == t2 and e2.special_exchange == "pep")
    check("save/load (lazy)", LeCatchu_Engine(data=es.save()).decode(es.encode(text)) == text)
    check("save without secret -> load fails", raises(lambda: LeCatchu_Engine(data=esh.save(False))))
    check("save without secret + override", LeCatchu_Engine(data=esh.save(False), special_exchange="pep").decode(esh.encode(t2)) == t2)
    v9 = json.dumps({"version": 9, "sbox": {"a": "0,0,7", "b": "0,0,8"}, "encoding_type": "packet",
                     "special_exchange": None, "perlength": 3})
    check("v9 file loads", LeCatchu_Engine(data=v9).decode(b"\x00\x00\x08\x00\x00\x07") == "ba")

    d = os.urandom(1000)
    check("123 / '123' / b'123' stay distinct", len({e.encrypt(b"x" * 16, k) for k in (123, "123", b"123")}) == 3)
    check("encrypt/decrypt", e.decrypt(e.encrypt(d, "k"), "k") == d)
    ks = _KeyStream(e, "k", 1, 4).read(256)
    check("interval>1: 32-byte blocks all differ", len({ks[i:i + 32] for i in range(0, 256, 32)}) == 8)
    check("with_iv", e.decrypt_with_iv(e.encrypt_with_iv(d, "k"), "k") == d)
    check("with_iv: two encryptions differ", e.encrypt_with_iv(d, "k") != e.encrypt_with_iv(d, "k"))
    check("encrypts", e.decrypts(e.encrypts(d, ["a", 2, b"c"]), ["a", 2, b"c"]) == d)
    check("encrypt_raw", e.decrypt_raw(e.encrypt_raw(d, "k"), "k") == d)
    ch = e.encrypt_chain(d, "k", chainxbase=2, blocks=100)
    check("chain", e.decrypt_chain(ch, "k", chainxbase=2, blocks=100) == d)
    check("chain is keyed", e.encrypt_chain(d, "k2", chainxbase=2, blocks=100) != ch)
    s = e.encrypt_sde(d, "k", slowlevel=1)
    check("sde", e.decrypt_sde(s, "k", slowlevel=1) == d)
    check("sde wrong key", raises(lambda: e.decrypt_sde(s, "z", slowlevel=1)))
    t = e.add_tactag(d, "k")
    check("tactag", e.check_tactag(t, "k") == d)
    check("tactag forgery rejected", raises(lambda: e.check_tactag(t, "z")))

    b = e.seal(d, "password", kdf_cost=256)
    check("seal/unseal", e.unseal(b, "password") == d)
    check("seal wrong password", raises(lambda: e.unseal(b, "wrong")))
    bad = bytearray(b)
    bad[60] ^= 1
    check("seal tamper detection", raises(lambda: e.unseal(bytes(bad), "password")))
    check("seal ext (AAD)", raises(lambda: e.unseal(b, "password", ext=b"x")))
    check("seal KDF-cost DoS cap", raises(lambda: e.unseal(b[:4] + struct.pack(">I", 2 ** 31) + b[8:], "password")))

    a = e.encrypt_armor(d, "k", kdf_cost=128)
    check("armor", e.decrypt_armor(a, "k") == d)
    bad = bytearray(a)
    bad[len(a) // 2] ^= 1
    check("armor tamper (middle region)", raises(lambda: e.decrypt_armor(bytes(bad), "k")))
    check("armor wrong key", raises(lambda: e.decrypt_armor(a, "z")))

    small = os.urandom(200)
    h = e.encrypt_hard(small, "k", kdf_cost=128)
    check("hard", e.decrypt_hard(h, "k", kdf_cost=128) == small)
    check("hard wrong key", raises(lambda: e.decrypt_hard(h, "z", kdf_cost=128)))
    bad = bytearray(h)
    bad[len(h) // 2] ^= 1
    check("hard tamper", raises(lambda: e.decrypt_hard(bytes(bad), "k", kdf_cost=128)))
    check("hard: same message, different output", e.encrypt_hard(small, "k", kdf_cost=128) != h)

    check("process_hashard", e.process_hashard("abc") == e.process_hashard("abc"))
    check("KDF is salted", e.derive_key("p", b"a", 64) != e.derive_key("p", b"b", 64))

    # local PSC
    c = ParallelStreamCipher(e, "k", role="client", kdf_cost=64)
    sv = ParallelStreamCipher(e, "k", role="server", kdf_cost=64)
    iv = c.generate_ivkey()
    c.ivload(iv)
    sv.ivload(iv)
    m1, m2 = c.encrypt(b"hello"), sv.encrypt(b"hello")
    check("PSC direction separation (m1 != m2)", m1 != m2)
    check("PSC both directions", sv.decrypt(m1) == b"hello" and c.decrypt(m2) == b"hello")

    # TCP channel
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    port = srv.getsockname()[1]
    res = {}

    def server():
        p = ParallelStreamCipher(e, "k", kdf_cost=64, timeout=5)
        chn, _ = p.accept_socket(srv)
        res["got"] = chn.recv()
        chn.send(b"pong" * 1000)
        chn.close()

    th = threading.Thread(target=server)
    th.start()
    bad_c = socket.socket()
    try:
        ParallelStreamCipher(e, "wrong", kdf_cost=64, timeout=5).connect_socket(bad_c, ("127.0.0.1", port))
        wrong = False
    except (ValueError, OSError):
        wrong = True
    bad_c.close()
    check("channel rejects wrong key (server stays up)", wrong)
    cs = socket.socket()
    chn = ParallelStreamCipher(e, "k", kdf_cost=64, timeout=5).connect_socket(cs, ("127.0.0.1", port))
    chn.send(b"ping" * 50000)       # multiple records
    check("channel works both ways", chn.recv() == b"pong" * 1000)
    th.join()
    check("channel: server received data", res.get("got") == b"ping" * 50000)
    chn.close()
    srv.close()

    # LeCustomHash
    e3 = LeCatchu_Engine(special_exchange="x")
    LeCustomHash(e3, rounds=12)
    check("LeCustomHash: different inputs differ", e3.cached_hash("a") != e3.cached_hash("b")
          and len(e3.cached_hash("a")) == 64)
    check("encryption with LeCustomHash", e3.decrypt(e3.encrypt(small, "k"), "k") == small)
    stream = _KeyStream(e3, "k").read(1 << 12)
    check("LeCustomHash stream does not repeat", len({stream[i:i + 16] for i in range(0, 4096, 16)}) == 256)

    # LeRandom
    r = LeRandom(e)
    r.seed(0)
    x1 = [r.random() for _ in range(3)]
    r.seed(0)
    check("seed(0) is reproducible", x1 == [r.random() for _ in range(3)])
    check("sample", sorted(r.sample(range(10), 10)) == list(range(10)))
    check("randrange reaches last value", 9 in {r.randrange(0, 10, 3) for _ in range(400)})
    check("gauss", isinstance(r.gauss(0, 1), float))
    lst = list(range(20))
    r.shuffle(lst)
    check("shuffle", sorted(lst) == list(range(20)))
    check("randint is inclusive", {r.randint(1, 3) for _ in range(200)} == {1, 2, 3})

    print("\n%d/%d tests passed" % (sum(ok), len(ok)))
    return all(ok)


if __name__ == "__main__":
    sys.exit(0 if _selftest() else 1)
