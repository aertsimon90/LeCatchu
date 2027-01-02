#!/usr/bin/env python3
"""LeCatchu v10 (LehnCATH5) birlesik kriptanaliz testi - lecatchulib (sbox'suz ARX/mod-koruyan surum)

Kurulum : pip install lecatchulib
Calistir: python lecatchu_v10_cryptanalysis.py            (standart)
          python lecatchu_v10_cryptanalysis.py --quick    (hizli, telefon icin)
          python lecatchu_v10_cryptanalysis.py --deep     (uzun, daha buyuk orneklem)
Yalnizca standart kutuphane kullanir. Rapor ekrana ve JSON dosyasina yazilir.

Durumlar: PASS beklenen davranis | FAIL bozuk davranis | WARN tasarim zayifligi/risk
          INFO olcum | SKIP calistirilamadi
Bir PASS guvenlik ispati degildir; yalnizca bu testin bir sey bulamadigini soyler.
"""
import argparse, hashlib, importlib.util, inspect, json, lzma, math, os, platform
import random, secrets, sys, time, traceback
from collections import Counter

import lecatchulib as lib
from lecatchulib import LeCatchu_Engine as Engine, LeCustomHash as Hash

RESULTS, SECTIONS = [], []
CFG = {}
PROFILES = {
    "quick": dict(stream=16384, samples=4, aval=200, rt=1, col_m=(6, 8), brute_m=4, graph_m=4, col_trials=5),
    "std":   dict(stream=65536, samples=10, aval=1000, rt=3, col_m=(6, 8, 10), brute_m=5, graph_m=5, col_trials=9),
    "deep":  dict(stream=262144, samples=30, aval=5000, rt=10, col_m=(6, 8, 10, 12), brute_m=6, graph_m=6, col_trials=15),
}
ALPHA = 0.001


def log(status, name, detail=""):
    RESULTS.append({"section": CFG.get("section", "-"), "status": status, "name": name, "detail": detail})
    print(f"  [{status:<4}] {name}: {detail}", flush=True)


def check(cond, name, detail="", bad="FAIL"):
    log("PASS" if cond else bad, name, detail)
    return cond


def section(title):
    def deco(fn):
        SECTIONS.append((title, fn))
        return fn
    return deco


def raises(fn, *a, **kw):
    try:
        fn(*a, **kw)
    except Exception as exc:
        return f"{type(exc).__name__}: {exc}"
    return None


def has_attr_callable(obj, name):
    return callable(getattr(obj, name, None))


def load_reference():
    """_pure.py'nin C cekirdegi takilmamis ikinci kopyasi."""
    spec = importlib.util.spec_from_file_location("_lc_ref", lib._pure.__file__)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# ============================ istatistik araclari ============================
def igamc(a, x):
    """Duzenlenmis ust eksik gamma Q(a,x)."""
    if x <= 0:
        return 1.0
    lg = a * math.log(x) - x - math.lgamma(a)
    if x < a + 1:
        term = total = 1.0 / a
        n = a
        for _ in range(10000):
            n += 1
            term *= x / n
            total += term
            if term < total * 1e-15:
                break
        return max(0.0, 1.0 - total * math.exp(lg))
    b, c = x + 1 - a, 1e300
    d = h = 1.0 / b
    for i in range(1, 10000):
        an = -i * (i - a)
        b += 2
        d = an * d + b
        c = b + an / c
        d = 1.0 / (d if abs(d) > 1e-300 else 1e-300)
        c = c if abs(c) > 1e-300 else 1e-300
        h *= d * c
        if abs(d * c - 1) < 1e-15:
            break
    return min(1.0, h * math.exp(lg))


def entropy(data):
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values()) if n else 0.0


def bits_of(data):
    return bin(int.from_bytes(data, "big"))[2:].zfill(len(data) * 8)


def t_chi2(data):
    e = len(data) / 256
    cnt = Counter(data)
    chi = sum((cnt.get(i, 0) - e) ** 2 / e for i in range(256))
    return igamc(255 / 2, chi / 2)


def t_monobit(data):
    b = bits_of(data)
    n = len(b)
    return math.erfc(abs(2 * b.count("1") - n) / math.sqrt(2 * n))


def t_blockfreq(data, m=128):
    b = bits_of(data)
    N = len(b) // m
    chi = 4 * m * sum((b[i * m:(i + 1) * m].count("1") / m - 0.5) ** 2 for i in range(N))
    return igamc(N / 2, chi / 2)


def t_runs(data):
    b = bits_of(data)
    n = len(b)
    pi = b.count("1") / n
    if abs(pi - 0.5) >= 2 / math.sqrt(n):
        return 0.0
    v = 1 + sum(x != y for x, y in zip(b, b[1:]))
    return math.erfc(abs(v - 2 * n * pi * (1 - pi)) / (2 * math.sqrt(2 * n) * pi * (1 - pi)))


def t_longest_run(data):
    b = bits_of(data)
    N = len(b) // 128
    v = [0] * 6
    for i in range(N):
        run = max(map(len, b[i * 128:(i + 1) * 128].split("0")))
        v[min(max(run, 4), 9) - 4] += 1
    pi = [0.1174, 0.2430, 0.2493, 0.1752, 0.1027, 0.1124]
    chi = sum((v[i] - N * pi[i]) ** 2 / (N * pi[i]) for i in range(6))
    return igamc(5 / 2, chi / 2)


def _psi(b, m):
    if m <= 0:
        return 0.0, 0.0
    n = len(b)
    s = b + b[:m - 1]
    cnt = Counter(s[i:i + m] for i in range(n))
    psi = (2 ** m / n) * sum(c * c for c in cnt.values()) - n
    phi = sum(c / n * math.log(c / n) for c in cnt.values())
    return psi, phi


def t_serial(data, m=5):
    b = bits_of(data)
    d = _psi(b, m)[0] - _psi(b, m - 1)[0]
    return igamc(2 ** (m - 2), d / 2)


def t_apen(data, m=5):
    b = bits_of(data)
    ap = _psi(b, m)[1] - _psi(b, m + 1)[1]
    chi = 2 * len(b) * (math.log(2) - ap)
    return igamc(2 ** (m - 1), chi / 2)


def t_cusum(data):
    b = bits_of(data)
    n = len(b)
    s = z = 0
    for ch in b:
        s += 1 if ch == "1" else -1
        z = max(z, abs(s))
    if not z:
        return 0.0
    phi = lambda x: 0.5 * (1 + math.erf(x / math.sqrt(2)))
    sq = math.sqrt(n)
    p = 1.0
    for k in range(int((-n / z + 1) // 4), int((n / z - 1) // 4) + 1):
        p -= phi((4 * k + 1) * z / sq) - phi((4 * k - 1) * z / sq)
    for k in range(int((-n / z - 3) // 4), int((n / z - 1) // 4) + 1):
        p += phi((4 * k + 3) * z / sq) - phi((4 * k + 1) * z / sq)
    return max(0.0, min(1.0, p))


def t_autocorr(data, lag=1):
    n = len(data) - lag
    mean = sum(data) / len(data)
    var = sum((x - mean) ** 2 for x in data) / len(data)
    if var == 0:
        return 0.0
    r = sum((data[i] - mean) * (data[i + lag] - mean) for i in range(n)) / (n * var)
    return math.erfc(abs(r) * math.sqrt(n) / math.sqrt(2))


def t_pairs(data):
    """Ardisik (ortusmeyen) bayt ciftlerinin ust nibble dagilimi."""
    cnt = Counter((data[i] >> 4, data[i + 1] >> 4) for i in range(0, len(data) - 1, 2))
    e = (len(data) // 2) / 256
    chi = sum((cnt.get((a, b), 0) - e) ** 2 / e for a in range(16) for b in range(16))
    return igamc(255 / 2, chi / 2)


TESTS = {
    "chi2": t_chi2, "monobit": t_monobit, "blok-frekans": t_blockfreq, "runs": t_runs,
    "en-uzun-run": t_longest_run, "serial": t_serial, "approx-entropy": t_apen,
    "cusum": t_cusum, "pairs": t_pairs,
    **{f"autocorr-{l}": (lambda d, l=l: t_autocorr(d, l)) for l in (1, 2, 7, 8, 9, 16)},
}


def binom_limit(n, p=ALPHA):
    """n denemede sans eseri beklenebilecek en fazla red sayisi (kuyruk < 1e-4)."""
    acc, k = 0.0, 0
    while k <= n:
        acc += math.comb(n, k) * p ** k * (1 - p) ** (n - k)
        if 1 - acc < 1e-4:
            return k
        k += 1
    return n


def battery(label, make_sample):
    """make_sample(i) -> bytes. Tum testleri tum orneklerde calistirir."""
    total, fails, ents, ratios = 0, Counter(), [], []
    for i in range(CFG["samples"]):
        d = make_sample(i)
        ents.append(entropy(d))
        ratios.append(len(lzma.compress(d)) / len(d))
        for name, fn in TESTS.items():
            total += 1
            if fn(d) < ALPHA:
                fails[name] += 1
    nf, lim = sum(fails.values()), binom_limit(total)
    worst = max(fails.values(), default=0)
    ok = nf <= lim and worst <= binom_limit(CFG["samples"])
    check(ok, label, f"red={nf}/{total} (sans siniri {lim}) entropi={sum(ents)/len(ents):.4f} "
                     f"lzma={sum(ratios)/len(ratios):.3f}" + (f" basarisiz={dict(fails)}" if fails else ""))


# ============================ 1. dogruluk ve parite ============================
@section("1. Round-trip, parite, KAT, konfigurasyon")
def s_correct():
    e, rng = Engine(), random.Random(CFG["seed"])
    n = bad = 0
    sizes = [0, 1, 2, 8, 9, 10, 31, 255, 256, 1000, 4096]
    for _ in range(CFG["rt"]):
        for size in sizes:
            for interval in (1, 2, 8, 64):
                for iv, la, mac in [(a, b, c) for a in (0, 1) for b in (0, 1) for c in (0, 1)]:
                    if CFG["profile"] == "quick" and size > 256:
                        continue
                    d, k = rng.randbytes(size), rng.randbytes(rng.randint(1, 64))
                    ct = e.encrypt_full(d, k, interval, iv=iv, la=la, mac=mac)
                    n += 1
                    bad += e.decrypt_full(ct, k, interval, iv=iv, la=la, mac=mac) != d
    check(bad == 0, "round-trip matrisi", f"{n - bad}/{n}")

    # S-box kaldirma dogrulamasi (ARX / mod-koruyan mimari)
    h_base = Hash()
    has_sbox_attr = hasattr(h_base, "sbox") or hasattr(Hash, "sbox")
    log("INFO", "sbox kaldirilmis mi", f"has_sbox_attr={has_sbox_attr}")
    if has_sbox_attr:
        check(False, "sbox kaldirilmis olmali", "Hash uzerinde hala sbox ozelligi bulundu", bad="WARN")

    ref = load_reference()
    log("INFO", "C cekirdegi", f"ACCELERATED={lib.ACCELERATED}")
    configs = [{}, {"fold_mode": "max"}, {"masksteps": 1}, {"masksteps": 19}, {"masksteps": 39},
               {"masksteps": 74, "fold_mode": "max"}, {"chunkbytes": 1}, {"chunkbytes": 29},
               {"p": b"anahtar"}, {"p": 0}, {"p": -5}, {"p": 1 << 400}]
    mism = []
    for c in configs:
        a, b = Engine(Hash(**c)), ref.LeCatchu_Engine(ref.LeCustomHash(**c))
        for size in (1, 9, 10, 100):
            d, k = rng.randbytes(size), rng.randbytes(20)
            for itv in (1, 3, 8):
                if a.raw_encrypt(d, k, itv) != b.raw_encrypt(d, k, itv):
                    mism.append((c, size, itv))
            if a.generate_key(d, 100) != b.generate_key(d, 100):
                mism.append((c, size, "digest"))
    check(not mism, "C == saf Python (parite)", f"{len(configs)} config, fark={mism[:3]}")

    r = ref.LeCatchu_Engine()
    kat = lambda x: hashlib.sha256(
        x.encrypt_full(b"LeCatchu KAT" * 20, b"kat-key", 8, b"0123456789ab")
        + x.encrypt_full(b"LeCatchu KAT" * 20, b"kat-key", 1, b"0123456789ab")
        + x.generate_key(b"kat", 512)).hexdigest()
    check(kat(e) == kat(r), "KAT parmak izi", kat(e))

    # p=0 ve p=1 tohumlari
    log("INFO", "p tohumu 0 ve 1 ayni p veriyor mu", str(Hash(p=0).p == Hash(p=1).p))
    check(Hash(p=5).p != Hash(p=-5).p, "p ve -p farkli davranir", "abs() isaret bilgisini atiyor", bad="WARN")

    # Eski _sbox_ok kapisi sbox'suz surumde kaldirildi; varsa opsiyonel kalite kontrolu
    if has_attr_callable(Hash, "_sbox_ok"):
        weak = [m for m in range(1, 75) if not Hash._sbox_ok(list(Hash(masksteps=m).sbox))]
        check(not weak, "S-box kalite kapisi (masksteps 1..74, light)", f"kapiyi gecemeyen: {weak}", bad="WARN")
        fails = Counter()
        for _ in range(300 if CFG["profile"] != "quick" else 60):
            h = Hash(p=rng.randbytes(16))
            fails[Hash._sbox_ok(list(h.sbox))] += 1
        check(not fails[False], "rastgele p icin S-box kapisi", f"basarisiz={fails[False]}", bad="WARN")
    else:
        log("INFO", "S-box kalite kapisi", "atlandi (sistem sbox kullanmiyor)")

    # Mod-koruyan mixstate / ARX karistirma davranisi (masksteps 1..74)
    mix_vals = {Hash(masksteps=m).mixstate(123456789) for m in (1, 19, 39, 74)}
    check(len(mix_vals) == 4, "masksteps ARX/mod karistirmayi etkiliyor", f"farkli cikti={len(mix_vals)}/4", bad="WARN")

    for name, fn, args in [
        ("bos mulbyte", e.hash_engine.mulbyte, (b"",)), ("str veri", e.encrypt, ("abc", b"k")),
        ("str anahtar", e.encrypt, (b"abc", "k")), ("interval=0", e.encrypt, (b"abc", b"k", 0)),
        ("masksteps=0", Hash, (0,)), ("masksteps=75", Hash, (75,))]:
        err = raises(fn, *args)
        check(err is not None, f"gecersiz girdi reddi: {name}", err or "sessizce kabul edildi", bad="WARN")
    err = raises(Hash, fold_mode="yanlis")
    check(err is not None, "gecersiz fold_mode reddi", err or "nesne olusuyor, hata sonradan cikar", bad="WARN")
    neg = raises(e.encrypt, b"abc", b"k", -8)
    check(neg is not None, "negatif interval reddi", neg or "sessizce kabul edildi", bad="WARN")


# ============================ 2. istatistiksel rastgelelik ============================
@section("2. Rastgelelik bataryasi (NIST SP800-22 alt kumesi + ek testler)")
def s_random():
    e, n = Engine(), CFG["stream"]
    zero = bytes(n)
    battery("KONTROL os.urandom (testin kendisini dogrular)", lambda i: os.urandom(n))
    for itv in (1, 2, 8, 64, 4096):
        battery(f"keystream interval={itv}", lambda i: e.raw_encrypt(zero, b"ks-%d" % i, itv))
    battery("keystream zayif anahtar (tek bayt)", lambda i: e.raw_encrypt(zero, bytes([i]), 8))
    battery("keystream ardisik sifir anahtarlar", lambda i: e.raw_encrypt(zero, bytes(i + 1), 8))
    battery("sifreli metin, tekrarli duz metin", lambda i: e.encrypt(b"A" * n, b"key", 8))
    battery("mulbyte_digest uzun cikti", lambda i: e.generate_key(b"dg-%d" % i, n))
    battery("mulbyte_digest_block uzun cikti",
            lambda i: e.hash_engine.mulbyte_digest_block(b"bl-%d" % i, size=n))
    battery("sayac girdili digest (ilk 32 bayt)", lambda i: b"".join(
        e.generate_key(b"%d:%d" % (i, j), 32) for j in range(n // 32)))
    m = Engine(Hash(fold_mode="max"))
    battery("keystream fold_mode=max", lambda i: m.raw_encrypt(zero, b"mx-%d" % i, 8))


# ============================ 3. cig etkisi ============================
def flip(data, bit):
    b = bytearray(data)
    b[bit // 8] ^= 1 << (bit % 8)
    return bytes(b)


def sac(label, fn, inlen, trials):
    """Strict Avalanche Criterion: her cikti bitinin degisme olasiligi."""
    rng = random.Random(CFG["seed"] + inlen)
    outbits = None
    tot, dist = None, []
    for _ in range(trials):
        x = rng.randbytes(inlen)
        a = int.from_bytes(fn(x), "big")
        o = fn(flip(x, rng.randrange(inlen * 8)))
        if outbits is None:
            outbits, tot = len(o) * 8, [0] * (len(o) * 8)
        diff = a ^ int.from_bytes(o, "big")
        s = format(diff, "b").zfill(outbits)
        dist.append(s.count("1") / outbits)
        for i, ch in enumerate(s):
            if ch == "1":
                tot[i] += 1
    mean = sum(dist) / trials
    zmax = max(abs(t - trials / 2) / math.sqrt(trials / 4) for t in tot)
    ok = abs(mean - 0.5) < 5 * math.sqrt(0.25 / (trials * outbits)) and zmax < 5.0
    check(ok, label, f"ortalama={mean*100:.2f}% en kotu bit z={zmax:.2f} min={min(dist)*100:.1f}% max={max(dist)*100:.1f}%")


@section("3. Cig etkisi (SAC)")
def s_avalanche():
    e, t = Engine(), CFG["aval"]
    for size in (1, 8, 9, 10, 18, 64, 300):
        sac(f"digest girdi {size} bayt", lambda x: e.generate_key(x, 32), size, t)
    zero = bytes(64)
    sac("anahtar -> keystream (interval=8)", lambda k: e.raw_encrypt(zero, k, 8), 32, t)
    sac("anahtar -> keystream (interval=1)", lambda k: e.raw_encrypt(zero, k, 1), 32, t)
    sac("salt -> keystream", lambda s: e.raw_encrypt(zero, b"key" + s, 8), 12, t)
    p1 = bytes(256)
    c1, c2 = e.encrypt(p1, b"k", salt=b"s" * 12), e.encrypt(flip(p1, 1000), b"k", salt=b"s" * 12)
    log("INFO", "duz metin cigi (ayni salt)", f"farkli bayt={sum(a != b for a, b in zip(c1, c2))}/{len(c1)}; "
        "toplamsal akis sifrelerinde (AES-CTR dahil) beklenen budur, zafiyet sayilmaz")
    c3 = e.encrypt(p1, b"k")
    c4 = e.encrypt(p1, b"k")
    check(c3 != c4 and sum(a == b for a, b in zip(c3[12:], c4[12:])) < 12,
          "rastgele salt ile ayni mesaj farkli sifrelenir", "")
    salts = {e.encrypt(b"x", b"k")[:12] for _ in range(2000)}
    check(len(salts) == 2000, "salt tekrari yok (2000 mesaj)", f"{len(salts)}")
    s = b"S" * 12
    a, b = e.encrypt(b"GIZLI-MESAJ-BIR!", b"k", salt=s)[12:], e.encrypt(b"GIZLI-MESAJ-IKI!", b"k", salt=s)[12:]
    rec = bytes((x - y) % 256 for x, y in zip(a, b))
    want = bytes((x - y) % 256 for x, y in zip(b"GIZLI-MESAJ-BIR!", b"GIZLI-MESAJ-IKI!"))
    log("INFO", "salt tekrar edilirse P1-P2 sizar", f"dogrulandi={rec == want}; salt=... parametresini elle sabitlemeyin")


# ============================ 4. butunluk ve aktif saldirgan ============================
@section("4. Butunluk: kurcalama, yanlis anahtar, oracle, zamanlama")
def s_integrity():
    e, rng = Engine(), random.Random(CFG["seed"] + 4)
    key, msg = b"integrity-key", b"Transfer 100 TL -> hesap A. " * 2
    for label, kw in [("varsayilan", {}), ("iv+la", dict(iv=True, la=True)), ("interval=1", dict(interval=1))]:
        ct = e.encrypt_full(msg, key, **kw)
        acc, errs = 0, Counter()
        variants = [flip(ct, b) for b in range(len(ct) * 8)]
        variants += [ct[:i] for i in range(len(ct))]
        variants += [ct + bytes([i]) for i in range(256)]
        variants += [ct[:12] + ct[13:], ct[1:], b"\x00" + ct]
        for v in variants:
            try:
                e.decrypt_full(v, key, **kw)
                acc += 1
            except Exception as exc:
                errs[f"{type(exc).__name__}: {exc}"] += 1
        check(acc == 0, f"bit cevirme/kirpma/uzatma [{label}]", f"{len(variants)} varyant, kabul={acc}")
        check(len(errs) == 1, f"tek tip hata mesaji [{label}]",
              f"{dict(errs)}" + (" -> decrypt_full hata oracle'i sizdirabilir" if len(errs) > 1 else ""), bad="WARN")
    ct = e.encrypt_full(msg, key)
    acc = 0
    for i in range(2000 if CFG["profile"] != "quick" else 300):
        bad_key = flip(key, rng.randrange(len(key) * 8)) if i % 2 else rng.randbytes(13)
        if bad_key != key:
            acc += raises(e.decrypt_full, ct, bad_key) is None
    check(acc == 0, "yanlis/yakin anahtar reddi", f"kabul={acc}")
    check(raises(e.decrypt_full, ct, key, 9) is not None, "yanlis interval reddi", "")
    acc = sum(raises(e.decrypt_full, rng.randbytes(rng.randint(0, 100)), key) is None for _ in range(2000))
    check(acc == 0, "rastgele cop paket reddi (2000)", f"kabul={acc}")

    # MAC kisaltildiginda sahtecilik orani: 1 bayt MAC ile teorik 1/256
    ct1 = e.encrypt_full(msg, key, mac_length=1)
    tr, hit = 4096, 0
    for i in range(tr):
        v = bytearray(ct1)
        v[-1 - i % 16] ^= 1 + (i // 16) % 255
        hit += raises(e.decrypt_full, bytes(v), key, mac_length=1) is None
    rate = hit / tr
    check(rate < 3 / 256, "1 baytlik MAC sahtecilik orani teoriye uygun", f"{rate:.5f} (teori {1/256:.5f})")
    err = raises(e.decrypt_full, e.encrypt_full(msg, key, mac_length=0), key, mac_length=0)
    v = flip(e.encrypt_full(msg, key, mac_length=0), 200)
    check(raises(e.decrypt_full, v, key, mac_length=0) is not None, "mac_length=0 reddedilmeli",
          "sessizce kimlik dogrulamasiz calisiyor" if err is None else err, bad="WARN")

    m1 = e.encrypt(b"AMOUNT=0100", key)
    v = bytearray(m1)
    v[12 + 7] = (v[12 + 7] + ord("9") - ord("0")) % 256
    log("INFO", "MAC'siz encrypt() degistirilebilir", f"{e.decrypt(bytes(v), key)!r}; yalniz encrypt_full(mac=True) kullanin")

    check(e.addmac(b"c", b"ab")[:8] != e.addmac(b"bc", b"a")[:8], "MAC anahtar/veri sinir belirsizligi yok", "", bad="WARN")
    check("compare_digest" in inspect.getsource(Engine.delmac), "MAC sabit zamanli karsilastirma",
          "delmac '==' kullaniyor; hmac.compare_digest onerilir (kaynak incelemesi)", bad="WARN")
    log("WARN", "alan ayrimi (domain separation) yok",
        "anahtar akisi tohumu mulbyte(key+salt), MAC ic degeri mulbyte(key+data): ayni fonksiyon, etiket yok (kaynak incelemesi)")
    log("WARN", "salt/interval/bayraklar MAC kapsaminda degil", "degisiklik bozuk cozumle dolayli yakalaniyor (kaynak incelemesi)")
    log("WARN", "parola germe (KDF) yok", "dusuk entropili parolalar cok hizli denenebilir; once scrypt/argon2 uygulayin")


# ============================ 5. asimetrik katman ============================
def miller_rabin(n, rounds=24):
    d, s = n - 1, 0
    while d % 2 == 0:
        d, s = d // 2, s + 1
    for _ in range(rounds):
        x = pow(secrets.randbelow(n - 3) + 2, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


@section("5. Asimetrik (DH-2048 + LeCatchu KDF)")
def s_asym():
    e = Engine()
    P, L = e.DH_P, e.DH_LEN
    q = (P - 1) // 2
    check(P.bit_length() == 2048 and miller_rabin(P) and miller_rabin(q), "DH_P 2048 bit guvenli asal", "")
    check(pow(e.DH_G, q, P) == 1, "G asal mertebeli alt grubu uretiyor", f"G={e.DH_G}")
    pub, priv = e.generate_keypair()
    for kw in ({}, {"iv": True, "la": True}, {"interval": 1}):
        for size in (0, 1, 100, 3000):
            d = os.urandom(size)
            if e.decrypt_ac(e.encrypt_ac(d, pub, **kw), priv, **kw) != d:
                check(False, "asimetrik round-trip", f"{size} {kw}")
    log("PASS" if not any(r["name"] == "asimetrik round-trip" for r in RESULTS) else "FAIL", "asimetrik round-trip matrisi", "12 durum")
    nonres = next(x for x in range(2, 200) if pow(x, q, P) != 1)
    bad = {"0": 0, "1": 1, "p-1": P - 1, "p": P, "karesel olmayan": nonres}
    bad = {k: v.to_bytes(L, "big") for k, v in bad.items()}
    bad.update({"hepsi-FF": b"\xff" * L, "kisa": pub[:-1], "uzun": pub + b"\x00", "None": None})
    pkt = e.encrypt_ac(b"secret", pub)
    for name, val in bad.items():
        check(raises(e.encrypt_ac, b"x", val) is not None, f"gecersiz acik anahtar reddi (encrypt): {name}", "")
        if val is not None and len(val) == L:
            check(raises(e.decrypt_ac, val + pkt[L:], priv) is not None, f"gecersiz eph reddi (decrypt): {name}", "")
    step = 1 if CFG["profile"] == "deep" else 17
    errs, acc, cnt = Counter(), 0, 0
    for bit in range(0, len(pkt) * 8, step):
        cnt += 1
        err = raises(e.decrypt_ac, flip(pkt, bit), priv)
        acc += err is None
        errs[err] += 1
    check(acc == 0, "asimetrik paket kurcalama", f"{cnt} varyant, kabul={acc}, hata turleri={len(errs)}")
    check(len(errs) <= 2, "tek tip asimetrik hata", f"{list(errs)[:4]}", bad="WARN")
    _, other = e.generate_keypair()
    check(raises(e.decrypt_ac, pkt, other) is not None, "yanlis ozel anahtar reddi", "")
    ephs = {e.encrypt_ac(b"x", pub)[:L] for _ in range(50)}
    check(len(ephs) == 50, "her mesajda yeni gecici anahtar", f"{len(ephs)}/50")
    check(e.generate_keypair(seed="a") == e.generate_keypair(seed=b"a"), "tohumlu anahtar deterministik", "")
    t = time.perf_counter()
    for i in range(20):
        e.generate_keypair(seed="parola%d" % i)
    log("WARN", "tohumlu anahtar cifti germe yapmiyor",
        f"{(time.perf_counter()-t)/20*1000:.2f} ms/deneme; seed=parola kullanimi sozluk saldirisina acik")
    log("INFO", "gonderici kimlik dogrulamasi yok", "acik anahtari bilen herkes gecerli paket uretir (ECIES gibi)")


# ============================ 6. yapisal kriptanaliz ============================
def birthday(h, rng, prefix=b"", limit=None):
    seen, i = {}, 0
    limit = limit or 40 * math.isqrt(h.intr) + 1000
    while i < limit:
        m = rng.randbytes(16)
        v = h.mulbyte(prefix + m)
        i += 1
        if v in seen and seen[v] != m:
            return seen[v], m, i
        seen[v] = m
    return None, None, i


@section("6a. Ic durum boyutu ve carpisma olceklemesi")
def s_state():
    h, rng = Hash(), random.Random(CFG["seed"] + 6)
    bits = math.log2(h.intr)
    check(bits >= 128, "ic durum >= 128 bit",
          f"log2(10^{h.masksteps})={bits:.1f} bit; durum carpismasi ~2^{bits/2:.0f} islem. "
          "digest/KDF/MAC uzunlugu ne olursa olsun entropi bunu asamaz", bad="WARN")
    ms = CFG["col_m"] if lib.ACCELERATED else CFG["col_m"][:2]
    for m in ms:
        hh = Hash(masksteps=m)
        got = sorted(birthday(hh, rng)[2] for _ in range(CFG["col_trials"]))
        med = got[len(got) // 2]
        ideal = math.sqrt(2 * math.log(2) * hh.intr)
        check(0.45 < med / ideal < 2.0, f"dogum gunu carpismasi masksteps={m}",
              f"medyan={med} ideal={ideal:.0f} oran={med/ideal:.2f}", bad="FAIL" if med < ideal else "WARN")

    # carpisma -> ayni digest, ayni anahtar akisi, ayni MAC, ayni DH anahtari (kucultulmus parametre)
    small = Engine(Hash(masksteps=6))
    a, b, n = birthday(small.hash_engine, rng)
    if a:
        same = (small.generate_key(a, 512) == small.generate_key(b, 512)
                and small.raw_encrypt(bytes(256), a, 8) == small.raw_encrypt(bytes(256), b, 8))
        log("WARN" if same else "PASS", "carpisan iki anahtar esdeger (masksteps=6)",
            f"{n} denemede bulundu; 512B digest ve keystream ayni={same}")
    key = b"victim"
    a, b, n = birthday(small.hash_engine, rng, prefix=key)
    if a:
        same = small.addmac(a, key, 32)[:32] == small.addmac(b, key, 32)[:32]
        log("WARN" if same else "PASS", "MAC ic carpismasi (masksteps=6, anahtar/oracle varsayimi)",
            f"{n} denemede; 32 baytlik etiketler ayni={same}: etiket uzatmak ic siniri yukseltmiyor")
    a, b, n = birthday(small.hash_engine, rng, prefix=b"LC10-KP|")
    if a:
        same = small.generate_keypair(seed=a)[0] == small.generate_keypair(seed=b)[0]
        log("WARN" if same else "PASS", "farkli tohum ayni DH anahtari (masksteps=6)", f"ayni={same}")


@section("6b. Fonksiyon grafigi ve anahtar akisi periyodu")
def s_graph():
    m = CFG["graph_m"]
    for fm in ("light", "max"):
        h = Hash(masksteps=m, fold_mode=fm)
        width = (h.intr.bit_length() + 7) // 8
        img = len({h.mulbyte(x.to_bytes(width, "big")) for x in range(h.intr)}) / h.intr
        check(abs(img - (1 - 1 / math.e)) < 0.02, f"goruntu orani [{fm}] (ideal 0.632)", f"{img:.4f}", bad="WARN")
    rng = random.Random(CFG["seed"] + 7)
    for m in (6, 8):
        e = Engine(Hash(masksteps=m))
        rhos = []
        for _ in range(41):
            seen = set()
            for v in e.key_stream(rng.randbytes(16), 1):
                if v in seen or len(seen) > 30 * math.isqrt(10 ** m):
                    break
                seen.add(v)
            rhos.append(len(seen))
        rhos.sort()
        ideal = math.sqrt(2 * math.log(2) * 10 ** m)
        check(0.6 < rhos[20] / ideal < 1.6, f"keystream rho uzunlugu masksteps={m}",
              f"medyan={rhos[20]} ideal={ideal:.0f} en kisa={rhos[0]}", bad="WARN")
    log("INFO", "varsayilan icin beklenen periyot", "~2^40 kelime (interval=1); tek mesajda pratikte ulasilmaz")


@section("6c. Bilinen duz metinle durum geri kazanimi (kucultulmus parametre)")
def s_brute():
    m = CFG["brute_m"]
    e = Engine(Hash(masksteps=m))
    h = e.hash_engine
    width = max(1, (h.intr.bit_length() + 7) // 8)
    secret = secrets.token_bytes(32)
    plain = b"HTTP/1.1 200 OK\r\nSet-Cookie: session=" + secrets.token_hex(16).encode()
    ct = e.encrypt(plain, secret, 8)
    body, known = ct[12:], 16
    ks = [(c - p) % 256 for c, p in zip(body[:known], plain[:known])]

    def stream(first):
        fb, now = first.to_bytes(width, "big"), first
        out, step = now, 0
        while True:
            yield out
            step += 1
            if step % 8 == 0:
                now = h.mulbyte(fb + now.to_bytes(width, "big"))
                out = now
            out = h.ip_onebyte_fold(out, now)

    t, found = time.perf_counter(), None
    for cand in range(ks[0], h.intr, 256):
        g = stream(cand)
        if all(next(g) % 256 == k for k in ks):
            found = cand
            break
    dt = time.perf_counter() - t
    ok = False
    if found is not None:
        g = stream(found)
        ok = bytes((c - next(g)) % 256 for c in body) == plain
    log("WARN" if ok else "INFO", f"anahtarsiz cozme (masksteps={m})",
        f"16 bayt bilinen metin -> tum mesaj cozuldu={ok}, {dt:.2f}s. Aranan yalniz key_first (anahtar uzunlugundan bagimsiz)")
    n = 20000 if lib.ACCELERATED else 500
    base = Hash()
    t = time.perf_counter()
    for i in range(n):
        base.mulbyte(i.to_bytes(20, "big"))
    rate = n / (time.perf_counter() - t)
    log("INFO", "varsayilana ekstrapolasyon",
        f"10^24 / {rate:,.0f} hash/s = {1e24/rate/3.15e7:.1e} cekirdek-yil (ozel donanim daha hizli olur)")


@section("6d. Yapisal carpisma, diferansiyel, dogrusal sapma, varsayilan disi ayarlar")
def s_struct():
    h, rng = Hash(), random.Random(CFG["seed"] + 8)
    inputs = [bytes([a]) for a in range(256)]
    inputs += [bytes([a, b]) for a in range(256) for b in range(256)]
    inputs += [bytes(n) for n in range(3, 600)] + [b"\xff" * n for n in range(3, 600)]
    inputs = list(dict.fromkeys(inputs))
    if CFG["profile"] == "quick" or not lib.ACCELERATED:
        inputs = inputs[::8]
    for fold in (True, False):
        for end in (True, False):
            col = len(inputs) - len({h.mulbyte(x, fold, end) for x in inputs})
            check(col == 0, f"yapisal carpisma fold={fold} endfold={end}", f"{len(inputs)} girdi, carpisma={col}",
                  bad="FAIL" if fold and end else "WARN")
    for delta in (1, 0x80, 0xFF):
        diffs = Counter()
        for _ in range(CFG["aval"] * 4):
            x = bytearray(rng.randbytes(18))
            a = h.mulbyte(bytes(x))
            x[-1] ^= delta
            diffs[(h.mulbyte(bytes(x)) - a) % h.intr] += 1
        check(diffs.most_common(1)[0][1] <= 2, f"diferansiyel delta=0x{delta:02x}",
              f"en sik cikti farki {diffs.most_common(1)[0][1]} kez")
    N = CFG["aval"] * 4
    data = [(int.from_bytes(x, "big"), int.from_bytes(h.mulbyte_digest(x, size=8), "big"))
            for x in (rng.randbytes(8) for _ in range(N))]
    zmax, masks = 0.0, 600
    for _ in range(masks):
        a = 1 << rng.randrange(64) | 1 << rng.randrange(64)
        b = 1 << rng.randrange(64) | 1 << rng.randrange(64)
        ones = sum((bin(x & a).count("1") + bin(y & b).count("1")) & 1 for x, y in data)
        zmax = max(zmax, abs(ones - N / 2) / math.sqrt(N / 4))
    check(zmax < 5.0, "dogrusal yaklasim sapmasi (600 maske)", f"en buyuk |z|={zmax:.2f}")
    for fold, end, ff in [(False, True, True), (True, False, True), (False, False, False)]:
        e = Engine()
        e.hash_fold, e.hash_endfold, e.hash_ff = fold, end, ff
        try:
            battery(f"keystream fold={fold} endfold={end} ff={ff}",
                    lambda i: e.raw_encrypt(bytes(CFG["stream"] // 2), b"nd-%d" % i, 8))
        except OverflowError as exc:
            log("FAIL", f"keystream fold={fold} endfold={end} ff={ff}",
                f"OverflowError: {exc} -- hash_fold=False iken key_stream'in byte_len hesabi, "
                "sinirsiz (mod ile kisitlanmamis) ip_onebyte ciktisina gore yapiliyor; to_bytes() tasiyor. "
                "Hem C hem saf Python yolunda (LECATCHULIB_PURE farketmez) yeniden uretildi. "
                "Calistirici: e=Engine(); e.hash_fold=False; e.raw_encrypt(b'x'*100, b'k', 8)")
    for ms in (1, 2, 4):
        e = Engine(Hash(masksteps=ms))
        d = e.raw_encrypt(bytes(CFG["stream"]), b"kucuk", 1)
        log("INFO" if t_chi2(d) >= ALPHA else "WARN", f"kucuk masksteps={ms} keystream",
            f"entropi={entropy(d):.3f} chi2_p={t_chi2(d):.2g}; test/deney disinda kullanmayin")


# ============================ 7. performans ============================
@section("7. Performans")
def s_perf():
    e = Engine()
    size = 262144 if lib.ACCELERATED else 16384
    d = os.urandom(size)
    for itv in (1, 8, 64):
        t = time.perf_counter()
        ct = e.encrypt_full(d, b"perf", itv)
        t1 = time.perf_counter() - t
        t = time.perf_counter()
        ok = e.decrypt_full(ct, b"perf", itv) == d
        t2 = time.perf_counter() - t
        log("INFO" if ok else "FAIL", f"encrypt_full interval={itv}",
            f"sifrele {size/t1/1024:,.0f} KB/s | coz {size/t2/1024:,.0f} KB/s")
    perf_pub = e.generate_keypair()[0]
    for label, fn, n in [("generate_key 32B", lambda: e.generate_key(b"x" * 32, 32), 2000),
                         ("kucuk mesaj encrypt_full", lambda: e.encrypt_full(b"x" * 32, b"k"), 500),
                         ("encrypt_ac", lambda: e.encrypt_ac(b"x", perf_pub), 20)]:
        n = n if lib.ACCELERATED else max(5, n // 20)
        t = time.perf_counter()
        for _ in range(n):
            fn()
        log("INFO", label, f"{n/(time.perf_counter()-t):,.0f} islem/s")


# ============================ calistirici ============================
def main():
    ap = argparse.ArgumentParser(description="LeCatchu v10 kriptanaliz testi")
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--quick", action="store_true")
    g.add_argument("--deep", action="store_true")
    ap.add_argument("--seed", type=int, default=1010)
    ap.add_argument("--only", default="", help="bolum basligi filtresi, or: --only 6")
    ap.add_argument("--json", default="lecatchu_v10_report.json")
    args = ap.parse_args()
    profile = "quick" if args.quick else "deep" if args.deep else "std"
    CFG.update(PROFILES[profile], profile=profile, seed=args.seed)
    info = {"lecatchulib": lib.__version__, "accelerated": lib.ACCELERATED, "profile": profile,
            "seed": args.seed, "python": platform.python_version(), "machine": platform.machine()}
    print("=" * 90 + "\nLECATCHU v10 (LehnCATH5) BIRLESIK KRIPTANALIZ RAPORU\n" + json.dumps(info) + "\n" + "=" * 90)
    if not lib.ACCELERATED:
        print("UYARI: C cekirdegi yok; cok yavas olur, --quick onerilir.")
    start = time.time()
    for title, fn in SECTIONS:
        if args.only and not title.startswith(args.only):
            continue
        CFG["section"] = title
        print(f"\n## {title}", flush=True)
        t = time.time()
        try:
            fn()
        except KeyboardInterrupt:
            print("kullanici durdurdu")
            break
        except Exception as exc:
            log("SKIP", "bolum coktu", f"{type(exc).__name__}: {exc}")
            traceback.print_exc()
        print(f"  ({time.time()-t:.1f}s)")
    count = Counter(r["status"] for r in RESULTS)
    print("\n" + "=" * 90 + f"\nOZET: {dict(count)}  sure={time.time()-start:.0f}s")
    for status in ("FAIL", "SKIP", "WARN"):
        items = [r for r in RESULTS if r["status"] == status]
        if items:
            print(f"\n{status} listesi:")
            for r in items:
                print(f"  - {r['name']}: {r['detail'][:150]}")
    print("\nNot: PASS guvenlik ispati degildir; bagimsiz insan kriptanalizinin yerini tutmaz.")
    with open(args.json, "w", encoding="utf-8") as f:
        json.dump({"info": info, "summary": count, "results": RESULTS}, f, ensure_ascii=False, indent=1)
    print(f"JSON rapor: {args.json}")
    return 1 if count["FAIL"] else 0


if __name__ == "__main__":
    sys.exit(main())
