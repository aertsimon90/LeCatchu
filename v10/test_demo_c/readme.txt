# LeCatchu v10 (`lecatchu_native`)

> **Experimental / Demo Notice:** This folder is strictly **experimental** and intended only for testing the **LeCatchu v10 (LehnCATH5)** native C extension demo, streaming behavior, throughput (`h/s`), and statistical/cryptanalysis probes (`cryptanalysis_audit.py`). Do not use it in production, authentication, or security-critical cryptographic workloads.

## Overview & Architecture

* `lecatchu_native/__init__.py` — Python API exposing `LeCustomHash`, `hexdigest`, `digest`, `StreamOneByte`, and `StreamMultiByte`.
* `src/lecatchu_core.h` & `src/_lecatchu_c.c` — GIL-released (`nogil`) C core implementing `u64`, `u256`, and `u512` modes.
* `setup.py` & `pyproject.toml` — Packaging and compiler configuration for MSVC (`cl.exe`) and GCC/Clang.
* `cryptanalysis_audit.py` — Entropy, $\chi^2$, SAC, sequential Hamming, bit skew, prefix collision, XOR differential, and flag-sensitivity checks.

> Note: The fixed-width C core targets throughput and does not provide bit-for-bit parity with the decimal `BigInt` + `str(x)[::-1]` folding semantics in pure `le.py`.

## Installation & Usage

### Windows (`cmd.exe` — MSVC Build Tools)

```bat
cd C:\Users\melih\le
C:\Users\melih\AppData\Local\Programs\Python\Python314\python.exe -m pip install --no-build-isolation --no-deps -e .
C:\Users\melih\AppData\Local\Programs\Python\Python314\python.exe -c "import lecatchu_native as lc; h=lc.LeCustomHash('u64'); print(h.process(b'demo').hex()[:16])"
C:\Users\melih\AppData\Local\Programs\Python\Python314\python.exe cryptanalysis_audit.py

```

* Built with x64 `cl.exe`, using `_umul128` for carry multiplication and `_byteswap_uint64` for byte swapping.
* In PowerShell, prefix explicit executable paths with `&`; in `cmd.exe`, run the executable directly.

### Linux (`GCC` / `Clang`)

```bash
cd /path/to/lecatchu_native
python3 -m pip install --no-build-isolation --no-deps -e .
python3 -c "import lecatchu_native as lc; h=lc.LeCustomHash('u64'); print(h.process(b'demo').hex()[:16])"
python3 cryptanalysis_audit.py

```

* Requires a C compiler (`gcc` or `clang`) and Python development headers (`python3-dev`).
* Uses `unsigned __int128` and `__builtin_bswap64` on x86_64, with fallback paths where unavailable.

### macOS (`Xcode Command Line Tools` / `Clang`)

```bash
cd /path/to/lecatchu_native
xcode-select --install 2>/dev/null || true
python3 -m pip install --no-build-isolation --no-deps -e .
python3 -c "import lecatchu_native as lc; h=lc.LeCustomHash('u64'); print(h.process(b'demo').hex()[:16])"
python3 cryptanalysis_audit.py

```

* Supports Apple Silicon (`arm64`) and Intel (`x86_64`). For cross-compilation or strict toolchains, prefer `-O3` over `-march=native` in `setup.py`.

## Quick Example

```python
import lecatchu_native as lc

eng = lc.LeCustomHash(mode="u64")  # "u64", "u256", "u512"
digest = eng.process(b"test-payload", digest_size=32)

stream = eng.process_stream_block(b"chunk-1", block_size=64)
stream.update(b"-chunk-2")
clone = stream.copy()
print(stream.hexdigest(), clone.digest() == stream.digest())

```
