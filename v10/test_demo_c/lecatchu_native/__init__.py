from . import _lecatchu_c as _core

__all__ = ["LeCustomHash", "digest", "hexdigest", "version"]
version = 10

_MODE_MAP = {"u64": 0, "u256": 1, "u512": 2}


def _resolve_mode(mode) -> int:
    if isinstance(mode, int):
        if mode in (0, 1, 2):
            return mode
        raise ValueError("mode must be 0, 1, 2 or 'u64'/'u256'/'u512'")
    if mode in _MODE_MAP:
        return _MODE_MAP[mode]
    raise ValueError("mode must be 0, 1, 2 or 'u64'/'u256'/'u512'")


def digest(data, mode="u64", digest_size=32, pl=1, ff=True, pl_deep=True, gen_deep=True, gen_deep_fold=False) -> bytes:
    if isinstance(data, (list, tuple)):
        data = bytes(data)
    return _core.digest(
        data,
        mode=_resolve_mode(mode),
        digest_size=digest_size,
        pl=pl,
        ff=bool(ff),
        pl_deep=bool(pl_deep),
        gen_deep=bool(gen_deep),
        gen_deep_fold=bool(gen_deep_fold),
    )


def hexdigest(data, **kwargs) -> str:
    return digest(data, **kwargs).hex()


class StreamOneByte:
    def __init__(self, engine, digest_size=32, pl=1, ff=True, pl_deep=True, gen_deep=True, gen_deep_fold=False, state=None):
        self.engine = engine
        self.digest_size = digest_size
        self.pl = pl
        self.ff = ff
        self.pl_deep = pl_deep
        self.gen_deep = gen_deep
        self.gen_deep_fold = gen_deep_fold
        if state is None:
            self.state = bytearray(engine.process(b"\x00", digest_size=digest_size, pl=pl, ff=ff, pl_deep=pl_deep, gen_deep=gen_deep, gen_deep_fold=gen_deep_fold))
        else:
            self.state = bytearray(state)

    def update(self, data):
        if not data:
            return
        if isinstance(data, (list, tuple)):
            data = bytes(data)
        _core.stream_onebyte_update(
            self.state, data,
            mode=self.engine.mode_id,
            pl=self.pl, ff=self.ff, pl_deep=self.pl_deep,
            gen_deep=self.gen_deep, gen_deep_fold=self.gen_deep_fold,
        )

    def digest(self) -> bytes:
        return bytes(self.state)

    def hexdigest(self) -> str:
        return self.state.hex()

    def copy(self):
        return StreamOneByte(self.engine, self.digest_size, self.pl, self.ff, self.pl_deep, self.gen_deep, self.gen_deep_fold, state=self.state)

    def reset(self):
        self.state = bytearray(self.engine.process(b"\x00", digest_size=self.digest_size, pl=self.pl, ff=self.ff, pl_deep=self.pl_deep, gen_deep=self.gen_deep, gen_deep_fold=self.gen_deep_fold))

    def clear(self):
        self.reset()


class StreamMultiByte:
    def __init__(self, engine, digest_size=32, pl=1, ff=True, pl_deep=True, gen_deep=True, gen_deep_fold=False, block_size=64, hashmind=None, curbytes=b"", digest_output=None):
        self.engine = engine
        self.digest_size = digest_size
        self.pl = pl
        self.ff = ff
        self.pl_deep = pl_deep
        self.gen_deep = gen_deep
        self.gen_deep_fold = gen_deep_fold
        self.block_size = block_size
        init = engine.process(b"\x00", digest_size=digest_size, pl=pl, ff=ff, pl_deep=pl_deep, gen_deep=gen_deep, gen_deep_fold=gen_deep_fold)
        self.hashmind = init if hashmind is None else hashmind
        self.curbytes = bytes(curbytes)
        self.digest_output = self.hashmind if digest_output is None else digest_output

    def _recalc(self):
        mv = memoryview(self.curbytes)
        bs = self.block_size
        off = 0
        hm = self.hashmind
        while len(mv) - off >= bs:
            hm = self.engine.process(hm + mv[off:off + bs], digest_size=self.digest_size, pl=self.pl, ff=self.ff, pl_deep=self.pl_deep, gen_deep=self.gen_deep, gen_deep_fold=self.gen_deep_fold)
            off += bs
        self.hashmind = hm
        self.curbytes = bytes(mv[off:])
        self.digest_output = self.engine.process(hm + self.curbytes, digest_size=self.digest_size, pl=self.pl, ff=self.ff, pl_deep=self.pl_deep, gen_deep=self.gen_deep, gen_deep_fold=self.gen_deep_fold)

    def update(self, data):
        if not data:
            return
        self.curbytes += bytes(data) if isinstance(data, (list, tuple)) else bytes(data)
        self._recalc()

    def digest(self) -> bytes:
        return self.digest_output

    def hexdigest(self) -> str:
        return self.digest_output.hex()

    def copy(self):
        return StreamMultiByte(self.engine, self.digest_size, self.pl, self.ff, self.pl_deep, self.gen_deep, self.gen_deep_fold, self.block_size, self.hashmind, self.curbytes, self.digest_output)

    def reset(self):
        init = self.engine.process(b"\x00", digest_size=self.digest_size, pl=self.pl, ff=self.ff, pl_deep=self.pl_deep, gen_deep=self.gen_deep, gen_deep_fold=self.gen_deep_fold)
        self.hashmind = init
        self.digest_output = init
        self.curbytes = b""

    def clear(self):
        self.reset()


class LeCustomHash:
    def __init__(self, mode="u64", masksteps=None):
        if masksteps is not None and mode == "u64":
            if masksteps >= 140:
                mode = "u512"
            elif masksteps >= 65:
                mode = "u256"
        self.mode_id = _resolve_mode(mode)
        self.mode = mode

    def process(self, bytes_target, digest_size=32, pl=1, ff=True, pl_deep=True, gen_deep=True, gen_deep_fold=False) -> bytes:
        if isinstance(bytes_target, (list, tuple)):
            bytes_target = bytes(bytes_target)
        return _core.digest(bytes_target, self.mode_id, digest_size, pl, bool(ff), bool(pl_deep), bool(gen_deep), bool(gen_deep_fold))

    def process_stream(self, bytes_target=b"", digest_size=32, pl=1, ff=True, pl_deep=True, gen_deep=True, gen_deep_fold=False) -> StreamOneByte:
        s = StreamOneByte(self, digest_size, pl, ff, pl_deep, gen_deep, gen_deep_fold)
        s.update(bytes_target)
        return s

    def process_stream_block(self, bytes_target=b"", digest_size=32, pl=1, ff=True, pl_deep=True, gen_deep=True, gen_deep_fold=False, block_size=64) -> StreamMultiByte:
        s = StreamMultiByte(self, digest_size, pl, ff, pl_deep, gen_deep, gen_deep_fold, block_size)
        s.update(bytes_target)
        return s
