import sys
from setuptools import Extension, find_packages, setup

extra_args = ["/O2", "/arch:AVX2"] if sys.platform == "win32" else ["-O3", "-march=native"]

ext = Extension(
    name="lecatchu_native._lecatchu_c",
    sources=["src/_lecatchu_c.c"],
    include_dirs=["src"],
    extra_compile_args=extra_args,
)

setup(
    name="lecatchu_native",
    version="10.0.0",
    packages=find_packages(),
    ext_modules=[ext],
)
