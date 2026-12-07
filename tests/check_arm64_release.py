"""Check the shape of the distribution and ELF dependencies."""
import os
from pathlib import Path
import re
import subprocess
import sys

dist = Path(sys.argv[1])
binary = dist / "vmnook"
assert list(dist.iterdir()) == [binary]
assert binary.is_file() and not binary.is_symlink() and os.access(binary, os.X_OK)


def readelf(flag):
    return subprocess.check_output(
        ["readelf", "-W", flag, str(binary)],
        env={**os.environ, "LC_ALL": "C"},
        text=True,
    )


header = readelf("-h")
architecture = sys.argv[2] if len(sys.argv) > 2 else "aarch64"
machine = {"aarch64": "AArch64", "x86_64": "Advanced Micro Devices X86-64"}[architecture]
assert re.search(r"Machine:\s+" + machine + r"\b", header), header
assert re.search(r"Class:\s+ELF64\b", header), header
assert not re.search(r"^\s*INTERP\s", readelf("-l"), re.M), "ELF requires a loader"
assert "(NEEDED)" not in readelf("-d"), "ELF requires a shared object"
print(f"Distribution contains one executable: {architecture} ELF64 without INTERP or NEEDED")
