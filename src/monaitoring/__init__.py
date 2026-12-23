"""monaitoring: AI monitoring for Linux hosts."""

from __future__ import annotations

from importlib.metadata import PackageNotFoundError, version

# The number is written in pyproject.toml only; an installed package carries it.
try:
    __version__ = version("monaitoring")
except PackageNotFoundError:  # run from a source folder without installing it
    __version__ = "0+unknown"
