"""Reading a file that the config names, when its content is wanted as a whole.

`path.read_text()` waits for ever at a pipe that nobody writes to, and reads a device such as
`/dev/zero` until the memory of the computer is used up. So only a regular file is read, and
only up to a limit.
"""

from __future__ import annotations

import errno
import os
import stat
from pathlib import Path

# A key, a token or an address. Far more than any of them needs.
MAX_SECRET_BYTES = 64 * 1024
MAX_SITE_NOTES_BYTES = 4 * 1024  # what the model reads of `site_notes`


class NotRegularFile(OSError):
    pass


class FileTooLarge(OSError):
    pass


def read_limited(path: Path, limit: int) -> bytes:
    """The content of a regular file of at most `limit` bytes. Raises `OSError`."""
    data, longer = read_start(path, limit)
    if longer:
        raise FileTooLarge(errno.EFBIG, f"it is larger than {limit // 1024} KiB", str(path))
    return data


def read_start(path: Path, limit: int) -> tuple[bytes, bool]:
    """The first `limit` bytes of a regular file, and whether there is more. Raises
    `OSError`."""
    try:
        # Without waiting: opening a pipe would else wait for somebody who writes to it.
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    except ValueError:  # a NUL character in the path
        raise OSError(errno.EINVAL, "this is not a path") from None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise NotRegularFile(errno.EINVAL, "it is not a regular file", str(path))
        data = b""
        # Counted while reading: the files in /proc say that they are empty.
        while len(data) <= limit and (chunk := os.read(fd, limit + 1 - len(data))):
            data += chunk
    finally:
        os.close(fd)
    return data[:limit], len(data) > limit


def read_secret_file(path: Path) -> str:
    """The text of a file that holds a secret, without the white space around it.
    Raises `OSError` or `UnicodeError`."""
    return read_limited(path, MAX_SECRET_BYTES).decode("utf-8").strip()
