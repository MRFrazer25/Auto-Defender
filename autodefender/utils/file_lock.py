"""Exclusive lock files, so the CLI and the web console can't change the same file at once."""

import os
import time
from contextlib import contextmanager
from pathlib import Path

RETRY_SECONDS = 0.05


def _try_lock(handle) -> bool:
    try:
        if os.name == "nt":
            import msvcrt
            handle.seek(0)
            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        return True
    except OSError:
        return False


def _unlock(handle):
    if os.name == "nt":
        import msvcrt
        handle.seek(0)
        msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
    else:
        import fcntl
        fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


@contextmanager
def exclusive_lock(target: Path, timeout: float):
    """Hold the lock file next to `target`. Raises TimeoutError if another writer keeps it too long."""
    target = Path(os.path.realpath(target))  # Every link to a file shares its lock
    with open(target.with_name(target.name + ".lock"), "a+b") as handle:
        deadline = time.monotonic() + timeout
        while not _try_lock(handle):
            if time.monotonic() >= deadline:
                raise TimeoutError(f"{target.name} is in use by another writer")
            time.sleep(RETRY_SECONDS)
        try:
            yield
        finally:
            _unlock(handle)
