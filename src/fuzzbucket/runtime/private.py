"""
    Files a run writes (reports, request log, resume state, log): only the user
    who runs it may read them, since they hold a client's findings and traffic.
"""
import os
import stat


def open_private(path, mode="w", encoding="utf-8", errors=None):
    """
        open() that makes the file readable by its owner only, also one that was
        there already (no effect on Windows)
    """
    def opener(name, flags):
        fd = os.open(name, flags, 0o600)
        try:
            # Not /dev/null or a pipe, which others use too
            if hasattr(os, "fchmod") and stat.S_ISREG(os.fstat(fd).st_mode):
                os.fchmod(fd, 0o600)
        except OSError:
            pass        # somebody else's file, or a disk without modes
        return fd

    return open(path, mode, encoding=encoding, errors=errors, opener=opener)


def write_private(path, text):
    with open_private(path) as f:
        f.write(text)
