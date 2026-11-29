import os
import stat
from pathlib import Path


def is_unsafe_link(path):
    path = Path(path)
    try:
        if path.is_symlink():
            return True
        if os.name != "nt":
            return False
        file_stat = os.lstat(path)
    except FileNotFoundError:
        return False
    except OSError:
        return True
    return bool(
        getattr(file_stat, "st_file_attributes", 0)
        & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    )
