"""Bounded read-only inventory. ZIP members are never extracted."""

import os
from pathlib import Path
import stat
import unicodedata
from zipfile import ZipFile, ZIP_STORED, ZIP_DEFLATED


MIB = 1024 * 1024
MAX_ENTRIES = 20000
MAX_FILE = 2 * MIB
MAX_TOTAL = 128 * MIB
MAX_ZIP = 64 * MIB
MAX_RECORDS = 3000


def safe(name):
    return (
        len(name) <= 400
        and name == name.strip()
        and not set(":\\").intersection(name)
        and not any(
            unicodedata.category(c).startswith("C") or c in "\u2028\u2029" for c in name
        )
        and all(part not in ("", ".", "..") for part in name.split("/"))
    )


def disk_entries(root):
    # Open every child relative to an already opened parent, never follow links.
    def walk(fd, prefix, depth):
        with os.scandir(fd) as entries:
            for e in entries:
                path = prefix + e.name
                if not safe(path):
                    raise ValueError("invalid_path")
                try:
                    info = e.stat(follow_symlinks=False)
                    if stat.S_ISDIR(info.st_mode):
                        if depth >= 64:
                            raise ValueError("depth_limit")
                        yield path, 0, "directory", None
                        child = os.open(
                            e.name,
                            os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY,
                            dir_fd=fd,
                        )
                        try:
                            yield from walk(child, path + "/", depth + 1)
                        finally:
                            os.close(child)
                    elif stat.S_ISREG(info.st_mode):

                        def read(name=e.name, parent=fd):
                            handle = os.open(
                                name,
                                os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                                dir_fd=parent,
                            )
                            with os.fdopen(handle, "rb") as f:
                                if not stat.S_ISREG(os.fstat(handle).st_mode):
                                    raise OSError
                                return f.read(MAX_FILE + 1)

                        yield path, info.st_size, "file", read
                    else:
                        yield path, 0, "special", None
                except OSError:
                    yield path, 0, "unreadable", None

    parent = os.open(root, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
    try:
        yield from walk(parent, "", 0)
    finally:
        os.close(parent)


def zip_entries(stream):
    with ZipFile(stream) as archive:
        for info in archive.infolist():
            name = info.filename.removesuffix("/")
            if info.orig_filename != info.filename or not safe(name):
                raise ValueError("invalid_zip_path")
            kind = stat.S_IFMT(info.external_attr >> 16)
            if kind not in (0, stat.S_IFREG, stat.S_IFDIR):
                raise ValueError("special_zip_member")
            if info.is_dir():
                yield name, 0, "directory", None
            elif info.flag_bits & 1 or info.compress_type not in (
                ZIP_STORED,
                ZIP_DEFLATED,
            ):
                yield name, 0, "unsupported_zip_member", None
            else:

                def read(entry=info):
                    with archive.open(entry) as f:
                        return f.read(MAX_FILE + 1)

                yield name, info.file_size, "file", read
