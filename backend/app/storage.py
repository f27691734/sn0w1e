import hashlib
import logging
import os
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO
from uuid import uuid4

MAX_UPLOAD_BYTES = 32 * 1024 * 1024
MAX_REQUEST_BYTES = MAX_UPLOAD_BYTES + 512 * 1024


class UploadError(ValueError):
    pass


@dataclass(frozen=True)
class StoredZip:
    key: str
    size: int
    sha256: str


class LocalStorage:
    def __init__(self, root: Path):
        self.root = root

    def path(self, key: str) -> Path:
        return self.root / key

    def save(self, source: BinaryIO) -> StoredZip:
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        key = f"{uuid4().hex}.zip"
        temporary = self.path(f".{key}.part")
        digest = hashlib.sha256()
        size = 0
        created = False
        try:
            with temporary.open("xb") as output:
                created = True
                while chunk := source.read(256 * 1024):
                    size += len(chunk)
                    if size > MAX_UPLOAD_BYTES:
                        raise UploadError("ZIP exceeds 32 MiB.")
                    digest.update(chunk)
                    if output.write(chunk) != len(chunk):
                        raise OSError("short write")
            if not size:
                raise UploadError("ZIP is empty.")
            temporary.replace(self.path(key))
        finally:
            if created:
                try:
                    temporary.unlink(missing_ok=True)
                except OSError as cleanup:
                    logging.getLogger(__name__).warning("Temporary upload cleanup failed errno=%s", cleanup.errno)
        return StoredZip(key, size, digest.hexdigest())

    def delete(self, key: str) -> None:
        self.path(key).unlink(missing_ok=True)


def get_storage() -> LocalStorage:
    return LocalStorage(Path(os.getenv("AUDIT_STORAGE_ROOT", "./local-uploads")))
