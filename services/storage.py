"""Saves each program's state in one password-protected file, so a restart loses nothing."""
import base64
import os
import threading
from collections.abc import Callable
from pathlib import Path

import cbor2
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from proofqr.codec import dumps

FOLDER = Path(os.environ.get("PROOFQR_DATA", Path(__file__).parent.parent / "data"))


class Vault:
    """Without PROOFQR_PASSWORD nothing is written, and the program forgets everything on exit."""

    def __init__(self, name: str):
        self._path = FOLDER / f"{name}.vault"
        self._lock = threading.Lock()
        self._salt = self._path.read_bytes()[:16] if self._path.exists() else os.urandom(16)
        password = os.environ.get("PROOFQR_PASSWORD")
        if not password:
            if self._path.exists():
                raise SystemExit(f"{self._path} is locked. Set PROOFQR_PASSWORD to open it.")
            print("PROOFQR_PASSWORD is not set, so nothing will be saved.")
            self._box = None
            return
        # Scrypt is slow and memory-hungry on purpose, so guessing passwords is expensive.
        key = Scrypt(salt=self._salt, length=32, n=2**16, r=8, p=1).derive(password.encode())
        self._box = Fernet(base64.urlsafe_b64encode(key))

    def load(self) -> dict | None:
        if self._box is None or not self._path.exists():
            return None
        try:
            return cbor2.loads(self._box.decrypt(self._path.read_bytes()[16:]))
        except InvalidToken:
            raise SystemExit(f"Wrong password for {self._path}, or the file was changed.") from None

    def save(self, snapshot: Callable[[], dict]) -> None:
        if self._box is None:
            return
        with self._lock:
            FOLDER.mkdir(parents=True, exist_ok=True)
            fresh = self._path.with_suffix(".new")
            fresh.write_bytes(self._salt + self._box.encrypt(dumps(snapshot())))
            os.replace(fresh, self._path)   # all or nothing, so a crash cannot leave half a file
