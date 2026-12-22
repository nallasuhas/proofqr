"""Bytes <-> QR text: CBOR -> zlib -> base45 (base45 suits QR alphanumeric mode)."""
import zlib

import base45
import cbor2

MAX_TEXT = 4296      # most characters an alphanumeric QR can hold
MAX_BYTES = 16_384   # stops a small QR from inflating into a huge object


def dumps(obj) -> bytes:
    return cbor2.dumps(obj, canonical=True)


def pack(prefix: str, obj) -> str:
    return prefix + base45.b45encode(zlib.compress(dumps(obj), 9)).decode()


def unpack(prefix: str, text: str):
    """Raises ValueError for anything malformed."""
    if not isinstance(text, str) or len(text) > MAX_TEXT or not text.startswith(prefix):
        raise ValueError("not a ProofQR code of the expected type")
    try:
        inflater = zlib.decompressobj()
        raw = inflater.decompress(base45.b45decode(text[len(prefix):]), MAX_BYTES)
        if not inflater.eof or inflater.unused_data:
            raise ValueError("bad length")
        return cbor2.loads(raw)
    except Exception as exc:
        raise ValueError("unreadable code") from exc
