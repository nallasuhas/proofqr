"""Reads a QR code from one camera frame or photo. The image stays on this computer."""
import os

os.environ.setdefault("OPENCV_IO_MAX_IMAGE_PIXELS", "20000000")   # refuse absurdly large images

import cv2  # noqa: E402  (the limit above must be set first)
import numpy as np  # noqa: E402
from fastapi import HTTPException, Request  # noqa: E402

MAX_IMAGE_BYTES = 5_000_000


def read_qr(image: bytes) -> str | None:
    """Returns the text, or None if no code can be read. Never trusts what the text says."""
    try:
        pixels = cv2.imdecode(np.frombuffer(image, np.uint8), cv2.IMREAD_GRAYSCALE)
        if pixels is None:
            return None
        # On tilted, blurry test frames this reader did far better than the usual JavaScript one.
        return cv2.QRCodeDetectorAruco().detectAndDecode(pixels)[0] or None
    except (cv2.error, UnicodeDecodeError):
        return None


async def image_from(request: Request) -> bytes:
    """Reads the upload, giving up as soon as it is too big."""
    data = bytearray()
    async for part in request.stream():
        data += part
        if len(data) > MAX_IMAGE_BYTES:
            raise HTTPException(413, "Image is too large")
    return bytes(data)
