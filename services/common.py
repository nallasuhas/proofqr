"""Small helpers shared by the demo programs."""
import json
import os
import time
from pathlib import Path
from typing import Literal
from urllib.error import HTTPError
from urllib.request import ProxyHandler, Request, build_opener

import cbor2
import segno
from fastapi import HTTPException
from pydantic import BaseModel, Field

from proofqr.codec import dumps

ISSUER_URL = os.environ.get("PROOFQR_ISSUER", "http://127.0.0.1:8001")
STATIC = Path(__file__).parent / "static"

Claim = Literal["name", "date_of_birth", "state", "age_over_18", "age_over_60"]


class Code(BaseModel):
    code: str = Field(max_length=4296)


class Ask(BaseModel):
    claims: list[Claim] = Field(min_length=1, max_length=5)


REFILL_LABEL = b"proofqr/refill/v1\0"


def refill_message(time_sent: int, keys: list[str]) -> bytes:
    """What a wallet signs to ask for more IDs, so nobody else can collect them."""
    return REFILL_LABEL + dumps([time_sent, keys])


def now() -> int:
    return int(time.time())


def qr(text: str) -> str:
    return segno.make(text, error="l", micro=False).svg_data_uri(scale=4, border=4, light="#fff")


_direct = build_opener(ProxyHandler({}))  # never send local traffic through a system proxy


def ask_issuer(path: str, **data):
    """The only network call the wallet and shop ever make. Not used while checking an ID."""
    request = Request(ISSUER_URL + path, data=json.dumps(data).encode() if data else None,
                      headers={"Content-Type": "application/json"})
    try:
        with _direct.open(request, timeout=5) as reply:
            return cbor2.loads(reply.read())
    except HTTPError as exc:  # the issuer answered, but said no
        raise HTTPException(exc.code, json.loads(exc.read())["detail"]) from exc
    except OSError as exc:
        raise HTTPException(503, "The issuer cannot be reached") from exc
