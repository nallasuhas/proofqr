"""Shop (verifier). Run: python -m uvicorn services.shop_app:app --port 8003"""
import time

import cbor2
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from proofqr.verifier import Verifier

from .common import STATIC, Ask, Code, ask_issuer, now, qr

app = FastAPI(title="ProofQR shop")
app.mount("/static", StaticFiles(directory=STATIC))
shop: Verifier | None = None
list_expires = 0


def ready() -> Verifier:
    if shop is None:
        raise HTTPException(409, "Get a permit first")
    return shop


@app.get("/")
def home():
    return FileResponse(STATIC / "shop.html")


@app.get("/state")
def state():
    if shop is None:
        return {"name": None}
    return {"name": shop.name, "may_ask": cbor2.loads(shop.permit[0])["claims"],
            "list_expires": list_expires}


def fetch_list(verifier: Verifier) -> None:
    global list_expires
    body, signature = ask_issuer("/revocations")
    verifier.load_revocations(body, signature)
    list_expires = cbor2.loads(body)["exp"]


@app.post("/enrol")
def enrol(c: Code):
    """Needs the issuer once: its public key, a permit and the first cancellation list."""
    global shop
    new = Verifier("", Ed25519PublicKey.from_public_bytes(ask_issuer("/key")))
    new.permit = tuple(ask_issuer("/redeem/shop", code=c.code.strip().upper(),
                                  key=new.public_bytes.hex()))
    new.name = cbor2.loads(new.permit[0])["name"]   # the office chose the name, not the shop
    fetch_list(new)
    shop = new
    return state()


@app.post("/update")
def update():
    """Needs the issuer. If it is off, the saved list stays in use until it expires."""
    fetch_list(ready())
    return state()


@app.post("/request")
def request(a: Ask):
    try:
        code = ready().request(a.claims, now())
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    return {"code": code, "qr": qr(code)}


@app.post("/verify")
def verify(c: Code):
    """Works with the issuer switched off: uses only what is already saved here."""
    start = time.perf_counter()
    r = ready().verify(c.code.strip(), now())
    return {"ok": r.ok, "satisfied": r.satisfied, "reason": r.reason, "claims": r.claims,
            "ms": round((time.perf_counter() - start) * 1000, 2)}
