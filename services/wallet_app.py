"""Holder's wallet. Run: python -m uvicorn services.wallet_app:app --port 8002"""
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from proofqr.holder import Wallet
from proofqr.issuer import Credential

from .common import STATIC, Code, ask_issuer, now, qr

app = FastAPI(title="ProofQR wallet")
app.mount("/static", StaticFiles(directory=STATIC))
wallet: Wallet | None = None


def ready() -> Wallet:
    if wallet is None:
        raise HTTPException(409, "Get an ID first")
    return wallet


@app.get("/")
def home():
    return FileResponse(STATIC / "wallet.html")


@app.get("/state")
def state():
    return {"claims": {k: d[2] for k, d in wallet.credential.disclosures.items()} if wallet else None}


@app.post("/enrol")
def enrol(c: Code):
    """Needs the issuer once. The private key is made here and only the public half is sent."""
    global wallet
    new = Wallet(Ed25519PublicKey.from_public_bytes(ask_issuer("/key")))
    new.credential = Credential(*ask_issuer("/redeem/person", code=c.code.strip().upper(),
                                            key=new.public_bytes.hex()))
    wallet = new
    return state()


@app.post("/read")
def read(c: Code):
    """Shows the holder who is asking and for what, before anything is shared."""
    try:
        request = ready().read_request(c.code.strip(), now())
    except ValueError as exc:
        raise HTTPException(403, f"Wallet refused: {exc}") from exc
    return {"shop": request["aud"], "claims": request["claims"]}


@app.post("/approve")
def approve(c: Code):
    """The page sends back the exact request the holder saw."""
    try:
        code = ready().present(c.code.strip(), now())
    except ValueError as exc:
        raise HTTPException(403, f"Wallet refused: {exc}") from exc
    return {"code": code, "qr": qr(code)}
