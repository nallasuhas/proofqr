"""Holder's wallet. Run: python -m uvicorn services.wallet_app:app --port 8002"""
import threading

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from fastapi import Depends, FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from proofqr.holder import Wallet
from proofqr.issuer import Credential

from .common import STATIC, Code, ask_issuer, now, qr, refill_message
from .scanner import image_from, read_qr
from .storage import Vault

app = FastAPI(title="ProofQR wallet")
app.mount("/static", StaticFiles(directory=STATIC))

BATCH = 10
vault = Vault("wallet")
saved = vault.load() or {"account": None, "issuer_key": None, "claims": None, "cards": []}
# The account key is shown only to the issuer. Each card has its own key and is used once.
account = Ed25519PrivateKey.from_private_bytes(saved["account"]) if saved["account"] else None
issuer_key: bytes | None = saved["issuer_key"]
claims: dict | None = saved["claims"]
cards: list[Wallet] = [Wallet.restore(card) for card in saved["cards"]]
lock = threading.Lock()


def save() -> None:
    vault.save(lambda: {"account": account.private_bytes_raw(), "issuer_key": issuer_key,
                        "claims": claims, "cards": [card.export() for card in cards]})


def new_cards(key: bytes) -> tuple[list[Wallet], list[str]]:
    fresh = [Wallet(Ed25519PublicKey.from_public_bytes(key)) for _ in range(BATCH)]
    return fresh, [card.public_bytes.hex() for card in fresh]


def keep(fresh: list[Wallet], replies: list) -> dict:
    """Old unused cards are thrown away, so every card has up-to-date ages."""
    global claims
    for card, reply in zip(fresh, replies, strict=True):
        card.credential = Credential(*reply)
    claims = {name: d[2] for name, d in fresh[0].credential.disclosures.items()}
    cards[:] = fresh
    save()
    return state()


def next_card() -> Wallet:
    if account is None:
        raise HTTPException(409, "Get an ID first")
    cards[:] = [card for card in cards if card.credential.expires > now()]
    if not cards:
        raise HTTPException(409, "No unused IDs left. Get fresh IDs from the issuer.")
    return cards[0]


@app.get("/")
def home():
    return FileResponse(STATIC / "wallet.html")


@app.get("/state")
def state():
    return {"claims": claims, "left": len(cards)}


@app.post("/enrol")
def enrol(c: Code):
    """Private keys are made here. Only the public halves are sent to the issuer."""
    global account, issuer_key
    with lock:
        key, new_account = ask_issuer("/key"), Ed25519PrivateKey.generate()
        fresh, public = new_cards(key)
        replies = ask_issuer("/redeem/person", code=c.code.strip().upper(), keys=public,
                             account=new_account.public_key().public_bytes_raw().hex())
        account, issuer_key = new_account, key
        return keep(fresh, replies)


@app.post("/refill")
def refill():
    with lock:
        if account is None:
            raise HTTPException(409, "Get an ID first")
        fresh, public = new_cards(issuer_key)
        sent = now()
        replies = ask_issuer("/refill", account=account.public_key().public_bytes_raw().hex(),
                             keys=public, time=sent,
                             signature=account.sign(refill_message(sent, public)).hex())
        return keep(fresh, replies)


@app.post("/scan")
def scan(image: bytes = Depends(image_from)):
    """Turns one camera frame into text. The page then uses it exactly like pasted text."""
    return {"code": read_qr(image)}


@app.post("/read")
def read(c: Code):
    """Shows the holder who is asking and for what, before anything is shared."""
    with lock:
        card = next_card()
    try:
        request = card.read_request(c.code.strip(), now())
    except ValueError as exc:
        raise HTTPException(403, f"Wallet refused: {exc}") from exc
    return {"shop": request["aud"], "claims": request["claims"]}


@app.post("/approve")
def approve(c: Code):
    """The page sends back the exact request the holder saw. Each answer uses up one card."""
    with lock:
        card = next_card()
        try:
            code = card.present(c.code.strip(), now())
        except ValueError as exc:
            raise HTTPException(403, f"Wallet refused: {exc}") from exc
        cards.remove(card)
        save()   # before the answer is shown, so a crash cannot lead to using a card twice
    return {"code": code, "qr": qr(code), "left": len(cards)}
