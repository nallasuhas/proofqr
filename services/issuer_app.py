"""Issuer's office. Run: python -m uvicorn services.issuer_app:app --port 8001"""
import secrets

from fastapi import FastAPI, HTTPException, Response
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field, PastDate

from proofqr.codec import dumps
from proofqr.issuer import Credential, Issuer

from .common import STATIC, Ask, now

app = FastAPI(title="ProofQR issuer")
app.mount("/static", StaticFiles(directory=STATIC))
issuer = Issuer()

CODE_LIFETIME = 600
codes: dict[str, tuple[str, dict, int]] = {}   # one-time code -> (kind, checked details, expiry)
issued: dict[str, dict] = {}                   # ID number -> what the office sees
cards: dict[str, Credential] = {}


class Person(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)
    name: str = Field(min_length=1, max_length=80)
    dob: PastDate
    state: str = Field(min_length=1, max_length=40)


class Shop(Ask):
    model_config = ConfigDict(str_strip_whitespace=True)
    name: str = Field(min_length=1, max_length=80)


class Redeem(BaseModel):
    code: str = Field(max_length=20)
    key: str = Field(pattern="^[0-9a-f]{64}$")   # public key made by the wallet or shop


class IdNumber(BaseModel):
    id: str


# --- used by office staff in the browser. A real office would need a staff login. ---

def new_code(kind: str, details: dict) -> dict:
    code = secrets.token_hex(4).upper()
    codes[code] = (kind, details, now() + CODE_LIFETIME)
    return {"code": code}


@app.get("/")
def home():
    return FileResponse(STATIC / "issuer.html")


@app.post("/office/person")
def add_person(p: Person):
    """Staff enter the details, so a wallet can never choose its own age."""
    return new_code("person", p.model_dump())


@app.post("/office/shop")
def add_shop(s: Shop):
    """Staff decide what the shop may ask."""
    return new_code("shop", s.model_dump())


@app.get("/office/ids")
def list_ids():
    return list(issued.values())


@app.post("/office/cancel")
def cancel(i: IdNumber):
    if i.id not in issued:
        raise HTTPException(404, "No such ID")
    issuer.revoke(cards[i.id])
    issued[i.id]["cancelled"] = True
    return issued[i.id]


# --- used by the wallet and shop programs. Replies are CBOR because they contain raw bytes. ---

def cbor(obj) -> Response:
    return Response(dumps(obj), media_type="application/cbor")


def use_code(code: str, kind: str) -> dict:
    found, details, expiry = codes.pop(code, (None, None, 0))   # pop: a code works once
    if found != kind or now() > expiry:
        raise HTTPException(403, "Code is wrong, expired or already used")
    return details


@app.get("/key")
def public_key():
    return cbor(issuer.public_key.public_bytes_raw())


@app.post("/redeem/person")
def redeem_person(r: Redeem):
    person = use_code(r.code, "person")
    try:
        card = issuer.issue(person["name"], person["dob"], person["state"], bytes.fromhex(r.key), now())
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    number = card.cred_id.hex()
    cards[number] = card
    issued[number] = {"id": number, "name": person["name"], "cancelled": False}
    return cbor([card.body, card.signature, card.disclosures, card.cred_id, card.expires])


@app.post("/redeem/shop")
def redeem_shop(r: Redeem):
    shop = use_code(r.code, "shop")
    try:
        return cbor(issuer.register(shop["name"], bytes.fromhex(r.key), shop["claims"], now()))
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc


@app.get("/revocations")
def revocations():
    return cbor(issuer.revocation_list(now()))
