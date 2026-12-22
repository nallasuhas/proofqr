"""Issuer's office. Run: python -m uvicorn services.issuer_app:app --port 8001"""
import secrets
from dataclasses import astuple
from datetime import date
from typing import Annotated

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fastapi import FastAPI, HTTPException, Response
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field, PastDate

from proofqr.codec import dumps
from proofqr.issuer import CLOCK_SLACK, Issuer, check_key

from .common import STATIC, Ask, now, refill_message
from .storage import Vault

app = FastAPI(title="ProofQR issuer")
app.mount("/static", StaticFiles(directory=STATIC))

vault = Vault("issuer")
saved = vault.load()
issuer = Issuer.restore(saved["issuer"]) if saved else Issuer()
people: dict[str, dict] = saved["people"] if saved else {}   # wallet's account key -> person and IDs

CODE_LIFETIME = 600
codes: dict[str, tuple[str, dict, int]] = {}   # one-time code -> (kind, checked details, expiry)


def save() -> None:
    vault.save(lambda: {"issuer": issuer.export(), "people": people})


Key = Annotated[str, Field(pattern="^[0-9a-f]{64}$")]


class Person(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)
    name: str = Field(min_length=1, max_length=80)
    dob: PastDate
    state: str = Field(min_length=1, max_length=40)


class Shop(Ask):
    model_config = ConfigDict(str_strip_whitespace=True)
    name: str = Field(min_length=1, max_length=80)


class Account(BaseModel):
    account: Key


class RedeemPerson(Account):
    code: str = Field(max_length=20)
    keys: list[Key] = Field(min_length=1, max_length=20)   # one per single-use ID


class RedeemShop(BaseModel):
    code: str = Field(max_length=20)
    key: Key


class Refill(Account):
    keys: list[Key] = Field(min_length=1, max_length=20)
    time: int
    signature: str = Field(pattern="^[0-9a-f]{128}$")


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
    return new_code("person", p.model_dump(mode="json"))


@app.post("/office/shop")
def add_shop(s: Shop):
    """Staff decide what the shop may ask."""
    return new_code("shop", s.model_dump())


@app.get("/office/people")
def list_people():
    return [{"account": account, "name": p["name"], "cancelled": p["cancelled"], "ids": len(p["ids"])}
            for account, p in people.items()]


@app.post("/office/cancel")
def cancel(a: Account):
    """Cancels every ID this wallet holds and stops it getting more."""
    if a.account not in people:
        raise HTTPException(404, "No such person")
    person = people[a.account]
    person["cancelled"] = True
    for cred_id, expires in person["ids"]:
        issuer.revoke(cred_id, expires)
    save()
    return {"cancelled": True}


# --- used by the wallet and shop programs. Replies are CBOR because they contain raw bytes. ---

def cbor(obj) -> Response:
    return Response(dumps(obj), media_type="application/cbor")


def use_code(code: str, kind: str) -> dict:
    found, details, expiry = codes.pop(code, (None, None, 0))   # pop: a code works once
    if found != kind or now() > expiry:
        raise HTTPException(403, "Code is wrong, expired or already used")
    return details


def issue_batch(person: dict, keys: list[str]) -> Response:
    """One ID per key. Each is used at one shop only, so shops cannot link visits."""
    try:
        cards = [issuer.issue(person["name"], date.fromisoformat(person["dob"]), person["state"],
                              bytes.fromhex(key), now()) for key in keys]
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    person["ids"] = [i for i in person["ids"] if i[1] > now()] + [[c.cred_id, c.expires] for c in cards]
    return cbor([astuple(c) for c in cards])


@app.get("/key")
def public_key():
    return cbor(issuer.public_key.public_bytes_raw())


@app.post("/redeem/person")
def redeem_person(r: RedeemPerson):
    if r.account in people:   # reusing it would hide the earlier IDs from the cancel button
        raise HTTPException(409, "This wallet is already enrolled")
    person = use_code(r.code, "person") | {"cancelled": False, "ids": []}
    try:
        check_key(bytes.fromhex(r.account))
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    reply = issue_batch(person, r.keys)
    people[r.account] = person
    save()
    return reply


@app.post("/refill")
def refill(r: Refill):
    """No code needed: the wallet proves it is the one that enrolled. Ages are worked out again."""
    person = people.get(r.account)
    if person is None or person["cancelled"]:
        raise HTTPException(403, "This wallet is not enrolled, or was cancelled")
    if abs(now() - r.time) > CLOCK_SLACK:
        raise HTTPException(403, "Refill request is too old, or a clock is wrong")
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(r.account)).verify(
            bytes.fromhex(r.signature), refill_message(r.time, r.keys))
    except InvalidSignature:
        raise HTTPException(403, "Refill request was not signed by this wallet") from None
    reply = issue_batch(person, r.keys)
    save()
    return reply


@app.post("/redeem/shop")
def redeem_shop(r: RedeemShop):
    shop = use_code(r.code, "shop")
    try:
        return cbor(issuer.register(shop["name"], bytes.fromhex(r.key), shop["claims"], now()))
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc


@app.get("/revocations")
def revocations():
    signed_list = issuer.revocation_list(now())
    save()   # remember the list number, or a restart would reuse old ones
    return cbor(signed_list)
