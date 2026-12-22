"""Local demo. All three roles run in one process so the flow is easy to show."""
import time
from datetime import date
from pathlib import Path
from typing import Literal

import segno
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from proofqr.holder import Wallet
from proofqr.issuer import Issuer
from proofqr.verifier import Verifier

app = FastAPI(title="ProofQR")
issuer = Issuer()
wallet = Wallet(issuer.public_key)
verifier = Verifier("City Cinema", issuer.public_key)
verifier.permit = issuer.register("City Cinema", verifier.public_bytes,
                                  ["age_over_18", "age_over_60"], int(time.time()))
state: dict = {"request": None}

Claim = Literal["name", "date_of_birth", "state", "age_over_18", "age_over_60"]


class Person(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    dob: date
    state: str = Field(min_length=1, max_length=40)


class Ask(BaseModel):
    claims: list[Claim] = Field(min_length=1, max_length=5)


class Code(BaseModel):
    code: str = Field(max_length=4296)


def now() -> int:
    return int(time.time())


def qr(text: str) -> str:
    return segno.make(text, error="l", micro=False).svg_data_uri(scale=4, border=4, light="#fff")


def sync() -> None:
    verifier.load_revocations(*issuer.revocation_list(now()))


@app.get("/")
def home():
    return FileResponse(Path(__file__).parent / "static" / "index.html")


@app.post("/api/issue")
def issue(p: Person):
    try:
        wallet.credential = issuer.issue(p.name, p.dob, p.state, wallet.public_bytes, now())
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    sync()
    state["request"] = None
    return {"claims": {k: d[2] for k, d in wallet.credential.disclosures.items()}}


@app.post("/api/request")
def request(a: Ask):
    if wallet.credential is None:
        raise HTTPException(409, "Issue an ID first")
    try:
        state["request"] = verifier.request(a.claims, now())
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    try:
        shop, refused = wallet.read_request(state["request"], now())["aud"], None
    except ValueError as exc:
        shop, refused = None, str(exc)
    return {"code": state["request"], "qr": qr(state["request"]), "claims": a.claims,
            "shop": shop, "refused": refused}


@app.post("/api/present")
def present():
    if wallet.credential is None or state["request"] is None:
        raise HTTPException(409, "Create a request first")
    try:
        code = wallet.present(state["request"], now())
    except ValueError as exc:
        raise HTTPException(403, f"Wallet refused: {exc}") from exc
    return {"code": code, "qr": qr(code), "chars": len(code)}


@app.post("/api/verify")
def verify(c: Code):
    start = time.perf_counter()
    r = verifier.verify(c.code, now())
    return {"ok": r.ok, "satisfied": r.satisfied, "reason": r.reason, "claims": r.claims,
            "ms": round((time.perf_counter() - start) * 1000, 2)}


@app.post("/api/attack/{kind}")
def attack(kind: Literal["replay", "change_age", "fake_issuer", "stolen_card", "revoked",
                         "fake_shop", "greedy_shop"]):
    """Each attack uses its own throwaway people, so it never alters the visitor's ID."""
    t, victim = now(), Wallet(issuer.public_key)
    minor = kind == "change_age"
    source = Issuer() if kind == "fake_issuer" else issuer
    victim.credential = source.issue("Test", date(date.today().year - (10 if minor else 30), 1, 1),
                                     "Goa", victim.public_bytes, t)
    sync()
    actor = victim
    if kind == "change_age":
        victim.credential.disclosures["age_over_18"][2] = True
    elif kind == "stolen_card":
        actor = Wallet(issuer.public_key)
        actor.credential = victim.credential
    elif kind == "revoked":
        issuer.revoke(victim.credential.cred_id)
        sync()
    shop, wanted = verifier, ["age_over_18"]
    if kind == "fake_shop":   # uses the real cinema's name, but its permit is home-made
        shop = Verifier("City Cinema", issuer.public_key)
        shop.permit = Issuer().register("City Cinema", shop.public_bytes, wanted, t)
    elif kind == "greedy_shop":
        wanted = ["age_over_18", "name", "date_of_birth"]
    try:
        code = actor.present(shop.request(wanted, t), t)
    except ValueError as exc:
        return {"ok": False, "reason": f"wallet refused: {exc}"}
    if kind == "replay":
        verifier.verify(code, t)
    r = verifier.verify(code, t)
    return {"ok": r.ok, "reason": r.reason}
