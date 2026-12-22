"""Verifier: works offline with a pinned issuer key and a cached revocation list."""
import os
from dataclasses import dataclass, field

import cbor2
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .codec import dumps, pack, unpack
from .holder import REQUEST_LABEL, proof_message
from .issuer import CLOCK_SLACK, CRED_LABEL, LIST_LABEL, digest


@dataclass
class Result:
    ok: bool        # the proof is genuine; says nothing about the answers inside it
    reason: str
    claims: dict = field(default_factory=dict)

    @property
    def satisfied(self) -> bool:
        """Genuine, and no yes/no question was answered "no". Staff should act on this, not on ok."""
        return self.ok and False not in self.claims.values()


class Rejected(Exception):
    pass


class Verifier:
    def __init__(self, name: str, issuer_key: Ed25519PublicKey, request_ttl: int = 120,
                 key: Ed25519PrivateKey | None = None):
        self.name = name
        self._issuer_key = issuer_key
        self._ttl = request_ttl
        self._key = key or Ed25519PrivateKey.generate()   # signs requests, matches the permit
        self.public_bytes: bytes = self._key.public_key().public_bytes_raw()
        self.permit: tuple[bytes, bytes] | None = None   # from Issuer.register
        self._pending: dict[bytes, tuple[list[str], int]] = {}
        self._revocations: dict | None = None

    def export(self) -> dict:
        """Everything needed to restore this shop. Open requests are left out, so they simply fail."""
        return {"name": self.name, "issuer_key": self._issuer_key.public_bytes_raw(),
                "key": self._key.private_bytes_raw(), "permit": self.permit,
                "revocations": self._revocations}

    @classmethod
    def restore(cls, saved: dict) -> "Verifier":
        shop = cls(saved["name"], Ed25519PublicKey.from_public_bytes(saved["issuer_key"]),
                   key=Ed25519PrivateKey.from_private_bytes(saved["key"]))
        shop.permit, shop._revocations = saved["permit"], saved["revocations"]
        return shop

    @property
    def list_expires(self) -> int:
        return self._revocations["exp"] if self._revocations else 0

    def load_revocations(self, body: bytes, signature: bytes) -> None:
        self._issuer_key.verify(signature, LIST_LABEL + body)
        new = cbor2.loads(body)
        if self._revocations and new["number"] < self._revocations["number"]:
            raise ValueError("older than the list already loaded")
        self._revocations = new

    def request(self, claims: list[str], now: int) -> str:
        if not claims or len(set(claims)) != len(claims):
            raise ValueError("ask for at least one claim, each once")
        if self.permit is None:
            raise ValueError("shop has no permit from the issuer")
        self._pending = {n: p for n, p in self._pending.items() if p[1] >= now}
        nonce = os.urandom(16)
        self._pending[nonce] = (list(claims), now + self._ttl)
        # Over-asking is not blocked here: the wallet must refuse it, since a shop could cheat.
        body = dumps({"nonce": nonce, "claims": claims})
        return pack("PQR1:", [*self.permit, body, self._key.sign(REQUEST_LABEL + body)])

    def verify(self, presentation_qr: str, now: int) -> Result:
        try:
            return Result(True, "verified", self._check(presentation_qr, now))
        except Rejected as exc:
            return Result(False, str(exc))
        except Exception:  # fail closed on malformed input
            return Result(False, "malformed presentation")

    def _check(self, text: str, now: int) -> dict:
        try:
            body, issuer_sig, disclosed, nonce, holder_sig = unpack("PQP1:", text)
        except ValueError as exc:
            raise Rejected("unreadable code") from exc

        # 1. Did the trusted issuer sign this card?
        try:
            self._issuer_key.verify(issuer_sig, CRED_LABEL + body)
        except InvalidSignature:
            raise Rejected("not signed by the trusted issuer") from None
        card = cbor2.loads(body)

        # 2. Is the card still valid? No fresh revocation list means no approval.
        if not card["iat"] - CLOCK_SLACK <= now < card["exp"]:
            raise Rejected("credential expired or not yet valid")
        if self._revocations is None or now >= self._revocations["exp"]:
            raise Rejected("revocation list missing or out of date")
        if now < self._revocations["iat"] - CLOCK_SLACK:  # the signed list proves it is later
            raise Rejected("shop clock is behind the newest revocation list")
        if card["id"] in self._revocations["revoked"]:
            raise Rejected("credential revoked")

        # 3. Is the real holder answering one of my live challenges?
        if nonce not in self._pending:
            raise Rejected("request is unknown or already used")
        wanted, expires = self._pending[nonce]
        if now > expires:
            raise Rejected("request expired")
        try:
            Ed25519PublicKey.from_public_bytes(card["holder"]).verify(
                holder_sig, proof_message(self.name, nonce, body, disclosed))
        except InvalidSignature:
            raise Rejected("not signed by this ID's holder") from None

        # 4. Is every revealed claim one the issuer signed, and exactly what I asked for?
        claims = {}
        for item in cbor2.loads(disclosed):
            if digest(item) not in card["digests"]:
                raise Rejected("claim was not signed by the issuer")
            claims[item[1]] = item[2]
        if sorted(claims) != sorted(wanted):
            raise Rejected("claims differ from the request")

        del self._pending[nonce]  # single use: a replay now fails at step 3
        return claims
