"""Holder wallet: refuses shops without a permit, then reveals only the claims asked for."""
import hashlib
from dataclasses import astuple
from datetime import date

import cbor2
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .codec import dumps, pack, unpack
from .issuer import CLOCK_SLACK, PERMIT_LABEL, Credential, age_claims

PROOF_LABEL = b"proofqr/presentation/v1\0"
REQUEST_LABEL = b"proofqr/request/v1\0"


def proof_message(audience: str, nonce: bytes, body: bytes, disclosed: bytes) -> bytes:
    """What the holder signs: this verifier, this challenge, this card, these claims."""
    return PROOF_LABEL + dumps([audience, nonce, hashlib.sha256(body).digest(),
                                hashlib.sha256(disclosed).digest()])


class Wallet:
    """One ID and its private key."""

    def __init__(self, issuer_key: Ed25519PublicKey, key: Ed25519PrivateKey | None = None):
        self._issuer_key = issuer_key   # pinned, used to check shop permits
        self._key = key or Ed25519PrivateKey.generate()
        self.public_bytes: bytes = self._key.public_key().public_bytes_raw()
        self.credential: Credential | None = None

    def export(self) -> dict:
        """Everything needed to restore this wallet. Contains the private key, so store it encrypted."""
        return {"issuer_key": self._issuer_key.public_bytes_raw(), "key": self._key.private_bytes_raw(),
                "credential": astuple(self.credential) if self.credential else None}

    @classmethod
    def restore(cls, saved: dict) -> "Wallet":
        wallet = cls(Ed25519PublicKey.from_public_bytes(saved["issuer_key"]),
                     Ed25519PrivateKey.from_private_bytes(saved["key"]))
        wallet.credential = Credential(*saved["credential"]) if saved["credential"] else None
        return wallet

    def read_request(self, request_qr: str, now: int) -> dict:
        """Returns who is asking and for what. Raises ValueError if the wallet should refuse."""
        try:
            return self._check_request(request_qr, now)
        except InvalidSignature:
            raise ValueError("shop is not registered with the issuer") from None
        except ValueError:
            raise
        except Exception as exc:  # fail closed on malformed input
            raise ValueError("malformed request") from exc

    def _check_request(self, request_qr: str, now: int) -> dict:
        permit_body, permit_sig, body, signature = unpack("PQR1:", request_qr)

        # 1. Did the trusted issuer give this shop a permit, and is it still valid?
        self._issuer_key.verify(permit_sig, PERMIT_LABEL + permit_body)
        permit = cbor2.loads(permit_body)
        if not permit["iat"] - CLOCK_SLACK <= now < permit["exp"]:
            raise ValueError("shop permit expired or not yet valid")

        # 2. Did that shop write this request? Copying its permit is not enough.
        Ed25519PublicKey.from_public_bytes(permit["key"]).verify(signature, REQUEST_LABEL + body)
        request = cbor2.loads(body)

        # 3. Is it a real question? Even an empty answer carries the ID number, enough to track.
        claims = request["claims"]
        if not isinstance(claims, list) or not claims or len(set(claims)) != len(claims):
            raise ValueError("request must ask for at least one claim, each once")

        # 4. Is it asking only for what the permit allows?
        extra = [c for c in claims if c not in permit["claims"]]
        if extra:
            raise ValueError(f"shop has no permission to ask for: {', '.join(extra)}")

        # The name comes from the permit, so a shop cannot choose what the holder sees.
        return {"aud": permit["name"], "nonce": request["nonce"], "claims": claims}

    def present(self, request_qr: str, now: int) -> str:
        """Call only after the holder has approved the claims in the request."""
        if self.credential is None:
            raise ValueError("wallet has no credential")
        request = self.read_request(request_qr, now)
        missing = [c for c in request["claims"] if c not in self.credential.disclosures]
        if missing:
            raise ValueError(f"credential has no claim: {missing[0]}")
        cred = self.credential
        # Checked here, not by ending the ID early: shops see the expiry date, so that would leak it.
        current = age_claims(date.fromisoformat(cred.disclosures["date_of_birth"][2]), now)
        if any(current.get(c) and not cred.disclosures[c][2] for c in request["claims"]):
            raise ValueError("you have had a birthday since this ID was issued, so get a new ID")
        disclosed = dumps([cred.disclosures[c] for c in request["claims"]])
        signature = self._key.sign(
            proof_message(request["aud"], request["nonce"], cred.body, disclosed))
        return pack("PQP1:", [cred.body, cred.signature, disclosed, request["nonce"], signature])
