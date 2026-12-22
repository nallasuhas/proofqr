"""Issuer: signs IDs (salted hashes of each claim) and shop permits. Not needed online afterwards."""
import hashlib
import os
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .codec import dumps

# A different label per message type, so one signature can't be reused as another.
CRED_LABEL = b"proofqr/credential/v1\0"
LIST_LABEL = b"proofqr/revocations/v1\0"
PERMIT_LABEL = b"proofqr/permit/v1\0"

DAY = 86400
CLOCK_SLACK = 60  # seconds; offline phones and tills rarely agree exactly
IST = timezone(timedelta(hours=5, minutes=30))  # birthdays start at midnight in India, not UTC


# The known "small order" Ed25519 points. With these as a public key, one fixed fake signature
# can pass for any message, so whoever holds the ID file would not need a private key.
WEAK_KEYS = {bytes.fromhex(h) for h in (
    "00" * 32, "01" + "00" * 31,
    "ec" + "ff" * 30 + "7f", "ed" + "ff" * 30 + "7f", "ee" + "ff" * 30 + "7f",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a")}


def check_key(raw: bytes) -> None:
    if not isinstance(raw, bytes) or len(raw) != 32:
        raise ValueError("public key must be 32 bytes")
    if raw[:31] + bytes([raw[31] & 0x7F]) in WEAK_KEYS:  # ignore the sign bit
        raise ValueError("public key is known to be weak")


def digest(disclosure) -> bytes:
    """Hash of [salt, name, value]. The salt stops guessing of small values like a birth date."""
    return hashlib.sha256(dumps(disclosure)).digest()


def age_on(dob: date, today: date) -> int:
    return today.year - dob.year - ((today.month, today.day) < (dob.month, dob.day))


def age_claims(dob: date, now: int) -> dict:
    age = age_on(dob, datetime.fromtimestamp(now, IST).date())
    return {"age_over_18": age >= 18, "age_over_60": age >= 60}


@dataclass
class Credential:
    body: bytes          # exact bytes that were signed
    signature: bytes
    disclosures: dict    # claim name -> [salt, name, value]; stays with the holder
    cred_id: bytes
    expires: int


class Issuer:
    def __init__(self, key: Ed25519PrivateKey | None = None):
        self._key = key or Ed25519PrivateKey.generate()
        self.public_key: Ed25519PublicKey = self._key.public_key()
        self._revoked: dict[bytes, int] = {}   # ID number -> when that ID expires
        self._list_number = 0

    def export(self) -> dict:
        """Everything needed to restore this issuer. Contains the private key, so store it encrypted."""
        return {"key": self._key.private_bytes_raw(), "revoked": self._revoked,
                "list_number": self._list_number}

    @classmethod
    def restore(cls, saved: dict) -> "Issuer":
        issuer = cls(Ed25519PrivateKey.from_private_bytes(saved["key"]))
        issuer._revoked, issuer._list_number = saved["revoked"], saved["list_number"]
        return issuer

    def issue(self, name: str, dob: date, state: str, holder_public: bytes, now: int,
              valid_for: int = 30 * DAY) -> Credential:
        check_key(holder_public)
        today = datetime.fromtimestamp(now, IST).date()
        if dob > today:
            raise ValueError("date of birth is in the future")
        if age_on(dob, today) > 130:
            raise ValueError("date of birth is too long ago")
        name, state = name.strip(), state.strip()
        if not name or not state:
            raise ValueError("name and state cannot be blank")
        claims = {"name": name, "date_of_birth": dob.isoformat(), "state": state,
                  **age_claims(dob, now)}
        disclosures = {k: [os.urandom(16), k, v] for k, v in claims.items()}
        # Shops see these times. The exact second would link IDs issued together, so use the day.
        start = now - now % DAY
        cred_id, expires = os.urandom(16), start + valid_for
        body = dumps({
            "id": cred_id, "iat": start, "exp": expires, "holder": holder_public,
            # Sorted, so position does not hint at which claim a hash belongs to.
            "digests": sorted(digest(d) for d in disclosures.values()),
        })
        return Credential(body, self._key.sign(CRED_LABEL + body), disclosures, cred_id, expires)

    def register(self, name: str, verifier_public: bytes, claims: list[str], now: int,
                 valid_for: int = 30 * DAY) -> tuple[bytes, bytes]:
        """A permit: this shop, holding this key, may ask for these claims and no others."""
        check_key(verifier_public)
        body = dumps({"name": name, "key": verifier_public, "claims": sorted(claims),
                      "iat": now, "exp": now + valid_for})
        return body, self._key.sign(PERMIT_LABEL + body)

    def revoke(self, cred_id: bytes, expires: int) -> None:
        self._revoked[cred_id] = expires

    def revocation_list(self, now: int, valid_for: int = DAY) -> tuple[bytes, bytes]:
        # Shops refuse expired IDs anyway, so drop them a day later to keep the list short.
        self._revoked = {i: exp for i, exp in self._revoked.items() if now < exp + DAY}
        self._list_number += 1  # only goes up, so an old list can never pass as a new one
        body = dumps({"number": self._list_number, "iat": now, "exp": now + valid_for,
                      "revoked": sorted(self._revoked)})
        return body, self._key.sign(LIST_LABEL + body)
