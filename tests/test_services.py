"""Starts the issuer, wallet and shop as real, separate processes and talks to them over HTTP."""
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import cbor2
import httpx
import pytest

from proofqr.codec import unpack

ROOT = Path(__file__).parent.parent
NAMES = ("issuer", "wallet", "shop")


def free_ports(count: int) -> list[int]:
    sockets = [socket.create_server(("127.0.0.1", 0)) for _ in range(count)]
    ports = [s.getsockname()[1] for s in sockets]
    for s in sockets:
        s.close()
    return ports


class Programs:
    def __init__(self, folder: Path, password: str | None = None):
        self.folder, self.password = folder, password
        self.running, self.ports = {}, dict(zip(NAMES, free_ports(3)))
        self.http = httpx.Client(trust_env=False, timeout=15)
        self.start(*NAMES)

    def launch(self, name, **options):
        env = os.environ | {"PROOFQR_ISSUER": self.url("issuer", ""), "PROOFQR_DATA": str(self.folder)}
        if self.password:
            env["PROOFQR_PASSWORD"] = self.password
        return subprocess.Popen([sys.executable, "-m", "uvicorn", f"services.{name}_app:app", "--port",
                                 str(self.ports[name]), "--log-level", "warning"], cwd=ROOT, env=env, **options)

    def start(self, *names):
        for name in names:
            self.running[name] = self.launch(name)
        for name in names:
            self.wait_for(name)

    def wait_for(self, name):
        for _ in range(200):
            try:
                assert self.http.get(self.url(name, "/")).status_code == 200
                return
            except httpx.TransportError:
                time.sleep(0.1)
        raise RuntimeError(f"{name} did not start")

    def stop(self, *names):
        for name in names:
            process = self.running.pop(name)
            process.terminate()
            process.wait(10)

    def url(self, name, path):
        return f"http://127.0.0.1:{self.ports[name]}{path}"

    def get(self, name, path):
        return self.http.get(self.url(name, path)).json()

    def post(self, name, path, /, **data):
        return self.http.post(self.url(name, path), json=data)

    def enrol_person(self, dob="2000-05-17"):
        code = self.post("issuer", "/office/person", name="Asha Rao", dob=dob, state="Goa").json()["code"]
        assert self.post("wallet", "/enrol", code=code).status_code == 200
        return code

    def enrol_shop(self, claims=("age_over_18",)):
        code = self.post("issuer", "/office/shop", name="City Cinema", claims=list(claims)).json()["code"]
        assert self.post("shop", "/enrol", code=code).status_code == 200
        return code

    def proof(self):
        request = self.post("shop", "/request", claims=["age_over_18"]).json()["code"]
        return self.post("wallet", "/approve", code=request)

    def check(self):
        """Shop asks, wallet approves, shop verifies."""
        return self.post("shop", "/verify", code=self.proof().json()["code"]).json()


@pytest.fixture
def start(tmp_path):
    started = []

    def factory(password=None):
        started.append(Programs(tmp_path, password))
        return started[-1]
    yield factory
    for programs in started:
        programs.stop(*list(programs.running))


def test_offline_use_until_the_single_use_ids_run_out(start):
    p = start()
    p.enrol_person()
    p.enrol_shop()
    before = p.get("shop", "/state")
    p.stop("issuer")
    with pytest.raises(httpx.TransportError):
        p.get("issuer", "/key")

    seen = []
    for left in range(9, -1, -1):
        proof = p.proof().json()
        assert proof["left"] == left
        result = p.post("shop", "/verify", code=proof["code"]).json()
        assert result["ok"] and result["claims"] == {"age_over_18": True}
        body = cbor2.loads(unpack("PQP1:", proof["code"])[0])
        seen += [body["id"], body["holder"], *body["digests"]]
    assert len(set(seen)) == 10 * 7  # no number, key or hash was ever shown twice

    assert "No unused IDs" in p.proof().json()["detail"]  # refuses, rather than reusing one
    assert p.post("wallet", "/refill").status_code == 503
    assert p.post("shop", "/update").status_code == 503
    assert p.get("shop", "/state") == before  # the saved list is still in use


def test_codes_permits_and_cancellation(start):
    p = start()
    assert p.post("shop", "/request", claims=["age_over_18"]).status_code == 409  # not set up yet
    assert p.post("wallet", "/refill").status_code == 409
    person, shop = p.enrol_person(), p.enrol_shop()

    # Codes: wrong, already used, or meant for the other kind of program
    unused = p.post("issuer", "/office/shop", name="X", claims=["age_over_18"]).json()["code"]
    for program, code in (("wallet", "NOPE"), ("wallet", person), ("shop", shop), ("wallet", unused)):
        assert p.post(program, "/enrol", code=code).status_code == 403
    assert p.check()["ok"]  # the failed attempts did not damage the saved ID or permit

    # The holder sees the office's name for the shop, and over-asking is refused at no cost
    request = p.post("shop", "/request", claims=["age_over_18"]).json()["code"]
    assert p.post("wallet", "/read", code=request).json() == {
        "shop": "City Cinema", "claims": ["age_over_18"]}
    greedy = p.post("shop", "/request", claims=["age_over_18", "name"]).json()["code"]
    assert "no permission" in p.post("wallet", "/read", code=greedy).json()["detail"]
    assert p.post("wallet", "/approve", code=greedy).status_code == 403
    assert p.get("wallet", "/state")["left"] == 9

    # Cancelling a person stops every one of their IDs, once the shop updates its list
    account = p.get("issuer", "/office/people")[0]["account"]
    assert p.post("issuer", "/office/cancel", account=account).json()["cancelled"]
    assert p.check()["ok"]
    assert p.post("shop", "/update").status_code == 200
    assert [p.check()["reason"] for _ in range(8)] == ["credential revoked"] * 8
    assert p.post("wallet", "/refill").status_code == 403

    # A new ID for a child is genuine, but the answer is no
    p.enrol_person(dob="2015-01-01")
    result = p.check()
    assert result["ok"] and not result["satisfied"]


def test_everything_survives_a_restart(start, tmp_path):
    p = start("correct horse")
    p.enrol_person()
    p.enrol_shop()
    proof = p.proof().json()["code"]
    assert p.post("shop", "/verify", code=proof).json()["ok"]
    p.stop(*NAMES)

    files = {f.name: f.read_bytes() for f in tmp_path.iterdir()}
    assert sorted(files) == ["issuer.vault", "shop.vault", "wallet.vault"]
    assert not any(secret in data for data in files.values() for secret in (b"Asha", b"2000-05-17", b"Cinema"))

    # A wrong or missing password must not open the file, and must not replace it with a new one
    for password, message in (("wrong", "Wrong password"), (None, "is locked")):
        p.password = password
        failed = p.launch("issuer", stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        assert message in failed.communicate(timeout=20)[0] and failed.returncode != 0
    assert files["issuer.vault"] == (tmp_path / "issuer.vault").read_bytes()

    p.password = "correct horse"
    p.start(*NAMES)
    assert p.get("wallet", "/state")["left"] == 9  # the used ID did not come back
    assert not p.post("shop", "/verify", code=proof).json()["ok"]
    assert p.check()["ok"]
    assert p.post("shop", "/update").status_code == 200  # same issuer key, higher list number
    assert p.post("wallet", "/refill").json()["left"] == 10
    assert p.check()["ok"]


def test_only_the_enrolled_wallet_can_refill():
    """Refills return personal details, so the issuer must know who is asking."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from fastapi.testclient import TestClient

    from services import issuer_app
    from services.common import now, refill_message

    http, owner, thief = TestClient(issuer_app.app), Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    public = lambda key: key.public_key().public_bytes_raw().hex()
    keys = [public(Ed25519PrivateKey.generate())]
    person = {"name": "Asha", "dob": "2000-05-17", "state": "Goa"}

    def redeem(account):
        code = http.post("/office/person", json=person).json()["code"]
        return http.post("/redeem/person", json={"code": code, "account": account, "keys": keys}).status_code

    def refill(signer, sent, signed_keys=keys):
        return http.post("/refill", json={
            "account": public(owner), "keys": keys, "time": sent,
            "signature": signer.sign(refill_message(sent, signed_keys)).hex()}).status_code

    assert redeem("01" + "00" * 31) == 422          # known weak key: anyone could sign for it
    assert redeem(public(owner)) == 200
    assert redeem(public(owner)) == 409             # would hide the first IDs from the cancel button
    assert refill(owner, now()) == 200
    assert refill(thief, now()) == 403
    assert refill(owner, now() - 120) == 403        # an old request, replayed
    assert refill(owner, now(), ["00" * 32]) == 403  # keys swapped after signing


def test_scan_reads_a_tilted_blurry_photo_and_ignores_everything_else():
    import cv2
    import numpy as np
    import segno
    from fastapi.testclient import TestClient

    from services import scanner, shop_app, wallet_app

    text = "PQP1:" + "A1B2C3" * 114                      # as long as a real proof
    code = np.array([list(row) for row in segno.make(text, error="l", micro=False).matrix_iter(scale=8, border=4)])
    code = np.where(code > 0, 0, 255).astype(np.uint8)
    side = code.shape[0]
    corners = np.float32([[0, 0], [side, 0], [side, side], [0, side]])
    tilted = np.float32([[330, 40], [945, 75], [915, 690], [360, 660]])
    photo = cv2.warpPerspective(code, cv2.getPerspectiveTransform(corners, tilted), (1280, 720), borderValue=100)
    photo = cv2.GaussianBlur(photo, (0, 0), 0.9)
    jpeg = lambda pixels: cv2.imencode(".jpg", pixels)[1].tobytes()

    for app in (shop_app.app, wallet_app.app):
        scan = lambda data: TestClient(app).post("/scan", content=data, headers={"Content-Type": "image/jpeg"})
        assert scan(jpeg(photo)).json() == {"code": text}
        for useless in (jpeg(np.full((480, 640), 128, np.uint8)), b"not a picture", b""):
            assert scan(useless).json() == {"code": None}
        assert scan(b"x" * (scanner.MAX_IMAGE_BYTES + 1)).status_code == 413
