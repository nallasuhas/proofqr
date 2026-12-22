"""Starts the issuer, wallet and shop as real, separate processes and talks to them over HTTP."""
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import httpx
import pytest

ROOT = Path(__file__).parent.parent


def free_ports(count: int) -> list[int]:
    sockets = [socket.create_server(("127.0.0.1", 0)) for _ in range(count)]
    ports = [s.getsockname()[1] for s in sockets]
    for s in sockets:
        s.close()
    return ports


class Programs:
    def __init__(self):
        self.running, self.ports = {}, dict(zip(("issuer", "wallet", "shop"), free_ports(3)))
        env = os.environ | {"PROOFQR_ISSUER": f"http://127.0.0.1:{self.ports['issuer']}"}
        for name, port in self.ports.items():
            self.running[name] = subprocess.Popen(
                [sys.executable, "-m", "uvicorn", f"services.{name}_app:app", "--port", str(port),
                 "--log-level", "warning"], cwd=ROOT, env=env)
        self.http = httpx.Client(trust_env=False, timeout=15)
        for name in self.ports:
            self.wait_for(name)

    def wait_for(self, name):
        for _ in range(150):
            try:
                assert self.http.get(self.url(name, "/")).status_code == 200
                return
            except httpx.TransportError:
                time.sleep(0.1)
        raise RuntimeError(f"{name} did not start")

    def url(self, name, path):
        return f"http://127.0.0.1:{self.ports[name]}{path}"

    def post(self, name, path, /, **data):
        return self.http.post(self.url(name, path), json=data)

    def stop(self, name):
        process = self.running.pop(name)
        process.terminate()
        process.wait(10)

    def enrol_person(self, dob="2000-05-17"):
        code = self.post("issuer", "/office/person", name="Asha Rao", dob=dob, state="Goa").json()["code"]
        assert self.post("wallet", "/enrol", code=code).status_code == 200
        return code

    def enrol_shop(self, claims=("age_over_18",)):
        code = self.post("issuer", "/office/shop", name="City Cinema", claims=list(claims)).json()["code"]
        assert self.post("shop", "/enrol", code=code).status_code == 200
        return code

    def check(self, claims=("age_over_18",)):
        """Shop asks, wallet approves, shop verifies."""
        request = self.post("shop", "/request", claims=list(claims)).json()["code"]
        proof = self.post("wallet", "/approve", code=request).json()["code"]
        return self.post("shop", "/verify", code=proof).json()


@pytest.fixture
def programs():
    p = Programs()
    try:
        yield p
    finally:
        for name in list(p.running):
            p.stop(name)


def test_shop_verifies_with_the_issuer_switched_off(programs):
    p = programs
    p.enrol_person()
    p.enrol_shop()
    before = p.http.get(p.url("shop", "/state")).json()

    p.stop("issuer")
    with pytest.raises(httpx.TransportError):
        p.http.get(p.url("issuer", "/key"))

    result = p.check()
    assert result["ok"] and result["claims"] == {"age_over_18": True}
    update = p.post("shop", "/update")
    assert update.status_code == 503 and "cannot be reached" in update.json()["detail"]
    assert p.http.get(p.url("shop", "/state")).json() == before  # the saved list is still in use
    assert p.check()["ok"]


def test_codes_permits_and_cancellation(programs):
    p = programs
    assert p.post("shop", "/request", claims=["age_over_18"]).status_code == 409  # not set up yet
    person, shop = p.enrol_person(), p.enrol_shop()

    # Codes: wrong, already used, or meant for the other kind of program
    unused = p.post("issuer", "/office/shop", name="X", claims=["age_over_18"]).json()["code"]
    for program, code in (("wallet", "NOPE"), ("wallet", person), ("shop", shop), ("wallet", unused)):
        assert p.post(program, "/enrol", code=code).status_code == 403
    assert p.check()["ok"]  # the failed attempts did not damage the saved ID or permit

    # The holder sees the office's name for the shop, and over-asking is refused
    request = p.post("shop", "/request", claims=["age_over_18"]).json()["code"]
    assert p.post("wallet", "/read", code=request).json() == {
        "shop": "City Cinema", "claims": ["age_over_18"]}
    greedy = p.post("shop", "/request", claims=["age_over_18", "name"]).json()["code"]
    assert "no permission" in p.post("wallet", "/read", code=greedy).json()["detail"]
    assert p.post("wallet", "/approve", code=greedy).status_code == 403

    # A cancelled ID works until the shop updates its list, then stops
    number = p.http.get(p.url("issuer", "/office/ids")).json()[0]["id"]
    assert p.post("issuer", "/office/cancel", id=number).json()["cancelled"]
    assert p.check()["ok"]
    assert p.post("shop", "/update").status_code == 200
    assert p.check()["reason"] == "credential revoked"

    # A new ID for a child is genuine, but the answer is no
    p.enrol_person(dob="2015-01-01")
    result = p.check()
    assert result["ok"] and not result["satisfied"]
