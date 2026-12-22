from datetime import date, datetime, timezone

import cbor2
import pytest

from proofqr.codec import dumps, pack, unpack
from proofqr.holder import REQUEST_LABEL, Wallet
from proofqr.issuer import WEAK_KEYS, Issuer, age_on
from proofqr.verifier import Verifier

NOW = int(datetime(2026, 12, 23, tzinfo=timezone.utc).timestamp())


ALL = ["name", "date_of_birth", "state", "age_over_18", "age_over_60"]


def open_shop(issuer, name, claims=ALL, now=NOW):
    """A shop whose permit was signed by the given issuer."""
    shop = Verifier(name, issuer.public_key)
    shop.permit = issuer.register(name, shop.public_bytes, claims, now)
    return shop


@pytest.fixture
def world():
    issuer = Issuer()
    wallet = Wallet(issuer.public_key)
    wallet.credential = issuer.issue("Asha Rao", date(2000, 5, 17), "Karnataka",
                                     wallet.public_bytes, NOW)
    shop = open_shop(issuer, "City Cinema")
    shop.load_revocations(*issuer.revocation_list(NOW))
    return issuer, wallet, shop


def rebuild(code, **changes):
    parts = dict(zip(["body", "isig", "disclosed", "nonce", "hsig"], unpack("PQP1:", code)))
    parts.update(changes)
    return pack("PQP1:", list(parts.values()))


def test_reveals_only_what_was_asked(world):
    _, wallet, shop = world
    code = wallet.present(shop.request(["age_over_18"], NOW), NOW)
    result = shop.verify(code, NOW)
    assert result.ok and result.claims == {"age_over_18": True}
    raw = b"".join(unpack("PQP1:", code))
    for secret in (b"Asha", b"2000-05-17", b"Karnataka"):
        assert secret not in raw


def test_all_claims_can_be_shared(world):
    _, wallet, shop = world
    wanted = ["name", "date_of_birth", "state", "age_over_18", "age_over_60"]
    result = shop.verify(wallet.present(shop.request(wanted, NOW), NOW), NOW)
    assert result.ok and result.claims["name"] == "Asha Rao"
    assert result.claims["age_over_60"] is False


@pytest.mark.parametrize("today,age", [(date(2026, 5, 16), 17), (date(2026, 5, 17), 18)])
def test_age_changes_on_the_birthday(today, age):
    assert age_on(date(2008, 5, 17), today) == age


def test_age_uses_the_date_in_india(world):
    issuer, wallet, _ = world
    midnight = int(datetime(2026, 12, 22, 18, 30, tzinfo=timezone.utc).timestamp())  # 23 Dec, 00:00 IST
    for now, adult in ((midnight - 1, False), (midnight, True)):
        card = issuer.issue("Asha", date(2008, 12, 23), "Goa", wallet.public_bytes, now)
        assert card.disclosures["age_over_18"][2] is adult


def test_minor_is_reported_false(world):
    issuer, wallet, shop = world
    wallet.credential = issuer.issue("Minor", date(2015, 1, 1), "Goa", wallet.public_bytes, NOW)
    result = shop.verify(wallet.present(shop.request(["age_over_18"], NOW), NOW), NOW)
    assert result.ok and result.claims == {"age_over_18": False}


@pytest.mark.parametrize("dob,claims,satisfied", [
    (date(2015, 1, 1), ["age_over_18"], False),                 # child
    (date(2000, 5, 17), ["age_over_18"], True),                 # adult
    (date(2000, 5, 17), ["age_over_18", "age_over_60"], False),  # one "no" is enough
    (date(2015, 1, 1), ["name"], True),                         # no yes/no question asked
])
def test_genuine_id_is_not_the_same_as_a_yes(world, dob, claims, satisfied):
    issuer, wallet, shop = world
    wallet.credential = issuer.issue("Test", dob, "Goa", wallet.public_bytes, NOW)
    result = shop.verify(wallet.present(shop.request(claims, NOW), NOW), NOW)
    assert result.ok and result.satisfied is satisfied


def test_rejected_proof_is_never_satisfied(world):
    result = world[2].verify("junk", NOW)
    assert not result.ok and not result.satisfied


@pytest.mark.parametrize("name,dob,state", [
    ("  ", date(2000, 1, 1), "Goa"), ("Asha", date(2000, 1, 1), " "), ("Asha", date(1, 1, 1), "Goa")])
def test_bad_details_are_not_signed(world, name, dob, state):
    with pytest.raises(ValueError):
        world[0].issue(name, dob, state, world[1].public_bytes, NOW)


def test_wallet_notices_an_18th_birthday(world):
    issuer, wallet, shop = world
    wallet.credential = issuer.issue("Asha", date(2008, 12, 25), "Goa", wallet.public_bytes, NOW)
    assert wallet.present(shop.request(["age_over_18"], NOW), NOW)
    later = NOW + 3 * 86400
    assert "get a new ID" in refusal(wallet, shop.request(["age_over_18"], later), later)
    assert wallet.present(shop.request(["age_over_60"], later), later)  # this answer has not changed
    assert cbor2.loads(wallet.credential.body)["exp"] == NOW + 30 * 86400  # shops see nothing unusual


def test_future_birth_date_rejected(world):
    with pytest.raises(ValueError):
        world[0].issue("X", date(2030, 1, 1), "Goa", world[1].public_bytes, NOW)


# --- attacks ---------------------------------------------------------------

def test_replay_fails(world):
    _, wallet, shop = world
    code = wallet.present(shop.request(["age_over_18"], NOW), NOW)
    assert shop.verify(code, NOW).ok
    assert not shop.verify(code, NOW).ok


def test_proof_for_one_verifier_fails_at_another(world):
    issuer, wallet, shop = world
    other = open_shop(issuer, "Other Shop")
    other.load_revocations(*issuer.revocation_list(NOW))
    code = wallet.present(shop.request(["age_over_18"], NOW), NOW)
    assert other.verify(code, NOW).reason == "request is unknown or already used"
    other._pending = dict(shop._pending)  # even with the same open request, the shop's name differs
    assert other.verify(code, NOW).reason == "not signed by this ID's holder"


def test_changed_claim_fails_even_when_holder_signs_it(world):
    issuer, wallet, shop = world
    wallet.credential = issuer.issue("Minor", date(2015, 1, 1), "Goa", wallet.public_bytes, NOW)
    wallet.credential.disclosures["age_over_18"][2] = True
    result = shop.verify(wallet.present(shop.request(["age_over_18"], NOW), NOW), NOW)
    assert result.reason == "claim was not signed by the issuer"


def test_fake_issuer_fails(world):
    _, wallet, shop = world
    wallet.credential = Issuer().issue("Fake", date(1990, 1, 1), "Goa", wallet.public_bytes, NOW)
    result = shop.verify(wallet.present(shop.request(["age_over_18"], NOW), NOW), NOW)
    assert result.reason == "not signed by the trusted issuer"


def test_stolen_credential_without_the_key_fails(world):
    issuer, wallet, shop = world
    thief = Wallet(issuer.public_key)
    thief.credential = wallet.credential
    assert not shop.verify(thief.present(shop.request(["age_over_18"], NOW), NOW), NOW).ok


def test_revoked_credential_fails(world):
    issuer, wallet, shop = world
    issuer.revoke(wallet.credential.cred_id, wallet.credential.expires)
    shop.load_revocations(*issuer.revocation_list(NOW + 1))
    result = shop.verify(wallet.present(shop.request(["age_over_18"], NOW + 1), NOW + 1), NOW + 1)
    assert result.reason == "credential revoked"


def test_two_ids_for_one_person_share_nothing_that_links_them(world):
    issuer, _, shop = world
    bodies = []
    for moment in (NOW + 5, NOW + 4000):
        w = Wallet(issuer.public_key)
        w.credential = issuer.issue("Asha Rao", date(2000, 5, 17), "Goa", w.public_bytes, moment)
        bodies.append(cbor2.loads(unpack("PQP1:", w.present(
            shop.request(["age_over_18"], NOW + 4000), NOW + 4000))[0]))
    a, b = bodies
    assert a["id"] != b["id"] and a["holder"] != b["holder"] and not set(a["digests"]) & set(b["digests"])
    assert (a["iat"], a["exp"]) == (b["iat"], b["exp"])  # same for everyone issued that day


def test_saved_roles_carry_on_where_they_left_off(world):
    issuer, wallet, shop = world
    other = Wallet(issuer.public_key)
    other.credential = issuer.issue("Ravi", date(1990, 1, 1), "Goa", other.public_bytes, NOW)
    issuer.revoke(other.credential.cred_id, other.credential.expires)
    old_list = issuer.revocation_list(NOW)
    shop.load_revocations(*issuer.revocation_list(NOW))
    save = lambda role: cbor2.loads(dumps(role.export()))  # as it would come back from a file
    issuer, wallet, other, shop = (Issuer.restore(save(issuer)), Wallet.restore(save(wallet)),
                                   Wallet.restore(save(other)), Verifier.restore(save(shop)))
    check = lambda w: shop.verify(w.present(shop.request(["age_over_18"], NOW), NOW), NOW)
    assert check(wallet).ok and check(other).reason == "credential revoked"
    with pytest.raises(ValueError):
        shop.load_revocations(*old_list)                    # still refuses to go backwards
    shop.load_revocations(*issuer.revocation_list(NOW))     # the restored issuer keeps counting up
    assert check(other).reason == "credential revoked"


def test_expired_ids_leave_the_revocation_list(world):
    issuer, wallet, _ = world
    card = wallet.credential
    issuer.revoke(card.cred_id, card.expires)
    count = lambda now: len(cbor2.loads(issuer.revocation_list(now)[0])["revoked"])
    assert count(card.expires) == 1          # kept a little longer, in case a shop's clock is slow
    assert count(card.expires + 86400) == 0


def test_old_revocation_list_cannot_replace_a_new_one(world):
    issuer, _, shop = world
    old = issuer.revocation_list(NOW)
    shop.load_revocations(*issuer.revocation_list(NOW + 10))
    with pytest.raises(ValueError):
        shop.load_revocations(*old)


def test_list_order_does_not_depend_on_the_clock(world):
    issuer, wallet, shop = world
    old = issuer.revocation_list(NOW)
    issuer.revoke(wallet.credential.cred_id, wallet.credential.expires)
    shop.load_revocations(*issuer.revocation_list(NOW))  # same second, newer list
    with pytest.raises(ValueError):
        shop.load_revocations(*old)
    shop.load_revocations(*issuer.revocation_list(NOW + 10**6))  # issuer clock was fast
    shop.load_revocations(*issuer.revocation_list(NOW))          # corrected list still loads
    result = shop.verify(wallet.present(shop.request(["age_over_18"], NOW), NOW), NOW)
    assert result.reason == "credential revoked"


def test_fake_revocation_list_fails(world):
    with pytest.raises(Exception):
        world[2].load_revocations(*Issuer().revocation_list(NOW))


def test_missing_or_stale_revocation_list_fails_closed(world):
    issuer, wallet, shop = world
    fresh = open_shop(issuer, "New Shop")
    assert not fresh.verify(wallet.present(fresh.request(["age_over_18"], NOW), NOW), NOW).ok
    later = NOW + 2 * 86400
    result = shop.verify(wallet.present(shop.request(["age_over_18"], later), later), later)
    assert result.reason == "revocation list missing or out of date"


def test_expired_credential_and_request_fail(world):
    issuer, wallet, shop = world
    code = wallet.present(shop.request(["age_over_18"], NOW), NOW)
    assert shop.verify(code, NOW + 121).reason == "request expired"
    later = NOW + 31 * 86400
    shop.permit = issuer.register(shop.name, shop.public_bytes, ALL, later)  # shop renewed its permit
    shop.load_revocations(*issuer.revocation_list(later))
    result = shop.verify(wallet.present(shop.request(["age_over_18"], later), later), later)
    assert result.reason == "credential expired or not yet valid"


def test_slightly_slow_clocks_still_work(world):
    _, wallet, shop = world
    slow = NOW - 60
    assert shop.verify(wallet.present(shop.request(["age_over_18"], slow), slow), slow).ok
    assert "not yet valid" in refusal(wallet, shop.request(["age_over_18"], slow - 1), slow - 1)


def test_shop_clock_cannot_go_back_before_its_newest_list(world):
    issuer, wallet, shop = world
    shop.load_revocations(*issuer.revocation_list(NOW + 40 * 86400))  # the ID has expired by now
    result = shop.verify(wallet.present(shop.request(["age_over_18"], NOW), NOW), NOW)
    assert result.reason == "shop clock is behind the newest revocation list"


def test_many_open_requests_do_not_slow_a_check(world, monkeypatch):
    import proofqr.verifier as module
    _, wallet, shop = world
    for _ in range(500):
        shop.request(["age_over_18"], NOW)
    code, tried, original = wallet.present(shop.request(["age_over_18"], NOW), NOW), [], module.proof_message
    monkeypatch.setattr(module, "proof_message", lambda *a: tried.append(1) or original(*a))
    assert shop.verify(code, NOW).ok and len(tried) == 1


def test_swapped_disclosure_fails(world):
    _, wallet, shop = world
    code = wallet.present(shop.request(["age_over_18"], NOW), NOW)
    swapped = rebuild(code, disclosed=dumps([wallet.credential.disclosures["age_over_60"]]))
    assert not shop.verify(swapped, NOW).ok


def test_every_single_bit_flip_is_rejected(world):
    _, wallet, shop = world
    code = wallet.present(shop.request(["age_over_18"], NOW), NOW)
    raw = dumps(unpack("PQP1:", code))
    accepted = 0
    for bit in range(len(raw) * 8):
        damaged = bytearray(raw)
        damaged[bit // 8] ^= 1 << (bit % 8)
        try:
            obj = cbor2.loads(bytes(damaged))
            accepted += shop.verify(pack("PQP1:", obj), NOW).ok
        except Exception:
            pass  # could not even be decoded or re-encoded
    assert accepted == 0
    assert shop.verify(code, NOW).ok  # the untouched one still works


@pytest.mark.parametrize("junk", ["", "hello", "PQP1:", "PQP1:!!!!", "PQP1:" + "A" * 5000, None])
def test_junk_is_rejected_without_crashing(world, junk):
    assert not world[2].verify(junk, NOW).ok


def test_decompression_bomb_is_rejected(world):
    assert not world[2].verify(pack("PQP1:", [b"\0" * 1_000_000] * 4), NOW).ok


def test_qr_image_round_trip(world, tmp_path):
    cv2 = pytest.importorskip("cv2")
    import segno
    _, wallet, shop = world
    code = wallet.present(shop.request(["age_over_18"], NOW), NOW)
    path = str(tmp_path / "p.png")
    segno.make(code, error="l", micro=False).save(path, scale=8, border=4)
    # The plain QRCodeDetector fails to read about 1 in 100 valid codes, so use the ArUco-based one.
    text, _, _ = cv2.QRCodeDetectorAruco().detectAndDecode(cv2.imread(path))
    assert text == code and shop.verify(text, NOW).ok


# --- shop permits: the wallet protects the holder ---------------------------

def refusal(wallet, request, now=NOW):
    """The wallet must refuse to answer; returns its reason."""
    with pytest.raises(ValueError) as error:
        wallet.present(request, now)
    return str(error.value)


def test_wallet_shows_the_name_from_the_permit(world):
    _, wallet, shop = world
    shop.name = "Income Tax Office"  # a shop cannot rename itself
    assert wallet.read_request(shop.request(["age_over_18"], NOW), NOW)["aud"] == "City Cinema"


def test_shop_asking_for_too_much_is_refused(world):
    issuer, wallet, _ = world
    cinema = open_shop(issuer, "Small Cinema", ["age_over_18"])
    assert "no permission to ask for: name" in refusal(
        wallet, cinema.request(["age_over_18", "name"], NOW))
    wallet.present(cinema.request(["age_over_18"], NOW), NOW)  # the permitted question still works


def test_shop_with_home_made_permit_is_refused(world):
    issuer, wallet, _ = world
    fake = Verifier("City Cinema", issuer.public_key)
    fake.permit = Issuer().register("City Cinema", fake.public_bytes, ALL, NOW)
    assert "not registered" in refusal(wallet, fake.request(["name"], NOW))


def test_copied_permit_is_useless_without_the_shop_key(world):
    issuer, wallet, shop = world
    fake = Verifier("City Cinema", issuer.public_key)
    fake.permit = shop.permit
    assert "not registered" in refusal(wallet, fake.request(["name"], NOW))


@pytest.mark.parametrize("claims", [
    [], ["age_over_18", "age_over_18"], {"age_over_18": 1}, "age_over_18", [["age_over_18"]], None])
def test_wallet_refuses_a_request_without_a_clear_question(world, claims):
    _, wallet, shop = world  # signed by hand, since a dishonest shop would skip its own checks
    body = dumps({"nonce": b"n" * 16, "claims": claims})
    refusal(wallet, pack("PQR1:", [*shop.permit, body, shop._key.sign(REQUEST_LABEL + body)]))


def test_expired_permit_is_refused(world):
    _, wallet, shop = world
    later = NOW + 30 * 86400
    assert "permit expired" in refusal(wallet, shop.request(["age_over_18"], later), later)


def test_shop_without_permit_cannot_make_a_request(world):
    with pytest.raises(ValueError):
        Verifier("No Permit", world[0].public_key).request(["age_over_18"], NOW)


def test_issuer_refuses_weak_and_junk_keys(world):
    issuer = world[0]
    flipped = [k[:31] + bytes([k[31] | 0x80]) for k in WEAK_KEYS]  # same points, sign bit set
    for key in [*WEAK_KEYS, *flipped, b"junk", b"", None]:
        with pytest.raises(ValueError):
            issuer.issue("X", date(2000, 1, 1), "Goa", key, NOW)
        with pytest.raises(ValueError):
            issuer.register("X", key, ALL, NOW)


def test_every_single_bit_flip_in_a_request_is_refused(world):
    _, wallet, shop = world
    raw = dumps(unpack("PQR1:", shop.request(["age_over_18"], NOW)))
    checked = 0
    for bit in range(len(raw) * 8):
        damaged = bytearray(raw)
        damaged[bit // 8] ^= 1 << (bit % 8)
        try:
            code = pack("PQR1:", cbor2.loads(bytes(damaged)))
        except Exception:
            continue  # could not even be decoded or re-encoded
        refusal(wallet, code)
        checked += 1
    assert checked > 1000


@pytest.mark.parametrize("junk", ["", "hello", "PQR1:", "PQR1:!!!!", "PQP1:ABC", None])
def test_junk_request_is_refused_cleanly(world, junk):
    refusal(world[1], junk)


def test_web_demo_flow_and_attacks():
    from fastapi.testclient import TestClient
    from app import app
    with TestClient(app) as client:
        assert client.get("/").status_code == 200
        r = client.post("/api/issue", json={"name": "Asha", "dob": "2000-05-17", "state": "Goa"})
        assert r.status_code == 200
        r = client.post("/api/request", json={"claims": ["age_over_18"]}).json()
        assert r["claims"] == ["age_over_18"]
        p = client.post("/api/present", json={"code": r["code"]}).json()
        v = client.post("/api/verify", json={"code": p["code"]}).json()
        assert v["ok"] and v["satisfied"] and v["claims"] == {"age_over_18": True}
        client.post("/api/issue", json={"name": "Child", "dob": f"{date.today().year - 10}-01-01",
                                        "state": "Goa"})
        r = client.post("/api/request", json={"claims": ["age_over_18"]}).json()
        p = client.post("/api/present", json={"code": r["code"]}).json()
        v = client.post("/api/verify", json={"code": p["code"]}).json()
        assert v["ok"] and not v["satisfied"]
        for attack in ("replay", "change_age", "fake_issuer", "stolen_card", "revoked",
                       "fake_shop", "greedy_shop"):
            r = client.post(f"/api/attack/{attack}").json()
            assert r["ok"] is False, attack
        r = client.post("/api/request", json={"claims": ["name"]}).json()
        assert "no permission" in r["refused"]
        assert client.post("/api/present", json={"code": r["code"]}).status_code == 403
        assert client.post("/api/issue", json={"name": "A", "dob": "x", "state": "G"}).status_code == 422


def test_later_request_cannot_replace_the_one_the_holder_approved():
    from fastapi.testclient import TestClient
    from app import app
    with TestClient(app) as client:
        client.post("/api/issue", json={"name": "Asha", "dob": "2000-05-17", "state": "Goa"})
        seen = client.post("/api/request", json={"claims": ["age_over_18"]}).json()
        client.post("/api/request", json={"claims": ["age_over_18", "age_over_60"]})  # arrives later
        p = client.post("/api/present", json={"code": seen["code"]}).json()
        v = client.post("/api/verify", json={"code": p["code"]}).json()
        assert v["ok"] and v["claims"] == {"age_over_18": True}
        assert client.post("/api/present").status_code == 422  # must say which request
