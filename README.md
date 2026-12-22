# ProofQR

Prove one fact from a signed ID, such as "over 18", without revealing the rest. The verifier works offline, using a pinned issuer key and a cached revocation list.

This is a learning project using made-up data. It is not connected to Aadhaar or UIDAI and has not had a security review.

<img src="docs/demo.png" width="600" alt="ProofQR demo: the cinema learns only that the holder is over 18, and the wallet refuses when the cinema asks for name and date of birth">

*The cinema learns one fact. When it asks for the name and date of birth too, the wallet refuses.*

## Run it

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt
python -m uvicorn app:app --reload
```

Open http://127.0.0.1:8000, then:

```bash
python -m pytest -q --cov=proofqr --cov=app --cov-branch
python benchmark.py
```

## Run it as three separate programs

The demo above keeps every role in one program. This version splits them, so they share no memory. Use three terminals:

```bash
python -m uvicorn services.issuer_app:app --port 8001
python -m uvicorn services.wallet_app:app --port 8002
python -m uvicorn services.shop_app:app --port 8003
```

1. At the issuer (http://127.0.0.1:8001), create a wallet code and a shop code. Each works once, for 10 minutes.
2. Enter them at the wallet (http://127.0.0.1:8002) and the shop (http://127.0.0.1:8003).
3. **Stop the issuer with Ctrl+C.**
4. Create a request at the shop, scan it with the wallet, approve it, and scan the proof at the shop. It still verifies.

**Scanning.** Each page can use the camera, a photo or pasted text. On one laptop, take a phone photo of the QR on the screen, then hold the phone up to the webcam. Pictures go only to the program that served the page, on the same computer, where OpenCV reads them. Browsers allow the camera only on `localhost`, `127.0.0.1` or HTTPS.

**Single-use IDs.** The wallet collects 10 IDs at a time, each with its own key, number and salts, and uses each one once. Two shops comparing records find nothing in common. When they run out, the wallet refuses rather than reusing one. "Get fresh IDs" collects 10 more, signed for by a key that only the issuer ever sees.

**Saving.** By default nothing is written to disk, so a restart forgets everything. To keep state, set the same variable in each terminal before starting:

```powershell
$env:PROOFQR_PASSWORD = "choose-a-password"
```

Each program then keeps one encrypted file in `data/` (Scrypt and Fernet from the `cryptography` package). A wrong password stops the program and leaves the file alone.

## How it works

1. **Issue.** The issuer turns each claim into `SHA-256(salt, name, value)` and signs the list of hashes with Ed25519. The ID also contains the holder's public key.
2. **Register.** The issuer signs a permit for each verifier: its name, its public key and the only claims it may ask for.
3. **Request.** The verifier shows a signed QR with its permit, the claims it wants and a random one-time number (nonce).
4. **Present.** The wallet refuses if the permit is fake or expired, or the request goes beyond it. Otherwise, once the holder approves, it reveals only those claims with their salts, and signs the verifier's name, the nonce, the ID and the revealed claims.
5. **Verify.** The verifier checks the issuer's signature, expiry, revocation, the holder's signature, and that each claim matches a signed hash. It reports "genuine" separately from "the answer is yes", so a child's genuine ID is never shown as an approval.

The structure follows the same idea as SD-JWT selective disclosure, in a compact QR format (CBOR, zlib, base45). It does not implement that standard.

## Attacks covered by tests

| Attack | What stops it |
|---|---|
| Edit a claim | The hash is not in the signed list |
| Forge an ID | The issuer's signature fails |
| Reuse an old QR | The nonce works once |
| Use a proof at another shop | The verifier's name is signed |
| Use a stolen ID file | The holder's private key is missing |
| Use a cancelled ID | Signed revocation list |
| Block revocation updates | An out-of-date list causes rejection |
| Bring back an old revocation list | Lists are numbered, and the number can only go up |
| Set the shop's clock back to accept an expired ID | The clock may not be earlier than the newest signed list |
| Pretend to be a registered shop | The permit needs the issuer's signature, and the request needs the shop's key |
| Ask for more than allowed | The wallet compares the request with the permit |
| Ask for nothing, only to collect the ID number | The wallet refuses empty requests |
| Register a weak key that anyone can sign for | The issuer refuses the known weak keys |
| Swap the request after the holder approves | The wallet answers only the exact request that was shown |
| Guess hidden claims | A random 128-bit salt per claim |

## Limitations

- **Linkable in the one-page demo:** it uses one ID, so its number, holder key and issuer signature repeat in every proof. The separate programs use single-use IDs instead. Even then, the issuer could link visits if shops shared records with it, and cancelling someone puts all their IDs on the list at once.
- **Proves key possession, not who is present:** someone who lends their unlocked phone can pass.
- **Relay is still possible:** permits stop a shop from faking its name, but someone could show the holder a real request copied live from another shop. The holder must check that the name on screen matches where they are.
- **Permits cannot be cancelled early:** they last 30 days here, so a misbehaving shop keeps its permit until it expires.
- **Revocation is only as fresh as the cached list:** up to 24 hours here.
- **Clocks are only partly checked:** differences up to 60 seconds are allowed. A shop that stops receiving new lists could still have its clock set back.
- **Age claims are fixed at issue:** after an 18th or 60th birthday the wallet notices and asks for a new ID, which needs the issuer.
- **One issuer key:** there is no way to replace it if it leaks. A real issuer would keep it in a hardware security module and support changing keys.
- **Demo only:** the issuer's office page has no staff login, and the wallet and shop accept whatever issuer key they are given when they first enrol. The programs talk over plain HTTP on one computer.
