"""Measures verification time and QR size. Run: python benchmark.py"""
import statistics
import time
from datetime import date

import segno

from proofqr.codec import unpack
from proofqr.holder import Wallet
from proofqr.issuer import Issuer
from proofqr.verifier import Verifier

N, now = 5000, int(time.time())
issuer = Issuer()
wallet = Wallet(issuer.public_key)
wallet.credential = issuer.issue("Asha Rao", date(2000, 5, 17), "Karnataka", wallet.public_bytes, now)
shop = Verifier("City Cinema", issuer.public_key)
shop.permit = issuer.register(shop.name, shop.public_bytes, ["age_over_18"], now)
shop.load_revocations(*issuer.revocation_list(now))
times = []
for _ in range(N):
    request = shop.request(["age_over_18"], now)
    code = wallet.present(request, now)
    start = time.perf_counter()
    assert shop.verify(code, now).ok
    times.append((time.perf_counter() - start) * 1000)
q = segno.make(code, error="l", micro=False)
print(f"verifications: {N}  median: {statistics.median(times):.3f} ms  "
      f"p99: {statistics.quantiles(times, n=100)[98]:.3f} ms")
print(f"request: {len(request)} characters, QR version "
      f"{segno.make(request, error='l', micro=False).designator}")
print(f"proof: {sum(map(len, unpack('PQP1:', code)))} bytes, {len(code)} characters, QR version {q.designator}")
