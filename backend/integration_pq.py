"""Container self-test: start a local OpenSSL 3.5 server that only accepts X25519MLKEM768
and check that the probe detects hybrid PQ key exchange. Run inside the image:
    docker run --rm IMAGE python integration_pq.py
"""
import asyncio
import subprocess
import sys
import time
from datetime import datetime, timezone

from app.assess import build_result
from app.target import Target
from app.tls_probe import probe

subprocess.run(
    ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
     "-keyout", "/tmp/k.pem", "-out", "/tmp/c.pem", "-subj", "/CN=localhost", "-days", "1"],
    check=True, capture_output=True,
)
srv = subprocess.Popen(
    ["openssl", "s_server", "-accept", "4433", "-cert", "/tmp/c.pem", "-key", "/tmp/k.pem", "-www", "-quiet", "-groups", "X25519MLKEM768:X25519"],
    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
)
time.sleep(1.5)
try:
    t = Target("127.0.0.1", 4433, "127.0.0.1")
    p = asyncio.run(probe(t))
    r = build_result(t, p, datetime.now(timezone.utc), 0)
    ids = {f["ruleId"] for f in r["findings"]}
    print(r["tls"]["negotiated"], r["tls"]["hybridGroups"], sorted(ids))
    assert r["tls"]["negotiated"]["group"] == "X25519MLKEM768", "hybrid group not negotiated"
    assert "HYBRID-TLS-GROUP" in ids and "TLS-NO-PQ-KEX" not in ids
    print("PQ integration OK")
finally:
    srv.terminate()
sys.exit(0)
