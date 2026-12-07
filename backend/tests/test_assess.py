import datetime
import pathlib

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from app.assess import assess, build_result, describe_cert, load_rule_ids
from app.target import Target
from app.tls_probe import Handshake, ProbeSet

T = Target("example.com", 443, "93.184.216.34")


def make_cert(key, hash_alg=hashes.SHA256()):
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "example.com")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(1).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=30)).sign(key, hash_alg)
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def probes(default, hybrid=(), versions=("tls1_3", "tls1_2")):
    return ProbeSet(
        default=default,
        hybrid={g: Handshake(ok=g in hybrid) for g in ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"]},
        versions={v: Handshake(ok=v in versions) for v in ["tls1_3", "tls1_2", "tls1_1", "tls1"]},
    )


def ids(r):
    return {f["ruleId"] for f in r["findings"]}


WEAK_PEM = (pathlib.Path(__file__).parent / "weak_rsa1024_sha1.pem").read_text()
EC_PEM = make_cert(ec.generate_private_key(ec.SECP256R1()))


def test_hybrid_negotiated():
    r = assess(T, probes(Handshake(ok=True, protocol="TLSv1.3", cipher="TLS_AES_128_GCM_SHA256", group="X25519MLKEM768", verify_code=0, leaf_pem=EC_PEM), hybrid=["X25519MLKEM768"]))
    assert {"HYBRID-TLS-GROUP", "TLS-13", "TLS-12", "CERT-ECDSA"} <= ids(r)
    assert "TLS-NO-PQ-KEX" not in ids(r) and "CERT-INVALID" not in ids(r)
    assert r["tls"]["certificate"]["curve"] == "secp256r1"


def test_classical_only_legacy_rsa():
    pem = make_cert(rsa.generate_private_key(public_exponent=65537, key_size=2048))
    r = assess(T, probes(Handshake(ok=True, protocol="TLSv1.2", cipher="ECDHE-RSA-AES128-GCM-SHA256", group="X25519", verify_code=0, leaf_pem=pem), versions=("tls1_2", "tls1_1", "tls1")))
    assert {"TLS-NO-PQ-KEX", "TLS-LEGACY", "TLS-NO-TLS13", "CERT-RSA"} <= ids(r)
    assert r["tls"]["certificate"]["keySize"] == 2048


def test_pq_supported_not_preferred_and_invalid_cert():
    r = assess(T, probes(Handshake(ok=True, protocol="TLSv1.3", cipher="TLS_AES_128_GCM_SHA256", group="X25519", verify_code=18, verify_text="self-signed certificate"), hybrid=["X25519MLKEM768"]))
    assert {"TLS-PQ-NOT-PREFERRED", "HYBRID-TLS-GROUP", "CERT-INVALID"} <= ids(r)


def test_static_rsa_cipher():
    r = assess(T, probes(Handshake(ok=True, protocol="TLSv1.2", cipher="AES128-GCM-SHA256", group=None), versions=("tls1_2",)))
    assert "TLS-RSA-KEX" in ids(r)


def test_unreachable_result():
    p = ProbeSet(default=Handshake(ok=False, error="timeout"), hybrid={}, versions={v: Handshake(ok=False, error="timeout") for v in ["tls1_3", "tls1_2", "tls1_1", "tls1"]})
    res = build_result(T, p, datetime.datetime.now(datetime.timezone.utc), 5)
    assert res["findings"] == [] and res["warnings"] and res["source"] == {"kind": "tls", "label": "example.com:443"}
    assert res["startedAt"].endswith("Z")


def test_every_emitted_rule_id_exists():
    known = load_rule_ids()
    all_ids = set()
    for d, h, v in [
        (Handshake(ok=True, protocol="TLSv1.2", cipher="AES128-SHA", group="X25519", verify_code=10, verify_text="expired", leaf_pem=WEAK_PEM), ["X25519MLKEM768"], ("tls1_2", "tls1")),
        (Handshake(ok=True, protocol="TLSv1.3", cipher="TLS_AES_128_GCM_SHA256", group="X25519MLKEM768", verify_code=0, leaf_pem=EC_PEM), ["X25519MLKEM768"], ("tls1_3",)),
        (Handshake(ok=True, protocol="TLSv1.2", cipher="ECDHE-RSA-AES128-GCM-SHA256", group="X25519", verify_code=0), [], ("tls1_2",)),
    ]:
        all_ids |= ids(assess(T, probes(d, h, v)))
    assert {"CERT-WEAK-KEY", "CERT-WEAK-SIG", "CERT-INVALID", "TLS-PQ-NOT-PREFERRED"} <= all_ids
    assert all_ids <= known, all_ids - known


def test_describe_cert_rsa():
    info = describe_cert(make_cert(rsa.generate_private_key(public_exponent=65537, key_size=2048)))
    assert info["keyType"] == "RSA" and info["signatureHash"] == "sha256"


def test_no_false_verdict_when_scanner_lacks_mlkem():
    p = probes(Handshake(ok=True, protocol="TLSv1.3", cipher="TLS_AES_128_GCM_SHA256", group="X25519", verify_code=0))
    for h in p.hybrid.values():
        h.error = "unsupported by local OpenSSL"
    r = build_result(T, p, datetime.datetime.now(datetime.timezone.utc), 1)
    assert "TLS-NO-PQ-KEX" not in ids(r) and any("OpenSSL" in w for w in r["warnings"])
