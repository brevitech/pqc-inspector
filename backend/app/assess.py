"""Turn handshake results into findings that use the shared rule ids."""
from __future__ import annotations

import json
import pathlib
from datetime import datetime, timezone
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa

from .tls_probe import HYBRID_GROUPS, ProbeSet
from .target import Target

RULES_DIR = pathlib.Path(__file__).resolve().parents[2] / "shared" / "rules"
if not RULES_DIR.exists():  # inside the container the rules are copied next to the app
    RULES_DIR = pathlib.Path(__file__).resolve().parents[1] / "shared" / "rules"


def load_rule_ids() -> set[str]:
    ids: set[str] = set()
    for name in ("crypto-rules.json", "tls-checks.json"):
        ids |= {r["id"] for r in json.loads((RULES_DIR / name).read_text())["rules"]}
    return ids


RULESET_VERSION = json.loads((RULES_DIR / "crypto-rules.json").read_text())["rulesetVersion"]

# OIDs for PQ signature algorithms (FIPS 204 / 205).
PQ_SIG_OIDS = {
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
    **{f"2.16.840.1.101.3.4.3.{n}": "SLH-DSA" for n in range(20, 32)},
}
VERSION_LABEL = {"tls1_3": "TLS 1.3", "tls1_2": "TLS 1.2", "tls1_1": "TLS 1.1", "tls1": "TLS 1.0"}


def describe_cert(pem: str) -> dict[str, Any]:
    cert = x509.load_pem_x509_certificate(pem.encode())
    key = cert.public_key()
    info: dict[str, Any] = {
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "notAfter": cert.not_valid_after_utc.isoformat(),
        "signatureAlgorithm": PQ_SIG_OIDS.get(cert.signature_algorithm_oid.dotted_string)
        or getattr(cert.signature_algorithm_oid, "_name", cert.signature_algorithm_oid.dotted_string),
    }
    try:
        h = cert.signature_hash_algorithm
        info["signatureHash"] = h.name if h else None
    except Exception:  # noqa: BLE001 - unsupported/unknown algorithms
        info["signatureHash"] = None
    if isinstance(key, rsa.RSAPublicKey):
        info.update(keyType="RSA", keySize=key.key_size)
    elif isinstance(key, ec.EllipticCurvePublicKey):
        info.update(keyType="ECDSA", keySize=key.curve.key_size, curve=key.curve.name)
    elif isinstance(key, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
        info.update(keyType="EdDSA", keySize=256 if isinstance(key, ed25519.Ed25519PublicKey) else 456)
    elif isinstance(key, dsa.DSAPublicKey):
        info.update(keyType="DSA", keySize=key.key_size)
    else:
        oid = cert.public_key_algorithm_oid.dotted_string
        info.update(keyType=PQ_SIG_OIDS.get(oid, f"OID {oid}"), keySize=None)
    return info


def is_hybrid(group: str | None) -> bool:
    return bool(group) and "mlkem" in group.lower()


def assess(t: Target, p: ProbeSet) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    loc = t.key

    def add(rule_id: str, evidence: str) -> None:
        findings.append(
            {"ruleId": rule_id, "file": loc, "line": 0, "column": 0, "evidence": evidence, "confidence": "high", "inComment": False}
        )

    supported = {v: hs.ok for v, hs in p.versions.items()}
    hybrid_ok = [g for g, hs in p.hybrid.items() if hs.ok]
    d = p.default

    # Protocol versions
    if supported.get("tls1") or supported.get("tls1_1"):
        add("TLS-LEGACY", "Server accepts " + ", ".join(VERSION_LABEL[v] for v in ("tls1", "tls1_1") if supported.get(v)))
    if supported.get("tls1_2"):
        add("TLS-12", "Server accepts TLS 1.2")
    if supported.get("tls1_3"):
        add("TLS-13", "Server accepts TLS 1.3")
    elif d.ok:
        add("TLS-NO-TLS13", "TLS 1.3 handshake refused")

    # Key exchange
    if d.ok and is_hybrid(d.group):
        add("HYBRID-TLS-GROUP", f"Negotiated {d.group} with a PQ-capable client offer")
    elif hybrid_ok:
        add("TLS-PQ-NOT-PREFERRED", f"Accepts {', '.join(hybrid_ok)} only when offered alone; default negotiated {d.group or 'a classical group'}")
        add("HYBRID-TLS-GROUP", f"Hybrid groups accepted: {', '.join(hybrid_ok)}")
    elif d.ok and all(hs.error == "unsupported by local OpenSSL" for hs in p.hybrid.values()):
        pass  # scanner cannot offer ML-KEM; build_result adds a warning instead of a false verdict
    elif d.ok:
        add("TLS-NO-PQ-KEX", f"Negotiated {d.group or 'classical key exchange'} ({d.protocol}, {d.cipher}); no hybrid ML-KEM group accepted")
    if d.ok and d.cipher and d.cipher.startswith(("AES", "DES", "RC4")) and "-" in d.cipher and not d.cipher.startswith("TLS_"):
        add("TLS-RSA-KEX", f"Default cipher {d.cipher} uses static RSA key exchange")

    # Certificate
    cert: dict[str, Any] | None = None
    if d.leaf_pem:
        try:
            cert = describe_cert(d.leaf_pem)
        except Exception as e:  # noqa: BLE001
            cert = {"error": f"could not parse certificate: {e}"}
    if cert and "keyType" in cert:
        kt, ks = cert["keyType"], cert.get("keySize")
        desc = f"{kt}{f' {ks}-bit' if ks else ''}{' ' + cert['curve'] if cert.get('curve') else ''}, signed with {cert['signatureAlgorithm']}"
        if kt == "RSA":
            add("CERT-RSA", desc)
        elif kt in ("ECDSA", "EdDSA", "DSA"):
            add("CERT-ECDSA", desc)
        elif kt.startswith(("ML-DSA", "SLH-DSA")):
            add("CERT-PQC", desc)
        if (kt == "RSA" and ks and ks < 2048) or (kt == "ECDSA" and ks and ks < 256):
            add("CERT-WEAK-KEY", desc)
        if (cert.get("signatureHash") or "").lower() in ("sha1", "md5"):
            add("CERT-WEAK-SIG", desc)
    if d.ok and d.verify_code not in (None, 0):
        add("CERT-INVALID", f"Verification failed: {d.verify_text} (code {d.verify_code})")

    tls = {
        "host": t.host,
        "port": t.port,
        "ip": t.ip,
        "reachable": d.ok or any(supported.values()),
        "negotiated": {"protocol": d.protocol, "cipher": d.cipher, "group": d.group} if d.ok else None,
        "protocols": {VERSION_LABEL[v]: ok for v, ok in supported.items()},
        "hybridGroups": {g: hs.ok for g, hs in p.hybrid.items()},
        "certificate": cert,
        "verify": {"code": d.verify_code, "text": d.verify_text} if d.ok else None,
        "errors": sorted({hs.error for hs in [d, *p.hybrid.values(), *p.versions.values()] if hs.error and hs.error != "handshake failed"}),
    }
    return {"findings": findings, "tls": tls}


def build_result(t: Target, p: ProbeSet, started: datetime, duration_ms: int) -> dict[str, Any]:
    a = assess(t, p)
    warnings: list[str] = []
    if not a["tls"]["reachable"]:
        warnings.append("Could not complete a TLS handshake with this host on any protocol version.")
    if "unsupported by local OpenSSL" in a["tls"]["errors"]:
        warnings.append("The scanner's OpenSSL does not support some probes; hybrid PQ results may be incomplete.")
    return {
        "source": {"kind": "tls", "label": t.key},
        "startedAt": started.astimezone(timezone.utc).isoformat().replace("+00:00", "Z"),
        "rulesetVersion": RULESET_VERSION,
        "findings": a["findings"],
        "skipped": [],
        "warnings": warnings,
        "stats": {"filesScanned": 0, "bytesScanned": 0, "filesSkipped": 0, "durationMs": duration_ms},
        "tls": a["tls"],
    }


