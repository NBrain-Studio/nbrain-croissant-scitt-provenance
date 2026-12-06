"""MLCommons Croissant 1.1 (PROV-O), IETF SCITT Merkle Transparency Log & HTTP 402 (x402) verifier."""
from __future__ import annotations

from decimal import Decimal, ROUND_HALF_UP
import hashlib
import hmac
import json
from pathlib import Path
from typing import Any, Sequence

CROISSANT_CONTEXT = {
    "@language": "en",
    "@vocab": "https://schema.org/",
    "cr": "http://mlcommons.org/croissant/",
    "dct": "http://purl.org/dc/terms/",
    "prov": "http://www.w3.org/ns/prov#",
    "rai": "http://mlcommons.org/croissant/RAI/",
    "sc": "https://schema.org/",
    "conformsTo": "dct:conformsTo",
    "citeAs": "cr:citeAs",
    "column": "cr:column",
    "dataType": {"@id": "cr:dataType", "@type": "@vocab"},
    "extract": "cr:extract",
    "field": "cr:field",
    "fileObject": "cr:fileObject",
    "recordSet": "cr:recordSet",
    "source": "cr:source",
}


def build_croissant_1_1(
    *,
    name: str,
    description: str,
    url: str,
    license_spdx: str,
    version: str,
    files: Sequence[dict[str, Any]],
    record_sets: Sequence[dict[str, Any]],
    creator_name: str = "Eng. Nadeem Mohamed Badr El-Din",
    creator_orcid: str = "https://orcid.org/0009-0005-5836-2631",
    cite_as_doi: str | None = None,
) -> dict[str, Any]:
    """Generate an MLCommons Croissant 1.1 JSON-LD descriptor with W3C PROV-O provenance."""
    dist = []
    for f in files:
        content_bytes: bytes | None = f.get("content_bytes")
        path_val: str | None = f.get("path")
        if content_bytes is None and path_val:
            content_bytes = Path(path_val).read_bytes()
        sha = f.get("sha256") or (hashlib.sha256(content_bytes).hexdigest() if content_bytes is not None else "")
        if len(sha) != 64:
            raise ValueError(f"Valid 64-hex SHA-256 required for FileObject {f.get('id')}")
        size_b = str(len(content_bytes)) if content_bytes is not None else str(f.get("content_size_bytes", 0))
        dist.append({
            "@type": "cr:FileObject",
            "@id": f["id"],
            "name": f["id"],
            "contentUrl": f["content_url"],
            "encodingFormat": f.get("encoding_format", "text/csv"),
            "sha256": sha,
            "contentSize": f"{size_b} B",
        })
    doc: dict[str, Any] = {
        "@context": CROISSANT_CONTEXT,
        "@type": "sc:Dataset",
        "name": name,
        "description": description,
        "conformsTo": "http://mlcommons.org/croissant/1.1",
        "version": version,
        "license": f"https://spdx.org/licenses/{license_spdx}",
        "url": url,
        "creator": {
            "@type": "sc:Person",
            "@id": creator_orcid,
            "name": creator_name,
            "affiliation": {"@type": "sc:Organization", "name": "NBrain (nbra.in)", "url": "https://nbra.in/"},
        },
        "prov:wasAttributedTo": creator_orcid,
        "prov:wasGeneratedBy": {
            "@type": "prov:Activity",
            "name": "NBrain Deterministic Benchmark Synthesis & Cryptographic Verification",
        },
        "distribution": dist,
        "recordSet": list(record_sets),
    }
    if cite_as_doi:
        doc["citeAs"] = f"https://doi.org/{cite_as_doi}"
    return doc


def validate_croissant_1_1(doc: dict[str, Any]) -> tuple[bool, list[str]]:
    errors: list[str] = []
    if doc.get("@type") != "sc:Dataset":
        errors.append("@type must be sc:Dataset")
    if doc.get("conformsTo") != "http://mlcommons.org/croissant/1.1":
        errors.append("conformsTo must equal http://mlcommons.org/croissant/1.1")
    dist = doc.get("distribution", [])
    if not dist:
        errors.append("distribution must contain at least one cr:FileObject")
    file_ids = set()
    for fo in dist:
        fid = fo.get("@id")
        file_ids.add(fid)
        sha = fo.get("sha256", "")
        if len(sha) != 64:
            errors.append(f"FileObject {fid} missing 64-char sha256")
    if not doc.get("recordSet"):
        errors.append("recordSet must be non-empty")
    for rs in doc.get("recordSet", []):
        for fld in rs.get("field", []):
            ref = fld.get("source", {}).get("fileObject", {}).get("@id")
            if ref and ref not in file_ids:
                errors.append(f"Field {fld.get('@id')} references unknown FileObject {ref}")
    return (len(errors) == 0, errors)


def _leaf_hash(statement_bytes: bytes) -> bytes:
    return hashlib.sha256(bytes([0]) + statement_bytes).digest()


def _node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(bytes([1]) + left + right).digest()


class ScittTransparencyLog:
    """RFC 9162 domain-separated SHA-256 Merkle transparency log issuing IETF SCITT receipts."""

    def __init__(self, issuer_did: str = "did:web:nbra.in") -> None:
        self.issuer_did = issuer_did
        self._leaves: list[bytes] = []
        self._statements: list[dict[str, Any]] = []

    def append(self, artifact_id: str, sha256_hex: str, media_type: str = "application/json") -> int:
        stmt = {
            "issuer": self.issuer_did,
            "subject": artifact_id,
            "sha256": sha256_hex.lower(),
            "mediaType": media_type,
        }
        canonical = json.dumps(stmt, sort_keys=True, separators=(",", ":")).encode("utf-8")
        self._statements.append(stmt)
        self._leaves.append(_leaf_hash(canonical))
        return len(self._leaves) - 1

    def root_hex(self) -> str:
        if not self._leaves:
            return hashlib.sha256(b"").hexdigest()
        level = list(self._leaves)
        while len(level) > 1:
            nxt: list[bytes] = []
            for i in range(0, len(level), 2):
                if i + 1 < len(level):
                    nxt.append(_node_hash(level[i], level[i + 1]))
                else:
                    nxt.append(level[i])
            level = nxt
        return level[0].hex()

    def issue_receipt(self, index: int) -> dict[str, Any]:
        if index < 0 or index >= len(self._leaves):
            raise IndexError("Statement index out of range")
        proof: list[dict[str, str]] = []
        idx = index
        level = list(self._leaves)
        while len(level) > 1:
            if idx % 2 == 0:
                if idx + 1 < len(level):
                    proof.append({"side": "right", "hash": level[idx + 1].hex()})
            else:
                proof.append({"side": "left", "hash": level[idx - 1].hex()})
            nxt: list[bytes] = []
            for i in range(0, len(level), 2):
                if i + 1 < len(level):
                    nxt.append(_node_hash(level[i], level[i + 1]))
                else:
                    nxt.append(level[i])
            level = nxt
            idx //= 2
        return {
            "scittVersion": "1.0",
            "treeSize": len(self._leaves),
            "leafIndex": index,
            "statement": self._statements[index],
            "inclusionProof": proof,
            "treeRoot": level[0].hex(),
        }


def verify_scitt_receipt(receipt: dict[str, Any], expected_root_hex: str) -> bool:
    stmt = receipt.get("statement", {})
    canonical = json.dumps(stmt, sort_keys=True, separators=(",", ":")).encode("utf-8")
    cur = _leaf_hash(canonical)
    for step in receipt.get("inclusionProof", []):
        sib = bytes.fromhex(step["hash"])
        if step["side"] == "right":
            cur = _node_hash(cur, sib)
        elif step["side"] == "left":
            cur = _node_hash(sib, cur)
        else:
            return False
    return hmac.compare_digest(cur.hex(), expected_root_hex.lower()) and hmac.compare_digest(
        cur.hex(), receipt.get("treeRoot", "").lower()
    )


def build_x402_challenge(
    *,
    resource_uri: str,
    amount: str | Decimal,
    currency: str = "USDC",
    network: str = "eip155:8453",
    pay_to: str = "did:web:nbra.in",
) -> dict[str, Any]:
    amt = Decimal(str(amount)).quantize(Decimal("0.000001"), rounding=ROUND_HALF_UP)
    if amt <= Decimal("0"):
        raise ValueError("x402 payment amount must be positive")
    res_hash = hashlib.sha256(resource_uri.encode("utf-8")).hexdigest()
    return {
        "x402Version": 1,
        "status": 402,
        "scheme": "exact",
        "network": network,
        "asset": currency,
        "maxAmountRequired": format(amt, "f"),
        "resource": resource_uri,
        "resourceSha256": res_hash,
        "payTo": pay_to,
    }


def issue_x402_receipt(challenge: dict[str, Any], tx_hash: str, secret_key: bytes) -> dict[str, str]:
    payload = f"{challenge['resourceSha256']}:{challenge['maxAmountRequired']}:{challenge['asset']}:{tx_hash}".encode("utf-8")
    sig = hmac.new(secret_key, payload, hashlib.sha256).hexdigest()
    return {"txHash": tx_hash, "resourceSha256": challenge["resourceSha256"], "signature": sig}


def verify_x402_receipt(challenge: dict[str, Any], receipt: dict[str, str], secret_key: bytes) -> bool:
    expected = issue_x402_receipt(challenge, receipt.get("txHash", ""), secret_key)
    return hmac.compare_digest(expected["signature"], receipt.get("signature", "")) and hmac.compare_digest(
        expected["resourceSha256"], receipt.get("resourceSha256", "")
    )
