"""JSON-RPC 2.0 stdio MCP server for nbrain-croissant-scitt-provenance."""
from __future__ import annotations

import json
import sys
from .core import ScittTransparencyLog, build_croissant_1_1, build_x402_challenge, validate_croissant_1_1, verify_scitt_receipt

TOOLS = [
    {
        "name": "generate_croissant_metadata",
        "description": "Generate and validate an MLCommons Croissant 1.1 JSON-LD descriptor with W3C PROV-O lineage",
        "inputSchema": {
            "type": "object",
            "properties": {
                "name": {"type": "string"},
                "description": {"type": "string"},
                "url": {"type": "string"},
                "sha256": {"type": "string"},
                "file_id": {"type": "string"},
                "content_url": {"type": "string"},
            },
            "required": ["name", "description", "url", "sha256", "file_id", "content_url"],
        },
    },
    {
        "name": "mint_scitt_merkle_receipt",
        "description": "Issue and verify an IETF SCITT RFC 9162 Merkle transparency receipt for a dataset or model artifact",
        "inputSchema": {
            "type": "object",
            "properties": {
                "artifact_id": {"type": "string"},
                "sha256": {"type": "string"},
            },
            "required": ["artifact_id", "sha256"],
        },
    },
    {
        "name": "create_x402_challenge",
        "description": "Create an HTTP 402 (x402) exact Decimal machine-to-machine payment challenge descriptor",
        "inputSchema": {
            "type": "object",
            "properties": {
                "resource_uri": {"type": "string"},
                "amount": {"type": "string"},
                "currency": {"type": "string", "default": "USDC"},
            },
            "required": ["resource_uri", "amount"],
        },
    },
]


def handle_request(req: dict) -> dict | None:
    method = req.get("method")
    req_id = req.get("id")
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "nbrain-croissant-scitt-provenance", "version": "1.0.0"},
            },
        }
    if method == "notifications/initialized":
        return None
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
    if method == "tools/call":
        p = req.get("params", {})
        name = p.get("name")
        args = p.get("arguments", {})
        if name == "generate_croissant_metadata":
            doc = build_croissant_1_1(
                name=args["name"],
                description=args["description"],
                url=args["url"],
                license_spdx="CC-BY-4.0",
                version="1.0.0",
                files=[{"id": args["file_id"], "content_url": args["content_url"], "sha256": args["sha256"], "content_size_bytes": 1024}],
                record_sets=[{
                    "@type": "cr:RecordSet",
                    "@id": "records",
                    "name": "records",
                    "field": [{"@type": "cr:Field", "@id": "records/id", "dataType": "sc:Text", "source": {"fileObject": {"@id": args["file_id"]}}}],
                }],
            )
            ok, errs = validate_croissant_1_1(doc)
            out = {"valid": ok, "errors": errs, "croissant": doc}
        elif name == "mint_scitt_merkle_receipt":
            log = ScittTransparencyLog()
            idx = log.append(args["artifact_id"], args["sha256"])
            rcpt = log.issue_receipt(idx)
            out = {"verified": verify_scitt_receipt(rcpt, log.root_hex()), "receipt": rcpt}
        elif name == "create_x402_challenge":
            out = build_x402_challenge(resource_uri=args["resource_uri"], amount=args["amount"], currency=args.get("currency", "USDC"))
        else:
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Unknown tool {name}"}}
        return {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": json.dumps(out)}]}}
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Unsupported {method}"}}


def main() -> None:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        resp = handle_request(json.loads(line))
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
