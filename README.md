# `nbrain-croissant-scitt-provenance`

**2026 Agentic Data & Supply-Chain Infrastructure: MLCommons Croissant 1.1 (`W3C PROV-O`), IETF `SCITT` Merkle Transparency Receipts & HTTP `402` (`x402`) Micro-Settlement Verifier + MCP Server**

- **Maintainer**: [Eng. Nadeem Mohamed Badr El-Din](https://nadeembadr.com/) (`ORCID: 0009-0005-5836-2631`) · [NBrain (`nbra.in`)](https://nbra.in/)

## Standards Implemented
1. **MLCommons Croissant `1.1` (`http://mlcommons.org/croissant/1.1`)**: Generates schema-validated JSON-LD dataset descriptors with SHA-256 `cr:FileObject` digests, `cr:RecordSet` column types, and **W3C `PROV-O`** (`prov:wasGeneratedBy`, `prov:wasAttributedTo`) lineage.
2. **IETF `SCITT` / RFC 9162 Transparency Log**: Domain-separated SHA-256 Merkle tree (`0x00` leaf prefix, `0x01` interior node prefix) issuing verifiable audit inclusion receipts for ML datasets, SBOMs, and clinical weights.
3. **HTTP `402 Payment Required` (`x402`)**: Exact `Decimal` machine-to-machine payment challenge descriptors and HMAC-SHA256 settlement receipt verification.
