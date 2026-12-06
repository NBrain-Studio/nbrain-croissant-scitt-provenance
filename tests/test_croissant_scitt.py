import hashlib
import unittest
from nbrain_croissant_scitt import (
    ScittTransparencyLog,
    build_croissant_1_1,
    build_x402_challenge,
    issue_x402_receipt,
    validate_croissant_1_1,
    verify_scitt_receipt,
    verify_x402_receipt,
)


class TestCroissantScitt(unittest.TestCase):
    def test_croissant_1_1_validates(self) -> None:
        raw = b"id,vat\\n1,15.00\\n"
        doc = build_croissant_1_1(
            name="NBrain MENA Tax Bench",
            description="Deterministic MENA tax vectors",
            url="https://nbra.in/",
            license_spdx="CC-BY-SA-4.0",
            version="1.0.0",
            files=[{"id": "bench.csv", "content_url": "https://nbra.in/bench.csv", "content_bytes": raw}],
            record_sets=[{
                "@type": "cr:RecordSet",
                "@id": "tax_rows",
                "field": [{"@type": "cr:Field", "@id": "tax_rows/id", "dataType": "sc:Integer", "source": {"fileObject": {"@id": "bench.csv"}}}],
            }],
            cite_as_doi="10.5281/zenodo.24880630",
        )
        ok, errs = validate_croissant_1_1(doc)
        self.assertTrue(ok, errs)

    def test_scitt_merkle_inclusion_and_tamper_detection(self) -> None:
        log = ScittTransparencyLog()
        for i in range(7):
            log.append(f"pkg-{i}", hashlib.sha256(f"payload-{i}".encode()).hexdigest())
        root = log.root_hex()
        for i in range(7):
            rcpt = log.issue_receipt(i)
            self.assertTrue(verify_scitt_receipt(rcpt, root))
            rcpt["statement"]["sha256"] = "0" * 64
            self.assertFalse(verify_scitt_receipt(rcpt, root))

    def test_x402_challenge_and_settlement(self) -> None:
        secret = b"nbrain-test-hmac-key"
        ch = build_x402_challenge(resource_uri="https://nbra.in/api/v1/dataset", amount="0.025000")
        self.assertEqual(ch["maxAmountRequired"], "0.025000")
        rcpt = issue_x402_receipt(ch, "0xabc123", secret)
        self.assertTrue(verify_x402_receipt(ch, rcpt, secret))
        rcpt["txHash"] = "0xforged"
        self.assertFalse(verify_x402_receipt(ch, rcpt, secret))


if __name__ == "__main__":
    unittest.main()
