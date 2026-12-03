import json
import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from measureaccord.api import Server


EXAMPLE = json.loads(
    (Path(__file__).resolve().parents[1] / "examples" / "temperature.json").read_text(encoding="utf-8")
)


class HTTPScenarios(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.database = Path(self.temp.name) / "catalog.sqlite"
        self.start()
        for entry in EXAMPLE["records"]:
            self.assertEqual(self.call(entry["resource"], entry["body"])[0], 201)

    def start(self):
        self.server = Server(("127.0.0.1", 0), self.database)
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.02})
        self.thread.start()
        self.addCleanup(self.stop, self.server, self.thread)

    @staticmethod
    def stop(server, thread):
        if thread.is_alive():
            server.shutdown()
            thread.join(timeout=3)
            server.server_close()

    def call(self, route, body=None, raw=None):
        data = json.dumps(body).encode("utf-8") if body is not None else raw
        headers = {"Content-Type": "application/json"} if data is not None else {}
        request = Request(f"http://127.0.0.1:{self.server.server_port}/{route}", data, headers)
        try:
            response = urlopen(request, timeout=5)
        except HTTPError as exc:
            response = exc
        with response:
            return response.status, json.load(response)

    def preview(self, **changes):
        status, result = self.call("assessments/preview", {**EXAMPLE["query"], **changes})
        self.assertEqual(status, 200)
        return result

    def test_duplicate_issuance_and_replay_after_backdated_partial_revocation(self):
        self.assertEqual(self.call("health"), (200, {"status": "ok"}))
        preview = self.preview()
        self.assertEqual(preview["status"], "MULTIPLE_PATHS")
        self.assertEqual([p["certificates"] for p in preview["paths"]],
                         [["P-BENCH", "B-REF"], ["P-DIRECT"]])
        self.assertEqual(preview["observed"]["value"], "293.15")
        self.assertEqual(preview["observed"]["standard_uncertainty"], "0.05")
        self.assertEqual(preview["paths"][0]["steps"][0]["output"]["value"], "293.25")
        self.assertEqual(preview["paths"][1]["steps"][0]["recognition_paths"],
                         [["review-transfer", "transfer-reference"]])
        status, proof = self.call("proofs", EXAMPLE["query"])
        self.assertEqual(status, 201)
        self.assertEqual(proof["assessment"], preview)
        self.assertEqual(self.call("proofs", EXAMPLE["query"]), (201, proof))

        self.assertEqual(self.call("revocations", EXAMPLE["revocation"])[0], 201)
        current = self.preview()
        self.assertEqual(current["status"], "UNIQUE_PATH")
        self.assertEqual(current["paths"][0]["certificates"], ["P-DIRECT"])
        self.assertIn(
            {"prefix": [], "certificate": "P-BENCH", "reason": "certificate_revoked",
             "revocations": ["withdraw-bench"]},
            current["rejections"],
        )
        self.assertGreater(current["cutoff"], proof["assessment"]["cutoff"])

        self.stop(self.server, self.thread)
        self.start()
        self.assertEqual(self.call(f"proofs/{proof['id']}"), (200, proof))
        status, verified = self.call(f"proofs/{proof['id']}/verify")
        self.assertEqual(status, 200)
        self.assertTrue(verified["digest_matches"])
        self.assertTrue(verified["replay_matches"])
        self.assertTrue(verified["valid"])

    def test_withdrawn_recognition_and_cutoff_boundary(self):
        revocation = {
            "id": "withdraw-recognition", "target_kind": "recognitions",
            "target": "transfer-reference", "effective_at": "2026-06-02T00:00:00Z",
            "reason": "Scope expired early.",
        }
        self.assertEqual(self.call("revocations", revocation)[0], 201)
        self.assertEqual(self.preview(at="2026-06-01T23:59:59.999999Z")["status"], "MULTIPLE_PATHS")
        result = self.preview()
        self.assertEqual(result["status"], "NO_EVIDENCE")
        self.assertIn({"prefix": ["P-BENCH"], "certificate": "B-REF",
                       "reason": "issuer_not_recognized"}, result["rejections"])
        self.assertEqual(self.preview(at="2026-06-01T07:59:59Z")["reason"],
                         "reading_not_yet_observed")
        expired = self.preview(at="2027-01-01T00:00:00Z")
        self.assertEqual(expired["status"], "NO_EVIDENCE")
        self.assertEqual({item["reason"] for item in expired["rejections"]},
                         {"certificate_outside_validity"})

    def test_envelope_boundaries_and_cycle(self):
        reading = next(entry["body"] for entry in EXAMPLE["records"] if entry["resource"] == "readings")
        for key, uncertainty in (("at-boundary", "0.01"), ("crosses-boundary", "0.02")):
            self.assertEqual(self.call("readings", {**reading, "id": key, "value": "-29.99",
                                                    "standard_uncertainty": uncertainty})[0], 201)
        self.assertEqual(self.preview(reading="at-boundary")["status"], "UNIQUE_PATH")
        self.assertEqual(self.preview(reading="crosses-boundary")["status"], "NO_EVIDENCE")
        bench = next(entry["body"] for entry in EXAMPLE["records"]
                     if entry["body"]["id"] == "P-BENCH")
        self.assertEqual(self.call("certificates", {**bench, "id": "cycle", "source": "bench",
                                                     "target": "probe"})[0], 201)
        self.assertEqual(len(self.preview()["paths"]), 2)

    def test_bad_input_conflict_and_length_units(self):
        self.assertEqual(self.call("labs", raw=b'{"id":"a","id":"b","name":"x"}')[0], 400)
        self.assertEqual(self.call("labs", {"id": "review", "name": "Duplicate"})[0], 409)
        self.assertEqual(self.call("instruments", {"id": "missing", "lab": "unknown", "unit": "m",
                                                   "min": "0", "max": "1"})[0], 404)
        for key in ("caliper", "block"):
            self.assertEqual(self.call("instruments", {"id": key, "lab": "review", "unit": "mm",
                                                      "min": "0", "max": "30"})[0], 201)
        cert = {"id": "c-length", "source": "caliper", "target": "block", "issuer": "review",
                "input_unit": "cm", "output_unit": "um", "min": "1", "max": "2",
                "scale": "-1", "offset": "0.03", "standard_uncertainty": "40",
                "from": "2026-01-01T00:00:00Z", "until": "2027-01-01T00:00:00Z"}
        self.assertEqual(self.call("certificates", cert)[0], 201)
        reading = {"id": "read-length", "instrument": "caliper", "unit": "mm", "value": "15",
                   "standard_uncertainty": "0.03", "observed_at": "2026-06-01T08:00:00Z"}
        self.assertEqual(self.call("readings", reading)[0], 201)
        self.assertEqual(self.call("readings", {**reading, "id": "bad", "unit": "K"})[0], 400)
        decision = self.preview(reading="read-length", target="block")
        self.assertEqual(decision["canonical_unit"], "m")
        self.assertEqual(decision["status"], "UNIQUE_PATH")
        self.assertEqual(decision["paths"][0]["result"],
                         {"value": "0.015", "standard_uncertainty": "0.000050",
                          "min": "0.014950", "max": "0.015050"})

    def test_verifier_distinguishes_tampered_output(self):
        _, proof = self.call("proofs", EXAMPLE["query"])
        proof["assessment"]["status"] = "UNIQUE_PATH"
        with sqlite3.connect(self.database) as db:
            db.execute("UPDATE proofs SET body = ? WHERE id = ?", (json.dumps(proof), proof["id"]))
        status, result = self.call(f"proofs/{proof['id']}/verify")
        self.assertEqual(status, 200)
        self.assertFalse(result["digest_matches"])
        self.assertFalse(result["replay_matches"])
        self.assertFalse(result["valid"])
