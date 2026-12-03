"""Issue and independently replay a decision at its recorded-time cutoff."""

import hashlib
import hmac
import json

from . import assessment
from .catalog import Missing, encode, identifier


PROTOCOL = "measureaccord-proof/v1"


def digest(body):
    return hashlib.sha256(encode(body).encode("ascii")).hexdigest()


class Proofs:
    def __init__(self, catalog):
        self.catalog = catalog

    def preview(self, payload):
        query = assessment.request(payload)
        with self.catalog.transaction() as db:
            return assessment.evaluate(self.catalog.snapshot(db), query)

    def issue(self, payload):
        query = assessment.request(payload)
        with self.catalog.transaction(write=True) as db:
            result = assessment.evaluate(self.catalog.snapshot(db), query)
            content = {"protocol": PROTOCOL, "assessment": result}
            key = digest(content)
            record = {"id": key, **content}
            db.execute("INSERT INTO proofs(id, body) VALUES (?, ?) ON CONFLICT(id) DO NOTHING",
                       (key, encode(record)))
            return record

    @staticmethod
    def load(db, key):
        row = db.execute("SELECT body FROM proofs WHERE id = ?", (identifier(key),)).fetchone()
        if row is None:
            raise Missing(f"proofs/{key}")
        return json.loads(row[0])

    def get(self, key):
        with self.catalog.transaction() as db:
            return self.load(db, key)

    def verify(self, key):
        with self.catalog.transaction() as db:
            stored = self.load(db, key)
            result = stored["assessment"]
            expected = digest({"protocol": stored["protocol"], "assessment": result})
            valid_digest = hmac.compare_digest(key, expected) and stored["id"] == key
            replay_match = False
            if stored["protocol"] == PROTOCOL:
                snapshot = self.catalog.snapshot(db, result["cutoff"])
                replay = assessment.evaluate(snapshot, result["request"])
                replay_match = replay == result
            return {
                "id": key,
                "valid": valid_digest and replay_match,
                "digest_matches": valid_digest,
                "replay_matches": replay_match,
                "cutoff": result["cutoff"],
            }
