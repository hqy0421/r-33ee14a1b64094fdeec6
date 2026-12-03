"""Recognition paths and effective withdrawals for one assessment time."""

from collections import defaultdict


class ScopeLimit(Exception):
    """The evaluator cannot safely deliver a complete result."""


class SearchBudget:
    def __init__(self, limit=100_000):
        self.remaining = limit

    def visit(self, count=1):
        self.remaining -= count
        if self.remaining < 0:
            raise ScopeLimit("assessment exceeds the complete-search budget")


def within(record, at):
    return record["from"] <= at < record["until"]


class Trust:
    def __init__(self, snapshot, acceptor, dimension, at, budget):
        self.acceptor = acceptor
        self.revoked = defaultdict(list)
        for record in snapshot.records["revocations"].values():
            if record["effective_at"] <= at:
                self.revoked[(record["target_kind"], record["target"])].append(record["id"])

        self.edges = defaultdict(list)
        for record in snapshot.records["recognitions"].values():
            if (record["dimension"] == dimension and within(record, at)
                    and not self.revocation_ids("recognitions", record["id"])):
                self.edges[record["acceptor"]].append(record)

        self.paths = defaultdict(list)
        pending = [(acceptor, frozenset({acceptor}), ())]
        while pending:
            node, used, path = pending.pop()
            budget.visit()
            self.paths[node].append(path)
            for edge in self.edges[node]:
                issuer = edge["issuer"]
                if issuer not in used:
                    pending.append((issuer, used | {issuer}, (*path, edge["id"])))
        for paths in self.paths.values():
            paths.sort()

    def recognition_paths(self, issuer):
        return self.paths.get(issuer, ())

    def revocation_ids(self, kind, key):
        return sorted(self.revoked.get((kind, key), ()))
