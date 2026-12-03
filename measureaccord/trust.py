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


def delegation_cap(edge):
    """The 转授上限 declared on one recognition edge.

    The cap bounds how many further recognition edges may be relayed through
    this edge's issuer.  A missing (or null) cap means unlimited, preserving
    the baseline fully-transitive recognition behaviour.  A cap of zero makes
    the edge *direct-only*: it still authorizes its own issuer, but it cannot
    carry trust to a third issuing party reached through additional edges.
    """
    value = edge.get("delegation_limit")
    if value is None:
        return None
    return int(value)


class Trust:
    def __init__(self, snapshot, acceptor, dimension, at, budget):
        self.acceptor = acceptor
        self.revoked = defaultdict(list)
        for record in snapshot.records["revocations"].values():
            if record["effective_at"] <= at:
                self.revoked[(record["target_kind"], record["target"])].append(record["id"])

        self.edges = defaultdict(list)
        self.edge_by_id = {}
        for record in snapshot.records["recognitions"].values():
            if (record["dimension"] == dimension and within(record, at)
                    and not self.revocation_ids("recognitions", record["id"])):
                self.edges[record["acceptor"]].append(record)
                self.edge_by_id[record["id"]] = record

        # Enumerate every simple recognition path from the assessing acceptor.
        # Paths are enumerated in full (caps only filter them afterwards) so a
        # capped first route can never hide a compliant route found later.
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

    def route_report(self, path):
        """Evaluate one recognition path against each edge's delegation cap.

        For edge ``path[i]`` the suffix ``len(path) - 1 - i`` counts the further
        recognition hops relayed through that edge's issuer.  The path is
        compliant only when every edge that declares a cap allows its suffix.
        """
        edges = [self.edge_by_id[edge_id] for edge_id in path]
        violations = []
        for index, edge in enumerate(edges):
            cap = delegation_cap(edge)
            required_hops = len(path) - 1 - index
            if cap is not None and required_hops > cap:
                violations.append({
                    "edge": edge["id"],
                    "acceptor": edge["acceptor"],
                    "issuer": edge["issuer"],
                    "delegation_limit": cap,
                    "required_hops": required_hops,
                })
        # Intermediate labs (everything except the final issuer) are the relays
        # that carry trust across this path.
        relays = [edge["issuer"] for edge in edges[:-1]]
        limits = [
            {"edge": edge["id"], "delegation_limit": delegation_cap(edge)}
            for edge in edges
            if delegation_cap(edge) is not None
        ]
        declared = [item["delegation_limit"] for item in limits]
        return {
            "path": list(path),
            "compliant": not violations,
            # A zero-hop path is the acceptor's own certificate; a one-edge path
            # is a direct recognition (直认).  Two or more edges use a relay and
            # therefore rely on 转授见证.
            "delegated": len(path) >= 2,
            "delegation_hops": max(0, len(path) - 1),
            "relays": relays,
            "relay": relays[0] if relays else None,
            "limits": limits,
            "governing_limit": min(declared) if declared else None,
            "violations": violations,
        }

    def routes_for(self, issuer):
        return [self.route_report(path) for path in self.recognition_paths(issuer)]
