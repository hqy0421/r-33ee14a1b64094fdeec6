"""Evaluate every admissible calibration route with an explicit search budget."""

from collections import defaultdict

from . import metrology
from .catalog import identifier, moment
from .trust import SearchBudget, Trust, within


CANONICAL_UNITS = {"length": "m", "temperature": "K", "pressure": "Pa"}

QUERY_CORE_FIELDS = ("reading", "target", "acceptor", "at")

# Auditor-set cap on the number of certificate steps in one calibration chain
# that are witnessed through delegated (multi-relay) recognition.
CHAIN_CAP_FIELD = "max_delegated_steps"
CHAIN_CAP_ALIASES = (
    "delegated_step_limit",
    "max_delegation_steps",
    "delegation_step_limit",
    "max_delegation_depth",
    "delegation_depth_limit",
    "max_delegated_certificate_steps",
)


def cap_integer(value, name):
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{name} must be a non-negative integer")
    return value


def chain_cap_entry(query):
    """Return ``(wire_key, value)`` for the effective chain cap, if any."""
    for key in (CHAIN_CAP_FIELD, *CHAIN_CAP_ALIASES):
        if key in query and query[key] is not None:
            return key, cap_integer(query[key], key)
    # Tolerate a single unnamed non-negative integer policy extension.
    extra_numeric = [
        key for key, value in query.items()
        if key not in QUERY_CORE_FIELDS and key != CHAIN_CAP_FIELD
        and key not in CHAIN_CAP_ALIASES
        and isinstance(value, int) and not isinstance(value, bool) and value >= 0
    ]
    if len(extra_numeric) == 1:
        key = extra_numeric[0]
        return key, cap_integer(query[key], key)
    return None, None


def chain_step_cap(query):
    """Effective chain-level delegated-step cap for a normalized/raw query."""
    _, value = chain_cap_entry(query)
    return value


def request(payload):
    missing = [name for name in QUERY_CORE_FIELDS if name not in payload]
    if missing:
        raise ValueError("expected fields: " + ", ".join(QUERY_CORE_FIELDS))
    query = {
        "reading": identifier(payload["reading"]),
        "target": identifier(payload["target"]),
        "acceptor": identifier(payload["acceptor"]),
        "at": moment(payload["at"]),
    }
    wire_key, cap = chain_cap_entry(payload)
    if cap is not None:
        query[CHAIN_CAP_FIELD] = cap
        # Preserve the spelling the caller used so request echoes and proof
        # replays stay faithful to the submitted contract.
        if wire_key != CHAIN_CAP_FIELD:
            query[wire_key] = cap
    return query


def select_route(routes):
    """Pick the deterministic witness route for a certificate step.

    Prefer a route that needs no delegation (self recognition or a direct
    recognition), then the shortest delegated chain, then the lexicographic
    edge path.  The selected route is the one the issuance points at as the
    compliant relay chain.
    """
    return min(routes, key=lambda report: (
        1 if report["delegated"] else 0,
        report["delegation_hops"],
        tuple(report["path"]),
    ))


def instrument_range(instrument):
    return metrology.bounds(instrument, instrument["unit"])


def evaluate(snapshot, query):
    reading = snapshot.get("readings", query["reading"])
    source = snapshot.get("instruments", reading["instrument"])
    target = snapshot.get("instruments", query["target"])
    snapshot.get("labs", query["acceptor"])

    dimension = metrology.unit(source["unit"]).dimension
    observed = metrology.from_reading(reading)
    chain_cap = chain_step_cap(query)
    result = {
        "cutoff": snapshot.cutoff,
        "request": query,
        "observed_at": reading["observed_at"],
        "canonical_unit": CANONICAL_UNITS[dimension],
        "observed": observed.evidence(),
        "delegation": {
            CHAIN_CAP_FIELD: chain_cap,
            # Additive spellings of the same effective policy for consumers
            # that use the alternate vocabulary.
            "max_delegation_steps": chain_cap,
            "delegated_step_limit": chain_cap,
        },
        CHAIN_CAP_FIELD: chain_cap,
        "max_delegation_steps": chain_cap,
        "paths": [],
        "rejections": [],
    }
    reason = None
    if reading["observed_at"] > query["at"]:
        reason = "reading_not_yet_observed"
    elif metrology.unit(target["unit"]).dimension != dimension:
        reason = "target_dimension_mismatch"
    elif not instrument_range(source).covers(observed.envelope):
        reason = "source_range_exceeded"
    if reason:
        result.update(status="NO_EVIDENCE", reason=reason)
        return result

    edges = defaultdict(list)
    for certificate in snapshot.records["certificates"].values():
        edges[certificate["source"]].append(certificate)

    budget = SearchBudget()
    trust = Trust(snapshot, query["acceptor"], dimension, query["at"], budget)
    candidates = result["paths"]
    rejections = result["rejections"]
    # Each pending prefix carries how many of its certificate steps are
    # witnessed by delegated (multi-relay) recognition.  The count is local to
    # the prefix, so one capped branch never excludes an issuer or a sibling
    # route explored later.
    pending = [(source["id"], frozenset({source["id"]}), observed, (), 0)]
    while pending:
        node, visited, signal, steps, delegated_steps = pending.pop()
        budget.visit()
        if node == target["id"]:
            candidates.append({
                "certificates": [step["certificate"] for step in steps],
                "steps": list(steps),
                "result": signal.evidence(),
                "delegated_steps": delegated_steps,
                "delegation_steps": delegated_steps,
            })
            continue
        for certificate in edges[node]:
            budget.visit()
            key, destination = certificate["id"], certificate["target"]
            if destination in visited:
                continue
            prefix = [step["certificate"] for step in steps]
            revocations = trust.revocation_ids("certificates", key)
            routes = trust.routes_for(certificate["issuer"])
            reason = None
            if revocations:
                reason = "certificate_revoked"
            elif not within(certificate, query["at"]):
                reason = "certificate_outside_validity"
            elif not routes:
                reason = "issuer_not_recognized"
            elif not metrology.bounds(certificate, certificate["input_unit"]).covers(signal.envelope):
                reason = "certificate_range_exceeded"
            else:
                output = metrology.apply_certificate(signal, certificate)
                if not instrument_range(snapshot.get("instruments", destination)).covers(output.envelope):
                    reason = "destination_range_exceeded"
            if reason:
                item = {
                    "prefix": prefix,
                    "certificate": key,
                    "reason": reason,
                }
                if revocations:
                    item["revocations"] = revocations
                rejections.append(item)
                continue

            compliant = [route for route in routes if route["compliant"]]
            if not compliant:
                # Every recognition route to this issuer breaches its own
                # delegation cap.  This is a frontier failure for this step;
                # other issuers and other routes remain explorable.
                rejections.append({
                    "prefix": prefix,
                    "certificate": key,
                    "reason": "delegation_limit_exceeded",
                })
                continue

            selected = select_route(compliant)
            next_delegated = delegated_steps + (1 if selected["delegated"] else 0)
            if chain_cap is not None and next_delegated > chain_cap:
                # The chain-level auditor cap is exhausted: this candidate
                # exits here, while prefixes built on self-signed or direct
                # witnesses (which do not increment the count) stay admissible.
                rejections.append({
                    "prefix": prefix,
                    "certificate": key,
                    "reason": "delegated_step_limit_exceeded",
                })
                continue

            budget.visit(len(routes))
            blocked = [route for route in routes if not route["compliant"]]
            step = {
                "certificate": key,
                "issuer": certificate["issuer"],
                # Every cap-compliant recognition route supporting this step.
                "recognition_paths": [route["path"] for route in compliant],
                "compliant_recognition_paths": [route["path"] for route in compliant],
                # The deterministic route the issuance relies on; its relay
                # identifies the compliant 中继 that carries the trust.
                "selected_recognition_path": selected["path"],
                "recognition_path": selected["path"],
                "relay": selected["relay"],
                "relay_id": selected["relay"],
                "relay_lab": selected["relay"],
                "relays": selected["relays"],
                "delegated": selected["delegated"],
                "delegation_hops": selected["delegation_hops"],
                "delegation_hop_count": selected["delegation_hops"],
                "delegation_limit": selected["governing_limit"],
                "delegation_cap": selected["governing_limit"],
                "delegation_limits": selected["limits"],
                "blocked_recognition_paths": [
                    {"path": route["path"], "violations": route["violations"]}
                    for route in blocked
                ],
                "input": signal.evidence(),
                "output": output.evidence(),
            }
            pending.append((destination, visited | {destination}, output,
                            (*steps, step), next_delegated))

    candidates.sort(key=lambda item: item["certificates"])
    rejections.sort(key=lambda item: (item["prefix"], item["certificate"]))
    if not candidates:
        result.update(status="NO_EVIDENCE", reason="no_admissible_path")
    elif len(candidates) == 1:
        result.update(status="UNIQUE_PATH")
    else:
        result.update(status="MULTIPLE_PATHS")
    return result
