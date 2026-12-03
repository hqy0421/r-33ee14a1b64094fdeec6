# MeasureAccord

MeasureAccord is a Python 3.11+ HTTP service that assesses whether a measurement can serve as evidence against a reference instrument. Its inputs are immutable records in SQLite. The sample is synthetic and the service has no third-party dependencies.

## Run locally

```sh
python -m measureaccord --db measureaccord.sqlite --port 8080
python -m unittest discover -s tests -v
```

The server binds to loopback by default. Use a file for SQLite so all request connections share the same catalog. The built-in HTTP server is intended for local workflow evaluation.

## HTTP workflow

| Operation | Route | Request or response |
| --- | --- | --- |
| Register labs, instruments, calibration certificates, recognitions, observations or revocations | `POST /labs`, `/instruments`, `/certificates`, `/recognitions`, `/readings`, `/revocations` | Each route accepts one JSON record. Returns the normalized record and its sequence. |
| Review an input | `GET /{resource}/{id}` | Returns the stored record. |
| Assess the current catalog | `POST /assessments/preview` | Provide `reading`, `target`, `acceptor` and `at`; optionally `max_delegated_steps`. Returns the cutoff, status, all paths and rejected frontiers. |
| Issue a replayable decision | `POST /proofs` | Same query (including any delegation cap). Returns the proof ID and decision. Issuing the same decision twice produces the same proof ID. |
| Retrieve or verify a proof | `GET /proofs/{id}`, `GET /proofs/{id}/verify` | Retrieval returns the original document. Verification reports digest and replay checks separately. |

Use the records and order in [examples/temperature.json](examples/temperature.json). With a fresh server, post each record to its `resource` with the corresponding `body`. Send `query` first to preview and then to issuance. The routes return two chains that both yield 293.15 K, with different uncertainties. Post `revocation` to `/revocations` and preview the same query. The direct route remains available, the recalled route is rejected, and the issued proof verifies at its earlier cutoff. The HTTP tests reproduce this sequence and reopen the database before verifying the proof.

[examples/delegation.json](examples/delegation.json) exercises the delegation caps: one issuer is reachable through a direct-only relay (cap `0`, which cannot reach the third-party issuer) and through a compliant relay (cap `1`); the assessment keeps the compliant route and names `relay-good` as the relay. Adding `"max_delegated_steps": 0` to the query retires that delegated step while any self-signed candidate stays.

Requests use JSON objects and decimal strings. Duplicate record IDs return 409 and unknown references return 404. Invalid input returns 400. The evaluator returns 422 if it cannot complete the search within its work budget.

## Decision contract

- Supported dimensions are length, temperature and pressure. Canonical units are m, K and Pa. Absolute temperatures use an offset and temperature uncertainties use a scale only.
- The signal envelope is value ± one standard uncertainty with closed edges. Each certificate input envelope and each instrument envelope must fit its full range. Certificates apply a nonzero linear coefficient and an additive offset in canonical units. Certificate uncertainty is stated in its output unit. The result uses the root sum of squared standard uncertainties, after scaling upstream uncertainty by the coefficient.
- A certificate and every recognition edge must be valid at the requested UTC time. Periods include the start and exclude the end. A reading must already have been observed. A lab recognizes its own certificates (the zero-hop recognition path), and recognition is directional, dimension-scoped and transitive. The request supplies which lab is assessing the evidence.
- **Delegation cap (转授上限).** A recognition record may carry an optional non-negative integer `delegation_limit`; absent or `null` means unlimited and keeps the baseline transitive behaviour. For a recognition path `[e0, ..., e_{n-1}]`, edge `e_i` may relay at most `n - 1 - i` further recognition hops; the path is compliant only when every capped edge allows its suffix. In particular `delegation_limit: 0` makes an edge direct-only: it still authorizes its own issuer (a one-edge path) but cannot carry trust to a third issuing party reached through another edge. When one issuer has several recognition paths via different relays, each path is tested against its own edges' caps independently; a capped sibling route never excludes the issuer. A certificate step is admitted when at least one path is compliant; its `recognition_paths` lists the compliant paths and the step additionally carries `selected_recognition_path` (the deterministic witness route), `relay`/`relays` (the compliant relay lab ids), `delegated`, `delegation_hops`, `delegation_limit`, and `blocked_recognition_paths` with the cap violations. A step whose routes are all capped is a rejected frontier with reason `delegation_limit_exceeded`.
- **Chain delegated-step budget.** The assessment query may set the optional non-negative integer `max_delegated_steps`. A certificate step counts as one delegated step when its selected witness route has two or more recognition edges (a relay is used); the zero-hop self path and a one-edge direct recognition do not count. Each calibration candidate carries `delegated_steps`. A prefix whose next delegated step would exceed the budget exits at that certificate with rejection reason `delegated_step_limit_exceeded`; the limit is inclusive (`count == limit` is allowed). Branches built on self-signed or direct witnesses are unaffected and remain as candidates. The active cap is echoed in `delegation.max_delegated_steps`. The query policy is part of the proof request and therefore of replay.
- Revocations target individual certificates or recognition edges and apply from their effective instant. A known revocation can be retroactive in business time. Proofs capture a separately ordered record cutoff so a later catalog addition cannot change their replay.
- Assessment enumerates simple paths. Each path carries its value, uncertainty, and the recognition paths supporting its steps. A zero-hop path is allowed when the observation and target belong to the same instrument. `NO_EVIDENCE`, `UNIQUE_PATH` and `MULTIPLE_PATHS` describe the route set. Multiple routes are retained even when values coincide.
- A proof is a deterministic local evidence record. Its digest checks content integrity and its replay checks the same catalog cut. Proofs contain negative decisions as well as supported paths.
