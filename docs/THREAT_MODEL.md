# Threat model

The local stack runs text, link and screenshot checks. Controls marked tested have an automated test. The rest are open gates before any hosted pilot.

| Boundary and asset | Failure | Control and verification |
|---|---|---|
| Browser → API, private assessment | Client supplies another owner or reads another result | Reject undeclared intake fields (tested). Creation derives scope from the session. Status reads return identical responses for absent and foreign IDs (tested). |
| Submission → detector, network and credentials | Submitted link triggers outbound traffic or hostile text changes worker behavior | Links are parsed, never opened. Workers sit on a Compose network with no route out, and results come from fixed rules, so text cannot instruct them. Open: test egress denial in the hosted environment. |
| Upload → decoder, worker availability | Excessive dimensions or malformed media exhaust resources | Type, byte and pixel limits apply before decoding (tested). Decoding runs in a separate process with a 12-second limit, and the worker container has memory and process caps. Open: test the memory caps under hostile input. |
| Provider → policy, result integrity | Stale or unavailable evidence produces reassurance | Require source/version/freshness, validate typed outputs and exercise failure and incomplete coverage before publishing results. |
| Job → storage, erasure | A retry republishes a deleted record | Creation commits idempotency, input, job and outbox together. Workers publish only while they hold the lease and the check still exists (tested). A deletion ledger is replayed after a restore (tested). |
| API → telemetry, submitted secrets | Validation errors, access logs or traces expose input | Errors never repeat input (tested). Access logs are off at the API and edge. Workers log identifiers, categories and durations only. Open: verify hosted logs and traces. |
| CI → build, supply chain | Unreviewed dependency or privileged job alters artifacts | Python and npm dependencies and action revisions are pinned. CI has read-only access, audits dependencies and scans for committed secrets. Open: container vulnerability scan and image digest pinning. |

Service owner reviews changes to these boundaries. Provider credentials, media handling and external data disclosure require separate implementation review before activation.
