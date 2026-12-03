# PEEP-04-FINAL reproduction and operational boundaries

## Status

Research implementation; empirical acceptance **FAIL**. Do not open the reserved
10,995 PhreshPhish or 1,121 CGO3 records. No model promotion or deployment.
The existing production assessment remains authoritative.

## Disposable browser acceptance

Use the existing independently provisioned PostgreSQL container on loopback55440
with marker `peep04-local-20261203`. Never substitute a hosted database.
The machine-specific launcher is `scripts/eval/peep04_final_env.ps1`; inspect its
paths before reuse. Its credentials belong only to that disposable container.
Start `python -m scripts.eval.peep04_final_server` and, in a second shell with
the same explicit environment, `npm --prefix frontend run dev -- --config
vite.acceptance.config.ts`. Generate a new acceptance nonce file for a new
acceptance session; both launchers must share it. The preflight rejects stale
receipts, nonloopback listeners, unexpected process ownership, proxy overrides
and database-marker mismatches before the browser logs in.

Start the locally installed geckodriver on loopback4446. Run
`python -m scripts.eval.peep04_browser --output <external-evidence-directory>
--capture-fixture`. This exercises Firefox login, archived detection, 429,
actual isolated capture and authenticated blob screenshot rendering.
Do not use the normal Vite proxy defaults for acceptance.

## Capture and evidence

The fixture pipeline requires the pinned Docker image and seccomp digest in
`scripts/eval/peep04_final_pipeline.py`, local frozen numeric models and local
CLIP ONNX weights. Docker uses uid1001, network-none, no-new-privileges,
Chromium sandbox, bounded memory/PIDs/CPU and no host credentials.
JavaScript is disabled: a previous script-origin POST escaped interception in
the fixture, so interception alone is not the safety boundary. No form is filled.
External subresources cannot leave the container. Temporary capture directories
are removed after ingestion; tenant records retain screenshots, static HTML,
checksums, timestamps, OCR and experimental classifier outputs.

Tenant records expire after one day by default, at most30 days. Reads purge
expired tenant records; the enabled development application's retention task
purges every60 seconds. Preserve separately designated research evidence
outside this application store. PNGs are retrieved through authenticated
organization-scoped requests, never by a public filesystem URL. HTML is text
evidence and is never executed in the investigation UI.

## Public acquisition: limited prototype

Per-organization enablement defaults off. Admin/CSRF-protected configuration and
run inspection endpoints require server-retained HCD5 run membership. A separate
operator-authored `approved-hcd5-inspection-scope.json` is required. Only observed,
investigation-ready candidates with permitted sources proceed; public DNS is
resolved afresh and sockets pin the checked address with TLS hostname validation.
Redirect scope, attachments, nonidentity encoding and response sizes are checked.
The browser renders acquired HTML offline, without external assets. This is
**not a faithful full live-browser screenshot**.

Durable reservations allow at most10 acquisition attempts, six potential hops
each, one active acquisition, and2MB reserved per attempt. Fresh successful
tenant captures suppress another attempt for one hour. Failed reservations
consume budget; stale RUNNING reservations fail closed and need operator review.
Do not erase reservations to retry a campaign.

Remaining engineering limitations: selection is an explicit run action, not a
scheduled automatic discovery hook; end-to-end30-second deadlines (including DNS,
OCR and cleanup), atomic cross-process storage quotas and complete failed-request
byte accounting are not proven. The four-target live run yielded no captured
pages. Do not expand public collection on the strength of the fixture test.

## Evaluation

`peep04_final_refine` consumes only the existing frozen internal predictions;
the protocol declares the calibration-only grid and tie-breaking rules.
`peep04_final_errors` streams the checksum-pinned development source for descriptive
false-positive categories and does not change the operating point.
`peep04_final_visual` evaluates five locally reviewed archive images against two
separately sourced CC0 Simple Icons references. Paths are explicit CLI arguments.
The original archive's image rights remain unqualified; do not redistribute it.
This diagnostic does not establish independent visual acceptance or phishing
labels. Whole-image/logo similarity is not logo localization or authorization.

## Regression commands

- `scripts/eval/peep04_regress.ps1 -Python <approved-python>`: guarded disposable backend tests.
- `python -m pytest -p no:cacheprovider -q tests/evaluation`: offline evaluation.
- From `frontend`: `npm test`, `npm run lint`, `npm run build`.

Backend tests regenerate historical benchmark reports. Preserve generated copies
externally and restore only the identified generated tracked artifacts to their
pretest content. Do not reset unrelated work. Push normally and require Backend,
Frontend and Evaluation CI on the exact pushed commit.
