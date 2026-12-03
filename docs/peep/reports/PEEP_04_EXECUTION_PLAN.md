# PEEP-04 execution record

Baseline: `0921973b919c82a911c5d82ce285b9170c237d49`.
Status: work in progress, not an acceptance report.

## Integrity recovery

- Compare accepted HCD5 (`7452be7b`), rewritten teammate baseline and delivery.
- Restore the 19 missing `experiments/hcd` modules and 11 accepted test files.
  Restore the omitted backend review/progress routes and frontend verification
  fields. These paths have no competing teammate additions in the comparison.
- Owner explicitly approved restoring accepted production scoring after being
  informed that the current owned-asset zeroing and five-point increment violate
  the CP92C freeze. This is a narrowly authorized restoration, not promotion of
  experimental scoring. Retain the original hashes.
- Preserve the optional provider dependency list under `deploy/`; canonical
  backend requirements and the CP92I assertion remain unchanged.
- Correct screenshot test's path recognizer: `:/` also matches HTTP CORS origins.
  Retain the actual screenshot directory check and test Windows path variants.
- Run backend against a newly created loopback-only disposable PostgreSQL
  container, `proteus-peep04-test`, port 55440, with database-side marker.
  The retained HCD database is not the regression-test database.

## Reconciliation

`python -m scripts.eval.peep04_reconcile` reads only committed aggregate counts.
Its separate ledger preserves original reports and results. Correct population
recall/F1/FPR and explicitly name decided metrics; count positive abstentions
as undetected. Test tied-score average precision and reject unknown labels.

HCD5 readiness requires resemblance >= .75, unresolved legitimate association,
no evidence conflict, registration support, and address or explicit-MX evidence.
DIE-10 priority is a different policy: confirmed/high-concern threats escalate;
suspicious or eligible branded evidence receives REVIEW. The historical adapter
does not establish that these concepts were faithfully integrated.

## Bounded experimental design

No acceptance data is accessible to training scripts. Start with the previously
qualified train-001 PhreshPhish shard only; validate its recorded SHA256.
URL and archived HTML are the only model inputs. Ground-truth target, publisher
metadata and file paths are excluded. Keep all raw data outside Git.

Group connected domains and exact/near-duplicate content before deterministic
training/model-selection/calibration assignment. Record exclusions and group
membership hashes. Prior exposed diagnostics remain diagnostics. Final overlap
verification remains deferred to the independent acceptance gate.

Compare a small fixed set: URL character TF-IDF logistic and linear-SVM models;
URL structural boosting; HTML text TF-IDF logistic, contextual structural
boosting, and text+structure linear models. Select using internal validation,
not final data. Train fusion on held-out or out-of-fold predictions only.
Use a separate calibration partition; document threshold selection optimism.
Persist distributable linear models as checked JSON numeric parameters, never
pickle. Abstain on missing required modalities.

Visual work must first qualify gallery rights and evaluation annotations.
Archive folder names are not phishing labels, and gallery logos are not benign
website controls. Unavailable or ineligible visual experiments remain explicit.

Final-test gate requires sound internal results, no material unresolved leakage,
a committed model/protocol freeze and green engineering. Until then both
reserved PhreshPhish shards and CGO3 acceptance remain unopened.

## Verification commands

- Metric checks: `python -m pytest --noconftest tests/test_peep04_metrics.py -q`
- Historical freeze: `python -m pytest --noconftest tests/cp92c/test_cp92c_benchmark.py tests/cp92i/test_gate_a_preflight.py -q`
- Full backend: verified disposable database, then `python -m pytest -p no:cacheprovider -q`
- Frontend: `npm test`, `npm run lint`, `npm run build`
- Evaluation: `python -m pytest -p no:cacheprovider -q tests/evaluation`

No production deployment, external AI inference, live intelligence collection,
or suspicious-site navigation is part of this work.
