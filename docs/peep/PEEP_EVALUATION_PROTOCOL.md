# PEEP Evaluation Protocol

## Methodology

- Reuse existing `evaluation/` components (contracts, metrics, offline guards, scenarios, runners).
- All evaluation is offline unless separately authorized.
- Freeze benchmark labels, brand groups, temporal boundaries and evaluation rules before final execution.
- Use development/validation/test partitions; never inspect final test predictions during development.
- Group-aware partitioning by registrable domain and campaign.
- Temporal and brand-held-out partitions where supported.

## Metrics

Classification: precision, recall, F1, specificity, FPR, balanced accuracy, coverage, abstention rate, TP/FP/TN/FN, confidence intervals (Wilson where appropriate).

Discovery: Recall@K, Precision@K, incremental relevant domains, incremental malicious domains, candidate overlap, observed-only candidates, hard-negative selection, displaced positives, unknown-label rate, source contribution, processing time, storage.

## Leakage controls

- Ground-truth labels, target annotations and dataset membership must never enter prediction inputs.
- Automated leakage tests: changing/removing/permuting label metadata must not alter predictions.
- Indirect leakage audit: dataset paths, collection metadata, ordering, missing values, brand assignment, feature construction.
- Published phishing labels are not automatically brand-impersonation labels.
- Do not use the same threat-feed records as both discovery inputs and independent evaluation labels.

## Reproducibility

- Record dataset hashes, evaluation configuration hashes, code execution SHA, policy versions, software environment, exact commands, actual return codes.
- Repeat frozen experiments and verify deterministic results.
- Preserve candidate-level outputs outside Git when required by source restrictions.
- Commit only permitted evaluation artifacts and aggregates.

## Evidence handling

- Archived HTML processed only through bounded offline static parsers.
- Screenshots and archived content treated as untrusted data.
- Never execute embedded scripts, navigate archived URLs, load external resources or submit forms.
- No active scanning, browser navigation to suspicious websites, external enrichment or live AI requests.

## Leakage of ground truth

- Known-brand scenario: use independently configured brand profiles, not ground-truth targets.
- Do not configure the target brand directly from each sample's label.
- Unknown-brand scenario: no ground-truth brand identity supplied.
