# PIC-03 — Acquisition and License Register

$0 expenditure. Only official distribution sources were used. No record URLs
(in datasets) were visited; no archived HTML was executed or retained
(HTML stripped in-stream at acquisition).

| Dataset | Source (official) | License (verified) | Version / revision | Acquired in PIC-03? | Notes |
|---|---|---|---|---|---|
| PhreshPhish (train subset) | `huggingface.co/datasets/phreshphish/phreshphish` via datasets-server rows API | **CC BY 4.0** (API `cardData.license`, non-gated) | HF revision `eca603e0…`; paper arXiv:2507.10854 | **Yes** — first 1,000 train rows (offsets 0–900, pages of 100); output sha256 `fa052b43…`, kept untracked under `datasets/pic03/` | Deterministic subset; datasets-server refused deep offsets (300 MB scan limit) — contiguous start offset documented. html excluded. |
| PhreshPhish (test shard) | Same official source (acquired in DDI-02, pre-existing) | CC BY 4.0 (existing local manifest) | v1.0.1/test/0000 | No (already held) | Frozen upstream held-out; PIC-03 integrity counting only, no evaluation. |
| Phish360 | Official page `web.cs.hacettepe.edu.tr/~selman/phish360-dataset` (CrossPhire, Appl. Sci. 2026) | **Not stated on official page** (features confirmed: Brand field, screenshots 1280×960, train/test splits, ~10,748 samples) | — | **No — BLOCKER** | §6 forbids acquisition with unclear rights. Revisit only if authors publish explicit license/terms. Would serve Task D (visual). |
| LegitPhish V2 | Pre-existing local file `datasets/ddi01/` | **No local manifest/license documentation found** | File sha256 `8685e790…` | No (already held) | URL-feature dataset; research-context only (Task E). License must be established before any redistribution. |
| PhiUSIIL V2 | Pre-existing local file `datasets/ddi01/` | **No local manifest/license documentation found** | File sha256 `a236549c…` | No (already held) | URL/page-feature dataset; Task E only. |
| DEMO-03A controlled corpus | Project-generated fixtures | Project-owned synthetic | v1.0.0, corpus sha256 `bf79bd94…` | No (frozen) | Tasks A/F. Held-out partition untouched. |

Access/blocker summary:
- PhreshPhish: public, non-gated, CC BY 4.0 — acquisition succeeded at $0.
- Phish360: download requires following official-page links; no license
  text found on the page → not acquired. This is the sole blocker for Task D.
- No other dataset was downloaded. Total network activity: HF API metadata
  read + 10 rows-API pages (train split) during acquisition; all evaluation
  code paths are offline (socket-block tested).
