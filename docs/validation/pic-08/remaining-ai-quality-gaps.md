# PIC-08 — Remaining AI Quality Gaps

1. **Live-model factual quality NOT ESTABLISHED.** All PIC-08 validation is
   deterministic offline (stub outputs fed to structural/semantic
   validators). No live inference was performed; structural validity is not
   factual entailment (scenario 18 documents this boundary).
2. **Semantic entailment is only partially mechanizable.** Wrong-type
   citations (TLS claim citing DNS evidence) are retained as unverified
   rather than rejected; deterministic checks cannot prove support.
3. **Human evaluation NOT PERFORMED** — rubric prepared
   (`human-evaluation-rubric.md`), no reviewers engaged.
4. **Field-level text truncation** in `ai_context._clean_text` appends "."
   to truncated strings; context-level truncation is disclosed properly,
   but the per-field marker is cosmetic and was left unchanged (narrow scope).
5. **Duplicate source records** can appear twice in a context package
   (builder does not dedupe identical evidence_ids; validation keys by id).
   Recorded in scenario 10; dedup at package level is future work.
6. **Context efficiency:** package for 20 records ≈5,350 chars (~1,338
   estimated tokens, chars/4 estimate only). No provider usage measured.
7. **PIC-03/05/06 residuals stand:** no brand-mapped benign population,
   empty visual registry, no independent attribution, historical evidence
   is synthetic replay only.
8. **`test_ai_api.py` _Ledger double** was stale at HEAD (missing
   `start_attempt`); fixed as test maintenance in PIC-08 — production
   ledger already implemented the method.
