# PEEP-04 reproduction

Run from the repository root with Python 3.14 and optional dependencies in
`deploy/requirements-peep04-research.txt`. These are research dependencies,
not production backend requirements. Windows OCR requires the local en-GB pack.
The acquisition ledger records source URLs and artifact SHA-256 values.

Keep restricted inputs and generated models outside Git. Set `$data` to the
directory containing only the permitted pinned `die16b2-phreshphish-train-001.parquet`
input and `$research` to a local output directory:

```powershell
python -m scripts.eval.peep04_train --data-root $data --output "$research/internal-v2"
python -m scripts.eval.peep04_evaluate --data-root $data --artifacts "$research/internal-v2"
python -m scripts.eval.peep04_operating_point --artifacts "$research/internal-v2"
python -m scripts.eval.peep04_visual_controls --model "$research/visual-model/vision_model_quantized.onnx" --output "$research/visual-controls-v2"
```

Training checks the permitted source checksum. It does not accept reserved
acceptance paths. The stricter operating-point script is a diagnostic and does
not alter the selected bundle. Visual controls are synthetic execution checks,
not visual benchmark accuracy. Numerical results may vary with platform/library
versions; use recorded versions and compare exports with tolerance.

## Engineering verification

```powershell
python -m pytest --noconftest tests/test_peep04_delivery.py tests/test_peep04_embeddings.py tests/test_peep04_integration.py tests/test_peep04_features.py tests/test_peep04_metrics.py tests/test_peep04_model.py tests/test_peep04_partitions.py tests/test_peep04_visual.py -q
./scripts/eval/peep04_regress.ps1 -Python <venv-python>
npm --prefix frontend test
npm --prefix frontend run lint
npm --prefix frontend run build
```

The full regression wrapper requires the pre-provisioned disposable PostgreSQL
instance on loopback port 55440 and validates its database-side marker.
It does not provision or authorize an arbitrary database. Historical benchmark
tests write tracked artifacts: preserve generated copies externally and restore
only those known test-generated historical files before committing.

## Protected browser check

Use only verified disposable local infrastructure. Start the backend on
127.0.0.1:8000 with both experimental flags enabled, the external model directory
and its recorded bundle hash, local database URLs, and the local frontend origin.
Start Vite with **explicit** `PROTEUS_API_TARGET=http://127.0.0.1:8000`;
its default points to a hosted service. Verify the running proxy, not just a
separate shell variable. Start geckodriver on loopback port 4446.

The browser runner requires that same explicit environment value and the
disposable test database variables from the regression wrapper:

```powershell
python -m scripts.eval.peep04_browser --output "$research/browser"
```

It creates a disposable fixture user, submits inline archived controls, captures
the rendered result, checks missing-HTML abstention and sixth-request HTTP 429.
Never use real credentials. Stop local services after verification.

`peep04_deliver` packages existing external evidence and acquisition audit files;
it is not a substitute for running the experiments. Raw models, vocabularies,
restricted evidence and local credentials must remain external.

## Acceptance boundary

The entry gate is **FAIL**. Do not open the reserved 10,995 PhreshPhish or
1,121 CGO3 acceptance records. The model snapshot is an internal evidence
snapshot, not acceptance authorization or production promotion.
