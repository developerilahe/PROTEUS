# PEEP-04R-B/C Reproduction

Raw Phish360 data, caches, membership and model weights stay outside Git.
The publisher `test` partition is never extracted, read, predicted, featurized
or used for reference selection.

## 1. Acquire the official Parquet repair

Because the local extracted tree was empty and `phish360.zip` is AES-encrypted,
download the two official public Parquet files from the authors' linked folder:

- `Phish360_phish.parquet` — SHA-256 `a51994803125dd560ec27b0541f969c22ee2477dfa3f8f12262e3d68cdbca788`
- `Phish360_legit.parquet` — SHA-256 `03be48554be83838c0117a2cc1a168a55726a4194bf13eafae9315b302fcf442`

The publisher archive itself is SHA-256
`64f573e6e52a9deb486f9d07d87c56e245065545fa161e8db6f080732d5ddd5f`.

## 2. Prepare trainval only

```powershell
python -m experiments.peep04r_bc.prepare_trainval `
  --zip C:\Users\hm\Downloads\phish360.zip `
  --phish-parquet C:\...\Phish360_phish.parquet `
  --legit-parquet C:\...\Phish360_legit.parquet `
  --output C:\...\phish360_trainval.parquet `
  --ids-output C:\...\trainval_folder_ids.json
```

Expected: 7,977 rows (3,060 phish / 4,917 legit). The script reads only the zip
central-directory trainval names; a non-trainval row is a hard failure.

## 3. Build the bounded feature cache

```powershell
python -m experiments.peep04r_bc.build_cache_cli `
  --parquet C:\...\phish360_trainval.parquet `
  --ids C:\...\trainval_folder_ids.json `
  --output C:\...\features.parquet `
  --bundle C:\...\peep04-research\internal-v2 `
  --bundle-sha256 70bf19647d87c6e887b4565df166d15d9c072eae052c05988ddd8ec1468839da `
  --workers 8
```

The cache is 15,129,885 bytes and SHA-256
`c1d28d1e19572388b76e4a3feb969d528f97a604be20f5b54fb8b13bbd05b237`.

## 4. Train, calibrate, select and evaluate

```powershell
python -m experiments.peep04r_bc.run_development `
  --cache C:\...\features.parquet `
  --output C:\...\dev
```

The runner writes `membership.json`, aggregate JSON results and `models/`
outside Git. It selects using validation only, calibrates thresholds on the
calibration partition, and performs one internal-holdout evaluation.

## 5. Tests

```powershell
python -m pytest -q tests/peep04r_bc
```

The tests cover sealed-path guards, label isolation, group-aware partitions,
leakage/exclusion, metric accounting, numeric model validation, existing and
new detector bundle compatibility, and explicit visual unavailability.

## 6. Visual branch

Screenshots are inside the encrypted publisher archive. No image was read.
`experiments/peep04r_bc/visual.py` contains executable pHash plus the
OCR/CLIP seam; if an authorised trainval screenshot copy is supplied, rerun the
visual benchmark. Until then all visual metrics are explicitly
`NOT_COMPUTABLE` in `peep04r_bc_visual_results.json`.
