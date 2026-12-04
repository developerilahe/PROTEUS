import zipfile
from pathlib import Path

import pytest

from experiments.peep04r_bc.guards import (
    DatasetIntegrityError,
    SealedTestAccessError,
    read_trainval_ids,
    reject_sealed_path,
    require_trainval_root,
    trainval_prefixes,
)


def test_sealed_paths_are_rejected(tmp_path):
    with pytest.raises(SealedTestAccessError):
        reject_sealed_path(tmp_path / "Phish360" / "test" / "L1_legit")
    with pytest.raises(SealedTestAccessError):
        reject_sealed_path(tmp_path / "Phish360" / "TEST")
    allowed = tmp_path / "Phish360" / "trainval"
    allowed.mkdir(parents=True)
    assert require_trainval_root(allowed) == allowed.resolve()
    with pytest.raises(SealedTestAccessError):
        require_trainval_root(tmp_path)


def test_trainval_prefixes_are_one_to_one():
    assert trainval_prefixes(["P10001_santander", "L01562_legitimate"]) == {"P10001", "L01562"}
    with pytest.raises(DatasetIntegrityError):
        trainval_prefixes(["P1_a", "P1_b"])


def test_central_directory_trainval_ids_only(tmp_path, monkeypatch):
    monkeypatch.setattr("experiments.peep04r_bc.guards.EXPECTED_TRAINVAL_RECORDS", 3)
    archive = tmp_path / "archive.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        for sample in ("P1_santander", "P2_paypal", "L1_legitimate"):
            zf.writestr(f"Phish360/trainval/{sample}/", b"")
            zf.writestr(f"Phish360/trainval/{sample}/Label/label.txt", b"secret")
        zf.writestr("Phish360/test/L9_legit/Label/label.txt", b"sealed")
    ids = read_trainval_ids(archive)
    assert ids == ["L1_legitimate", "P1_santander", "P2_paypal"]
    assert all("test" not in item.lower() for item in ids)
