from pathlib import Path


def test_ai_configuration_migration_has_tenant_security_and_no_plaintext():
    migration = Path(__file__).resolve().parents[1] / "migrations/versions/0017_organization_ai.py"
    source = migration.read_text()
    assert 'down_revision = "0016_analyst_cases"' in source
    assert "ENABLE ROW LEVEL SECURITY" in source
    assert "FORCE ROW LEVEL SECURITY" in source
    assert "current_organization_id()" in source
    assert "credential_ciphertext" in source
    assert "credential_nonce" in source
    assert "version <> OLD.version + 1" in source
    assert "credential_plaintext" not in source
    assert "ai_config_version" in source
    assert "ai_funding" in source
