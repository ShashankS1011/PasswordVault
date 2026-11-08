# -*- coding: utf-8 -*-
"""Unit and CLI tests for PasswordVault v3.7.0 improvements (Issues #10-#19)."""
from __future__ import annotations

import csv
import json
from pathlib import Path

import pytest

from vault.cli import main
from vault.crypto import new_session, save_vault
from vault.exporters import export_keepass_xml, export_vault
from vault.importers import import_1password_csv, import_keepass_xml
from vault.models import (
    MAX_ATTACHMENT_BYTES,
    add_attachment,
    get_attachment,
    get_custom_field,
    list_attachments,
    remove_attachment,
    rollback_password,
    set_custom_field,
)
from vault.storage import (
    get_config_value,
    load_config,
    save_config,
    set_config_value,
    verify_all_backups,
)


def test_custom_fields_management(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("PASSWORDVAULT_DIR", str(tmp_path))
    session = new_session("MasterPass123!")
    vault = {
        "server-alpha": {
            "type": "password",
            "username": "root",
            "password": "InitialPassword123!",
            "url": "https://alpha.internal",
        }
    }
    save_vault(session, vault)

    # Test model helpers
    entry = vault["server-alpha"]
    assert get_custom_field(entry, "port") is None
    set_custom_field(entry, "port", "8443")
    assert get_custom_field(entry, "port") == "8443"

    # Test CLI set-field
    monkeypatch.setenv("PV_PWD", "MasterPass123!")
    ret = main(["--password-env", "PV_PWD", "set-field", "server-alpha", "environment", "production"])
    assert ret == 0

    # Test CLI get --field
    ret = main(["--password-env", "PV_PWD", "get", "server-alpha", "--field", "environment", "--show"])
    assert ret == 0

    ret = main(["--password-env", "PV_PWD", "get", "server-alpha", "--field", "nonexistent", "--show"])
    assert ret == 1


def test_encrypted_attachments_management(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("PASSWORDVAULT_DIR", str(tmp_path))
    monkeypatch.setenv("PV_PWD", "MasterPass123!")
    session = new_session("MasterPass123!")
    vault = {
        "ssh-key": {
            "type": "password",
            "username": "deploy",
            "password": "PasswordKey987!",
        }
    }
    save_vault(session, vault)

    entry = vault["ssh-key"]
    test_data = b"-----BEGIN OPENSSH PRIVATE KEY-----\ntest\n-----END OPENSSH PRIVATE KEY-----"
    add_attachment(entry, "id_ed25519", test_data, mime_type="text/plain")

    atts = list_attachments(entry)
    assert len(atts) == 1
    assert atts[0]["filename"] == "id_ed25519"
    assert atts[0]["size"] == len(test_data)

    retrieved = get_attachment(entry, "id_ed25519")
    assert retrieved == test_data
    assert remove_attachment(entry, "id_ed25519") is True
    assert get_attachment(entry, "id_ed25519") is None

    # Test size limit enforcement
    huge_data = b"0" * (MAX_ATTACHMENT_BYTES + 10)
    with pytest.raises(ValueError, match="exceeds maximum"):
        add_attachment(entry, "huge.bin", huge_data)

    # Test CLI attach list
    ret = main(["--password-env", "PV_PWD", "attach", "list", "ssh-key"])
    assert ret == 0

    # Test CLI attach add
    sample_file = tmp_path / "cert.pem"
    sample_file.write_bytes(b"CERTIFICATE_DATA_CONTENT")
    ret = main(["--password-env", "PV_PWD", "attach", "add", "ssh-key", str(sample_file)])
    assert ret == 0

    # Test CLI attach get
    out_cert = tmp_path / "extracted_cert.pem"
    ret = main(["--password-env", "PV_PWD", "attach", "get", "ssh-key", "cert.pem", "--output", str(out_cert)])
    assert ret == 0
    assert out_cert.read_bytes() == b"CERTIFICATE_DATA_CONTENT"

    # Test CLI attach remove
    ret = main(["--password-env", "PV_PWD", "attach", "remove", "ssh-key", "cert.pem"])
    assert ret == 0

    ret = main(["--password-env", "PV_PWD", "attach", "remove", "ssh-key", "nonexistent.file"])
    assert ret == 1


def test_granular_configuration(tmp_path: Path, monkeypatch, capsys):
    monkeypatch.setenv("PASSWORDVAULT_DIR", str(tmp_path))
    save_config(theme="nord", clipboard_timeout=45)

    # Storage functions
    assert get_config_value("theme") == "nord"
    assert get_config_value("clipboard_timeout") == 45

    set_config_value("clipboard_timeout", 60)
    assert get_config_value("clipboard_timeout") == 60

    with pytest.raises(ValueError, match="Invalid configuration key"):
        set_config_value("invalid_key_name", "value")

    with pytest.raises(ValueError, match="clipboard_timeout must be between"):
        set_config_value("clipboard_timeout", 9999)

    # CLI config commands
    ret = main(["config", "get", "clipboard_timeout", "--json"])
    assert ret == 0
    captured = capsys.readouterr()
    data = json.loads(captured.out)
    assert data["clipboard_timeout"] == 60

    ret = main(["config", "set", "theme", "dracula"])
    assert ret == 0
    assert load_config()["theme"] == "dracula"
    capsys.readouterr()

    ret = main(["config", "show", "--json"])
    assert ret == 0
    captured = capsys.readouterr()
    cfg_data = json.loads(captured.out)
    assert cfg_data["theme"] == "dracula"


def test_password_history_and_rollback(tmp_path: Path, monkeypatch, capsys):
    monkeypatch.setenv("PASSWORDVAULT_DIR", str(tmp_path))
    monkeypatch.setenv("PV_PWD", "MasterPass123!")
    session = new_session("MasterPass123!")
    vault = {
        "database": {
            "type": "password",
            "username": "dba",
            "password": "CurrentPassword123!",
            "history": [
                {"password": "OldPassword1!", "date": "2026-01-01", "reason": "initial"},
                {"password": "OldPassword2@", "date": "2026-02-01", "reason": "rotation"},
            ],
        }
    }
    save_vault(session, vault)

    # Rollback model helper
    entry = vault["database"]
    ok_flag, msg = rollback_password(entry, 0)
    assert ok_flag is True
    assert entry["password"] == "OldPassword1!"

    # Rollback invalid index
    ok_flag, msg = rollback_password(entry, 99)
    assert ok_flag is False

    # CLI history command
    save_vault(session, vault)
    ret = main(["--password-env", "PV_PWD", "history", "database", "--json"])
    assert ret == 0
    captured = capsys.readouterr()
    hist_list = json.loads(captured.out)
    assert len(hist_list) >= 2

    # CLI history rollback
    ret = main(["--password-env", "PV_PWD", "history", "database", "--rollback", "1"])
    assert ret == 0


def test_batch_backup_verification(tmp_path: Path, monkeypatch, capsys):
    monkeypatch.setenv("PASSWORDVAULT_DIR", str(tmp_path))
    monkeypatch.setenv("PV_PWD", "MasterPass123!")
    session = new_session("MasterPass123!")
    vault = {
        "service-1": {
            "type": "password",
            "username": "svc",
            "password": "PasswordOne1!",
        }
    }
    save_vault(session, vault)

    bak1 = tmp_path / "backup_1.pvex"
    export_vault(session, vault, bak1)

    bak2 = tmp_path / "backup_2.pvex.gz"
    export_vault(session, vault, bak2, compress=True)

    # Create invalid file
    bad_bak = tmp_path / "corrupted.pvex"
    bad_bak.write_bytes(b"INVALID_HEADER_DATA_CONTENT")

    results = verify_all_backups(tmp_path, master_password="MasterPass123!")
    assert len(results) >= 3

    valid_results = [r for r in results if r["valid_header"]]
    assert len(valid_results) >= 2
    for vr in valid_results:
        assert vr["decryptable"] is True
        assert vr["entries_count"] == 1

    bad_results = [r for r in results if not r["valid_header"]]
    assert len(bad_results) == 1

    # CLI backup --check-all
    ret = main(["--password-env", "PV_PWD", "backup", "--check-all", "--dir", str(tmp_path), "--json"])
    assert ret == 0
    captured = capsys.readouterr()
    cli_results = json.loads(captured.out)
    assert len(cli_results) >= 3


def test_keepass_xml_export_and_import(tmp_path: Path):
    vault = {
        "github": {
            "type": "password",
            "username": "octocat",
            "password": "GitHubSecretPassword123!",
            "url": "https://github.com",
            "notes": "Work account",
            "totp_secret": "JBSWY3DPEHPK3PXP",
            "custom_fields": {"Pin": "4321", "SecurityQuestion": "Antigravity"},
        }
    }
    out_xml = tmp_path / "keepass_export.xml"
    export_keepass_xml(vault, out_xml)
    assert out_xml.is_file()

    # Re-import into fresh vault
    session = new_session("MasterPass123!")
    new_v: dict = {}
    added, skipped = import_keepass_xml(new_v, session, out_xml)
    assert added == 1
    assert skipped == 0
    assert "github" in new_v
    assert new_v["github"]["password"] == "GitHubSecretPassword123!"
    assert new_v["github"]["username"] == "octocat"
    assert new_v["github"]["url"] == "https://github.com"
    assert new_v["github"]["notes"] == "Work account"
    assert new_v["github"]["custom_fields"]["Pin"] == "4321"


def test_1password_csv_import(tmp_path: Path):
    csv_file = tmp_path / "1password_export.csv"
    with open(csv_file, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["Title", "Website", "Username", "Password", "Notes Plaintext", "One-Time Password", "Tags", "SecretKey"])
        writer.writerow(["AWS Console", "https://aws.amazon.com", "admin", "AwsMasterSecret123!", "Root access", "JBSWY3DPEHPK3PXP", "cloud,work", "AKIA1234567890"])
        writer.writerow(["Empty Entry", "", "", "", "", "", "", ""])

    session = new_session("MasterPass123!")
    vault: dict = {}
    added, skipped = import_1password_csv(vault, session, csv_file)
    assert added == 1
    assert skipped == 1
    assert "AWS Console" in vault
    assert vault["AWS Console"]["username"] == "admin"
    assert vault["AWS Console"]["password"] == "AwsMasterSecret123!"
    assert vault["AWS Console"]["url"] == "https://aws.amazon.com"
    assert vault["AWS Console"]["notes"] == "Root access"
    assert vault["AWS Console"]["totp_secret"] == "JBSWY3DPEHPK3PXP"
    assert "cloud" in vault["AWS Console"]["tags"]
    assert vault["AWS Console"]["custom_fields"]["SecretKey"] == "AKIA1234567890"


def test_list_expired_and_overdue_filters(tmp_path: Path, monkeypatch, capsys):
    monkeypatch.setenv("PASSWORDVAULT_DIR", str(tmp_path))
    monkeypatch.setenv("PV_PWD", "MasterPass123!")
    session = new_session("MasterPass123!")
    vault = {
        "expired-cred": {
            "type": "password",
            "password": "Password1!",
            "expires": "2020-01-01",
            "created": "2020-01-01",
        },
        "valid-cred": {
            "type": "password",
            "password": "Password2!",
            "expires": "2030-01-01",
            "created": "2026-01-01",
        },
    }
    save_vault(session, vault)

    # Filter expired
    ret = main(["--password-env", "PV_PWD", "list", "--expired", "--json"])
    assert ret == 0
    captured = capsys.readouterr()
    res = json.loads(captured.out)
    assert "expired-cred" in res
    assert "valid-cred" not in res

    # Filter overdue
    ret = main(["--password-env", "PV_PWD", "list", "--overdue", "--json"])
    assert ret == 0
    captured = capsys.readouterr()
    res = json.loads(captured.out)
    assert "expired-cred" in res


def test_direct_entry_creation_put(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("PASSWORDVAULT_DIR", str(tmp_path))
    monkeypatch.setenv("PV_PWD", "MasterPass123!")
    session = new_session("MasterPass123!")
    save_vault(session, {})

    # Create entry directly
    ret = main([
        "--password-env", "PV_PWD",
        "put", "gitlab",
        "--username", "dev",
        "--password", "GitlabSecretPass123!",
        "--url", "https://gitlab.com",
        "--tags", "dev,git",
        "--notes", "CI/CD runner",
    ])
    assert ret == 0

    # Attempt overwrite without flag -> should fail
    ret = main([
        "--password-env", "PV_PWD",
        "put", "gitlab",
        "--password", "NewPassword!",
    ])
    assert ret == 1

    # Overwrite with flag
    ret = main([
        "--password-env", "PV_PWD",
        "put", "gitlab",
        "--password", "NewPassword123!",
        "--overwrite",
    ])
    assert ret == 0

    # Auto-generate password
    ret = main([
        "--password-env", "PV_PWD",
        "put", "autogen-service",
        "--generate",
        "--length", "24",
    ])
    assert ret == 0


def test_credential_inspection_view(tmp_path: Path, monkeypatch, capsys):
    monkeypatch.setenv("PASSWORDVAULT_DIR", str(tmp_path))
    monkeypatch.setenv("PV_PWD", "MasterPass123!")
    session = new_session("MasterPass123!")
    vault = {
        "production-api": {
            "type": "api_key",
            "api_key": "k8s-prod-cluster-key-998877",
            "url": "https://api.internal.corp",
            "created": "2026-01-01",
            "custom_fields": {"Cluster": "us-east-1"},
        }
    }
    save_vault(session, vault)

    ret = main(["--password-env", "PV_PWD", "get", "production-api", "--inspect"])
    assert ret == 0
    captured = capsys.readouterr()
    assert "Credential Inspection: production-api" in captured.out
    assert "Shannon entropy:" in captured.out
    assert "Crack time:" in captured.out
    assert "Custom fields:" in captured.out
