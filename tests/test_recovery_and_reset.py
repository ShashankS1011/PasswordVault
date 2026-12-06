# -*- coding: utf-8 -*-
"""Tests for Master Password Recovery Key system, password change, reset, setup, and path isolation."""
from __future__ import annotations

import json
from pathlib import Path

import pytest
from cryptography.fernet import InvalidToken

from vault.cli import main
from vault.constants import RECOVERY_MAGIC
from vault.crypto import (
    change_master_password,
    create_recovery_envelope,
    decrypt_container,
    decrypt_container_with_session,
    decrypt_recovery_envelope,
    generate_recovery_key,
    get_recovery_status,
    new_session,
    normalize_recovery_key,
    open_vault_file,
    pack_container,
    recover_vault_with_key,
    save_vault,
    verify_recovery_key,
)
from vault.features.emergency import generate_emergency_kit
from vault.storage import (
    load_trash,
    record_failure,
    reset_vault_account,
    save_config,
    trash_add,
)


def test_recovery_key_generation_and_normalization():
    rk = generate_recovery_key()
    assert rk.startswith("PVREC-")
    norm_full = normalize_recovery_key(rk)
    assert len(norm_full) == 32
    assert norm_full == normalize_recovery_key(rk.lower().replace("-", " "))
    assert norm_full == normalize_recovery_key(norm_full.lower())


def test_recovery_envelope_roundtrip_across_vault_edits(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("PASSWORDVAULT_DIR", str(tmp_path))
    sess = new_session("OriginalMasterPass123!")
    initial_vault = {
        "github": {"type": "password", "username": "alice", "password": "InitialSecret1!"}
    }
    save_vault(sess, initial_vault)

    # Create recovery envelope BEFORE further edits
    rec_key, rec_path = create_recovery_envelope(sess)
    assert rec_path.is_file()
    assert rec_path.read_bytes().startswith(RECOVERY_MAGIC)
    assert verify_recovery_key(rec_key) is True
    assert verify_recovery_key("PVREC-WRONG-AAAA-BBBB-CCCC-DDDD-EEEE-FFFF") is False
    unwrapped_sess, meta = decrypt_recovery_envelope(rec_key)
    assert unwrapped_sess.raw_key == sess.raw_key
    assert meta["vault_salt_prefix"] == sess.salt.hex()[:8]

    # Mutate vault AFTER recovery key was generated
    initial_vault["aws"] = {"type": "api_key", "api_key": "AKIA-ADDED-LATER-99"}
    save_vault(sess, initial_vault)
    trash_add(sess, "deleted-item", {"type": "password", "password": "TrashSecret1!"})

    # Recover vault with recovery key + set brand new master password (simulate forgetting original)
    new_sess, recovered_vault, new_rec_key = recover_vault_with_key(
        rec_key.lower().replace("-", " "),
        "BrandNewStrongPass999!",
    )
    assert "github" in recovered_vault
    assert "aws" in recovered_vault
    assert recovered_vault["aws"]["api_key"] == "AKIA-ADDED-LATER-99"
    assert new_rec_key.startswith("PVREC-")
    assert new_rec_key != rec_key

    # Old master password must fail now, new master password must succeed
    with pytest.raises(InvalidToken):
        open_vault_file("OriginalMasterPass123!")

    opened_sess, opened_vault, _ = open_vault_file("BrandNewStrongPass999!")
    assert opened_sess is not None
    assert opened_vault == recovered_vault
    trash_items = load_trash(opened_sess)
    assert len(trash_items) == 1
    assert trash_items[0]["name"] == "deleted-item"


def test_decrypt_container_with_session():
    sess = new_session("SessionTestPass123!")
    payload = {"bank": {"type": "password", "username": "u", "password": "BankSecret99!"}}
    blob = pack_container(sess, payload)
    dec_v3 = decrypt_container_with_session(blob, sess)
    assert dec_v3 == payload

    wrong_sess = new_session("DifferentPassword123!")
    with pytest.raises(InvalidToken):
        decrypt_container_with_session(blob, wrong_sess)


def test_change_master_password_updates_vault_and_recovery(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("PASSWORDVAULT_DIR", str(tmp_path))
    sess = new_session("FirstPassword123!")
    vault = {"mail": {"type": "password", "username": "u@x.io", "password": "MailSecret12!"}}
    save_vault(sess, vault)
    old_rk, _ = create_recovery_envelope(sess)

    new_sess, rotated_rk = change_master_password(sess, vault, "SecondPassword456!")
    assert rotated_rk is not None
    assert rotated_rk != old_rk
    assert verify_recovery_key(rotated_rk) is True
    assert verify_recovery_key(old_rk) is False

    _, opened, _ = open_vault_file("SecondPassword456!")
    assert opened == vault


def test_reset_vault_account_archives_and_clears(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("PASSWORDVAULT_DIR", str(tmp_path))
    sess = new_session("ForgottenMaster123!")
    save_vault(sess, {"item": {"type": "password", "password": "Secret123!"}})
    create_recovery_envelope(sess)
    save_config(name="Shashank", theme="dracula")
    for _ in range(4):
        record_failure()

    assert (tmp_path / "vault.enc").is_file()
    assert (tmp_path / "recovery.enc").is_file()
    assert (tmp_path / "attempts.json").is_file()
    assert (tmp_path / "config.json").is_file()

    summary = reset_vault_account(archive=True, shred=False, keep_config=False)
    assert not (tmp_path / "vault.enc").exists()
    assert not (tmp_path / "recovery.enc").exists()
    assert not (tmp_path / "attempts.json").exists()
    assert not (tmp_path / "config.json").exists()
    assert summary["archive_dir"] is not None
    arch = Path(summary["archive_dir"])
    assert (arch / "vault.enc").is_file()
    assert (arch / "recovery.enc").is_file()


def test_cli_setup_recover_passwd_and_reset_workflow(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
):
    monkeypatch.setenv("PASSWORDVAULT_DIR", str(tmp_path))
    monkeypatch.setenv("INIT_PWD", "InitStrongPass123!@#")
    monkeypatch.setenv("RECOVERED_PWD", "RecoveredPass999!@#")
    monkeypatch.setenv("ROTATED_PWD", "RotatedPass777!@#")

    # 1. Setup vault via CLI
    rc = main(["setup", "--name", "Shashank", "--new-password-env", "INIT_PWD"])
    assert rc == 0
    out_setup = capsys.readouterr().out
    assert "Recovery Key:" in out_setup
    assert (tmp_path / "vault.enc").is_file()
    assert (tmp_path / "recovery.enc").is_file()

    # Extract Recovery Key line
    rec_lines = [line for line in out_setup.splitlines() if "PVREC-" in line]
    assert len(rec_lines) == 1
    idx = rec_lines[0].find("PVREC-")
    extracted_rk = rec_lines[0][idx:].strip()
    # Strip any trailing ANSI escapes if present
    import re
    extracted_rk = re.sub(r"\x1b\[[0-9;]*m", "", extracted_rk).strip()

    # 2. Check status and verify CLI
    assert main(["recovery-key", "status", "--json"]) == 0
    status_json = json.loads(capsys.readouterr().out)
    assert status_json["configured"] is True

    assert main(["recovery-key", "verify", extracted_rk]) == 0
    capsys.readouterr()

    # 3. Put a real entry with initial password
    assert main([
        "--password-env", "INIT_PWD",
        "put", "prod-db",
        "--username", "admin",
        "--password", "DatabasePass!123",
    ]) == 0
    capsys.readouterr()

    # 4. Lock out account on purpose to verify recovery clears lockout too
    for _ in range(3):
        record_failure()

    # 5. Recover using Recovery Key (keeping same key first, or default rotating)
    rc_rec = main([
        "recover",
        "--recovery-key", extracted_rk,
        "--new-password-env", "RECOVERED_PWD",
        "--json",
    ])
    assert rc_rec == 0
    rec_resp = json.loads(capsys.readouterr().out)
    assert rec_resp["status"] == "recovered"
    assert rec_resp["entries"] == 1
    new_rk = rec_resp["recovery_key"]
    assert new_rk != extracted_rk

    # 6. Unlock with RECOVERED_PWD works and retrieves data cleanly
    assert main(["--password-env", "RECOVERED_PWD", "get", "prod-db", "--raw"]) == 0
    assert capsys.readouterr().out == "DatabasePass!123"

    # 7. Change master password via `passwd`
    assert main([
        "--password-env", "RECOVERED_PWD",
        "passwd",
        "--new-password-env", "ROTATED_PWD",
        "--json",
    ]) == 0
    pwd_resp = json.loads(capsys.readouterr().out)
    assert pwd_resp["status"] == "updated"
    assert main(["--password-env", "ROTATED_PWD", "get", "prod-db", "--raw"]) == 0
    assert capsys.readouterr().out == "DatabasePass!123"

    # 8. Reset account via CLI
    assert main(["reset", "--yes", "--json"]) == 0
    rst_resp = json.loads(capsys.readouterr().out)
    assert "vault.enc" in rst_resp["archived_files"]
    assert not (tmp_path / "vault.enc").exists()
    assert get_recovery_status()["configured"] is False

    # 9. Verify emergency kit embeds recovery key cleanly when supplied
    sess = new_session("FreshPass123!@#")
    rk, _ = create_recovery_envelope(sess)
    kit = generate_emergency_kit(sess, owner_name="Shashank", recovery_key=rk)
    kit_text = kit.read_text(encoding="utf-8")
    assert rk in kit_text
    assert "vault recover" in kit_text


def test_env_isolation_does_not_touch_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("PASSWORDVAULT_DIR", str(tmp_path))
    sess = new_session("IsolatedVaultPass123!")
    save_vault(sess, {"isolated": {"type": "password", "password": "Secret!"}})
    assert (tmp_path / "vault.enc").is_file()
    raw = (tmp_path / "vault.enc").read_bytes()
    _, v = decrypt_container(raw, "IsolatedVaultPass123!")
    assert "isolated" in v
