# -*- coding: utf-8 -*-
"""Comprehensive tests for the 20 terminal UI/UX improvements."""
from __future__ import annotations

from unittest.mock import MagicMock

import vault as v
from vault.clipboard import render_countdown_bar
from vault.features.generator import generate_candidates
from vault.features.health import calculate_health_score
from vault.ui import (
    THEMES,
    apply_theme,
    calculate_entropy,
    character_breakdown,
    confirm_action,
    highlight_matches,
    mask_secret,
    open_url,
    paginate_list,
    prompt_tags,
    render_credential_card,
    render_diff,
    render_health_gauge,
)


def test_calculate_entropy_and_crack_time():
    ent_zero, ct_zero = calculate_entropy("")
    assert ent_zero == 0.0
    assert ct_zero == "< 1 second"

    ent_weak, ct_weak = calculate_entropy("123456")
    assert ent_weak < 25.0
    assert ct_weak == "< 1 second"

    ent_strong, ct_strong = calculate_entropy("Correct-Horse-Battery-Staple-2026!")
    assert ent_strong > 100.0
    assert ct_strong == "centuries"


def test_character_breakdown():
    res = character_breakdown("Abc123!@#")
    assert "[len: 9]" in res
    assert "[upper: 1]" in res
    assert "[lower: 2]" in res
    assert "[digit: 3]" in res
    assert "[sym: 3]" in res


def test_mask_secret():
    assert mask_secret("") == ""
    assert mask_secret("password123", revealed=False) == "•••••••••••"
    assert mask_secret("password123", revealed=True) == "password123"
    assert mask_secret("secret", revealed=False, mask_char="*") == "******"


def test_render_health_gauge_and_score():
    empty_report = {
        "total_entries": 0,
        "weak": [],
        "duplicates": {},
        "expired": [],
        "expiring": [],
        "old": [],
    }
    assert calculate_health_score(empty_report) == 100

    flawed_report = {
        "total_entries": 10,
        "weak": [("acc1", "Weak"), ("acc2", "Weak")],
        "duplicates": {"dup_sec": ["acc3", "acc4"]},
        "expired": ["acc5"],
        "expiring": ["acc6"],
        "old": [("acc7", 400)],
        "breached": [("acc8", 5000)],
    }
    score = calculate_health_score(flawed_report)
    assert 0 <= score < 80

    gauge = render_health_gauge(score)
    assert f"{score}%" in gauge
    assert "(" in gauge and ")" in gauge

    gauge_100 = render_health_gauge(100)
    assert "100%" in gauge_100
    assert "Excellent" in gauge_100


def test_highlight_matches():
    assert highlight_matches("", "abc") == ""
    assert highlight_matches("Simple Text", "") == "Simple Text"
    res = highlight_matches("GitHub Admin", "Hub")
    assert "Hub" in res


def test_expanded_themes():
    for name in ("dracula", "nord", "solarized-dark"):
        assert name in THEMES
        assert "HEAD" in THEMES[name]
        assert "OK" in THEMES[name]
        assert "ERR" in THEMES[name]
        assert "ACCENT" in THEMES[name]
        apply_theme(name)


def test_generate_candidates():
    candidates = generate_candidates(count=3, length=22, symbols=True, exclude_ambiguous=True)
    assert len(candidates) == 3
    for cand, ent, crack_time in candidates:
        assert len(cand) == 22
        assert ent > 40.0
        assert isinstance(crack_time, str)

    passphrase_candidates = generate_candidates(count=2, words=4, sep=".")
    assert len(passphrase_candidates) == 2
    for cand, ent, _ in passphrase_candidates:
        assert len(cand.split(".")) == 4
        assert ent > 40.0


def test_render_countdown_bar():
    full_bar = render_countdown_bar(10, 10, width=10)
    assert full_bar == "[==========]"

    half_bar = render_countdown_bar(5, 10, width=10)
    assert half_bar == "[====......]" or half_bar == "[=====.....]"

    empty_bar = render_countdown_bar(0, 10, width=10)
    assert empty_bar == "[..........]"


def test_confirm_action(monkeypatch):
    monkeypatch.setattr("builtins.input", lambda _: "")
    assert confirm_action("Proceed?", default=False) is False
    assert confirm_action("Proceed?", default=True) is True

    monkeypatch.setattr("builtins.input", lambda _: "y")
    assert confirm_action("Proceed?", default=False) is True

    monkeypatch.setattr("builtins.input", lambda _: "n")
    assert confirm_action("Proceed?", default=True) is False


def test_open_url_helper(monkeypatch):
    assert open_url("") is False

    mock_browser = MagicMock(return_value=True)
    monkeypatch.setattr("webbrowser.open", mock_browser)
    assert open_url("github.com") is True
    mock_browser.assert_called_with("https://github.com")

    assert open_url("https://example.com/login") is True
    mock_browser.assert_called_with("https://example.com/login")


def test_prompt_tags(monkeypatch):
    monkeypatch.setattr("builtins.input", lambda _: "work, dev, production")
    tags = prompt_tags(["personal", "work"])
    assert tags == ["work", "dev", "production"]

    monkeypatch.setattr("builtins.input", lambda _: "")
    default_tags = prompt_tags(["personal"], current=["existing_tag"])
    assert default_tags == ["existing_tag"]


def test_paginate_list(monkeypatch, capsys):
    assert paginate_list([]) is None

    # Small list renders directly
    items = ["item1", "item2"]
    assert paginate_list(items, page_size=10) is None
    out = capsys.readouterr().out
    assert "item1" in out
    assert "item2" in out


def test_render_diff(capsys):
    old_e = {"username": "old_user", "password": "old_password", "url": "https://old.com"}
    new_e = {"username": "new_user", "password": "new_password", "url": "https://new.com"}
    render_diff(old_e, new_e)
    out = capsys.readouterr().out
    assert "Modifications Summary" in out
    assert "username" in out
    assert "old_user" in out
    assert "new_user" in out


def test_render_credential_card(capsys):
    entry = {
        "type": "password",
        "username": "alice@example.com",
        "password": "SecretPassword99!",
        "url": "https://service.com",
        "tags": ["prod"],
        "created": "2026-01-01",
    }
    render_credential_card("MyService", entry, show_secret=False)
    out = capsys.readouterr().out
    assert "MyService" in out
    assert "alice@example.com" in out
    assert "•••••••••••••••••" in out
    assert entry["url"] in out


def test_cmd_get_raw_and_quiet(monkeypatch, capsys):
    monkeypatch.setattr(v, "unlock_vault", lambda: (object(), {
        "ApiKey": {"type": "api_key", "api_key": "raw-secret-token-12345"}
    }))
    assert v.cmd_get(["ApiKey", "--raw"]) == 0
    captured = capsys.readouterr()
    assert captured.out == "raw-secret-token-12345"


def test_cmd_list_compact(monkeypatch, capsys):
    monkeypatch.setattr(v, "unlock_vault", lambda: (object(), {
        "GitHub": {"type": "password", "username": "octocat", "tags": ["git", "dev"]},
        "AWS": {"type": "api_key", "username": "", "tags": []},
    }))
    assert v.cmd_list(["--compact"]) == 0
    out = capsys.readouterr().out
    assert "GitHub (octocat) [git, dev]" in out
    assert "AWS" in out


def test_cmd_open(monkeypatch):
    mock_open = MagicMock(return_value=True)
    monkeypatch.setattr("vault.cli.open_url", mock_open)
    monkeypatch.setattr(v, "unlock_vault", lambda: (object(), {
        "GitHub": {"type": "password", "url": "https://github.com"}
    }))
    assert v.cmd_open(["GitHub"]) == 0
    mock_open.assert_called_with("https://github.com")


def test_ansi_width_and_truncation_helpers():
    from vault.ui import pad_visible, strip_ansi, truncate_visible, visible_len

    colored = "\033[36mHelloWorld\033[0m"
    assert strip_ansi(colored) == "HelloWorld"
    assert visible_len(colored) == 10
    padded = pad_visible(colored, 14)
    assert visible_len(padded) == 14
    trunc = truncate_visible(colored, 7)
    assert visible_len(trunc) == 7
    assert strip_ansi(trunc).endswith("...")


def test_render_table_panel_badge_and_themes(capsys):
    from vault.ui import preview_themes, render_badge, render_panel, render_table

    badge = render_badge("ACTIVE", "ok")
    assert "[ACTIVE]" in badge

    render_panel("Panel Title", ["First line", "Second line with details"])
    panel_out = capsys.readouterr().out
    assert "Panel Title" in panel_out
    assert "First line" in panel_out

    render_table(["Name", "Status"], [["GitHub", "[OK]"], ["AWS", "[WARN]"]], title="Entries")
    tbl_out = capsys.readouterr().out
    assert "Entries" in tbl_out
    assert "GitHub" in tbl_out
    assert "AWS" in tbl_out

    preview_themes()
    theme_out = capsys.readouterr().out
    assert "Built-In Terminal Themes" in theme_out
    assert "dracula" in theme_out
    assert "nord" in theme_out


def test_credential_card_alignment_with_long_values(capsys):
    long_url = "https://auth.very-long-enterprise-domain.example.com/oauth2/authorize?client_id=1234567890"
    entry = {
        "type": "password",
        "username": "user@company.com",
        "password": "VeryStrongPassword123!@#",
        "url": long_url,
        "favorite": True,
        "tags": ["work", "sso", "prod"],
        "custom_fields": {"Environment": "production-us-east-1"},
    }
    render_credential_card("LongEnterpriseEntryWithVeryLongServiceNameForTesting", entry, show_secret=False)
    out_lines = [line for line in capsys.readouterr().out.splitlines() if "│" in line]
    assert len(out_lines) >= 4
    from vault.ui import visible_len
    widths = {visible_len(line) for line in out_lines}
    assert len(widths) == 1  # Every row in the card must have identical aligned width


def test_cli_list_table_and_config_themes(tmp_path, monkeypatch, capsys):
    from vault.cli import main
    from vault.crypto import new_session, save_vault

    monkeypatch.setenv("PASSWORDVAULT_DIR", str(tmp_path))
    monkeypatch.setenv("PV_PWD", "StrongMasterPass123!")
    sess = new_session("StrongMasterPass123!")
    save_vault(sess, {
        "GitHub": {
            "type": "password",
            "username": "octocat",
            "password": "StrongPassword!123",
            "tags": ["dev"],
            "favorite": True,
        }
    })

    assert main(["--password-env", "PV_PWD", "list", "--table"]) == 0
    tbl_out = capsys.readouterr().out
    assert "GitHub" in tbl_out
    assert "octocat" in tbl_out

    assert main(["config", "themes"]) == 0
    th_out = capsys.readouterr().out
    assert "dracula" in th_out
    assert "solarized-dark" in th_out


def test_trash_dialog_handles_list_structure(tmp_path, monkeypatch, capsys):
    from vault.cli import trash_dialog
    from vault.crypto import new_session, save_vault
    from vault.storage import trash_add

    monkeypatch.setenv("PASSWORDVAULT_DIR", str(tmp_path))
    sess = new_session("TrashTestPass123!")
    vault_data = {}
    save_vault(sess, vault_data)
    trash_add(sess, "OldService", {"type": "password", "password": "DeletedPwd1!"})

    inputs = iter(["r", "1"])
    monkeypatch.setattr("builtins.input", lambda _: next(inputs))
    trash_dialog(vault_data, sess)
    out = capsys.readouterr().out
    assert "OldService" in out
    assert "Restored 'OldService'" in out
    assert "OldService" in vault_data


def test_clean_main_screen_and_menu_grid_alignment(capsys):
    from vault.cli import print_menu_header, print_menu_options
    from vault.ui import apply_theme, render_choice_list, render_menu_grid, visible_len

    apply_theme("mono")
    sample = {
        "GitHub": {"type": "password", "username": "alice", "password": "StrongPassword!123"},
        "AWS": {"type": "api_key", "api_key": "AKIA-TEST"},
    }
    print_menu_header("Shashank", sample)
    print_menu_options()
    screen_lines = [line for line in capsys.readouterr().out.splitlines() if "│" in line or "┌" in line or "└" in line]
    assert len(screen_lines) >= 10
    widths = {visible_len(line) for line in screen_lines}
    assert len(widths) == 1  # Header box and 2-column menu grid share identical width

    render_menu_grid("LEFT", [("1", "One")], "RIGHT", [("2", "Two")])
    grid_out = capsys.readouterr().out
    assert "[ 1] One" in grid_out
    assert "[ 2] Two" in grid_out

    render_choice_list("Submenu", [("1", "Action One"), ("0", "Back")])
    sub_out = capsys.readouterr().out
    assert "Submenu" in sub_out
    assert "[ 1] Action One" in sub_out


