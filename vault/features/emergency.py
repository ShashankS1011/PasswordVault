# -*- coding: utf-8 -*-
"""Emergency Kit generator (Improvement #16)."""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from vault.constants import APP_DIR, VERSION, resolve_vault_path


def generate_emergency_kit(
    session: Any,
    owner_name: str = "User",
    recovery_key: Optional[str] = None,
) -> Path:
    """Generate a printable HTML emergency recovery sheet."""
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    salt_hex = session.salt.hex() if hasattr(session, "salt") else "N/A"
    kdf_info = (
        f"Argon2id (time={session.argon2_time}, mem={session.argon2_mem}KB, lanes={session.argon2_lanes})"
        if getattr(session, "kdf_type", "") == "argon2"
        else f"Scrypt (N=2^{getattr(session, 'n_log2', 17)}, r={getattr(session, 'r', 8)}, p={getattr(session, 'p', 1)})"
    )
    app_dir = APP_DIR if APP_DIR != Path.home() / ".local_password_vault" else resolve_vault_path("APP_DIR")
    out_file = app_dir / "emergency_kit.html"

    if recovery_key:
        rec_block = f'<div class="val">{recovery_key}</div>'
    else:
        rec_block = '<div class="write-box"></div>'

    html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Password Vault - Emergency Kit</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; margin: 40px; color: #222; }}
  .box {{ border: 2px solid #0066cc; border-radius: 8px; padding: 24px; max-width: 680px; margin: 0 auto; }}
  h1 {{ color: #0066cc; margin-top: 0; font-size: 24px; }}
  .meta {{ font-size: 14px; color: #555; margin-bottom: 20px; }}
  .field {{ margin: 16px 0; }}
  .label {{ font-size: 12px; font-weight: bold; text-transform: uppercase; color: #777; }}
  .val {{ font-family: monospace; background: #f4f6f8; padding: 8px 12px; border-radius: 4px; border: 1px solid #ddd; word-break: break-all; margin-top: 4px; }}
  .write-box {{ border: 2px dashed #999; border-radius: 6px; height: 70px; margin-top: 6px; }}
  .instructions {{ background: #fff8e6; border-left: 4px solid #f59f00; padding: 12px 16px; margin: 20px 0; font-size: 13px; }}
  @media print {{ body {{ margin: 0; }} .box {{ border-color: #000; }} }}
</style>
</head>
<body>
<div class="box">
  <h1>Secure Password Vault · Emergency Kit</h1>
  <div class="meta">Generated for <b>{owner_name}</b> on {now} · v{VERSION}</div>

  <div class="instructions">
    <b>Important:</b> Print this document and store it in a secure location (such as a fireproof safe).
    Do NOT store the unencrypted emergency kit on a public computer or cloud storage.
  </div>

  <div class="field">
    <div class="label">Vault Salt (Hexadecimal)</div>
    <div class="val">{salt_hex}</div>
  </div>

  <div class="field">
    <div class="label">Key Derivation Specification</div>
    <div class="val">{kdf_info}</div>
  </div>

  <div class="field">
    <div class="label">Master Password Recovery Key</div>
    {rec_block}
  </div>

  <div class="field">
    <div class="label">Primary Master Passphrase (handwritten copy)</div>
    <div class="write-box"></div>
  </div>

  <div class="field">
    <div class="label">Recovery Instructions</div>
    <p style="font-size: 13px; color: #444; line-height: 1.5;">
      If you forget your Master Password on this device (with <code>recovery.enc</code> configured):
      <br>Run <code>vault recover</code> and enter your Master Password Recovery Key above to set a new Master Password without losing any credentials.
      <br><br>To restore from a full backup on a new computer:
      <br>1. Install Python 3.10+ and Password Vault dependencies.
      <br>2. Copy <code>vault.enc</code> (and <code>recovery.enc</code> if available) to <code>~/.local_password_vault/</code>.
      <br>3. Run <code>vault</code> and unlock with your Master Passphrase, or run <code>vault recover</code>.
    </p>
  </div>
</div>
</body>
</html>
"""
    out_file.write_text(html_content, encoding="utf-8")
    return out_file
