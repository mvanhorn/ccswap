"""Tests for the isolated OpenCode Google AI Ultra provider."""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import pwd
import sqlite3
import stat
import subprocess
import sys
import textwrap
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import pytest

from ccswap import cli, providers
from ccswap.appearance import cli_should_probe
from ccswap.notify import EventNotifier
from ccswap.opencode_ultra import (
    MODEL_RATES_PER_1M,
    OpenCodeUltraAccountSwitcher,
    OpenCodeUltraError,
    compute_dpop_thumbprint,
    parse_reset_countdown_seconds,
)
from ccswap.settings import NOTIFY_DEFAULT_EVENTS, NotifySettings


def _sample_dpop_key(suffix: str = "1") -> dict:
    return {
        "kty": "EC",
        "crv": "P-256",
        "x": f"pub-x-{suffix}",
        "y": f"pub-y-{suffix}",
        "d": f"SECRET-DPOP-SCALAR-{suffix}",
    }


def _sample_cred_value(
    email: str = "matt@gmail.com",
    sub: str = "sub-1001",
    *,
    access: str = "ya29.access-1",
    refresh: str = "1//refresh-1",
    expires: int = 1_800_000_000_000,
    dpop_key: dict | None = None,
    dpop_nonce: str = "nonce-1",
    method_id: str = "google",
    cred_type: str = "oauth",
) -> dict:
    metadata: dict = {"email": email, "sub": sub, "dpopNonce": dpop_nonce}
    if dpop_key is not None:
        metadata["dpopKey"] = dpop_key
    return {
        "type": cred_type,
        "methodID": method_id,
        "access": access,
        "refresh": refresh,
        "expires": expires,
        "metadata": metadata,
    }


def _init_opencode_db(db_path: Path, *, cred_value: dict | None = None) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    try:
        conn.executescript(
            """
            PRAGMA journal_mode = WAL;
            CREATE TABLE IF NOT EXISTS credential (
                id TEXT PRIMARY KEY,
                integration_id TEXT NOT NULL,
                label TEXT,
                active INTEGER DEFAULT 1,
                value TEXT NOT NULL,
                time_created INTEGER,
                time_updated INTEGER
            );
            CREATE TABLE IF NOT EXISTS session_v2 (
                id TEXT PRIMARY KEY,
                fork_session_id TEXT,
                fork_boundary TEXT,
                time_created INTEGER
            );
            CREATE TABLE IF NOT EXISTS session_message (
                id TEXT PRIMARY KEY,
                session_id TEXT NOT NULL,
                seq INTEGER NOT NULL,
                type TEXT NOT NULL,
                time_created INTEGER NOT NULL,
                time_updated INTEGER,
                data TEXT NOT NULL
            );
            """
        )
        if cred_value is not None:
            now_ms = int(time.time() * 1000)
            conn.execute(
                """
                INSERT INTO credential (id, integration_id, label, active, value, time_created, time_updated)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    "cred-1",
                    "google-ai-plan",
                    cred_value.get("metadata", {}).get("email", ""),
                    1,
                    json.dumps(cred_value),
                    now_ms,
                    now_ms,
                ),
            )
        conn.commit()
    finally:
        conn.close()


def _insert_message(
    db_path: Path,
    *,
    msg_id: str,
    session_id: str = "sess-1",
    seq: int = 1,
    msg_type: str = "assistant",
    created_ms: int,
    data: dict,
) -> None:
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute(
            """
            INSERT INTO session_message (id, session_id, seq, type, time_created, time_updated, data)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (msg_id, session_id, seq, msg_type, created_ms, created_ms, json.dumps(data)),
        )
        conn.commit()
    finally:
        conn.close()


def _write_fake_opencode(bin_path: Path, script_body: str) -> Path:
    bin_path.parent.mkdir(parents=True, exist_ok=True)
    bin_path.write_text(f"#!{sys.executable}\n{textwrap.dedent(script_body)}", encoding="utf-8")
    bin_path.chmod(0o755)
    return bin_path


def _make_fake_login_opencode(
    tmp_path: Path,
    *,
    cred_value: dict,
    canary_mode: str = "ok",
    login_exit: int = 0,
    env_dump_path: Path | None = None,
) -> Path:
    cfg = {
        "cred_value": cred_value,
        "canary_mode": canary_mode,
        "login_exit": login_exit,
        "env_dump_path": str(env_dump_path) if env_dump_path else None,
    }
    cfg_path = tmp_path / f"fake-opencode-{time.time_ns()}.json"
    cfg_path.write_text(json.dumps(cfg), encoding="utf-8")
    script = f"""
    import json, os, sqlite3, sys, time
    from pathlib import Path

    cfg = json.loads(Path({str(cfg_path)!r}).read_text(encoding="utf-8"))
    args = sys.argv[1:]
    if cfg["env_dump_path"]:
        Path(cfg["env_dump_path"]).write_text(json.dumps({{
            "argv": args,
            "XDG_DATA_HOME": os.environ.get("XDG_DATA_HOME"),
            "XDG_CONFIG_HOME": os.environ.get("XDG_CONFIG_HOME"),
            "XDG_CACHE_HOME": os.environ.get("XDG_CACHE_HOME"),
            "XDG_STATE_HOME": os.environ.get("XDG_STATE_HOME"),
            "OPENCODE_CONFIG_DIR": os.environ.get("OPENCODE_CONFIG_DIR"),
            "OPENCODE_DISABLE_AUTOUPDATE": os.environ.get("OPENCODE_DISABLE_AUTOUPDATE"),
            "OPENCODE_DISABLE_CLAUDE_CODE": os.environ.get("OPENCODE_DISABLE_CLAUDE_CODE"),
            "OPENCODE_DISABLE_CLAUDE_CODE_SKILLS": os.environ.get("OPENCODE_DISABLE_CLAUDE_CODE_SKILLS"),
            "OPENCODE_DISABLE_CLAUDE_CODE_PROMPT": os.environ.get("OPENCODE_DISABLE_CLAUDE_CODE_PROMPT"),
            "OPENCODE_DISABLE_PROJECT_CONFIG": os.environ.get("OPENCODE_DISABLE_PROJECT_CONFIG"),
            "OPENCODE_CONFIG": os.environ.get("OPENCODE_CONFIG"),
            "OPENCODE_CONFIG_CONTENT": os.environ.get("OPENCODE_CONFIG_CONTENT"),
        }}), encoding="utf-8")

    db_path = Path(os.environ["XDG_DATA_HOME"]) / "opencode" / "opencode.db"
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    conn.executescript('''
        PRAGMA journal_mode = WAL;
        CREATE TABLE IF NOT EXISTS credential (
            id TEXT PRIMARY KEY,
            integration_id TEXT NOT NULL,
            label TEXT,
            active INTEGER DEFAULT 1,
            value TEXT NOT NULL,
            time_created INTEGER,
            time_updated INTEGER
        );
        CREATE TABLE IF NOT EXISTS session_v2 (
            id TEXT PRIMARY KEY,
            fork_session_id TEXT,
            fork_boundary TEXT,
            time_created INTEGER
        );
        CREATE TABLE IF NOT EXISTS session_message (
            id TEXT PRIMARY KEY,
            session_id TEXT NOT NULL,
            seq INTEGER NOT NULL,
            type TEXT NOT NULL,
            time_created INTEGER NOT NULL,
            time_updated INTEGER,
            data TEXT NOT NULL
        );
    ''')
    now_ms = int(time.time() * 1000)

    if "auth" in args and "login" in args:
        if cfg["login_exit"] != 0:
            conn.close()
            sys.exit(cfg["login_exit"])
        conn.execute(
            "INSERT OR REPLACE INTO credential (id, integration_id, label, active, value, time_created, time_updated) VALUES (?, ?, ?, ?, ?, ?, ?)",
            ("cred-1", "google-ai-plan", cfg["cred_value"].get("metadata", {{}}).get("email", ""), 1, json.dumps(cfg["cred_value"]), now_ms, now_ms),
        )
        conn.commit()
        conn.close()
        sys.exit(0)

    if args[:1] == ["run"]:
        mode = cfg["canary_mode"]
        if mode == "ok":
            data = {{
                "role": "assistant",
                "model": {{"providerID": "google-ai-plan", "modelID": "gemini-3.5-flash-lite"}},
                "tokens": {{"input": 12, "output": 2, "reasoning": 0, "cache": {{"read": 0, "write": 0}}}},
                "time": {{"created": now_ms, "completed": now_ms}},
                "finish": "stop",
            }}
            conn.execute(
                "INSERT INTO session_message (id, session_id, seq, type, time_created, time_updated, data) VALUES (?, ?, ?, ?, ?, ?, ?)",
                ("msg-canary", "sess-canary", 1, "assistant", now_ms, now_ms, json.dumps(data)),
            )
            conn.commit()
            conn.close()
            print(json.dumps({{"type": "text", "text": "OK"}}))
            sys.exit(0)
        if mode == "402":
            msg = "You've reached your monthly Google AI Ultra allowance in third-party apps. It resets in 4d 3h."
            data = {{
                "role": "assistant",
                "model": {{"providerID": "google-ai-plan", "modelID": "gemini-3.5-flash-lite"}},
                "tokens": {{"input": 0, "output": 0, "reasoning": 0, "cache": {{"read": 0, "write": 0}}}},
                "time": {{"created": now_ms, "completed": now_ms}},
                "finish": "error",
                "error": {{"type": "api_error", "message": msg}},
            }}
            conn.execute(
                "INSERT INTO session_message (id, session_id, seq, type, time_created, time_updated, data) VALUES (?, ?, ?, ?, ?, ?, ?)",
                ("msg-canary-402", "sess-canary", 1, "assistant", now_ms, now_ms, json.dumps(data)),
            )
            conn.commit()
            conn.close()
            print(msg, file=sys.stderr)
            sys.exit(1)
        if mode == "ineligible":
            msg = "Your Google account doesn't have an eligible Google AI Ultra plan."
            data = {{
                "role": "assistant",
                "model": {{"providerID": "google-ai-plan", "modelID": "gemini-3.5-flash-lite"}},
                "tokens": {{"input": 0, "output": 0, "reasoning": 0, "cache": {{"read": 0, "write": 0}}}},
                "time": {{"created": now_ms, "completed": now_ms}},
                "finish": "error",
                "error": {{"type": "api_error", "message": msg}},
            }}
            conn.execute(
                "INSERT INTO session_message (id, session_id, seq, type, time_created, time_updated, data) VALUES (?, ?, ?, ?, ?, ?, ?)",
                ("msg-canary-ineligible", "sess-canary", 1, "assistant", now_ms, now_ms, json.dumps(data)),
            )
            conn.commit()
            conn.close()
            print(msg, file=sys.stderr)
            sys.exit(1)
    conn.close()
    sys.exit(0)
    """
    return _write_fake_opencode(tmp_path / f"bin-{time.time_ns()}" / "opencode", script)


# ---------------------------------------------------------------------------
# Custody, enrollment, and re-authentication
# ---------------------------------------------------------------------------


def test_login_enrolls_personal_gmail_with_isolated_xdg_and_clean_config(temp_home, tmp_path, monkeypatch):
    env_dump = tmp_path / "env-dump.json"
    cred = _sample_cred_value("matt@gmail.com", "sub-matt", dpop_key=_sample_dpop_key("matt"))
    fake_bin = _make_fake_login_opencode(tmp_path, cred_value=cred, canary_mode="ok", env_dump_path=env_dump)
    monkeypatch.setenv("OPENCODE_BIN", str(fake_bin))
    monkeypatch.setenv("OPENCODE_CONFIG", "/should/be/stripped.json")
    monkeypatch.setenv("OPENCODE_CONFIG_CONTENT", '{"plugin": ["@lunaroute/opencode-extension"]}')

    # Pre-create a decoy default ~/.local/share/opencode to prove login never touches it.
    default_opencode = temp_home / ".local" / "share" / "opencode"
    default_opencode.mkdir(parents=True)
    sentinel_file = default_opencode / "sentinel.txt"
    sentinel_file.write_text("track-1", encoding="utf-8")

    switcher = OpenCodeUltraAccountSwitcher()
    result = switcher.login()

    assert result["number"] == 1
    assert result["email"] == "matt@gmail.com"
    assert result["exhausted"] is False

    # Verify isolated environment flags passed to opencode.
    dumped = json.loads(env_dump.read_text(encoding="utf-8"))
    assert dumped["OPENCODE_DISABLE_AUTOUPDATE"] == "1"
    assert dumped["OPENCODE_DISABLE_CLAUDE_CODE"] == "1"
    assert dumped["OPENCODE_DISABLE_CLAUDE_CODE_SKILLS"] == "1"
    assert dumped["OPENCODE_DISABLE_CLAUDE_CODE_PROMPT"] == "1"
    assert dumped["OPENCODE_DISABLE_PROJECT_CONFIG"] == "1"
    assert dumped["OPENCODE_CONFIG"] is None
    assert dumped["OPENCODE_CONFIG_CONTENT"] is None

    # Verify roster permissions and zero secret leakage.
    roster_text = switcher.sequence_file.read_text(encoding="utf-8")
    assert "SECRET-DPOP-SCALAR" not in roster_text
    assert "ya29.access" not in roster_text
    assert "1//refresh" not in roster_text
    roster = json.loads(roster_text)
    assert roster["accounts"]["1"]["active"] is False
    assert roster["accounts"]["1"]["email"] == "matt@gmail.com"
    assert roster["accounts"]["1"]["sub"] == "sub-matt"
    assert stat.S_IMODE(switcher.sequence_file.stat().st_mode) == 0o600

    # Verify promoted XDG directory permissions and clean opencode.json.
    acct_dir = switcher.account_xdg_dir("1")
    assert stat.S_IMODE(acct_dir.stat().st_mode) == 0o700
    for sub_name in ("data", "config", "cache", "state"):
        assert stat.S_IMODE((acct_dir / sub_name).stat().st_mode) == 0o700
    cfg_path = acct_dir / "config" / "opencode" / "opencode.json"
    assert stat.S_IMODE(cfg_path.stat().st_mode) == 0o600
    cfg_doc = json.loads(cfg_path.read_text(encoding="utf-8"))
    assert cfg_doc == {
        "$schema": "https://opencode.ai/config.json",
        "model": "google-ai-plan/gemini-4-neon",
    }
    assert "@lunaroute" not in cfg_path.read_text(encoding="utf-8")
    assert "agent-tincan" not in cfg_path.read_text(encoding="utf-8")

    # Verify Track 1 default dir untouched and staging dir cleaned up.
    assert list(default_opencode.iterdir()) == [sentinel_file]
    assert sentinel_file.read_text(encoding="utf-8") == "track-1"
    staging_entries = list(switcher.staging_dir.iterdir()) if switcher.staging_dir.exists() else []
    assert staging_entries == []


def test_login_enrolls_already_402_account_and_persists_resets_at(temp_home, tmp_path, monkeypatch):
    cred = _sample_cred_value("lauren@gmail.com", "sub-lauren", dpop_key=_sample_dpop_key("lauren"))
    fake_bin = _make_fake_login_opencode(tmp_path, cred_value=cred, canary_mode="402")
    monkeypatch.setenv("OPENCODE_BIN", str(fake_bin))

    switcher = OpenCodeUltraAccountSwitcher()
    result = switcher.login()

    assert result["number"] == 1
    assert result["exhausted"] is True
    assert result["resetsAt"] is not None

    usage_state = json.loads((switcher.backup_dir / "usage-1.json").read_text(encoding="utf-8"))
    assert usage_state["exhaustedAt"] is not None
    assert usage_state["resetsAt"] == result["resetsAt"]
    assert "SECRET-DPOP-SCALAR" not in json.dumps(usage_state)


@pytest.mark.parametrize(
    "case,cred_kwargs,canary_mode,match",
    [
        (
            "workspace_domain",
            {"email": "matt@esperlabs.com", "sub": "sub-ws", "dpop_key": _sample_dpop_key("ws")},
            "ok",
            "gmail.com",
        ),
        (
            "missing_dpop",
            {"email": "nodpop@gmail.com", "sub": "sub-nd", "dpop_key": None},
            "ok",
            "dpopKey",
        ),
        (
            "missing_refresh",
            {"email": "noref@gmail.com", "sub": "sub-nr", "refresh": "", "dpop_key": _sample_dpop_key("nr")},
            "ok",
            "refresh",
        ),
        (
            "ineligible_plan",
            {"email": "free@gmail.com", "sub": "sub-free", "dpop_key": _sample_dpop_key("free")},
            "ineligible",
            "eligible",
        ),
    ],
)
def test_login_rejects_invalid_or_ineligible_accounts_and_cleans_staging(
    temp_home, tmp_path, monkeypatch, case, cred_kwargs, canary_mode, match
):
    cred = _sample_cred_value(**cred_kwargs)
    fake_bin = _make_fake_login_opencode(tmp_path, cred_value=cred, canary_mode=canary_mode)
    monkeypatch.setenv("OPENCODE_BIN", str(fake_bin))

    switcher = OpenCodeUltraAccountSwitcher()
    with pytest.raises(OpenCodeUltraError, match=match):
        switcher.login()

    assert not switcher.sequence_file.exists() or json.loads(switcher.sequence_file.read_text())["accounts"] == {}
    staging_entries = list(switcher.staging_dir.iterdir()) if switcher.staging_dir.exists() else []
    assert staging_entries == []


def test_login_rejects_duplicate_sub_or_email(temp_home, tmp_path, monkeypatch):
    cred1 = _sample_cred_value("matt@gmail.com", "sub-dup", dpop_key=_sample_dpop_key("1"))
    fake1 = _make_fake_login_opencode(tmp_path, cred_value=cred1, canary_mode="ok")
    monkeypatch.setenv("OPENCODE_BIN", str(fake1))
    switcher = OpenCodeUltraAccountSwitcher()
    switcher.login()

    cred_same_sub = _sample_cred_value("alias@gmail.com", "sub-dup", dpop_key=_sample_dpop_key("2"))
    fake2 = _make_fake_login_opencode(tmp_path, cred_value=cred_same_sub, canary_mode="ok")
    monkeypatch.setenv("OPENCODE_BIN", str(fake2))
    with pytest.raises(OpenCodeUltraError, match="already enrolled"):
        switcher.login()


def test_login_interrupted_or_nonzero_leaves_roster_untouched_and_cleans_staging(temp_home, tmp_path, monkeypatch):
    cred = _sample_cred_value("abort@gmail.com", "sub-abort", dpop_key=_sample_dpop_key("a"))
    fake_bin = _make_fake_login_opencode(tmp_path, cred_value=cred, login_exit=130)
    monkeypatch.setenv("OPENCODE_BIN", str(fake_bin))
    switcher = OpenCodeUltraAccountSwitcher()

    with pytest.raises(OpenCodeUltraError):
        switcher.login()

    assert not switcher.sequence_file.exists()
    staging_entries = list(switcher.staging_dir.iterdir()) if switcher.staging_dir.exists() else []
    assert staging_entries == []


def test_reauth_updates_credential_only_and_preserves_session_history(temp_home, tmp_path, monkeypatch):
    cred1 = _sample_cred_value(
        "matt@gmail.com", "sub-matt", access="old-access", refresh="old-refresh", dpop_key=_sample_dpop_key("old")
    )
    fake1 = _make_fake_login_opencode(tmp_path, cred_value=cred1, canary_mode="ok")
    monkeypatch.setenv("OPENCODE_BIN", str(fake1))
    switcher = OpenCodeUltraAccountSwitcher()
    switcher.login()

    # Add existing T3 session history to canonical DB.
    db_path = switcher.account_db_path("1")
    now_ms = int(time.time() * 1000)
    _insert_message(
        db_path,
        msg_id="msg-keep-history",
        session_id="sess-t3",
        seq=1,
        created_ms=now_ms,
        data={
            "role": "assistant",
            "model": {"providerID": "google-ai-plan", "modelID": "gemini-4-neon"},
            "tokens": {"input": 100, "output": 50, "reasoning": 0, "cache": {"read": 0, "write": 0}},
            "finish": "stop",
        },
    )

    cred2 = _sample_cred_value(
        "matt@gmail.com", "sub-matt", access="new-access", refresh="new-refresh", dpop_key=_sample_dpop_key("new")
    )
    fake2 = _make_fake_login_opencode(tmp_path, cred_value=cred2, canary_mode="ok")
    monkeypatch.setenv("OPENCODE_BIN", str(fake2))

    switcher.login(reauth="1")

    conn = sqlite3.connect(str(db_path))
    try:
        (raw_val,) = conn.execute(
            "SELECT value FROM credential WHERE integration_id = 'google-ai-plan'"
        ).fetchone()
        parsed = json.loads(raw_val)
        assert parsed["access"] == "new-access"
        assert parsed["refresh"] == "new-refresh"
        rows = conn.execute("SELECT id FROM session_message WHERE id = 'msg-keep-history'").fetchall()
        assert rows == [("msg-keep-history",)]
    finally:
        conn.close()


def test_reauth_refuses_when_live_lock_is_held(temp_home, tmp_path, monkeypatch):
    cred1 = _sample_cred_value("matt@gmail.com", "sub-matt", access="orig", refresh="orig-r", dpop_key=_sample_dpop_key("1"))
    fake1 = _make_fake_login_opencode(tmp_path, cred_value=cred1, canary_mode="ok")
    monkeypatch.setenv("OPENCODE_BIN", str(fake1))
    switcher = OpenCodeUltraAccountSwitcher()
    switcher.login()

    lock_path = switcher.live_lock_path("1")
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_SH)
        with pytest.raises(OpenCodeUltraError, match="live session"):
            switcher.login(reauth="1")
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def test_refuses_writes_to_real_home_under_pytest(monkeypatch):
    real_home = Path(pwd.getpwuid(os.getuid()).pw_dir)
    monkeypatch.setattr("ccswap.paths.get_backup_root", lambda: real_home / ".claude-swap-backup")
    switcher = OpenCodeUltraAccountSwitcher()
    with pytest.raises(OpenCodeUltraError, match="real user home"):
        switcher._ensure_private_dir(switcher.backup_dir)


# ---------------------------------------------------------------------------
# Read-only spend/402 scanner, fork dedup, OSC ledger, clamping, sunset, reconciliation
# ---------------------------------------------------------------------------


def _seed_enrolled_account(
    switcher: OpenCodeUltraAccountSwitcher,
    slot: str,
    email: str,
    sub: str,
    *,
    cred_value: dict | None = None,
    disabled: bool = False,
    standby: bool = False,
) -> Path:
    slug = email.split("@")[0]
    xdg_rel = f"accounts/{slot}-{slug}"
    xdg_dir = switcher.backup_dir / xdg_rel
    for sub_dir in ("data/opencode", "config/opencode", "cache", "state"):
        switcher._ensure_private_dir(xdg_dir / sub_dir)
    cfg = xdg_dir / "config" / "opencode" / "opencode.json"
    cfg.write_text(
        json.dumps({"$schema": "https://opencode.ai/config.json", "model": "google-ai-plan/gemini-4-neon"}),
        encoding="utf-8",
    )
    cfg.chmod(0o600)
    db_path = xdg_dir / "data" / "opencode" / "opencode.db"
    _init_opencode_db(
        db_path,
        cred_value=cred_value or _sample_cred_value(email, sub, dpop_key=_sample_dpop_key(slot)),
    )
    db_path.chmod(0o600)
    roster = switcher._roster() if switcher.sequence_file.exists() else {"version": 1, "accounts": {}}
    roster["accounts"][slot] = {
        "email": email,
        "sub": sub,
        "slug": slug,
        "xdgDir": xdg_rel,
        "added": "2026-12-10T00:00:00Z",
        "active": False,
        "disabled": disabled,
        "standby": standby,
    }
    switcher._write_json(switcher.sequence_file, roster)
    return db_path


def test_spend_scanner_sums_t3_db_and_osc_jsonl_with_fork_and_id_dedup(temp_home):
    switcher = OpenCodeUltraAccountSwitcher()
    db_path = _seed_enrolled_account(switcher, "1", "matt@gmail.com", "sub-1")
    now = time.time()
    t1_ms = int((now - 3600) * 1000)
    t2_ms = int((now - 1800) * 1000)
    fork_created_ms = int((now - 900) * 1000)
    old_ms = int((now - 35 * 86400) * 1000)

    # Parent session message 1 (gemini-4-neon): 1M input ($3), 1M cache.read ($0.15),
    # 1M cache.write ($3), 0.5M output + 0.5M reasoning = 1M output ($15) => $21.15
    neon_data = {
        "role": "assistant",
        "model": {"providerID": "google-ai-plan", "modelID": "gemini-4-neon"},
        "tokens": {
            "input": 1_000_000,
            "output": 500_000,
            "reasoning": 500_000,
            "cache": {"read": 1_000_000, "write": 1_000_000},
        },
        "cost": 0,
        "time": {"created": t1_ms, "completed": t1_ms + 500},
        "finish": "stop",
    }
    _insert_message(db_path, msg_id="m-parent-1", session_id="s-parent", seq=1, created_ms=t1_ms, data=neon_data)

    # Forked session copies m-parent-1 under a new id with same seq=1 and earlier timestamp.
    conn = sqlite3.connect(str(db_path))
    conn.execute(
        "INSERT INTO session_v2 (id, fork_session_id, fork_boundary, time_created) VALUES (?, ?, ?, ?)",
        ("s-fork", "s-parent", json.dumps({"type": "through", "messageID": "m-parent-1"}), fork_created_ms),
    )
    conn.commit()
    conn.close()
    _insert_message(db_path, msg_id="m-fork-copy-1", session_id="s-fork", seq=1, created_ms=t1_ms, data=neon_data)

    # Old message (>30d ago) must be excluded.
    _insert_message(db_path, msg_id="m-old", session_id="s-old", seq=1, created_ms=old_ms, data=neon_data)

    # Non-google-ai-plan provider message must be excluded.
    _insert_message(
        db_path,
        msg_id="m-other-provider",
        session_id="s-other",
        seq=1,
        created_ms=t2_ms,
        data={
            "role": "assistant",
            "model": {"providerID": "lunaroute", "modelID": "glm-5.3"},
            "tokens": {"input": 1_000_000, "output": 1_000_000, "reasoning": 0, "cache": {"read": 0, "write": 0}},
            "finish": "stop",
        },
    )

    # OSC sidecar rows: one duplicate of m-parent-1 (must not double count) + one new flash-lite row.
    # gemini-3.5-flash-lite: 1M input ($0.10), 1M output ($0.40) => $0.50
    flash_data = {
        "role": "assistant",
        "model": {"providerID": "google-ai-plan", "modelID": "gemini-3.5-flash-lite"},
        "tokens": {"input": 1_000_000, "output": 1_000_000, "reasoning": 0, "cache": {"read": 0, "write": 0}},
        "time": {"created": t2_ms, "completed": t2_ms + 200},
        "finish": "stop",
    }
    res = switcher.record_usage(
        "1",
        [
            {"id": "m-parent-1", "session_id": "s-parent", "type": "assistant", "time_created": t1_ms, "data": neon_data},
            {"id": "m-osc-1", "session_id": "s-osc", "type": "assistant", "time_created": t2_ms, "data": flash_data},
            {"id": "m-osc-1", "session_id": "s-osc", "type": "assistant", "time_created": t2_ms, "data": flash_data},
        ],
    )
    assert res["added"] == 2

    payload = switcher.list_payload()
    assert payload["provider"] == "opencode-ultra"
    assert payload["activeAccountNumber"] is None
    acct = payload["accounts"][0]
    assert acct["active"] is False
    assert acct["liveSession"] is False
    assert acct["usageStatus"] == "ok"

    neon_in, neon_cr, neon_cw, neon_out = MODEL_RATES_PER_1M["gemini-4-neon"]
    fl_in, _, _, fl_out = MODEL_RATES_PER_1M["gemini-3.5-flash-lite"]
    expected_usd = round((neon_in + neon_cr + neon_cw + neon_out) + (fl_in + fl_out), 4)
    assert acct["usage"]["spend"]["used"] == pytest.approx(expected_usd, rel=1e-4)
    assert acct["usage"]["spend"]["currency"] == "USD"
    assert acct["usage"]["scoped"][0]["name"] == "30d Ultra"
    assert acct["usage"]["scoped"][0]["window"] == "30d"
    assert acct["windows"][0]["durationS"] == 30 * 86400


def test_t3_db_402_capture_sets_resets_at_learned_cap_and_clamps_after_recovery(temp_home):
    switcher = OpenCodeUltraAccountSwitcher()
    db_path = _seed_enrolled_account(switcher, "1", "matt@gmail.com", "sub-1")
    now = time.time()
    t_spend_ms = int((now - 600) * 1000)
    t_err_ms = int((now - 120) * 1000)

    # Spend $180 on gemini-4-carbon (9M output @ $20/1M = $180).
    _insert_message(
        db_path,
        msg_id="m-spend-1",
        seq=1,
        created_ms=t_spend_ms,
        data={
            "role": "assistant",
            "model": {"providerID": "google-ai-plan", "modelID": "gemini-4-carbon"},
            "tokens": {"input": 0, "output": 9_000_000, "reasoning": 0, "cache": {"read": 0, "write": 0}},
            "time": {"created": t_spend_ms, "completed": t_spend_ms + 1000},
            "finish": "stop",
        },
    )
    # T3 402 error row with NO HTTP status field, only error.type and error.message.
    _insert_message(
        db_path,
        msg_id="m-err-402",
        seq=2,
        created_ms=t_err_ms,
        data={
            "role": "assistant",
            "model": {"providerID": "google-ai-plan", "modelID": "gemini-4-carbon"},
            "tokens": {"input": 0, "output": 0, "reasoning": 0, "cache": {"read": 0, "write": 0}},
            "time": {"created": t_err_ms, "completed": t_err_ms},
            "finish": "error",
            "error": {
                "type": "api_error",
                "message": "You've reached your monthly Google AI Ultra allowance in third-party apps. It resets in 4d 3h.",
            },
        },
    )

    payload = switcher.list_payload()
    acct = payload["accounts"][0]
    assert acct["usageStatus"] == "ok"
    assert acct["usage"]["spend"]["pct"] == 100.0
    assert acct["usage"]["spend"]["limitReached"] is True
    assert acct["usage"]["spend"]["limit"] == pytest.approx(180.0, abs=0.01)
    assert acct["usage"]["scoped"][0]["pct"] == 100.0

    expected_reset = datetime.fromtimestamp(t_err_ms / 1000.0, tz=timezone.utc) + timedelta(days=4, hours=3)
    expected_reset_iso = expected_reset.isoformat(timespec="seconds").replace("+00:00", "Z")
    assert acct["usage"]["scoped"][0]["resetsAt"] == expected_reset_iso

    # Evidence-based auto-recovery: a newer successful turn ($5 more -> $185 total > $180 cap)
    # clears exhaustion early AND clamps pct to 99.0 with limitReached absent/False.
    t_recover_ms = int((now - 10) * 1000)
    _insert_message(
        db_path,
        msg_id="m-recover",
        seq=3,
        created_ms=t_recover_ms,
        data={
            "role": "assistant",
            "model": {"providerID": "google-ai-plan", "modelID": "gemini-4-carbon"},
            "tokens": {"input": 0, "output": 250_000, "reasoning": 0, "cache": {"read": 0, "write": 0}},
            "time": {"created": t_recover_ms, "completed": t_recover_ms},
            "finish": "stop",
        },
    )

    payload2 = switcher.list_payload()
    acct2 = payload2["accounts"][0]
    assert acct2["usageStatus"] == "ok"
    assert acct2["usage"]["spend"]["used"] == pytest.approx(185.0, abs=0.01)
    assert acct2["usage"]["spend"]["limit"] == pytest.approx(180.0, abs=0.01)
    assert acct2["usage"]["spend"]["pct"] == 99.0
    assert acct2["usage"]["spend"].get("limitReached") is not True
    assert acct2["usage"]["scoped"][0]["pct"] == 99.0
    assert "resetsAt" not in acct2["usage"]["scoped"][0]


def test_pilot_sunset_sets_pilot_expired_and_does_not_auto_recover(temp_home):
    switcher = OpenCodeUltraAccountSwitcher()
    db_path = _seed_enrolled_account(switcher, "1", "matt@gmail.com", "sub-1")
    now_ms = int((time.time() - 60) * 1000)

    _insert_message(
        db_path,
        msg_id="m-ineligible",
        seq=1,
        created_ms=now_ms,
        data={
            "role": "assistant",
            "model": {"providerID": "google-ai-plan", "modelID": "gemini-4-neon"},
            "tokens": {"input": 0, "output": 0, "reasoning": 0, "cache": {"read": 0, "write": 0}},
            "time": {"created": now_ms, "completed": now_ms},
            "finish": "error",
            "error": {
                "type": "api_error",
                "message": "Your Google account doesn't have an eligible Google AI Ultra plan.",
            },
        },
    )

    payload = switcher.list_payload()
    acct = payload["accounts"][0]
    assert acct["usageStatus"] == "pilot_expired"
    assert acct["resetsAt"] is None
    assert acct["usage"] is None

    # Even if a newer message appears, pilot_expired is terminal.
    later_ms = int((time.time() - 5) * 1000)
    _insert_message(
        db_path,
        msg_id="m-later",
        seq=2,
        created_ms=later_ms,
        data={
            "role": "assistant",
            "model": {"providerID": "google-ai-plan", "modelID": "gemini-4-neon"},
            "tokens": {"input": 100, "output": 50, "reasoning": 0, "cache": {"read": 0, "write": 0}},
            "finish": "stop",
        },
    )
    assert switcher.list_payload()["accounts"][0]["usageStatus"] == "pilot_expired"


def test_two_accounts_hitting_402_in_same_hour_emit_two_distinct_notifications(temp_home):
    sent: list[tuple[str, dict, dict]] = []

    def fake_runner(cmd: str, payload: str, env: dict[str, str]) -> int:
        sent.append((cmd, json.loads(payload), env))
        return 0

    notifier = EventNotifier(
        NotifySettings(command="notify-cmd", events=NOTIFY_DEFAULT_EVENTS),
        "opencode-ultra",
        runner=fake_runner,
        background=False,
    )
    switcher = OpenCodeUltraAccountSwitcher(notifier=notifier)
    _seed_enrolled_account(switcher, "1", "matt@gmail.com", "sub-matt")
    _seed_enrolled_account(switcher, "2", "lauren@gmail.com", "sub-lauren")

    future = (datetime.now(timezone.utc) + timedelta(days=3)).isoformat(timespec="seconds").replace("+00:00", "Z")
    switcher.record_402("1", resets_at=future, message="monthly allowance reached")
    switcher.record_402("2", resets_at=future, message="monthly allowance reached")
    # Repeat on slot 1 within the same hour must be deduplicated.
    switcher.record_402("1", resets_at=future, message="monthly allowance reached again")

    assert len(sent) == 2
    sub1_hash = hashlib.sha256(b"sub-matt").hexdigest()[:12]
    sub2_hash = hashlib.sha256(b"sub-lauren").hexdigest()[:12]
    assert sent[0][1]["dedupKey"] == f"opencode-ultra:1:{sub1_hash}:402"
    assert sent[1][1]["dedupKey"] == f"opencode-ultra:2:{sub2_hash}:402"


def test_export_and_three_way_reconcile_cred(temp_home):
    switcher = OpenCodeUltraAccountSwitcher()
    dpop = _sample_dpop_key("1")
    initial = _sample_cred_value(
        "matt@gmail.com", "sub-1", access="acc-0", refresh="ref-0", expires=1_800_000_000_000, dpop_key=dpop, dpop_nonce="n0"
    )
    db_path = _seed_enrolled_account(switcher, "1", "matt@gmail.com", "sub-1", cred_value=initial)

    exported = switcher.export_cred("1")
    assert exported["integrationID"] == "google-ai-plan"
    assert exported["pre_refresh"] == "ref-0"
    assert exported["pre_expires"] == 1_800_000_000_000
    assert exported["pre_sub"] == "sub-1"
    assert exported["pre_dpop_thumbprint"] == compute_dpop_thumbprint(dpop)

    # Case 1: canonical unchanged, shadow rotated refresh + newer expires -> adopt both.
    shadow_rotated = _sample_cred_value(
        "matt@gmail.com", "sub-1", access="acc-1", refresh="ref-1", expires=1_800_000_010_000, dpop_key=dpop, dpop_nonce="n1"
    )
    res1 = switcher.reconcile_cred("1", {"value": shadow_rotated, "pre_refresh": "ref-0"})
    assert res1["status"] == "updated"
    assert res1["refreshAdopted"] is True
    assert res1["volatileUpdated"] is True
    cur = switcher.export_cred("1")["value"]
    assert cur["refresh"] == "ref-1"
    assert cur["access"] == "acc-1"
    assert cur["expires"] == 1_800_000_010_000
    assert cur["metadata"]["dpopNonce"] == "n1"

    # Case 2: shadow unchanged and older expires -> no-op.
    shadow_older = _sample_cred_value(
        "matt@gmail.com", "sub-1", access="acc-stale", refresh="ref-1", expires=1_800_000_005_000, dpop_key=dpop, dpop_nonce="n-old"
    )
    res2 = switcher.reconcile_cred("1", {"value": shadow_older, "pre_refresh": "ref-1"})
    assert res2["status"] == "unchanged"
    assert switcher.export_cred("1")["value"]["access"] == "acc-1"

    # Case 3: both canonical and shadow diverged from pre_refresh -> record refresh_conflict, do not clobber canonical DB.
    shadow_diverged = _sample_cred_value(
        "matt@gmail.com", "sub-1", access="acc-2", refresh="ref-2", expires=1_800_000_020_000, dpop_key=dpop
    )
    res3 = switcher.reconcile_cred("1", {"value": shadow_diverged, "pre_refresh": "ref-0"})
    assert res3["status"] == "refresh_conflict"
    assert switcher.export_cred("1")["value"]["refresh"] == "ref-1"
    assert switcher.list_payload()["accounts"][0]["usageStatus"] == "refresh_conflict"

    # Case 4: live lock held -> both export_cred and reconcile_cred refuse cleanly.
    lock_path = switcher.live_lock_path("1")
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_SH)
        assert switcher.list_payload()["accounts"][0]["liveSession"] is True
        with pytest.raises(OpenCodeUltraError, match="live session"):
            switcher.export_cred("1")
        with pytest.raises(OpenCodeUltraError, match="live session"):
            switcher.reconcile_cred("1", {"value": shadow_older, "pre_refresh": "ref-1"})
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)
    assert db_path.exists()


def test_parse_reset_countdown_variants():
    assert parse_reset_countdown_seconds("It resets in 4d 3h.") == 4 * 86400 + 3 * 3600
    assert parse_reset_countdown_seconds("It resets in 2h 15m.") == 2 * 3600 + 15 * 60
    assert parse_reset_countdown_seconds("It resets in 45m.") == 45 * 60
    assert parse_reset_countdown_seconds("no countdown here") is None


# ---------------------------------------------------------------------------
# Fail-closed run wrapper, CLI verbs, registry wiring, and doctor
# ---------------------------------------------------------------------------


def test_run_wrapper_execs_with_env_flags_inherited_lock_and_zero_stdout(temp_home, tmp_path, monkeypatch):
    switcher = OpenCodeUltraAccountSwitcher()
    _seed_enrolled_account(switcher, "1", "matt@gmail.com", "sub-1")

    dump_path = tmp_path / "run-child.json"
    lock_path = switcher.live_lock_path("1")
    fake_child = _write_fake_opencode(
        tmp_path / "bin" / "opencode",
        f"""
        import fcntl, json, os, sys
        from pathlib import Path

        # Verify another open of live-1.lock sees LOCK_SH held across os.execv!
        lock_file = Path({str(lock_path)!r})
        fd = os.open(lock_file, os.O_RDWR)
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                lock_held = False
                fcntl.flock(fd, fcntl.LOCK_UN)
            except BlockingIOError:
                lock_held = True
        finally:
            os.close(fd)

        Path({str(dump_path)!r}).write_text(json.dumps({{
            "argv": sys.argv[1:],
            "lock_held": lock_held,
            "OPENCODE_PASSWORD": os.environ.get("OPENCODE_PASSWORD"),
            "OPENCODE_SERVER_PASSWORD": os.environ.get("OPENCODE_SERVER_PASSWORD"),
            "OPENCODE_CONFIG_CONTENT": os.environ.get("OPENCODE_CONFIG_CONTENT"),
            "XDG_DATA_HOME": os.environ.get("XDG_DATA_HOME"),
            "XDG_CONFIG_HOME": os.environ.get("XDG_CONFIG_HOME"),
            "XDG_CACHE_HOME": os.environ.get("XDG_CACHE_HOME"),
            "XDG_STATE_HOME": os.environ.get("XDG_STATE_HOME"),
            "OPENCODE_CONFIG_DIR": os.environ.get("OPENCODE_CONFIG_DIR"),
            "OPENCODE_DISABLE_AUTOUPDATE": os.environ.get("OPENCODE_DISABLE_AUTOUPDATE"),
            "OPENCODE_DISABLE_CLAUDE_CODE": os.environ.get("OPENCODE_DISABLE_CLAUDE_CODE"),
            "OPENCODE_DISABLE_CLAUDE_CODE_SKILLS": os.environ.get("OPENCODE_DISABLE_CLAUDE_CODE_SKILLS"),
            "OPENCODE_DISABLE_CLAUDE_CODE_PROMPT": os.environ.get("OPENCODE_DISABLE_CLAUDE_CODE_PROMPT"),
            "OPENCODE_DISABLE_PROJECT_CONFIG": os.environ.get("OPENCODE_DISABLE_PROJECT_CONFIG"),
        }}), encoding="utf-8")
        """,
    )

    env = dict(os.environ)
    env["HOME"] = str(temp_home)
    env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
    env["OPENCODE_BIN"] = str(fake_child)
    env["OPENCODE_PASSWORD"] = "pw-123"
    env["OPENCODE_SERVER_PASSWORD"] = "spw-456"
    env["OPENCODE_CONFIG_CONTENT"] = "{}"
    # Unset pytest marker only inside subprocess? No, temp_home is not real home so it's allowed!
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "ccswap",
            "opencode-ultra",
            "run",
            "--account",
            "1",
            "--fail-closed",
            "--quiet",
            "--",
            "serve",
            "--hostname=127.0.0.1",
            "--port=0",
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout == ""

    dumped = json.loads(dump_path.read_text(encoding="utf-8"))
    assert dumped["argv"] == ["serve", "--hostname=127.0.0.1", "--port=0"]
    assert dumped["lock_held"] is True
    assert dumped["OPENCODE_PASSWORD"] == "pw-123"
    assert dumped["OPENCODE_SERVER_PASSWORD"] == "spw-456"
    assert dumped["OPENCODE_CONFIG_CONTENT"] is None
    assert dumped["OPENCODE_DISABLE_AUTOUPDATE"] == "1"
    assert dumped["OPENCODE_DISABLE_CLAUDE_CODE"] == "1"
    assert dumped["OPENCODE_DISABLE_CLAUDE_CODE_SKILLS"] == "1"
    assert dumped["OPENCODE_DISABLE_CLAUDE_CODE_PROMPT"] == "1"
    assert dumped["OPENCODE_DISABLE_PROJECT_CONFIG"] == "1"
    assert dumped["XDG_DATA_HOME"] == str(switcher.account_xdg_dir("1") / "data")

    # After child exits, the kernel releases the inherited LOCK_SH automatically.
    assert switcher.is_live_locked("1") is False


def test_run_metadata_flags_short_circuit_even_when_all_accounts_exhausted(temp_home, tmp_path):
    switcher = OpenCodeUltraAccountSwitcher()
    _seed_enrolled_account(switcher, "1", "matt@gmail.com", "sub-1")
    future = (datetime.now(timezone.utc) + timedelta(days=2)).isoformat(timespec="seconds").replace("+00:00", "Z")
    switcher.record_402("1", resets_at=future)

    fake_bin = _write_fake_opencode(
        tmp_path / "bin" / "opencode",
        """
        import sys
        if sys.argv[1:] == ["--version"]:
            print("2.5.1")
        else:
            print("usage: opencode")
        """,
    )
    env = dict(os.environ)
    env["HOME"] = str(temp_home)
    env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
    env["OPENCODE_BIN"] = str(fake_bin)

    for flag, expected in (("--version", "2.5.1"), ("--help", "usage: opencode")):
        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "ccswap",
                "opencode-ultra",
                "run",
                "--account",
                "1",
                "--fail-closed",
                "--quiet",
                "--",
                flag,
            ],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr
        assert expected in proc.stdout


def test_run_fail_closed_exits_3_with_zero_stdout_when_unavailable(temp_home, tmp_path):
    switcher = OpenCodeUltraAccountSwitcher()
    _seed_enrolled_account(switcher, "1", "matt@gmail.com", "sub-1")
    future = (datetime.now(timezone.utc) + timedelta(days=2)).isoformat(timespec="seconds").replace("+00:00", "Z")
    switcher.record_402("1", resets_at=future)

    fake_bin = _write_fake_opencode(tmp_path / "bin" / "opencode", "import sys; sys.exit(99)")
    env = dict(os.environ)
    env["HOME"] = str(temp_home)
    env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
    env["OPENCODE_BIN"] = str(fake_bin)

    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "ccswap",
            "opencode-ultra",
            "run",
            "--account",
            "1",
            "--fail-closed",
            "--quiet",
            "--",
            "serve",
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 3
    assert proc.stdout == ""
    assert proc.stderr.strip() != ""


def test_run_auto_pick_selects_lowest_spend_and_skips_live_locked_and_standby(temp_home):
    switcher = OpenCodeUltraAccountSwitcher()
    db1 = _seed_enrolled_account(switcher, "1", "matt@gmail.com", "sub-1")
    db2 = _seed_enrolled_account(switcher, "2", "lauren@gmail.com", "sub-2")
    _seed_enrolled_account(switcher, "3", "backup@gmail.com", "sub-3", standby=True)

    now_ms = int((time.time() - 60) * 1000)
    # Account 1 spent $20, Account 2 spent $4
    _insert_message(
        db1,
        msg_id="m1",
        seq=1,
        created_ms=now_ms,
        data={
            "role": "assistant",
            "model": {"providerID": "google-ai-plan", "modelID": "gemini-4-carbon"},
            "tokens": {"input": 0, "output": 1_000_000, "reasoning": 0, "cache": {"read": 0, "write": 0}},
            "finish": "stop",
        },
    )
    _insert_message(
        db2,
        msg_id="m2",
        seq=1,
        created_ms=now_ms,
        data={
            "role": "assistant",
            "model": {"providerID": "google-ai-plan", "modelID": "gemini-4-carbon"},
            "tokens": {"input": 1_000_000, "output": 0, "reasoning": 0, "cache": {"read": 0, "write": 0}},
            "finish": "stop",
        },
    )
    assert switcher.auto_pick_account() == "2"

    # If Account 2 holds live lock, auto_pick falls to Account 1 (still preferring regular over standby 3).
    lock2 = switcher.live_lock_path("2")
    lock2.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(lock2, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_SH)
        assert switcher.auto_pick_account() == "1"
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def test_doctor_audits_permissions_configs_t3_settings_and_symlinks(temp_home, tmp_path):
    switcher = OpenCodeUltraAccountSwitcher()
    _seed_enrolled_account(switcher, "1", "matt@gmail.com", "sub-1")
    _seed_enrolled_account(switcher, "2", "lauren@gmail.com", "sub-2")

    wrapper = temp_home / ".local" / "share" / "opencode-ultra-matt" / "opencode"
    wrapper.parent.mkdir(parents=True, exist_ok=True)
    wrapper.write_text(
        "#!/bin/sh\nexec ccswap opencode-ultra run --account 1 --fail-closed --quiet -- \"$@\"\n",
        encoding="utf-8",
    )
    wrapper.chmod(0o755)

    t3_settings = temp_home / ".t3" / "userdata" / "settings.json"
    t3_settings.parent.mkdir(parents=True, exist_ok=True)
    t3_settings.write_text(
        json.dumps(
            {
                "providerInstances": [
                    {
                        "instanceId": "opencode-ultra-matt",
                        "driver": "opencode",
                        "enabled": True,
                        "config": {"binaryPath": str(wrapper)},
                        "environment": [
                            {"name": "XDG_DATA_HOME", "value": str(switcher.account_xdg_dir("1") / "data")}
                        ],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    report = switcher.doctor(t3_settings_path=t3_settings)
    assert report["ok"] is True, report

    # Real ~/.t3/userdata/settings.json stores providerInstances as an object keyed by instanceId.
    t3_settings.write_text(
        json.dumps(
            {
                "providerInstances": {
                    "opencode": {
                        "driver": "opencode",
                        "displayName": "OpenCode (LunaRoute)",
                        "enabled": True,
                        "config": {"binaryPath": "/opt/homebrew/bin/opencode"},
                    },
                    "opencode-ultra-matt": {
                        "driver": "opencode",
                        "enabled": True,
                        "config": {"binaryPath": str(wrapper)},
                        "environment": [
                            {"name": "XDG_DATA_HOME", "value": str(switcher.account_xdg_dir("1") / "data")}
                        ],
                    },
                }
            }
        ),
        encoding="utf-8",
    )
    dict_report = switcher.doctor(t3_settings_path=t3_settings)
    assert dict_report["ok"] is True, dict_report

    # Inject a Lunaroute plugin into Ultra config -> doctor flags error.
    cfg = switcher.account_xdg_dir("1") / "config" / "opencode" / "opencode.json"
    cfg.write_text(json.dumps({"plugin": ["@lunaroute/opencode-extension"]}), encoding="utf-8")
    cfg.chmod(0o600)
    bad_report = switcher.doctor(t3_settings_path=t3_settings)
    assert bad_report["ok"] is False
    assert any("lunaroute" in err.lower() for err in bad_report["errors"])

    # Restore clean config, break T3 environment shape (dict instead of array) -> doctor flags error.
    cfg.write_text(
        json.dumps({"$schema": "https://opencode.ai/config.json", "model": "google-ai-plan/gemini-4-neon"}),
        encoding="utf-8",
    )
    cfg.chmod(0o600)
    t3_settings.write_text(
        json.dumps(
            {
                "providerInstances": [
                    {
                        "instanceId": "opencode-ultra-matt",
                        "driver": "opencode",
                        "config": {"binaryPath": str(wrapper)},
                        "environment": {"XDG_DATA_HOME": "/bad-dict-shape"},
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    bad_t3 = switcher.doctor(t3_settings_path=t3_settings)
    assert bad_t3["ok"] is False
    assert any("array" in err.lower() or "list" in err.lower() for err in bad_t3["errors"])


def test_cli_should_not_probe_for_opencode_ultra_run_or_export():
    assert cli_should_probe(["opencode-ultra", "run", "--account", "1"], colors_enabled=True) is False
    assert cli_should_probe(["opencode-ultra", "export-cred", "1"], colors_enabled=True) is False


def test_cli_opencode_ultra_verbs_dispatch(temp_home, capsys):
    switcher = OpenCodeUltraAccountSwitcher()
    _seed_enrolled_account(switcher, "1", "matt@gmail.com", "sub-1")

    with patch.object(sys, "argv", ["ccswap", "opencode-ultra", "list", "--json"]):
        cli.main()
    listed = json.loads(capsys.readouterr().out)
    assert listed["provider"] == "opencode-ultra"
    assert len(listed["accounts"]) == 1

    with patch.object(sys, "argv", ["ccswap", "opencode-ultra", "disable", "1"]):
        cli.main()
    capsys.readouterr()
    assert switcher.list_payload()["accounts"][0]["disabled"] is True

    with patch.object(sys, "argv", ["ccswap", "opencode-ultra", "enable", "1"]):
        cli.main()
    capsys.readouterr()
    assert switcher.list_payload()["accounts"][0]["disabled"] is False

    with patch.object(sys, "argv", ["ccswap", "opencode-ultra", "standby", "1"]):
        cli.main()
    capsys.readouterr()
    assert switcher.list_payload()["accounts"][0]["standby"] is True

    with patch.object(sys, "argv", ["ccswap", "opencode-ultra", "standby", "1", "--unset"]):
        cli.main()
    capsys.readouterr()
    assert switcher.list_payload()["accounts"][0]["standby"] is False

    with patch.object(sys, "argv", ["ccswap", "opencode-ultra", "doctor", "--json"]):
        cli.main()
    doc = json.loads(capsys.readouterr().out)
    assert doc["ok"] is True


def test_provider_registered_with_expected_capabilities():
    spec = providers.get("opencode-ultra")
    assert spec.label == "OpenCode Ultra"
    assert spec.capabilities.switch is False
    assert spec.capabilities.disable is True
    assert spec.capabilities.standby is True
    assert spec.capabilities.session_mode is True
    assert spec.cli is not None


def test_cli_export_reconcile_record_and_remove_roundtrip(temp_home, tmp_path, capsys):
    switcher = OpenCodeUltraAccountSwitcher()
    dpop = _sample_dpop_key("cli")
    cred = _sample_cred_value(
        "matt@gmail.com", "sub-cli", access="acc-a", refresh="ref-a", expires=1_800_000_000_000, dpop_key=dpop
    )
    _seed_enrolled_account(switcher, "1", "matt@gmail.com", "sub-cli", cred_value=cred)

    with patch.object(sys, "argv", ["ccswap", "opencode-ultra", "export-cred", "1"]):
        cli.main()
    exported = json.loads(capsys.readouterr().out)
    assert exported["pre_refresh"] == "ref-a"

    # Reconcile via --file
    updated_val = dict(exported["value"], access="acc-b", refresh="ref-b", expires=1_800_000_099_000)
    rec_file = tmp_path / "reconcile.json"
    rec_file.write_text(json.dumps({"value": updated_val, "pre_refresh": "ref-a"}), encoding="utf-8")
    with patch.object(sys, "argv", ["ccswap", "opencode-ultra", "reconcile-cred", "1", "--file", str(rec_file)]):
        cli.main()
    rec_out = json.loads(capsys.readouterr().out)
    assert rec_out["status"] == "updated"

    # Record usage via --file
    now_ms = int(time.time() * 1000)
    usage_file = tmp_path / "usage-rows.json"
    usage_file.write_text(
        json.dumps(
            [
                {
                    "id": "m-cli-1",
                    "session_id": "s-cli",
                    "type": "assistant",
                    "time_created": now_ms,
                    "data": {
                        "role": "assistant",
                        "model": {"providerID": "google-ai-plan", "modelID": "gemini-4-neon"},
                        "tokens": {"input": 100_000, "output": 50_000, "reasoning": 0, "cache": {"read": 0, "write": 0}},
                        "finish": "stop",
                    },
                }
            ]
        ),
        encoding="utf-8",
    )
    with patch.object(sys, "argv", ["ccswap", "opencode-ultra", "record-usage", "1", "--file", str(usage_file)]):
        cli.main()
    assert json.loads(capsys.readouterr().out)["added"] == 1

    # Record 402 via CLI
    future = (datetime.now(timezone.utc) + timedelta(days=5)).isoformat(timespec="seconds").replace("+00:00", "Z")
    with patch.object(sys, "argv", ["ccswap", "opencode-ultra", "record-402", "1", "--resets-at", future]):
        cli.main()
    assert json.loads(capsys.readouterr().out)["resetsAt"] == future

    # Status and usage JSON
    with patch.object(sys, "argv", ["ccswap", "opencode-ultra", "status", "--json"]):
        cli.main()
    assert json.loads(capsys.readouterr().out)["accountCount"] == 1

    with patch.object(sys, "argv", ["ccswap", "opencode-ultra", "usage", "--json"]):
        cli.main()
    assert json.loads(capsys.readouterr().out)["accounts"][0]["usage"]["spend"]["limitReached"] is True

    # Record ineligible via CLI
    with patch.object(sys, "argv", ["ccswap", "opencode-ultra", "record-ineligible", "1"]):
        cli.main()
    assert json.loads(capsys.readouterr().out)["pilotExpired"] is True

    # Remove via CLI
    with patch.object(sys, "argv", ["ccswap", "opencode-ultra", "remove", "1", "--yes"]):
        cli.main()
    capsys.readouterr()
    assert switcher.list_payload()["accounts"] == []


def test_unparseable_402_countdown_uses_24h_fallback_and_clear_exhausted(temp_home, monkeypatch):
    import ccswap.opencode_ultra as mod

    switcher = OpenCodeUltraAccountSwitcher()
    _seed_enrolled_account(switcher, "1", "matt@gmail.com", "sub-1")
    now = 1_796_930_000.0
    monkeypatch.setattr(mod.time, "time", lambda: now)
    db_path = switcher.account_db_path("1")
    _insert_message(
        db_path,
        msg_id="msg-unparseable-402",
        session_id="sess-1",
        created_ms=int(now * 1000),
        data={
            "time": {"created": int(now * 1000), "completed": int(now * 1000)},
            "model": {"providerID": "google-ai-plan", "id": "gemini-4-neon"},
            "finish": "error",
            "error": {
                "type": "provider_error",
                "message": "You've reached your monthly Google AI Ultra allowance in third-party apps. Resets on Jan 5.",
            },
        },
    )
    payload = switcher.list_payload()
    acct = payload["accounts"][0]
    assert acct["usage"]["spend"]["limitReached"] is True
    assert acct["usage"]["spend"]["resetsAt"] is not None
    stored = json.loads(switcher.usage_state_path("1").read_text(encoding="utf-8"))
    assert stored["resetsAtEstimated"] is True

    # After 24h bounded fallback elapses, account recovers automatically.
    monkeypatch.setattr(mod.time, "time", lambda: now + 86401)
    after_24h = switcher.list_payload()
    assert after_24h["accounts"][0]["usage"]["spend"].get("limitReached") is not True

    # Manual clear-exhausted clears exhaustion immediately.
    switcher.record_402("1", resets_at="2027-01-05T00:00:00Z", at_ts="2026-12-10T10:00:00Z")
    cleared = switcher.clear_exhausted("1")
    assert cleared["exhaustedAt"] is None
    assert cleared["resetsAt"] is None


def test_corrupt_usage_state_does_not_crash_list_payload(temp_home):
    switcher = OpenCodeUltraAccountSwitcher()
    _seed_enrolled_account(switcher, "1", "matt@gmail.com", "sub-1")
    p = switcher.usage_state_path("1")
    p.write_text("{corrupt json", encoding="utf-8")
    p.chmod(0o600)
    payload = switcher.list_payload()
    assert len(payload["accounts"]) == 1
    assert payload["accounts"][0]["email"] == "matt@gmail.com"


def test_record_usage_whitelists_fields_and_drops_content(temp_home):
    switcher = OpenCodeUltraAccountSwitcher()
    _seed_enrolled_account(switcher, "1", "matt@gmail.com", "sub-1")
    switcher.record_usage(
        "1",
        [
            {
                "id": "msg-wl-1",
                "session_id": "s-1",
                "type": "assistant",
                "time_created": 1_796_930_000_000,
                "data": {
                    "model": {"providerID": "google-ai-plan", "id": "gemini-4-neon", "extra": "drop"},
                    "tokens": {"input": 100, "output": 50},
                    "time": {"created": 1_796_930_000_000},
                    "finish": "stop",
                    "content": "TOP SECRET ASSISTANT REPLY",
                    "native": {"raw": "drop-me"},
                },
            }
        ],
    )
    raw_text = switcher.osc_usage_path("1").read_text(encoding="utf-8")
    assert "TOP SECRET" not in raw_text
    assert "drop-me" not in raw_text
    row = json.loads(raw_text.splitlines()[0])
    assert row["data"]["tokens"] == {"input": 100, "output": 50}
    assert row["data"]["model"] == {"providerID": "google-ai-plan", "id": "gemini-4-neon"}


def test_fail_closed_run_exits_3_when_opencode_binary_missing(temp_home):
    env = dict(os.environ)
    env["HOME"] = str(temp_home)
    env["OPENCODE_BIN"] = str(temp_home / "nonexistent-opencode")
    env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
    proc = subprocess.run(
        [sys.executable, "-m", "ccswap", "opencode-ultra", "run", "--account", "1", "--fail-closed", "--quiet", "--", "run"],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert proc.returncode == 3
    assert proc.stdout == ""
    assert "opencode-ultra run" in proc.stderr.lower()


def test_sticky_strategy_stays_on_slot_until_402_then_rotates(temp_home):
    switcher = OpenCodeUltraAccountSwitcher()
    _seed_enrolled_account(switcher, "1", "lauren@gmail.com", "sub-1")
    _seed_enrolled_account(switcher, "2", "matt@gmail.com", "sub-2")

    # Even after Account 1 has much higher 30d spend, sticky stays on Account 1 so T3 threads resume cleanly.
    now_ms = int(time.time() * 1000)
    _insert_message(
        switcher.account_db_path("1"),
        msg_id="msg-sticky-high-spend",
        created_ms=now_ms,
        data={
            "time": {"created": now_ms, "completed": now_ms},
            "model": {"providerID": "google-ai-plan", "id": "gemini-4-neon"},
            "tokens": {"input": 2_000_000, "output": 500_000},
            "finish": "stop",
        },
    )
    assert switcher.auto_pick_account(strategy="lowest-spend") == "2"
    assert switcher.auto_pick_account(strategy="sticky") == "1"

    # Once Account 1 hits 402, sticky rotates automatically to Account 2.
    switcher.record_402("1", resets_at="2027-01-05T00:00:00Z")
    assert switcher.auto_pick_account(strategy="sticky") == "2"
