# -*- coding: utf-8 -*-
import requests
import uuid
import subprocess
import json
import datetime
import os
import csv
import sys
import time
import getpass
import threading
import hashlib
import hmac
import ctypes
import signal
import logging
import re
import socket
import socketio
import shutil
import glob
import tempfile
from urllib.parse import urlparse
import cert_pinning

# ── OTA Update Engine (lazy import — non-block, safe to skip if unavailable) ──
try:
    from common import updater as _ota_updater
    from common.updater import UpdateInfo as _OTA_UpdateInfo
    _OTA_AVAILABLE = True
except ImportError:
    _ota_updater   = None
    _OTA_UpdateInfo = None
    _OTA_AVAILABLE = False

# Module-level background monitor instance (started in main_agent / run_interactive)
_ota_background_monitor = None
_daemon_spawn_lock = threading.Lock()
_last_daemon_spawn_at = 0.0
_DAEMON_SPAWN_COOLDOWN = 120.0

IS_COMPILED = False
try:
    import builtins
    if hasattr(builtins, "__compiled__") or "__compiled__" in globals():
        IS_COMPILED = True
except Exception:
    pass


if sys.platform == "win32":
    import winreg
    import ctypes.wintypes as wt
else:
    winreg = None
    wt = None

from cert_pinning import (
    PinError,
    SPKIPinningAdapter,
    build_pinning_adapter,
    is_loopback,
    is_pin_failure,
    PinnedSession,
    is_valid_sha256_base64
)



# === CRASH DIAGNOSTICS ===
import traceback

def _global_crash_handler(exc_type, exc_value, exc_traceback):
    if issubclass(exc_type, KeyboardInterrupt):
        sys.__excepthook__(exc_type, exc_value, exc_traceback)
        return
    
    msg = "".join(traceback.format_exception(exc_type, exc_value, exc_traceback))
    
    # Print to stderr for visibility in CLI/daemon environments
    sys.stderr.write(msg)
    sys.stderr.flush()
    
    # Try to write to Desktop
    try:
        desktop = os.path.join(os.path.expanduser("~"), "Desktop")
        log_file = os.path.join(desktop, "SentinelAgent_crash.log")
        with open(log_file, "w", encoding="utf-8") as f:
            f.write(msg)
    except Exception:
        pass
        
    # Only interactive mode may show UI. Daemon/watchdog/service failures
    # must remain headless and be handled by their supervisor.
    interactive_mode = not any(
        flag in sys.argv for flag in ("--daemon", "--watchdog", "--password-prompt")
    )
    if interactive_mode and sys.platform == "win32" and hasattr(ctypes, "windll"):
        try:
            ctypes.windll.user32.MessageBoxW(
                0,
                f"Failed to start Sentinel Agent:\n{exc_value}\n\nCheck Desktop\\SentinelAgent_crash.log for details.",
                "Error",
                0x10,
            )
        except Exception:
            pass
    
    sys.exit(1)

sys.excepthook = _global_crash_handler
# === END CRASH DIAGNOSTICS ===

def _setup_tcl_tk_paths():
    return # Disabled to let Nuitka plugin handle it!
    current_dir = os.path.dirname(os.path.abspath(__file__))
    if "onefile_" in current_dir and "TEMP" in current_dir:
        tcl86_dir = os.path.join(current_dir, "tcl8.6")
        tcl_dir = os.path.join(current_dir, "tcl")
        tk86_dir = os.path.join(current_dir, "tk8.6")
        tk_dir = os.path.join(current_dir, "tk")
        
        import shutil
        
        # If we have tcl8.6 but not tcl, copy files to tcl
        if os.path.isdir(tcl86_dir) and not os.path.isfile(os.path.join(tcl_dir, "init.tcl")):
            try:
                os.makedirs(tcl_dir, exist_ok=True)
                for item in os.listdir(tcl86_dir):
                    s = os.path.join(tcl86_dir, item)
                    d = os.path.join(tcl_dir, item)
                    if os.path.isdir(s):
                        shutil.copytree(s, d, dirs_exist_ok=True)
                    else:
                        shutil.copy2(s, d)
            except Exception:
                pass
                
        # If we have tk8.6 but not tk, copy files to tk
        if os.path.isdir(tk86_dir) and not os.path.isfile(os.path.join(tk_dir, "tk.tcl")):
            try:
                os.makedirs(tk_dir, exist_ok=True)
                for item in os.listdir(tk86_dir):
                    s = os.path.join(tk86_dir, item)
                    d = os.path.join(tk_dir, item)
                    if os.path.isdir(s):
                        shutil.copytree(s, d, dirs_exist_ok=True)
                    else:
                        shutil.copy2(s, d)
            except Exception:
                pass
                
        # Set environment variables to the 'tcl' and 'tk' folders which the error message looks for
        os.environ["TCL_LIBRARY"] = tcl_dir
        os.environ["TK_LIBRARY"] = tk_dir
        return

    def _has_tcl(path):
        return bool(path) and os.path.isfile(os.path.join(path, "init.tcl"))

    def _has_tk(path):
        return bool(path) and os.path.isfile(os.path.join(path, "tk.tcl"))

    tcl_env = os.environ.get("TCL_LIBRARY")
    tk_env = os.environ.get("TK_LIBRARY")
    if tcl_env and os.path.isdir(tcl_env):
        tcl_candidate = os.path.join(tcl_env, "tcl8.6")
        if _has_tcl(tcl_candidate):
            os.environ["TCL_LIBRARY"] = tcl_candidate
            tcl_env = tcl_candidate
    if (not tk_env) and tcl_env:
        tcl_parent = os.path.dirname(tcl_env)
        tk_candidate = os.path.join(tcl_parent, "tk8.6")
        if _has_tk(tk_candidate):
            os.environ["TK_LIBRARY"] = tk_candidate
            tk_env = tk_candidate

    if tcl_env and not _has_tcl(tcl_env):
        os.environ.pop("TCL_LIBRARY", None)
        tcl_env = None
    if tk_env and not _has_tk(tk_env):
        os.environ.pop("TK_LIBRARY", None)
        tk_env = None
    if tcl_env and tk_env:
        return

    candidates = []
    try:
        candidates.append(os.path.dirname(os.path.abspath(__file__)))
    except Exception:
        pass
    try:
        candidates.append(__nuitka_binary_dir)  # noqa: F821
    except NameError:
        pass

    def _first_valid(paths, predicate):
        for path in paths:
            try:
                if predicate(path):
                    return path
            except Exception:
                continue
        return None

    for base in candidates:
        tcl_candidates = [
            os.path.join(base, "tcl"),
            os.path.join(base, "tcl", "tcl8.6"),
            os.path.join(base, "tcl8.6"),
        ]
        tk_candidates = [
            os.path.join(base, "tk"),
            os.path.join(base, "tcl", "tk8.6"),
            os.path.join(base, "tk8.6"),
        ]
        tcl_dir = _first_valid(tcl_candidates, _has_tcl)
        tk_dir = _first_valid(tk_candidates, _has_tk)
        if tcl_dir:
            os.environ["TCL_LIBRARY"] = tcl_dir
        if tk_dir:
            os.environ["TK_LIBRARY"] = tk_dir
        if os.environ.get("TCL_LIBRARY") and os.environ.get("TK_LIBRARY"):
            break

    if not (os.environ.get("TCL_LIBRARY") and os.environ.get("TK_LIBRARY")):
        for base in candidates:
            tcl_root = os.path.join(base, "tcl")
            if not os.path.isdir(tcl_root):
                continue
            found_tcl = None
            found_tk = None
            for root, _, files in os.walk(tcl_root):
                if not found_tcl and "init.tcl" in files:
                    found_tcl = root
                if not found_tk and "tk.tcl" in files:
                    found_tk = root
                if found_tcl and found_tk:
                    break
            if found_tcl:
                os.environ["TCL_LIBRARY"] = found_tcl
            if found_tk:
                os.environ["TK_LIBRARY"] = found_tk
            if os.environ.get("TCL_LIBRARY") and os.environ.get("TK_LIBRARY"):
                break

_is_headless = any(
    flag in sys.argv for flag in ("--daemon", "--watchdog", "--password-prompt", "--uninstall")
)

if _is_headless:
    class _DummyTk:
        def __getattr__(self, name):
            return object
    tk = _DummyTk()
    tkfont = _DummyTk()
    ttk = _DummyTk()
else:
    _setup_tcl_tk_paths()
    try:
        import tkinter as tk
        from tkinter import font as tkfont
        from tkinter import ttk
    except ImportError:
        class _DummyTk:
            def __getattr__(self, name):
                return object
        tk = _DummyTk()
        tkfont = _DummyTk()
        ttk = _DummyTk()

import math

try:
    # Use dynamic import to prevent IDE/linter warnings for the auto-generated config file
    _build_config = __import__("agent_build_config")
    AGENT_VERSION = getattr(_build_config, "FORCED_AGENT_VERSION")
    if not AGENT_VERSION or AGENT_VERSION == "0.0.0":
        raise ValueError("FORCED_AGENT_VERSION unset or 0.0.0 fallback")
except (ImportError, AttributeError, ValueError):
    # Fallback: fetch the current release version from GitHub at runtime.
    # This ensures the version badge and update check reflect the real release tag,
    # even when running directly from source (no CI build config present).
    def _fetch_github_release_version() -> str:
        # First check local git tags if running from repo source
        try:
            import subprocess
            out = subprocess.check_output(
                ["git", "describe", "--tags", "--abbrev=0"],
                cwd=os.path.dirname(os.path.abspath(__file__)),
                stderr=subprocess.DEVNULL,
            ).decode().strip()
            if out:
                return out.lstrip("v")
        except Exception:
            pass

        try:
            import urllib.request
            import json as _json
            url = "https://api.github.com/repos/manavdc/Zerowatch-EXE/releases/latest"
            req = urllib.request.Request(url, headers={"User-Agent": "SentinelAgent-init"})
            with urllib.request.urlopen(req, timeout=10) as resp:
                data = _json.loads(resp.read().decode())
                tag = data.get("tag_name", "")
                # Strip leading "v": "v3" → "3", "v1.2.3" → "1.2.3"
                return tag.lstrip("v") if tag else "1.0.48"
        except Exception:
            return "1.0.48"

    AGENT_VERSION = _fetch_github_release_version()



# KILL_PASSWORD hardcoded fallback removed for commercial security.
# Termination override must be validated against the backend authorization API.
MUTEX_NAME = "Global\\SentinelAgent_ZeroWatch_4F9A2E1B"
DAEMON_MUTEX_NAME = "Global\\SentinelAgent_Daemon_4F9A2E1B"
WATCHDOG_MUTEX_NAME = "Global\\SentinelAgent_Watchdog_4F9A2E1B"
PROMPT_MUTEX_NAME = "Global\\SentinelAgent_Prompt_4F9A2E1B"  # Prevents multiple password prompts
HEARTBEAT_INTERVAL = 30  # Reduced from 60 to lower CPU
MONITOR_INTERVAL = 60     # Reduced from 30 to lower CPU
RESTART_CHECK_TIME = 14400  # 4 hours in seconds (OTA update & restart check interval)
OFFLINE_FLUSH_MIN_INTERVAL = 15
OFFLINE_FLUSH_MAX_INTERVAL = 300
OFFLINE_QUEUE_MAX_ITEMS = 100
OFFLINE_QUEUE_MAX_AGE_SECONDS = 7 * 24 * 3600  # 7 days
INVENTORY_RECONCILE_INTERVAL = 24 * 3600       # 24 hours
USERNAME_MAX_LENGTH = 20
ASSETNAME_MAX_LENGTH = 20
HOSTNAME_MAX_LENGTH = 64
ORGANIZATION_NAME_MAX_LENGTH = 80
FINGERPRINT_JSON_FILE = "device_fingerprint.json"


def _sanitize_username(value, fallback="Unknown"):
    username = str(value or "").strip()
    if not username:
        username = fallback
    return username[:USERNAME_MAX_LENGTH]


def _sanitize_asset_name(value, fallback="Unknown"):
    asset_name = str(value or "").strip()
    if not asset_name:
        asset_name = fallback
    return asset_name[:ASSETNAME_MAX_LENGTH]


def _sanitize_hostname(value, fallback="Unknown"):
    hostname = str(value or "").strip()
    if not hostname:
        hostname = fallback
    return hostname[:HOSTNAME_MAX_LENGTH]


def _sanitize_organization_name(value, fallback="Unknown"):
    organization_name = str(value or "").strip()
    if not organization_name:
        organization_name = fallback
    return organization_name[:ORGANIZATION_NAME_MAX_LENGTH]



# Identity files that must be portable between state directories on Linux
# so that the device is not re-enrolled when the launch UID changes.
_LINUX_IDENTITY_FILES = (
    "zerowatch_token.dat",       # JWT — the most critical one
    "zw_team_join_state.dat",    # enrollment state
    "agent_token.enc",           # Linux/macOS JWT (sentinel_agent_linux path)
    "join_state.json",           # Linux/macOS join state
    "consent_accepted.dat",
    "device_fingerprint.json",
    "asset_info.json",
    "dashboard_cache.dat",
    "scan_cache.db",
)


def _secure_state_dir(base_dir):
    if sys.platform == "win32":
        program_data = str(os.environ.get("PROGRAMDATA") or "").strip()
        if program_data:
            return os.path.join(program_data, "ZeroWatch", "state")
    elif sys.platform == "darwin":
        # Canonical shared path: both root and non-root use the same directory.
        # This ensures the GUI agent and the daemon agent share the same state
        # (JWT, enrollment, fingerprint) regardless of how the agent is launched.
        canonical = "/Library/Application Support/ZeroWatch/state"
        try:
            os.makedirs(canonical, mode=0o777, exist_ok=True)
            # Set sticky + world-writable on first creation (root context)
            try:
                current_mode = os.stat(canonical).st_mode & 0o7777
                if current_mode != 0o1777:
                    os.chmod(canonical, 0o777)
            except OSError:
                pass
            _probe = os.path.join(canonical, ".write_probe")
            with open(_probe, "w") as _fh:
                _fh.write("x")
            os.remove(_probe)
            return canonical
        except OSError:
            pass
        # Fallback: per-user dir if /Library is not writable (non-admin user)
        fallback = "/tmp/ZeroWatch/state"
        os.makedirs(fallback, mode=0o777, exist_ok=True)
        os.chmod(fallback, 0o777)
        return fallback
    elif sys.platform.startswith("linux"):
        # If ZEROWATCH_STATE_DIR is explicitly set, honour it unconditionally.
        explicit = os.environ.get("ZEROWATCH_STATE_DIR", "")
        if explicit:
            return explicit

        system_parent = "/var/lib/zerowatch"
        system_dir = "/var/lib/zerowatch/state"
        xdg_data_home = os.environ.get("XDG_DATA_HOME", os.path.expanduser("~/.local/share"))
        user_dir   = os.path.join(xdg_data_home, "zerowatch", "state")
        var_tmp_dir = "/var/tmp/zerowatch/state"
        local_dir  = "/tmp/zerowatch/state"

        # ── Try system dir first (preferred — consistent across UIDs) ──────
        try:
            os.makedirs(system_dir, mode=0o777, exist_ok=True)
            try:
                os.chmod(system_parent, 0o777)
                os.chmod(system_dir, 0o777)
            except OSError:
                pass
            _probe = os.path.join(system_dir, ".write_probe")
            with open(_probe, "w") as _fh:
                _fh.write("x")
            os.remove(_probe)

            # Privileged repair: ensure all existing files in system dir are world-writable (0666)
            if hasattr(os, "geteuid") and os.geteuid() == 0:
                for entry in os.listdir(system_dir):
                    fpath = os.path.join(system_dir, entry)
                    if os.path.isfile(fpath):
                        try:
                            os.chmod(fpath, 0o666)
                        except OSError:
                            pass

                # If launched via sudo, import any state from the calling user's directory
                sudo_user = os.environ.get("SUDO_USER")
                if sudo_user:
                    sudo_user_dir = os.path.expanduser(f"~{sudo_user}/.local/share/zerowatch/state")
                    if os.path.isdir(sudo_user_dir):
                        for name in _LINUX_IDENTITY_FILES:
                            src = os.path.join(sudo_user_dir, name)
                            dst = os.path.join(system_dir, name)
                            if os.path.isfile(src) and not os.path.exists(dst):
                                try:
                                    import shutil as _shutil
                                    _shutil.copy2(src, dst)
                                    os.chmod(dst, 0o666)
                                except OSError:
                                    pass

            return system_dir                          # writable → use it
        except OSError:
            pass  # root-owned or missing; fall through to user-dir

        # ── System dir not writable. Find the first user-writable fallback ─
        for fallback in (var_tmp_dir, user_dir, local_dir):
            try:
                os.makedirs(fallback, mode=0o777, exist_ok=True)
                os.chmod(fallback, 0o777)
                _probe = os.path.join(fallback, ".write_probe")
                with open(_probe, "w") as _fh:
                    _fh.write("x")
                os.remove(_probe)
            except OSError:
                continue

            # ── Migrate identity files from the unwritable system dir ───
            # This keeps the JWT and join-state consistent so the same device
            # identity is used regardless of whether sudo was used, preventing
            # the agent from appearing as two separate devices on the backend.
            if os.path.isdir(system_dir):
                migrated = []
                for name in _LINUX_IDENTITY_FILES:
                    src = os.path.join(system_dir, name)
                    dst = os.path.join(fallback, name)
                    if os.path.isfile(src) and not os.path.exists(dst):
                        try:
                            import shutil as _shutil
                            _shutil.copy2(src, dst)
                            migrated.append(name)
                        except OSError:
                            pass
                if migrated:
                    logging.warning(
                        "[STATE] %s is not writable by the current user. "
                        "Identity files migrated to %s (%s). "
                        "To avoid this, run: sudo chmod -R o+rwX %s",
                        system_dir, fallback, ", ".join(migrated), system_dir,
                    )
                else:
                    logging.info(
                        "[STATE] %s not writable; using %s instead.",
                        system_dir, fallback,
                    )

            return fallback

        # Last-resort — /tmp is always writable and matches sentinel_agent_linux.py's
        # fallback so both GUI and daemon land in the same directory.
        return local_dir

    return os.path.join(base_dir, "state")


def _state_path(base_dir, filename):
    return os.path.join(_secure_state_dir(base_dir), filename)


def _make_macos_shared_file(path):
    """Allow the root LaunchDaemon/daemon and console user to share state files on Linux and macOS."""
    if sys.platform != "win32":
        try:
            os.chmod(path, 0o666)
        except OSError:
            pass


def _repair_state_file_acls():
    """Re-own state files so the current (non-elevated) user can write to them.

    Files in %PROGRAMDATA%\\ZeroWatch\\state are sometimes created by an
    admin-elevated process (Task Scheduler, GUI launched via "Run as admin",
    or the first-run installer).  Those files inherit ``Administrators: F``
    but only ``Users: RX``, so a later non-elevated daemon (e.g. spawned by
    OTA auto-update) gets ``PermissionError`` when writing to them.

    The directory itself grants ``Users: Write`` (create + delete).  We
    exploit that: for every file that the current user cannot open for
    writing, we read its bytes, delete the admin-owned copy, and recreate
    it — which makes the current user the owner with full control.

    This is a no-op on non-Windows and when all files are already writable.
    """
    if sys.platform != "win32":
        return
    try:
        state_dir = _secure_state_dir(get_base_dir())
        if not os.path.isdir(state_dir):
            return

        # The state directory is deliberately shared by the elevated and
        # normal-user agent.  Repair the directory ACL first; otherwise a
        # normal-user process may be unable to replace an elevated-created
        # file even if it can read it.
        try:
            shared_users = "*S-1-5-32-545:(OI)(CI)M"  # BUILTIN\\Users
            subprocess.run(
                ["icacls", state_dir, "/inheritance:e",
                 "/grant:r", shared_users,
                 "/grant:r", "*S-1-5-18:(OI)(CI)F",
                 "/grant:r", "*S-1-5-32-544:(OI)(CI)F",
                 "/T", "/C"],
                capture_output=True, text=True, timeout=10,
                startupinfo=_windows_hidden_startupinfo(),
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
        except Exception as acl_exc:
            logging.debug("[ACL] Shared state ACL refresh unavailable: %s", acl_exc)

        repaired = []
        for entry in os.listdir(state_dir):
            fpath = os.path.join(state_dir, entry)
            if not os.path.isfile(fpath):
                continue
            # Quick writability test
            try:
                with open(fpath, "r+b"):
                    pass  # Already writable — skip
            except PermissionError:
                # File exists but user cannot write to it.
                # Read → delete → recreate to re-own it.
                try:
                    data = open(fpath, "rb").read()
                    os.remove(fpath)
                    with open(fpath, "wb") as f:
                        f.write(data)
                    repaired.append(entry)
                except Exception as inner:
                    logging.warning("[ACL] Could not re-own %s: %s", entry, inner)
            except Exception:
                pass
        if repaired:
            logging.info("[ACL] Re-owned state files for current user: %s", ", ".join(repaired))
    except Exception as exc:
        logging.warning("[ACL] State file permission repair failed (non-fatal): %s", exc)


def _daemon_lock_path(base_dir):
    """Return the canonical daemon lock path for this platform.

    macOS intentionally uses the same shared state directory for normal-user and
    sudo-launched agents so the GUI and daemon share a single lock and state set.

    Linux: use the shared secure state dir so the same lock file is found
    regardless of whether the agent runs as root or non-root.
    """
    if sys.platform == "darwin":
        return os.path.join(_secure_state_dir(base_dir), "daemon.lock")
    if sys.platform.startswith("linux"):
        return os.path.join(_secure_state_dir(base_dir), "daemon.lock")
    return os.path.join(base_dir, "state", "daemon.lock")


def _legacy_state_path(base_dir, filename):
    return os.path.join(base_dir, filename)


def _migrate_linux_shared_state(base_dir, state_dir):
    """Migrate the old per-launcher Linux state into the shared state dir."""
    if not sys.platform.startswith("linux"):
        return
    legacy_dir = os.path.join(base_dir, "state")
    if os.path.abspath(legacy_dir) == os.path.abspath(state_dir) or not os.path.isdir(legacy_dir):
        return
    try:
        os.makedirs(state_dir, mode=0o770, exist_ok=True)
        names = (
            "zerowatch_token.dat", OFFLINE_QUEUE_FILE, TEAM_JOIN_STATE_FILE,
            FINGERPRINT_JSON_FILE, "products.csv", "sentinel_agent.log",
            "dashboard_cache.dat", "asset_info.json", "consent_accepted.dat",
        )
        for name in names:
            source = os.path.join(legacy_dir, name)
            target = os.path.join(state_dir, name)
            if os.path.isfile(source) and not os.path.exists(target):
                shutil.copy2(source, target)
                os.remove(source)
        for source in glob.glob(os.path.join(legacy_dir, "scan_cache.db*")):
            target = os.path.join(state_dir, os.path.basename(source))
            if os.path.isfile(source) and not os.path.exists(target):
                shutil.copy2(source, target)
                os.remove(source)
        logging.info("Linux shared state initialized at %s", state_dir)
    except OSError as exc:
        logging.warning(
            "Cannot initialize shared Linux state at %s: %s. "
            "Install it with controlled user/group access before launching the agent.",
            state_dir, exc,
        )


def _purge_legacy_build_artifacts(base_dir):
    for file_path in [
        _legacy_state_path(base_dir, "products.csv"),
        _legacy_state_path(base_dir, "sentinel_agent.log"),
    ]:
        try:
            if os.path.exists(file_path):
                os.remove(file_path)
        except Exception:
            pass


def _windows_hidden_startupinfo():
    si = subprocess.STARTUPINFO()
    si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    si.wShowWindow = 0
    return si


def run_hidden(args, timeout=None, shell=False):
    return subprocess.run(
        args,
        capture_output=True,
        text=True,
        timeout=timeout,
        shell=shell,
        startupinfo=_windows_hidden_startupinfo(),
        creationflags=subprocess.CREATE_NO_WINDOW,
    )





def check_backend_connectivity():
    """Checks if the configured backend endpoint is reachable before network operations."""
    try:
        parsed = urlparse(BASE_API_URL)
        host = (parsed.hostname or "").strip().lower()
        if not host:
            return False

        if host in {"localhost", "127.0.0.1", "::1"}:
            return True

        port = parsed.port or (443 if (parsed.scheme or "").lower() == "https" else 80)
        with socket.create_connection((host, port), timeout=2):
            return True
    except Exception:
        return False

    return False


def _is_hardened_mode():
    """Hardening is opt-in to reduce AV false positives in standard deployments."""
    env_value = str(os.environ.get("SENTINEL_HARDENED_MODE", "")).strip().lower()
    if env_value in {"1", "true", "yes", "on"}:
        return True
    return "--hardened" in sys.argv


def _daemon_args():
    args = ["--daemon"]
    if _is_hardened_mode():
        args.append("--hardened")
    if "--dev" in sys.argv or os.environ.get("ZEROWATCH_DEV_MODE") == "1" or is_loopback(BASE_API_URL):
        args.append("--dev")
    if "--no-hide" in sys.argv:
        args.append("--no-hide")
    return args


def _manual_console_args():
    return {"--enroll", "--dashboard", "--password-prompt"}


def ensure_interactive_console():
    """Allocates a console when running as a GUI-subsystem executable."""
    try:
        if ctypes.windll.kernel32.GetConsoleWindow() != 0:
            return
        if ctypes.windll.kernel32.AllocConsole() == 0:
            return
        sys.stdin = open("CONIN$", "r", encoding="utf-8", errors="ignore")
        sys.stdout = open("CONOUT$", "w", encoding="utf-8", errors="ignore")
        sys.stderr = open("CONOUT$", "w", encoding="utf-8", errors="ignore")
    except Exception:
        pass


try:
    # Optional build-time constant generated by build_agent.bat.
    # If present, it pins the EXE to a single backend URL.
    _build_config = __import__("agent_build_config")
    FORCED_BASE_API_URL = getattr(_build_config, "FORCED_BASE_API_URL")
except Exception:
    FORCED_BASE_API_URL = None


def _resolve_base_api_url():
    # Priority: env override -> dev mode flag -> local json config -> baked-in default -> source/localhost fallback.
    env_url = os.environ.get("ZEROWATCH_API_URL") or os.environ.get("AGENT_SERVER_URL")
    if env_url:
        return str(env_url).rstrip("/")

    if "--dev" in sys.argv or os.environ.get("ZEROWATCH_DEV_MODE") == "1":
        return "https://zerowatch.deepcytes.io/api"

    # Search multiple candidate locations for agent_config.json
    candidate_dirs = [
        os.path.dirname(os.path.abspath(__file__)) if "__file__" in globals() else "",
        os.path.dirname(os.path.abspath(sys.argv[0])) if sys.argv and sys.argv[0] else "",
        os.getcwd(),
        get_base_dir() if "get_base_dir" in globals() else "",
    ]
    for c_dir in candidate_dirs:
        if not c_dir:
            continue
        cfg_path = os.path.join(c_dir, "agent_config.json")
        try:
            if os.path.exists(cfg_path):
                with open(cfg_path, "r", encoding="utf-8") as f:
                    cfg = json.load(f)
                cfg_url = cfg.get("api_base_url")
                if cfg_url:
                    return str(cfg_url).rstrip("/")
        except Exception:
            pass

    if FORCED_BASE_API_URL:
        return str(FORCED_BASE_API_URL).rstrip("/")

    # If running from uncompiled python source (.py file), default to production backend
    is_script_run = not IS_COMPILED and not getattr(sys, "frozen", False) and str(sys.argv[0]).endswith(".py")
    if is_script_run:
        return "https://zerowatch.deepcytes.io/api"

    return "https://zerowatch.deepcytes.io/api"


BASE_API_URL = _resolve_base_api_url()
print(f"[AGENT] Resolved Backend API URL: {BASE_API_URL}")

# Hardcoded SPKI Pins (SHA-256 hashes of the SubjectPublicKeyInfo in base64)
# For production and demo environments, these should be updated to actual hashes.
SPKI_PINS = {
    "zerowatch.deepcytes.io": [
        # --- Leaf Public Keys (90-Day Lifespan) ---
        "a6WoJxzcp0Im4dXEiaHUcio3U8wbbRWdVyaWoqsIlGQ=",  # Google Trust Services (Active Leaf from 2026-11-03)
        "MZ4Kk+NPs6uc35JlOBNODqa+AZvqgtCq+sSjXx9W/k4=",  # Previous Leaf

        # --- Intermediate CAs (1 to 5-Year Lifespan) ---
        "kIdp6NNEd8wsugYyyIYFsi1ylMCED3hZbSR8ZFsa/A4=",  # Google Trust Services WE1 Intermediate CA
        "jQJTbIh0grw0/1TkHSumWb+Fs0Ggogr621gT3PvPKG0=",  # Let's Encrypt R3 Intermediate CA

        # --- Root CAs (10 to 25-Year Lifespan - Immune to 90-Day Rotations) ---
        "hxqRlPTu1bMS/0DITB1SSu0vd4u/8l8TjPgfaAp63Gc=",  # Google Trust Services GTS Root R1 (RSA 4096)
        "Vfd95BwDeSQo+NUYxVEEIlvkOlWY2SalKK1lPhzOx78=",  # Google Trust Services GTS Root R2 (RSA 4096)
        "QXnt2YHvdHR3tJYmQIr0Paosp6t/nggsEGD4QJZ3Q0g=",  # Google Trust Services GTS Root R3 (ECDSA P-256)
        "mEflZT5enoR1FuXLgYYGqnVEoZvmf9c2bVBpiOjYQ0c=",  # Google Trust Services GTS Root R4 (ECDSA P-384)
        "C5+lpZ7tcVwmwQIMcRtPbsQtWLABXhQzejna0wHFr8M=",  # Let's Encrypt ISRG Root X1 (RSA 4096, valid to 2035)
        "diGVwiVYbubAI3RW4hB9xU8e/CH2GnkuvVFZE8zmgzI=",  # Let's Encrypt ISRG Root X2 (ECDSA P-384, valid to 2040)
        "K87oWBWM9UZfyddvDfoxL+8lpNyoUB2ptGtn0fv6G2Q=",  # GlobalSign Root CA (GTS cross-sign anchor)
        "CLOmM1/OXvSPjw5UOYbAf9GKOxImEp9hhku9W90fHMk=",  # GlobalSign ECC Root R4
        "cGuxAXyFXFkWm61cF4HPWX8S0srS9j0aSqN0k4AP+4A=",  # GlobalSign Root CA - R3

        # --- Emergency / Rollover Backup Pin ---
        "F9lRuoRnviTJKIdnkPA/fgjKP4lCNbWuIC23cQ7mlJU="   # Rollover backup pin
    ]
}

def _load_pins_for_url(base_url: str) -> list[str]:
    """Resolves and returns the list of allowed SPKI pin hashes for the target URL.
    Checks hardcoded pins, followed by agent_config.json overrides, and loopback bypasses.
    """
    if is_loopback(base_url):
        logging.info(f"Certificate pinning bypassed for loopback address: {base_url}")
        return []

    try:
        parsed = urlparse(base_url)
        hostname = parsed.hostname
    except Exception as e:
        logging.error(f"Failed to parse base URL for pinning: {e}")
        hostname = None

    if not hostname:
        return []

    # Check if dev mode is enabled via command-line arguments, environment variable, or if target is localhost
    is_dev_mode = ("--dev" in sys.argv or os.environ.get("ZEROWATCH_DEV_MODE") == "1" or is_loopback(base_url))

    # 1. Load custom pins from agent_config.json
    custom_pins = []
    try:
        cfg_path = os.path.join(os.path.dirname(os.path.abspath(sys.argv[0])), "agent_config.json")
        if os.path.exists(cfg_path):
            with open(cfg_path, "r", encoding="utf-8") as f:
                cfg = json.load(f)
            raw_custom = cfg.get("custom_pins")
            if isinstance(raw_custom, list):
                custom_pins = [str(p) for p in raw_custom if is_valid_sha256_base64(str(p))]
    except Exception as e:
        logging.debug(f"Failed to load custom pins from agent_config.json: {e}")

    # 2. Load dynamic OTA pins from memory / disk cache
    dynamic_pins = []
    try:
        from common.cert.pinning import get_dynamic_pins_for_host, register_dynamic_pins
        dynamic_pins = get_dynamic_pins_for_host(hostname)
        if not dynamic_pins:
            from common.updater import load_cached_dynamic_pins
            cached_all = load_cached_dynamic_pins()
            if cached_all:
                register_dynamic_pins(cached_all)
                dynamic_pins = get_dynamic_pins_for_host(hostname)
    except Exception as _ota_err:
        logging.debug(f"Dynamic OTA pin lookup: {_ota_err}")

    # 3. Enforce hardcoded and dynamic pins for official domains unless explicitly overridden in dev mode
    if hostname in SPKI_PINS:
        if is_dev_mode and custom_pins:
            logging.warning(f"Development mode active. Overriding hardcoded pins for {hostname} with custom configuration pins.")
            return custom_pins
        # Merge official hardcoded pins with dynamic verified OTA pins
        merged = list(dict.fromkeys(SPKI_PINS[hostname] + dynamic_pins))
        return merged

    # 4. For custom staging/on-premise domains, return dynamic pins or configured custom pins
    staging_pins = list(dict.fromkeys(custom_pins + dynamic_pins))
    if staging_pins:
        logging.info(f"Loaded {len(staging_pins)} valid custom/dynamic pins for host {hostname}")
        return staging_pins

    # 4. If HTTPS but no pins are defined, raise a fatal error to prevent unpinned connection.
    if base_url.lower().startswith("https://"):
        msg = f"Fatal: No certificate pins defined for secure host: {hostname}. Connection blocked."
        logging.critical(msg)
        raise RuntimeError(msg)

    return []

AGENT_API_URL = f"{BASE_API_URL}/agent"
AUTH_API_URL = f"{BASE_API_URL}/auth"
USER_API_URL = f"{BASE_API_URL}/user"

def resolve_api_base_url():
    base = str(BASE_API_URL or "").rstrip("/")
    if base.endswith("/api"):
        base = base[:-4]
    return base

ANSI_COLORS = {
    "reset": "\033[0m",
    "cyan": "\033[96m",
    "green": "\033[92m",
    "yellow": "\033[93m",
    "red": "\033[91m",
    "blue": "\033[94m",
    "bold": "\033[1m",
}

def _color(text, color):
    if not sys.stdout.isatty():
        return text
    return f"{ANSI_COLORS.get(color, '')}{text}{ANSI_COLORS['reset']}"

# --- DPAPI Cryptography ---
_in_crypto = threading.local()

def _windows_dpapi_encrypt(data_bytes):
    flags = 0x4  # CRYPTPROTECT_LOCAL_MACHINE
    class DATA_BLOB(ctypes.Structure):
        _fields_ = [("cbData", wt.DWORD), ("pbData", ctypes.POINTER(ctypes.c_ubyte))]
    in_buffer = ctypes.create_string_buffer(data_bytes)
    in_blob = DATA_BLOB(len(data_bytes), ctypes.cast(in_buffer, ctypes.POINTER(ctypes.c_ubyte)))
    out_blob = DATA_BLOB()
    try:
        ok = ctypes.windll.crypt32.CryptProtectData(
            ctypes.byref(in_blob),
            "ZeroWatchAgentCreds",
            None,
            None,
            None,
            flags,
            ctypes.byref(out_blob),
        )
        if not ok:
            return None
        try:
            protected = ctypes.string_at(out_blob.pbData, out_blob.cbData)
            return protected
        finally:
            ctypes.windll.kernel32.LocalFree(out_blob.pbData)
    except Exception as e:
        logging.error(f"DPAPI Encryption failed: {e}")
        return None

def _windows_dpapi_decrypt(encrypted_bytes):
    class DATA_BLOB(ctypes.Structure):
        _fields_ = [("cbData", wt.DWORD), ("pbData", ctypes.POINTER(ctypes.c_ubyte))]
    in_buffer = ctypes.create_string_buffer(encrypted_bytes)
    in_blob = DATA_BLOB(len(encrypted_bytes), ctypes.cast(in_buffer, ctypes.POINTER(ctypes.c_ubyte)))
    out_blob = DATA_BLOB()
    try:
        ok = ctypes.windll.crypt32.CryptUnprotectData(
            ctypes.byref(in_blob),
            None,
            None,
            None,
            None,
            0,
            ctypes.byref(out_blob),
        )
        if not ok:
            return None
        try:
            return ctypes.string_at(out_blob.pbData, out_blob.cbData)
        finally:
            ctypes.windll.kernel32.LocalFree(out_blob.pbData)
    except Exception as e:
        logging.error(f"DPAPI Decryption failed: {e}")
        return None

def encrypt_data(data_bytes, purpose="default"):
    if sys.platform == "win32":
        return _windows_dpapi_encrypt(data_bytes)

    # macOS enrollment state is shared by a console user and a root
    # LaunchDaemon.  A normal user cannot write /Library/Keychains/System.keychain
    # (SecItemAdd returns errSecWrPerm / OSStatus(-61)); trying to use that
    # keychain for every JSON state update caused the repeated error storm in
    # the logs.  State files already carry an HMAC/checksum, so keep this
    # cross-UID coordination data in the shared state directory.  JWT handling
    # remains on the native Keychain path for the root daemon; the unprivileged
    # GUI uses the explicit RAW envelope until the daemon has taken ownership.
    if sys.platform == "darwin" and (
        purpose != "jwt"
        or not hasattr(os, "geteuid")
        or os.geteuid() != 0
    ):
        import base64
        return b"RAW::" + base64.b64encode(data_bytes)
    if getattr(_in_crypto, "active", False):
        return None
    _in_crypto.active = True
    try:
        from platforms import PlatformFactory
        plat = PlatformFactory.create()
        if plat and plat.secure_store:
            if sys.platform == "darwin" and hasattr(plat.secure_store, "encrypt_named"):
                encrypted = plat.secure_store.encrypt_named(data_bytes, purpose)
            else:
                encrypted = plat.secure_store.encrypt(data_bytes)
            if encrypted is not None:
                return encrypted
    except Exception as exc:
        logging.error(f"Platform secure_store encrypt failed: {exc}")
    finally:
        _in_crypto.active = False
    return None

def decrypt_data(encrypted_bytes, purpose="default"):
    if sys.platform == "win32":
        return _windows_dpapi_decrypt(encrypted_bytes)

    if getattr(_in_crypto, "active", False):
        return None
    _in_crypto.active = True
    try:
        from platforms import PlatformFactory
        plat = PlatformFactory.create()
        if plat and plat.secure_store:
            if sys.platform == "darwin" and hasattr(plat.secure_store, "decrypt_named"):
                return plat.secure_store.decrypt_named(encrypted_bytes, purpose)
            return plat.secure_store.decrypt(encrypted_bytes)
    except Exception:
        pass
    finally:
        _in_crypto.active = False
    return None
# --------------------------


class EncryptedFileHandler(logging.Handler):
    def __init__(self, filepath):
        super().__init__()
        self.filepath = filepath
        # PID-suffixed temp file so the GUI process and daemon process never
        # collide on the same .tmp file when both write to the same log path.
        self._temp_path = f"{self.filepath}.{os.getpid()}.tmp"
        self._lock = threading.RLock()
        try:
            os.makedirs(os.path.dirname(self.filepath), exist_ok=True)
        except OSError:
            # A service install can leave PROGRAMDATA or a shared macOS log
            # directory owned by another identity. Logging must still allow
            # the agent and its tests to start.
            fallback_dir = os.path.join(tempfile.gettempdir(), "ZeroWatch")
            os.makedirs(fallback_dir, exist_ok=True)
            self.filepath = os.path.join(
                fallback_dir, f"sentinel_agent-{os.getuid() if hasattr(os, 'getuid') else os.getpid()}.log"
            )
            self._temp_path = f"{self.filepath}.{os.getpid()}.tmp"

    def emit(self, record):
        try:
            message = self.format(record) + "\n"
            if sys.platform != "win32":
                with self._lock:
                    with open(self.filepath, "a", encoding="utf-8", errors="replace") as handle:
                        handle.write(message)
                return

            with self._lock:
                existing = b""
                if os.path.exists(self.filepath):
                    try:
                        with open(self.filepath, "rb") as handle:
                            existing = handle.read()
                    except OSError:
                        existing = b""

                plaintext = b""
                if existing:
                    decrypted = decrypt_data(existing)
                    if decrypted:
                        plaintext = decrypted
                    else:
                        try:
                            plaintext = existing.decode("utf-8").encode("utf-8")
                        except Exception:
                            plaintext = b""

                combined = plaintext + message.encode("utf-8", errors="replace")
                encrypted = encrypt_data(combined)
                data_to_write = encrypted if encrypted else combined
                try:
                    with open(self._temp_path, "wb") as handle:
                        handle.write(data_to_write)
                        handle.flush()
                        os.fsync(handle.fileno())
                    os.replace(self._temp_path, self.filepath)
                except OSError:
                    # Another process is mid-write; skip this record rather than crash.
                    return
                if sys.platform == "win32" and hasattr(ctypes, "windll"):
                    try:
                        ctypes.windll.kernel32.SetFileAttributesW(self.filepath, 0x02 | 0x04)
                    except Exception:
                        pass
        except Exception:
            # Logging must never turn a state-directory ACL problem into a
            # traceback storm that obscures the real agent failure (the macOS
            # logs showed this happening for every Keychain operation).
            return


def _configure_logging():
    global LOG_FILE
    early_base_dir = (
        os.path.dirname(os.path.abspath(sys.argv[0]))
        if IS_COMPILED or str(sys.argv[0]).endswith('.exe')
        else os.path.dirname(os.path.abspath(__file__))
    )
    # The macOS GUI is re-launched into the logged-in user's Aqua session
    # even when the wrapper was invoked with sudo. A root-owned shared log
    # must not produce LoggingError tracebacks in the user process.
    if sys.platform == "darwin":
        # GUI and LaunchDaemon processes do not necessarily share ownership
        # of ~/Library/Logs.  Choose the first path that this process can
        # actually append to, so an old sudo-owned log cannot flood stderr
        # with PermissionError/LoggingError messages.
        macos_log_candidates = []
        if "--daemon" not in sys.argv:
            macos_log_candidates.append(
                os.path.join(os.path.expanduser("~"), "Library", "Logs", "ZeroWatch")
            )
        macos_log_candidates.extend([
            os.path.join(_secure_state_dir(early_base_dir), "logs"),
            os.path.join("/tmp", "ZeroWatch"),
        ])
        LOG_FILE = None
        for macos_log_dir in macos_log_candidates:
            try:
                os.makedirs(macos_log_dir, exist_ok=True)
                candidate = os.path.join(macos_log_dir, "sentinel_agent.log")
                with open(candidate, "a", encoding="utf-8"):
                    pass
                LOG_FILE = candidate
                break
            except OSError:
                continue
        if LOG_FILE is None:
            # The stream handler remains usable even when every filesystem
            # location is restricted by the host's sandbox/TCC policy.
            LOG_FILE = os.devnull
    else:
        LOG_FILE = _state_path(early_base_dir, "sentinel_agent.log")
    root_logger = logging.getLogger()
    root_logger.handlers.clear()
    root_logger.setLevel(logging.INFO)
    
    # Encrypted file handler (always active)
    handler = EncryptedFileHandler(LOG_FILE)
    formatter = logging.Formatter(
        "%(asctime)s [%(levelname)s] %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S",
    )
    handler.setFormatter(formatter)
    root_logger.addHandler(handler)

    # Console stream handler (active when running as standard Python script from CLI)
    if not (IS_COMPILED or str(sys.argv[0]).endswith('.exe')):
        console_handler = logging.StreamHandler(sys.stdout)
        console_handler.setFormatter(formatter)
        root_logger.addHandler(console_handler)


    # Silence noisy urllib3/socketio connectionpool retry warnings during long-polling
    logging.getLogger("urllib3").setLevel(logging.ERROR)
    logging.getLogger("urllib3.connectionpool").setLevel(logging.ERROR)
    logging.getLogger("engineio").setLevel(logging.ERROR)
    logging.getLogger("socketio").setLevel(logging.ERROR)


_configure_logging()


# ============================================================================
# MODULE 0.5: ZERO-WATCH REST API CLIENT
# ============================================================================

# Offline queue file — DPAPI encrypted, stores pending API calls when offline
OFFLINE_QUEUE_FILE = "zw_offline_queue.dat"
TEAM_JOIN_STATE_FILE = "zw_team_join_state.dat"

class ZeroWatchClient:
    def __init__(self, base_dir, device_id, hostname, fingerprint_data=None, operator_username=None, asset_name=None):
        self.base_dir = base_dir
        self.device_id = device_id
        self.hostname = _sanitize_hostname(hostname)
        self.fingerprint_data = fingerprint_data
        self.operator_username = _sanitize_username(
            operator_username or os.environ.get("USERNAME") or getpass.getuser() or "Unknown"
        )
        self.asset_name = _sanitize_asset_name(asset_name or self.hostname)
        self.token_file = _state_path(base_dir, "zerowatch_token.dat")
        self.queue_file = _state_path(base_dir, OFFLINE_QUEUE_FILE)
        self.state_dir = _secure_state_dir(base_dir)
        self.join_state_file = _state_path(base_dir, TEAM_JOIN_STATE_FILE)
        _migrate_linux_shared_state(base_dir, self.state_dir)
        
        # DEBUG LOGGING
        _append_gui_log(base_dir, f"Client Init: state_dir={self.state_dir}")
        _append_gui_log(base_dir, f"Client Init: token_file={self.token_file}")
        _append_gui_log(base_dir, f"Client Init: PROGRAMDATA={os.environ.get('PROGRAMDATA')}")
        _append_gui_log(base_dir, f"Client Init: device_id={self.device_id}")
        
        self.jwt = self._load_jwt()
        _append_gui_log(base_dir, f"Client Init: JWT loaded={'Yes' if self.jwt else 'No'}")
        self.team_info = None  # Populated after enrollment
        self.last_server_status = None
        self.last_server_message = None
        self.license_active = True
        self.license_reason = None
        self.next_flush_at = 0.0
        self.flush_interval = OFFLINE_FLUSH_MIN_INTERVAL
        self._queue_overflowed = False
        self.join_state_tampered = False
        self.join_state = self._load_join_state()
        self.auth_failure_count = 0  # Safety latch for transient auth errors
        identity = _load_identity_from_fingerprint(self.base_dir)
        self.organization_name = _sanitize_organization_name(identity.get("organization_name") or "") if identity.get("organization_name") else "Unknown"
        self.team_info = self._load_team_info_from_state()
        _purge_legacy_build_artifacts(self.base_dir)

        self.session = PinnedSession()
        pins = _load_pins_for_url(BASE_API_URL)
        if pins:
            self.session.mount("https://", build_pinning_adapter(pins))

        # Configure retry logic for HTTP/HTTPS
        from requests.adapters import HTTPAdapter
        from urllib3.util.retry import Retry
        retry_strategy = Retry(
            total=3,
            backoff_factor=1,
            status_forcelist=[502, 503, 504],
            allowed_methods=["GET", "POST"],
            raise_on_status=False,
        )
        adapter = HTTPAdapter(max_retries=retry_strategy)
        self.session.mount("http://", adapter)
        if not pins:
            self.session.mount("https://", adapter)

        # Real-time WebSocket support
        self.sio = socketio.Client(
            reconnection=True,
            reconnection_attempts=0,
            logger=False,
            engineio_logger=False,
            http_session=self.session
        )
        self.notification_queue = []
        self._last_approval_sync_at = 0.0
        self._approval_sync_in_flight = False
        self._approval_sync_lock = threading.Lock()
        self._setup_socket_handlers()
        self.socket_connected = False
        
    def _setup_socket_handlers(self):
        @self.sio.event
        def connect():
            self.socket_connected = True
            logging.info("[WS] Connected to backend")
            # Join device-specific room
            self.sio.emit("join-agent", self.device_id)

        @self.sio.event
        def disconnect(*args, **kwargs):
            self.socket_connected = False
            logging.info("[WS] Disconnected from backend")

        @self.sio.on("feed_ready")
        def on_feed_ready(data):
            logging.info("[WS] Received feed_ready notification")
            self.notification_queue.append({"type": "feed_ready", "data": data})

        @self.sio.on("unlink")
        def on_unlink(data):
            logging.info("[WS] Received unlink notification")
            self.notification_queue.append({"type": "unlink", "data": data})

    def heal_certificate_pins(self) -> bool:
        """
        Forces an immediate out-of-band Ed25519 OTA refresh of dynamic certificate pins.
        Used to recover from certificate rotations or unblock connectivity.
        """
        try:
            from common.updater import fetch_dynamic_pins
            updated = fetch_dynamic_pins(timeout=10)
            if updated:
                logging.info(f"[PINNING] Certificate pins manually refreshed: {list(updated.keys())}")
                return True
        except Exception as e:
            logging.warning(f"[PINNING] Manual certificate pin refresh failed: {e}")
        return False



    def is_enrolled(self):
        """Checks if this device is approved in the join state, independent of JWT."""
        # GUI and daemon are separate processes.  Never keep an empty or
        # pending in-memory snapshot after another process changes the shared
        # enrollment file.
        state = self._load_join_state()
        self.join_state = state
        if not state or not isinstance(state, dict):
            return False
            
        status = str(state.get("status") or "").lower()
        team_code = state.get("teamCode")
        device_id = state.get("deviceId")
        
        # Check: Must have status approved and match current device identity
        is_ok = (status == "approved" and device_id == self.device_id)
        logging.info(f"Enrollment check: status='{status}', team='{team_code}', match={device_id == self.device_id} => {is_ok}")
        return is_ok

    def has_root_enrollment(self):
        """Detects if an existing enrollment was created by root/admin on macOS/Linux.
        When a normal user launches the GUI without sudo, they lack Keychain/root permissions
        to decrypt the credentials, but the presence of encrypted state files proves the system
        is already enrolled under administrative authority.
        """
        if sys.platform not in ("darwin", "linux"):
            return False
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            return False  # Running as root, standard is_enrolled() check is authoritative

        candidate_paths = [
            getattr(self, "join_state_file", ""),
            os.path.join(self.base_dir, "join_state.json"),
            os.path.join(self.base_dir, "zw_team_join_state.dat"),
            os.path.join(self.base_dir, "zerowatch_token.dat"),
            os.path.join(self.base_dir, "agent_token.enc"),
            "/Library/Application Support/ZeroWatch/state/join_state.json",
            "/Library/Application Support/ZeroWatch/state/agent_token.enc",
            "/var/lib/zerowatch/state/join_state.json",
        ]
        for p in candidate_paths:
            try:
                if p and os.path.isfile(p) and os.path.getsize(p) > 0:
                    return True
            except OSError:
                continue
        return False



    def connect_socket(self):
        """Connect to WebSocket server in a separate thread if not already connected."""
        if self.socket_connected:
            return
        
        def _target():
            try:
                base_url = resolve_api_base_url()
                # socketio expects the base URL (e.g. http://localhost:5000)
                self.sio.connect(base_url, wait_timeout=10, transports=['polling'])
            except Exception as e:
                logging.debug(f"[WS] Connection failed: {e}")

        threading.Thread(target=_target, daemon=True).start()

    def disconnect_socket(self):
        try:
            if self.socket_connected:
                self.sio.disconnect()
        except Exception:
            pass

    def poll_notifications(self):
        """Fallback poll for persistent notifications if socket was offline."""
        if not self.jwt:
            return
        
        try:
            url = f"{resolve_api_base_url()}/api/agent/notifications"
            headers = {"Authorization": f"Bearer {self.jwt}"}
            resp = self.session.get(url, headers=headers, timeout=5)
            if resp.status_code == 200:
                data = resp.json()
                if data.get("success") and data.get("notifications"):
                    for notif in data["notifications"]:
                        # Add to queue
                        self.notification_queue.append({
                            "type": notif.get("type"),
                            "data": notif.get("payload"),
                            "id": notif.get("_id")
                        })
                        # Acknowledge immediately so we don't fetch it again
                        self._ack_notification(notif.get("_id"))
        except Exception as e:
            logging.debug(f"[AGENT] Notification poll failed: {e}")

    def _ack_notification(self, notif_id):
        try:
            url = f"{resolve_api_base_url()}/api/agent/notifications/ack"
            headers = {"Authorization": f"Bearer {self.jwt}"}
            self.session.post(url, headers=headers, json={"notificationId": notif_id}, timeout=5)
        except Exception:
            pass

    def _load_team_info_from_state(self):
        state = self.join_state if isinstance(self.join_state, dict) else None
        if not state:
            return None
        team_name = str(state.get("teamName") or state.get("team_name") or "").strip()
        team_code = str(state.get("teamCode") or state.get("team_code") or "").strip()
        team_id = str(state.get("teamId") or state.get("team_id") or "").strip()
        organization_name = str(state.get("organizationName") or state.get("organization_name") or state.get("org_name") or "").strip()
        region_name = str(state.get("regionName") or state.get("region_name") or "").strip()
        branch_name = str(state.get("branchName") or state.get("branch_name") or "").strip()
        plan_type = str(state.get("planType") or state.get("plan_type") or "").strip()
        if not (team_name or team_code or team_id or organization_name or region_name or branch_name):
            return None
        return {
            "teamName": team_name or None,
            "teamCode": team_code or None,
            "teamId": team_id or None,
            "organizationName": organization_name or None,
            "regionName": region_name or None,
            "branchName": branch_name or None,
            "planType": plan_type or None,
        }

    def _update_team_info_from_payload(self, payload):
        if not isinstance(payload, dict):
            return
        team_name = str(payload.get("teamName") or payload.get("team_name") or "").strip()
        team_code = str(payload.get("teamCode") or payload.get("team_code") or "").strip()
        team_id = str(payload.get("teamId") or payload.get("team_id") or "").strip()
        organization_name = str(payload.get("organizationName") or payload.get("organization_name") or payload.get("org_name") or "").strip()
        region_name = str(payload.get("regionName") or payload.get("region_name") or "").strip()
        branch_name = str(payload.get("branchName") or payload.get("branch_name") or "").strip()
        plan_type = str(payload.get("planType") or payload.get("plan_type") or "").strip()
        if not (team_name or team_code or team_id or organization_name or region_name or branch_name):
            if organization_name:
                self.organization_name = _sanitize_organization_name(organization_name)
                _save_identity_to_fingerprint(self.base_dir, organization_name=self.organization_name)
            return
        
        existing = self.team_info or {}
        self.team_info = {
            "teamName": team_name or existing.get("teamName") or None,
            "teamCode": team_code or existing.get("teamCode") or None,
            "teamId": team_id or existing.get("teamId") or None,
            "organizationName": organization_name or existing.get("organizationName") or None,
            "regionName": region_name or existing.get("regionName") or None,
            "branchName": branch_name or existing.get("branchName") or None,
            "planType": plan_type or existing.get("planType") or None,
        }
        display_org = organization_name or team_name
        if display_org:
            self.organization_name = _sanitize_organization_name(display_org)
            _save_identity_to_fingerprint(self.base_dir, organization_name=self.organization_name)

    def organization_display_name(self):
        if str(getattr(self, "organization_name", "") or "").strip() and self.organization_name != "Unknown":
            return self.organization_name
        if isinstance(self.team_info, dict):
            team_name = str(self.team_info.get("teamName") or "").strip()
            if team_name:
                return team_name
            team_code = str(self.team_info.get("teamCode") or "").strip()
            if team_code:
                return f"Team {team_code}"
        state = self.join_state if isinstance(self.join_state, dict) else None
        if state:
            team_code = str(state.get("teamCode") or "").strip()
            if team_code:
                return f"Team {team_code}"
        return "Unknown"

    def _secure_state_dir(self):
        return _secure_state_dir(self.base_dir)

    @staticmethod
    def _utc_now_iso():
        return (
            datetime.datetime.now(datetime.timezone.utc)
            .replace(microsecond=0)
            .isoformat()
            .replace("+00:00", "Z")
        )

    def _join_state_checksum(self, payload):
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        key = str(self.device_id or "unknown-device").encode("utf-8")
        return hmac.new(key, canonical.encode("utf-8"), hashlib.sha256).hexdigest()

    def _build_join_state(self, status, team_code=None, request_id=None, team_id=None, team_name=None,
                          organization_name=None, region_name=None, branch_name=None, plan_type=None,
                          approval_sync_status=None, approval_sync_request_id=None):
        # The GUI and daemon are separate processes and both can update this
        # file.  Prefer the latest on-disk state so a stale GUI object cannot
        # erase a daemon's approval-sync claim (or completion marker).
        existing = self._load_join_state() or {}
        if str(status or "").strip().lower() == "approved":
            if approval_sync_status is None:
                approval_sync_status = existing.get("approvalSyncStatus")
            if approval_sync_request_id is None:
                approval_sync_request_id = existing.get("approvalSyncRequestId")
        else:
            # A new pending request is a new approval event. Never carry a
            # completion marker from an earlier enrollment into it.
            approval_sync_status = None
            approval_sync_request_id = None
        state = {
            "version": 1,
            "deviceId": self.device_id,
            "teamName": str(team_name or "").strip() or None,
            "teamCode": str(team_code or "").strip() or None,
            "teamId": str(team_id or "").strip() or None,
            "organizationName": str(organization_name or "").strip() or None,
            "regionName": str(region_name or "").strip() or None,
            "branchName": str(branch_name or "").strip() or None,
            "planType": str(plan_type or "").strip() or None,
            "requestId": str(request_id or "").strip() or None,
            "status": str(status or "none").strip().lower(),
            "updatedAt": self._utc_now_iso(),
            "approvalSyncStatus": approval_sync_status,
            "approvalSyncRequestId": approval_sync_request_id,
        }
        state["checksum"] = self._join_state_checksum(state)
        return state

    def _save_join_state(self, status, team_code=None, request_id=None, team_id=None, team_name=None,
                         organization_name=None, region_name=None, branch_name=None, plan_type=None,
                         approval_sync_status=None, approval_sync_request_id=None):
        temp_path = f"{self.join_state_file}.{uuid.uuid4().hex}.tmp"
        try:
            os.makedirs(self.state_dir, exist_ok=True)
            state = self._build_join_state(
                status=status,
                team_code=team_code,
                request_id=request_id,
                team_id=team_id,
                team_name=team_name,
                organization_name=organization_name,
                region_name=region_name,
                branch_name=branch_name,
                plan_type=plan_type,
                approval_sync_status=approval_sync_status,
                approval_sync_request_id=approval_sync_request_id,
            )
            payload = json.dumps(state, separators=(",", ":")).encode("utf-8")
            encrypted = encrypt_data(payload, "join_state")
            if not encrypted:
                return False

            with open(temp_path, "wb") as f:
                f.write(encrypted)
                f.flush()
                os.fsync(f.fileno())

            os.replace(temp_path, self.join_state_file)
            _make_macos_shared_file(self.join_state_file)
            self._protect_file(self.join_state_file)

            try:
                subprocess.run(
                    ["attrib", "+H", "+S", self.join_state_file],
                    capture_output=True,
                    text=True,
                    timeout=3,
                    startupinfo=_windows_hidden_startupinfo(),
                    creationflags=subprocess.CREATE_NO_WINDOW,
                )
            except Exception:
                pass

            self.join_state_tampered = False
            self.join_state = state
            self._update_team_info_from_payload(state)
            return True
        except Exception as e:
            logging.error(f"Failed to save join state: {e}")
            return False
        finally:
            try:
                if os.path.exists(temp_path):
                    os.remove(temp_path)
            except Exception:
                pass

    def _load_join_state(self):
        self.join_state_tampered = False
        if not os.path.exists(self.join_state_file):
            return None

        try:
            with open(self.join_state_file, "rb") as f:
                encrypted = f.read()
            decrypted = decrypt_data(encrypted, "join_state")
            if not decrypted:
                self.join_state_tampered = True
                return None

            state = json.loads(decrypted.decode("utf-8"))
            if not isinstance(state, dict):
                self.join_state_tampered = True
                return None

            persisted_checksum = state.get("checksum")
            state_for_check = dict(state)
            state_for_check.pop("checksum", None)
            expected_checksum = self._join_state_checksum(state_for_check)
            if persisted_checksum != expected_checksum:
                # If deviceId matches, accept it (e.g. updated by background daemon) and treat as untampered
                if state.get("deviceId") == self.device_id:
                    self.join_state_tampered = False
                    return state
                self.join_state_tampered = True
                logging.warning("Join state checksum mismatch detected; treating file as tampered.")
                return None

            self.join_state_tampered = False
            return state
        except Exception as e:
            logging.warning(f"Failed to load join state: {e}")
            self.join_state_tampered = True
            return None

    def clear_join_state(self):
        try:
            if os.path.exists(self.join_state_file):
                if sys.platform == "win32":
                    try:
                        import ctypes
                        ctypes.windll.kernel32.SetFileAttributesW(self.join_state_file, 0x80)
                    except Exception as attr_err:
                        logging.debug(f"Failed to clear file attributes: {attr_err}")
                os.remove(self.join_state_file)
        except Exception as e:
            logging.warning(f"Failed to remove join state file {self.join_state_file}: {e}")
        self.join_state = None
        self.join_state_tampered = False

    def cancel_join_request(self):
        """Notifies the backend asynchronously to remove pending requests, and clears local state immediately."""
        self.clear_join_state()

        def _bg_cancel():
            try:
                url = f"{AGENT_API_URL}/join-request/cancel"
                payload = {"device_id": self.device_id}
                self.session.post(url, json=payload, timeout=5)
                logging.info("Sent cancel join request signal to backend asynchronously")
            except Exception as e:
                logging.warning(f"Failed sending cancel join request to backend in background: {e}")

        threading.Thread(target=_bg_cancel, daemon=True).start()

    def has_pending_join(self):
        # The GUI writes the pending request after the daemon may already have
        # started.  Always reload the shared file so the daemon notices that
        # request and continues polling after the GUI closes.
        current = self._load_join_state()
        self.join_state = current
        if not current:
            return False
        return str(current.get("status") or "").strip().lower() == "pending"

    def refresh_join_status_once(self):
        """Refreshes join status from backend using deviceId and updates local secure join-state file."""
        try:
            resp = self.session.get(
                f"{AGENT_API_URL}/join-status",
                params={"deviceId": self.device_id},
                timeout=10,
            )
            data = resp.json() if resp.content else {}
            if not data.get("success"):
                return {"status": "unknown", "message": data.get("message")}

            status = str(data.get("status") or "").strip().lower()
            # Read the latest encrypted state on every refresh. The GUI and
            # daemon can observe approval at nearly the same time; using a
            # stale in-memory pending state here could overwrite the daemon's
            # in-progress idempotency marker.
            current_state = self._load_join_state() or {}
            request_id = data.get("requestId") or current_state.get("requestId")

            if status == "approved":
                # Keep the in-memory view aligned with the state we just read.
                # This matters when the GUI and daemon observe approval at
                # nearly the same time.
                self.join_state = current_state
                previous_request_id = current_state.get("requestId")
                request_changed = bool(
                    request_id and previous_request_id and
                    str(request_id) != str(previous_request_id)
                )
                if data.get("jwt"):
                    self._save_jwt(data.get("jwt"))
                else:
                    # Some backend approval responses intentionally omit the
                    # token because it was issued during the original join.
                    # Reload the shared token before reporting approval to the
                    # daemon; otherwise main_agent() exits before heartbeat.
                    self.jwt = self._load_jwt()
                self._save_join_state(
                    status="approved",
                    team_name=data.get("teamName") or current_state.get("teamName"),
                    team_code=data.get("teamCode") or current_state.get("teamCode"),
                    request_id=request_id,
                    team_id=data.get("teamId") or current_state.get("teamId"),
                    organization_name=data.get("organizationName") or current_state.get("organizationName"),
                    region_name=data.get("regionName") or current_state.get("regionName"),
                    branch_name=data.get("branchName") or current_state.get("branchName"),
                    plan_type=data.get("planType") or current_state.get("planType"),
                    # A different request is a new approval event and must
                    # receive a new initial inventory sync.
                    approval_sync_status=None if request_changed else current_state.get("approvalSyncStatus"),
                    approval_sync_request_id=None if request_changed else current_state.get("approvalSyncRequestId"),
                )
                self._update_team_info_from_payload(data)
                return {"status": "approved", "jwt": self.jwt or data.get("jwt")}

            if status == "denied":
                self._save_join_state(
                    status="denied",
                    team_name=current_state.get("teamName"),
                    team_code=current_state.get("teamCode"),
                    request_id=request_id,
                    team_id=current_state.get("teamId"),
                )
                return {"status": "denied", "reason": data.get("reason")}

            if status == "pending":
                self._save_join_state(
                    status="pending",
                    team_name=current_state.get("teamName"),
                    team_code=current_state.get("teamCode"),
                    request_id=request_id,
                    team_id=current_state.get("teamId"),
                )
                return {"status": "pending"}

            if status in {"unlinked", "not_linked", "detached"}:
                return {"status": "unlinked", "message": data.get("message")}

            return {"status": "unknown", "message": data.get("message")}
        except (requests.exceptions.ConnectionError, requests.exceptions.Timeout):
            return {"status": "unreachable"}
        except Exception as e:
            logging.debug(f"Join status refresh failed: {e}")
            return {"status": "unknown"}

    @staticmethod
    def _extract_license_status(payload):
        if not isinstance(payload, dict):
            return None, None

        # Only license-specific response fields are allowed to drive license state.
        has_explicit_license_field = any(
            key in payload for key in ("licenseStatus", "licenseExpired", "licenseValid")
        )
        if not has_explicit_license_field:
            return None, None

        status_value = str(payload.get("licenseStatus") or "").strip().lower()
        message_value = str(payload.get("message") or "").strip()

        if payload.get("licenseExpired") is True:
            return False, message_value or "license expired"
        if payload.get("licenseValid") is False:
            return False, message_value or "license invalid"
        if status_value in {"expired", "inactive", "invalid", "suspended", "blocked"}:
            return False, message_value or status_value

        if payload.get("licenseValid") is True:
            return True, message_value
        if status_value in {"active", "valid", "ok", "renewed"}:
            return True, message_value or status_value

        return None, message_value or None

    def _apply_license_status(self, is_active, reason=None):
        if is_active is None:
            if reason:
                self.last_server_message = reason
            return

        self.license_active = bool(is_active)
        self.license_reason = reason
        self.last_server_message = reason

    def _parse_server_payload(self, resp):
        data = self._parse_json_payload(resp)
        server_asset_name = ""
        if isinstance(data, dict):
            server_asset_name = str(
                data.get("asset_name_update") or data.get("asset_name") or ""
            ).strip()
        if server_asset_name:
            normalized_server_asset_name = _sanitize_asset_name(
                server_asset_name,
                fallback=getattr(self, "asset_name", self.hostname),
            )
            if normalized_server_asset_name != getattr(self, "asset_name", ""):
                self.asset_name = normalized_server_asset_name
                if isinstance(self.fingerprint_data, dict):
                    self.fingerprint_data["asset_name"] = normalized_server_asset_name
                _save_identity_to_fingerprint(
                    self.base_dir,
                    asset_name=normalized_server_asset_name,
                    hostname=self.hostname,
                )
                logging.info(
                    "[SYNC] Applied server asset name update: %s",
                    normalized_server_asset_name,
                )
        is_active, reason = self._extract_license_status(data)
        self._apply_license_status(is_active, reason)
        return data

    def _handle_unlinked_response(self, resp, payload=None):
        if resp is None:
            return False

        data = payload if isinstance(payload, dict) else self._parse_json_payload(resp)
        message = str(data.get("message") or "").strip() if isinstance(data, dict) else ""
        status_text = ""
        if isinstance(data, dict):
            status_text = str(
                data.get("licenseStatus") or data.get("linkStatus") or ""
            ).strip().lower()

        unlink_detected = False
        if isinstance(data, dict) and data.get("linked") is False:
            unlink_detected = True

        if not unlink_detected and status_text in {"unlinked", "not_linked", "detached"}:
            unlink_detected = True

        if not unlink_detected and message:
            lowered_message = message.lower()
            if (
                "no longer linked" in lowered_message
                or "not linked" in lowered_message
                or "device unlinked" in lowered_message
                or "agent not found" in lowered_message
                or "device not found" in lowered_message
            ):
                unlink_detected = True

        if unlink_detected:
            _append_gui_log(self.base_dir, f"[SECURITY] Explicit unlink confirmed: {message}")
            self.clear_local_state()
            return True

        return False

    @staticmethod
    def _parse_json_payload(resp):
        data = {}
        if resp.content:
            try:
                data = resp.json()
            except Exception:
                data = {}
        return data

    @staticmethod
    def _is_acknowledged_response(resp):
        """Treats request as delivered only when HTTP is success and backend did not return success=false."""
        if not resp:
            return False
        
        # 5xx means the server is down/restarting. We should NOT treat this as a definitive failure.
        # Returning None tells the caller this is a transient error.
        if resp.status_code >= 500:
            return None

        if not resp.ok:
            return False

        try:
            if not resp.content:
                return True
            payload = resp.json()
            if isinstance(payload, dict):
                return payload.get("success", True) is not False
            return True
        except Exception:
            return True

    def _load_jwt(self):
        _append_gui_log(self.base_dir, f"Attempting to load JWT from {self.token_file}")
        token_paths = [
            self.token_file,
            os.path.join(os.path.dirname(self.token_file), "agent_token.enc"),
        ]
        # Linux legacy state is migrated into the shared directory before this
        # method runs. Do not fall back to a per-user token there, otherwise a
        # permission problem could silently create a second linked identity.
        if not sys.platform.startswith("linux") and sys.platform != "darwin":
            token_paths.append(_legacy_state_path(self.base_dir, "zerowatch_token.dat"))
        for token_path in token_paths:
            if os.path.exists(token_path):
                try:
                    with open(token_path, "rb") as f:
                        encrypted = f.read()
                    _append_gui_log(self.base_dir, f"Found token file: {token_path} (size={len(encrypted)})")
                    decrypted = decrypt_data(encrypted, "jwt")
                    if not decrypted:
                        try:
                            if encrypted.startswith(b"RAW::"):
                                import base64
                                decrypted = base64.b64decode(encrypted[5:])
                            else:
                                text_cand = encrypted.decode("utf-8", errors="ignore").strip()
                                if text_cand.startswith("eyJ"):
                                    decrypted = text_cand.encode("utf-8")
                        except Exception:
                            decrypted = None
                    if decrypted:
                        jwt_str = decrypted.decode("utf-8").strip()
                        _append_gui_log(self.base_dir, "Successfully decrypted JWT")
                        if token_path != self.token_file or not encrypted.startswith(b"ZW_KC::"):
                            _append_gui_log(self.base_dir, "Re-saving JWT with native secure store")
                            self._save_jwt(jwt_str)
                            if token_path != self.token_file:
                                try:
                                    os.remove(token_path)
                                except Exception:
                                    pass
                        return jwt_str
                    else:
                        _append_gui_log(self.base_dir, "Failed to decrypt JWT (decrypt_data returned None)")
                except Exception as e:
                    _append_gui_log(self.base_dir, f"Error loading JWT: {e}")
                    logging.error(f"Failed to load JWT: {e}")
            else:
                _append_gui_log(self.base_dir, f"Token file not found: {token_path}")
        return None

    def _save_jwt(self, jwt_str):
        try:
            _append_gui_log(self.base_dir, f"Attempting to save JWT to {self.token_file}")
            os.makedirs(os.path.dirname(self.token_file), exist_ok=True)
            encrypted = encrypt_data(jwt_str.encode("utf-8"), "jwt")
            if encrypted:
                with open(self.token_file, "wb") as f:
                    f.write(encrypted)
                _make_macos_shared_file(self.token_file)
                _append_gui_log(self.base_dir, f"Successfully saved JWT (size={len(encrypted)})")
                self.jwt = jwt_str
                # Also save to agent_token.enc for macOS/Linux daemon compatibility
                if sys.platform != "win32":
                    try:
                        agent_token_path = os.path.join(os.path.dirname(self.token_file), "agent_token.enc")
                        with open(agent_token_path, "wb") as f_enc:
                            f_enc.write(encrypted)
                        os.chmod(agent_token_path, 0o666)
                    except Exception:
                        pass
                return True
            else:
                _append_gui_log(self.base_dir, "Failed to encrypt JWT (encrypt_data returned None)")
        except Exception as e:
            _append_gui_log(self.base_dir, f"Error saving JWT: {e}")
            logging.error(f"Failed to save JWT: {e}")
        return False

    def clear_local_state(self):
        _append_gui_log(self.base_dir, "clear_local_state() called - DELETING ALL PERSISTENT FILES")
        """Reset local auth/state files so the endpoint behaves like fresh install."""
        # Signal the background daemon to release its SQLite locks immediately.
        # The daemon polls this file every 2 seconds so it will close its cache
        # connection well before we reach the db deletion block below.
        try:
            request_unlink_signal(self.base_dir)
            time.sleep(2.5)  # Give the daemon one full poll cycle to close its connection
        except Exception:
            pass
        db_files = []
        candidate_dirs = [
            _secure_state_dir(self.base_dir),
            os.path.join(self.base_dir, "state"),
        ]
        for sdir in dict.fromkeys(candidate_dirs):  # deduplicate while preserving order
            if os.path.exists(sdir):
                for f in os.listdir(sdir):
                    if f.startswith("scan_cache.db"):
                        db_files.append(os.path.join(sdir, f))

        files_to_remove = [
            self.token_file,
            self.join_state_file,
            self.queue_file,
            _fingerprint_json_path(self.base_dir),
            _state_path(self.base_dir, "products.csv"),
            _state_path(self.base_dir, "sentinel_agent.log"),
            _state_path(self.base_dir, "dashboard_cache.dat"),
        ] + db_files

        for file_path in files_to_remove:
            try:
                if file_path and os.path.exists(file_path):
                    if sys.platform == "win32":
                        try:
                            import ctypes
                            ctypes.windll.kernel32.SetFileAttributesW(file_path, 0x80)
                        except Exception:
                            pass
                    os.remove(file_path)
                    _append_gui_log(self.base_dir, f"Cleared file: {os.path.basename(file_path)}")
            except Exception as e:
                logging.warning(f"Failed removing local state file {file_path}: {e}")

        # Unlink/delete is a full reset: remove every state artifact, including
        # files introduced by newer builds that are not in the legacy list.
        try:
            from common.state_cleanup import clear_device_state
            for state_dir in dict.fromkeys(candidate_dirs):
                if os.path.isdir(state_dir):
                    clear_device_state(state_dir)
        except Exception as exc:
            logging.warning("Failed to wipe complete local state: %s", exc)

        self.jwt = None
        self.team_info = None
        self.last_server_status = None
        self.license_active = True
        self.license_reason = None
        self.clear_join_state()

    def request_join(self, team_code):
        """Submit a join request for the given team code."""
        if not team_code:
            return {"success": False, "message": "Team code required"}

        # NOTE: Do NOT short-circuit on has_pending_join() here.
        # After an admin unlinks the device, the local join_state.json may still
        # hold status="pending" from the previous enrollment.  Blocking on that
        # stale local state means the re-enrollment request is never sent to the
        # server and the device never appears in the Requests tab again.
        # Always clear stale state and send a fresh request to the server.
        self.clear_join_state()

        try:
            payload = {
                "teamCode": team_code,
                "device_id": self.device_id,
                "hostname": self.hostname,
                "username": self.operator_username,
                "asset_name": self.asset_name,
                "os_info": f"{'macOS' if sys.platform == 'darwin' else 'Linux' if sys.platform.startswith('linux') else 'Windows'} ({AGENT_VERSION})",
                "fingerprint_json": self.fingerprint_data,
            }
            # Optimistically save state as pending to maintain state across restarts
            self._save_join_state(
                status="pending",
                team_code=team_code,
            )
            
            resp = self.session.post(
                f"{AGENT_API_URL}/join-request",
                json=payload,
                timeout=10,
            )
            data = resp.json() if resp.content else {"success": False}
            if data.get("success"):
                result_status = str(data.get("status") or "pending").strip().lower()
                if result_status == "approved":
                    if data.get("jwt"):
                        self._save_jwt(data.get("jwt"))
                    self._save_join_state(
                        status="approved",
                        team_name=data.get("teamName"),
                        team_code=data.get("teamCode") or team_code,
                        request_id=data.get("requestId"),
                        team_id=data.get("teamId"),
                        organization_name=data.get("organizationName"),
                        region_name=data.get("regionName"),
                        branch_name=data.get("branchName"),
                        plan_type=data.get("planType"),
                    )
                    self._update_team_info_from_payload(data)
                else:
                    self._save_join_state(
                        status="pending",
                        team_name=data.get("teamName"),
                        team_code=team_code,
                        request_id=data.get("requestId"),
                        team_id=data.get("teamId"),
                        organization_name=data.get("organizationName"),
                        region_name=data.get("regionName"),
                        branch_name=data.get("branchName"),
                        plan_type=data.get("planType"),
                    )
                    self._update_team_info_from_payload(data)
            return data
        except Exception as e:
            logging.warning(f"Join request failed: {e}")
            err_str = str(e)
            if "pin" in err_str.lower():
                msg = "SSL Certificate Pinning mismatch"
            elif "timeout" in err_str.lower():
                msg = "Connection timed out"
            else:
                msg = f"Network error: {e}" if len(err_str) < 50 else "Network connection error"
            return {"success": False, "message": msg}

    def request_individual_join(self, individual_code):
        """Submit an individual registration request for the given code."""
        if not individual_code:
            return {"success": False, "message": "Registration code required"}

        try:
            payload = {
                "individualCode": individual_code,
                "device_id": self.device_id,
                "hostname": self.hostname,
                "username": self.operator_username,
                "asset_name": self.asset_name,
                "os_info": f"{'macOS' if sys.platform == 'darwin' else 'Linux' if sys.platform.startswith('linux') else 'Windows'} ({AGENT_VERSION})",
                "fingerprint_json": self.fingerprint_data,
                "consent": {
                    "dataCollectionAccepted": True,
                    "version": "v1.0",
                },
            }
            
            resp = self.session.post(
                f"{AGENT_API_URL}/individual-enroll",
                json=payload,
                timeout=10,
            )
            data = resp.json() if resp.content else {"success": False}
            if data.get("success"):
                result_status = str(data.get("status") or "pending").strip().lower()
                if result_status == "approved":
                    if data.get("jwt"):
                        self._save_jwt(data.get("jwt"))
                    else:
                        # Premium Individual approvals can be acknowledged by
                        # the API before the token is included in the response.
                        # Reload the shared credential so an already-approved
                        # response cannot leave the daemon unauthenticated.
                        self.jwt = self._load_jwt()
                    self._save_join_state(
                        status="approved",
                        team_name="Personal Device",
                        team_code="000000",
                        request_id=data.get("requestId"),
                        team_id="6a0000000000000000000000",
                    )
                else:
                    self._save_join_state(
                        status="pending",
                        team_name="Personal Device",
                        team_code="000000",
                        request_id=data.get("requestId"),
                        team_id="6a0000000000000000000000",
                    )
            return data
        except Exception as e:
            logging.warning(f"Individual registration failed: {e}")
            err_str = str(e)
            if "pin" in err_str.lower():
                msg = "SSL Certificate Pinning mismatch"
            elif "timeout" in err_str.lower():
                msg = "Connection timed out"
            else:
                msg = f"Network error: {e}" if len(err_str) < 50 else "Network connection error"
            return {"success": False, "message": msg}

    def poll_join_status(self, timeout=600, interval=8):
        """Poll join status until approved, denied, or timed out."""
        start = time.time()
        while time.time() - start < timeout:
            status_data = self.refresh_join_status_once()
            if status_data.get("status") == "approved":
                return {"status": "approved", "jwt": status_data.get("jwt")}
            if status_data.get("status") == "denied":
                return {"status": "denied", "reason": status_data.get("reason")}
            if status_data.get("status") not in {"pending", "unreachable"}:
                logging.debug("Join status check failed: %s", status_data)
            time.sleep(interval)
        return {"status": "timeout"}

    def _auth_headers(self):
        return {"Authorization": f"Bearer {self.jwt}"} if self.jwt else {}

    def _fingerprint_json(self):
        """Serialise the full hardware fingerprint for safe DB storage."""
        if not self.fingerprint_data:
            return self.device_id
        try:
            return json.dumps({
                k: v for k, v in self.fingerprint_data.items()
                if k not in ("collected_at",)
            })
        except Exception:
            return self.device_id

    # ----------------------------------------------------------------
    # OFFLINE QUEUE — DPAPI-encrypted local storage for failed requests
    # ----------------------------------------------------------------
    def _load_queue(self):
        """Loads the offline queue from DPAPI-encrypted file."""
        for queue_path in [self.queue_file, _legacy_state_path(self.base_dir, OFFLINE_QUEUE_FILE)]:
            if not os.path.exists(queue_path):
                continue
            try:
                with open(queue_path, "rb") as f:
                    encrypted = f.read()
                    decrypted = decrypt_data(encrypted, "offline_queue")
                if decrypted:
                    queue = json.loads(decrypted.decode("utf-8"))
                    if queue_path != self.queue_file:
                        self._save_queue(queue)
                        try:
                            os.remove(queue_path)
                        except Exception:
                            pass
                    return queue
            except Exception as e:
                logging.error(f"Failed to load offline queue: {e}")
        return []

    def _save_queue(self, queue):
        """Saves the offline queue to DPAPI-encrypted file."""
        try:
            data = json.dumps(queue).encode("utf-8")
            encrypted = encrypt_data(data, "offline_queue")
            if encrypted:
                with open(self.queue_file, "wb") as f:
                    f.write(encrypted)
                self._protect_file(self.queue_file)
        except Exception as e:
            logging.error(f"Failed to save offline queue: {e}")

    def _prune_offline_queue(self, queue, now_ts=None):
        """Drop expired queue entries older than OFFLINE_QUEUE_MAX_AGE_SECONDS."""
        if not queue:
            return []
        now_dt = datetime.datetime.fromtimestamp(now_ts if now_ts is not None else time.time())
        kept = []
        for item in queue:
            queued_at_raw = item.get("queued_at")
            if queued_at_raw:
                try:
                    queued_dt = datetime.datetime.fromisoformat(str(queued_at_raw))
                    if (now_dt - queued_dt).total_seconds() > OFFLINE_QUEUE_MAX_AGE_SECONDS:
                        self._queue_overflowed = True
                        continue
                except Exception:
                    pass
            kept.append(item)
        return kept

    def _enqueue_offline(self, method, url, payload):
        """Adds a request to the offline queue with timestamp, coalescing and size cap."""
        queue = self._prune_offline_queue(self._load_queue())
        url_str = str(url or "")
        # A newer full sync supersedes any older queued full or delta syncs.
        if "/sync/full" in url_str:
            queue = [
                q for q in queue
                if "/sync/full" not in str(q.get("url") or "")
                and "/sync/delta" not in str(q.get("url") or "")
            ]
        # Enforce bounded queue growth.
        while len(queue) >= OFFLINE_QUEUE_MAX_ITEMS:
            drop_idx = next(
                (i for i, q in enumerate(queue) if "/sync/full" not in str(q.get("url") or "")),
                0,
            )
            queue.pop(drop_idx)
            self._queue_overflowed = True
        queue.append({
            "method": method,
            "url": url,
            "payload": payload,
            "queued_at": datetime.datetime.now().isoformat(),
            "retry_count": 0,
            "next_retry_at": 0,
            "last_error": None,
        })
        self._save_queue(queue)
        logging.info(f"Offline queued: {method} {url} (queue_len={len(queue)})")

    def _clear_queued_sync_requests(self):
        """Remove superseded sync payloads after an authoritative full sync succeeds."""
        self._queue_overflowed = False
        if not hasattr(self, "queue_file"):
            return
        queue = self._load_queue()
        if not queue:
            return
        filtered = [
            q for q in queue
            if "/sync/full" not in str(q.get("url") or "")
            and "/sync/delta" not in str(q.get("url") or "")
        ]
        if len(filtered) != len(queue):
            removed = len(queue) - len(filtered)
            self._save_queue(filtered)
            logging.info(f"Cleared {removed} stale queued sync request(s) after successful full sync.")

    def _send_queue_item(self, item):
        method = str(item.get("method") or "POST").upper()
        url = item.get("url")
        payload = item.get("payload")

        if method == "POST":
            resp = self.session.post(url, headers=self._auth_headers(), json=payload, timeout=60)
        elif method == "GET":
            resp = self.session.get(url, headers=self._auth_headers(), timeout=10)
        elif method == "DELETE":
            resp = self.session.delete(url, headers=self._auth_headers(), timeout=10)
        else:
            return False, None, f"unsupported method {method}"

        self.last_server_status = resp.status_code
        try:
            data = self._parse_server_payload(resp)
            if self._handle_unlinked_response(resp, data):
                return False, resp.status_code, "unlinked"
        except Exception:
            pass

        if self._is_acknowledged_response(resp):
            return True, resp.status_code, None

        return False, resp.status_code, f"http {resp.status_code}"

    def flush_offline_queue(self, network_available=True):
        """Attempts to send queued requests with backoff. Returns summary dict."""
        raw_queue = self._load_queue()
        now_ts = time.time()
        queue = self._prune_offline_queue(raw_queue, now_ts=now_ts)
        if len(queue) != len(raw_queue):
            self._save_queue(queue)
        if not queue:
            return {"flushed": 0, "pending": 0, "attempted": 0}

        if not self.license_active:
            return {"flushed": 0, "pending": len(queue), "attempted": 0}

        if not network_available:
            return {"flushed": 0, "pending": len(queue), "attempted": 0}

        if now_ts < self.next_flush_at:
            return {"flushed": 0, "pending": len(queue), "attempted": 0}

        remaining = []
        flushed = 0
        attempted = 0

        for item in queue:
            retry_after = float(item.get("next_retry_at") or 0)
            if retry_after > now_ts:
                remaining.append(item)
                continue

            attempted += 1
            try:
                ok, status_code, error_text = self._send_queue_item(item)
                if ok:
                    flushed += 1
                elif error_text == "unlinked":
                    # Break out and stop processing immediately, since local state is now cleared
                    break
                else:
                    retry_count = int(item.get("retry_count") or 0) + 1
                    backoff = min(900, OFFLINE_FLUSH_MIN_INTERVAL * (2 ** min(retry_count, 6)))
                    item["retry_count"] = retry_count
                    item["next_retry_at"] = now_ts + backoff
                    item["last_error"] = error_text or f"http {status_code}"
                    remaining.append(item)
            except Exception:
                retry_count = int(item.get("retry_count") or 0) + 1
                backoff = min(900, OFFLINE_FLUSH_MIN_INTERVAL * (2 ** min(retry_count, 6)))
                item["retry_count"] = retry_count
                item["next_retry_at"] = now_ts + backoff
                item["last_error"] = "network exception"
                remaining.append(item)

        self._save_queue(remaining)
        if flushed:
            logging.info(f"Offline queue flushed: {flushed} items sent, {len(remaining)} still pending.")

        if attempted > 0 and flushed == 0:
            self.flush_interval = min(self.flush_interval * 2, OFFLINE_FLUSH_MAX_INTERVAL)
        else:
            self.flush_interval = OFFLINE_FLUSH_MIN_INTERVAL

        self.next_flush_at = time.time() + self.flush_interval
        return {"flushed": flushed, "pending": len(remaining), "attempted": attempted}

    def _protect_file(self, filepath):
        """Protect a shared state file while keeping elevated/user launches compatible."""
        try:
            subprocess.run(
                ["icacls", filepath, "/inheritance:e",
                 "/grant:r", "*S-1-5-32-545:(M)",  # BUILTIN\\Users
                 "/grant:r", "*S-1-5-18:(F)",       # LOCAL SYSTEM
                 "/grant:r", "*S-1-5-32-544:(F)"],  # Administrators
                capture_output=True, text=True, timeout=5,
                startupinfo=_windows_hidden_startupinfo(),
                creationflags=subprocess.CREATE_NO_WINDOW
            )
        except Exception:
            pass

    # ----------------------------------------------------------------
    # DEVICE LINKING — Team Code Join Requests
    # ----------------------------------------------------------------
    def enroll(self, pin):
        """Legacy no-op retained only for backward compatibility."""
        return False, "Legacy enrollment disabled"

    # ----------------------------------------------------------------
    # SYNC
    # ----------------------------------------------------------------
    def sync_full(self, software_list, hardware_info=None, inventory_scope="complete", batch_index=1, batch_count=1):
        if not self.jwt: return False
        if not hardware_info:
            try:
                hardware_info = get_detailed_hardware_profile()
            except Exception as hw_exc:
                logging.warning("Auto hardware profile collection failed: %s", hw_exc)
                hardware_info = {}

        payload = {
            "device_id": self.device_id,
            "deviceId": self.device_id,
            "username": self.operator_username,
            "inventory": [],
            "software": [],
            "hardware": hardware_info,
            "inventoryScope": inventory_scope,
            "inventoryRevision": time.time_ns(),
            "batch_index": batch_index,
            "batch_count": batch_count,
        }
        try:
            formatted_software = []
            for item in (software_list or []):
                if hasattr(item, "to_api_dict"):
                    d = item.to_api_dict()
                elif hasattr(item, "to_dict"):
                    d = item.to_dict()
                elif isinstance(item, dict):
                    d = item
                elif hasattr(item, "__dict__"):
                    d = item.__dict__
                else:
                    d = {}
                formatted_software.append({
                    "name": d.get("name"),
                    "version": d.get("version"),
                    "vendor": d.get("vendor"),
                    "install_date": d.get("install_date"),
                    "install_location": d.get("install_location", ""),
                    "source": d.get("source"),
                    "category": d.get("category", "software")
                })

            payload["inventory"] = formatted_software
            payload["software"] = formatted_software
            resp = self.session.post(f"{AGENT_API_URL}/sync/full", headers=self._auth_headers(), json=payload, timeout=60)
            self.last_server_status = resp.status_code
            data = self._parse_server_payload(resp)
            if self._handle_unlinked_response(resp, data):
                return False
            logging.info(f"Full sync response: {resp.status_code}")
            if self._is_acknowledged_response(resp):
                self._clear_queued_sync_requests()
                return True
            # A deep inventory can exceed a reverse proxy/body-parser limit.
            # Do not enqueue a permanently oversized request; the caller can
            # fall back to one bounded full snapshot followed by deltas.
            if resp.status_code == 413:
                logging.warning("Full sync rejected as too large (HTTP 413); caller should use chunked sync.")
                return False
            if not self.license_active:
                return False
            self._enqueue_offline("POST", f"{AGENT_API_URL}/sync/full", payload)
            return False
        except (requests.exceptions.ConnectionError, requests.exceptions.Timeout) as e:
            logging.warning(f"Full sync failed (offline), queuing: {e}")
            self._enqueue_offline("POST", f"{AGENT_API_URL}/sync/full", payload)
            return False
        except Exception as e:
            logging.error(f"Full sync error: {e}")
            return False

    def claim_approval_sync(self):
        """Claim the persisted approval transition for one daemon worker.

        The join-state file is the cross-process idempotency record. The
        in-memory lock handles duplicate socket/poll callbacks in one process;
        the daemon mutex handles competing daemon processes.
        """
        with self._approval_sync_lock:
            state = self._load_join_state()
            if not isinstance(state, dict) or str(state.get("status")).lower() != "approved":
                return False
            request_id = state.get("requestId") or state.get("approvalSyncRequestId") or "approved"
            sync_status = state.get("approvalSyncStatus")
            if sync_status == "complete" and state.get("approvalSyncRequestId") == request_id:
                return False
            self._save_join_state(
                status="approved",
                team_name=state.get("teamName"), team_code=state.get("teamCode"),
                request_id=state.get("requestId"), team_id=state.get("teamId"),
                organization_name=state.get("organizationName"),
                region_name=state.get("regionName"), branch_name=state.get("branchName"),
                plan_type=state.get("planType"),
                approval_sync_status="in_progress",
                approval_sync_request_id=request_id,
            )
            return True

    def approval_sync_complete(self):
        state = self._load_join_state()
        request_id = state.get("requestId") if isinstance(state, dict) else None
        return (
            isinstance(state, dict)
            and str(state.get("status")).lower() == "approved"
            and state.get("approvalSyncStatus") == "complete"
            and request_id
            and state.get("approvalSyncRequestId") == request_id
        )

    def finish_approval_sync(self, success):
        """Persist completion/failure without changing enrollment validity."""
        with self._approval_sync_lock:
            state = self._load_join_state()
            if not isinstance(state, dict) or str(state.get("status")).lower() != "approved":
                return
            request_id = state.get("requestId") or state.get("approvalSyncRequestId") or "approved"
            self._save_join_state(
                status="approved",
                team_name=state.get("teamName"), team_code=state.get("teamCode"),
                request_id=state.get("requestId"), team_id=state.get("teamId"),
                organization_name=state.get("organizationName"),
                region_name=state.get("regionName"), branch_name=state.get("branchName"),
                plan_type=state.get("planType"),
                approval_sync_status="complete" if success else "failed",
                approval_sync_request_id=request_id,
            )

    def sync_complete_inventory(self, software_list, hardware_info=None):
        """Sync a complete inventory, falling back to bounded requests on 413.

        The full endpoint replaces the snapshot, so send a bounded initial
        snapshot first and append the remaining deep-scan items as deltas.
        This keeps large filesystem inventories deliverable through proxies
        with smaller request limits.
        """
        # Try a single sync_full first (optimal path).  Only fall back to
        # chunked delivery when the server replies with HTTP 413.
        if self.sync_full(software_list, hardware_info, inventory_scope="complete"):
            return True
        if self.last_server_status != 413:
            return False

        items = list(software_list or [])
        if not items:
            return False


        batches = []
        current = []
        current_size = 0
        for item in items:
            if hasattr(item, "to_api_dict"):
                item = item.to_api_dict()
            elif hasattr(item, "to_dict"):
                item = item.to_dict()
            item_size = len(json.dumps(item, default=str, separators=(",", ":")))
            # Stay well below common reverse-proxy request limits. The
            # backend may allow 25 MB while an intermediary still allows 1 MB.
            if current and current_size + item_size > 512 * 1024:
                batches.append(current)
                current, current_size = [], 0
            current.append(item)
            current_size += item_size
        if current:
            batches.append(current)

        batch_count = len(batches)
        logging.info("[SYNC] Chunking oversized complete inventory into %d requests.", batch_count)
        if not self.sync_full(batches[0], hardware_info, inventory_scope="complete", batch_index=1, batch_count=batch_count):
            return False
        for index, batch in enumerate(batches[1:], start=2):
            if not self.sync_delta(batch, [], inventory_scope="complete", batch_index=index, batch_count=batch_count):
                logging.warning("[SYNC] Inventory chunk %d/%d failed.", index, batch_count)
                return False
        logging.info("[SYNC] Chunked complete inventory sync finished: %d items.", len(items))
        return True

    def sync_delta(self, added, removed, added_hw=None, removed_hw=None, hardware_snapshot=None, inventory_scope="delta", batch_index=1, batch_count=1):
        if not self.jwt: return False

        def _to_dict(it):
            if hasattr(it, "to_dict"): return it.to_dict()
            if isinstance(it, dict): return it
            if hasattr(it, "__dict__"): return it.__dict__
            return {}

        added_dicts = [_to_dict(x) for x in (added or [])]
        removed_dicts = [_to_dict(x) for x in (removed or [])]

        payload = {
            "device_id": self.device_id,
            "deviceId": self.device_id,
            "username": self.operator_username,
            "added": added_dicts,
            "removed": removed_dicts,
            "inventoryScope": inventory_scope,
            "inventoryRevision": time.time_ns(),
            "batch_index": batch_index,
            "batch_count": batch_count,
        }
        try:
            if added_hw:
                payload["added"] = added_dicts + [{"source": "hardware", **h} for h in added_hw]
            if removed_hw:
                payload["removed"] = removed_dicts + [{"source": "hardware", **h} for h in removed_hw]

            if hardware_snapshot and isinstance(hardware_snapshot, dict):
                payload["hardware_snapshot"] = hardware_snapshot

            resp = self.session.post(f"{AGENT_API_URL}/sync/delta", headers=self._auth_headers(), json=payload, timeout=60)
            self.last_server_status = resp.status_code
            data = self._parse_server_payload(resp)
            if self._handle_unlinked_response(resp, data):
                return False
            logging.info(f"Delta sync response: {resp.status_code}")
            if self._is_acknowledged_response(resp):
                return True
            if not self.license_active:
                return False
            self._enqueue_offline("POST", f"{AGENT_API_URL}/sync/delta", payload)
            return False
        except (requests.exceptions.ConnectionError, requests.exceptions.Timeout) as e:
            logging.warning(f"Delta sync failed (offline), queuing: {e}")
            self._enqueue_offline("POST", f"{AGENT_API_URL}/sync/delta", payload)
            return False
        except Exception as e:
            logging.error(f"Delta sync error: {e}")
            return False

    def trigger_approval_sync(self, reason="feed_ready", min_interval=120):
        if not self.jwt or not self.license_active:
            return False
        if self._approval_sync_in_flight:
            return False

        now = time.time()
        if now - self._last_approval_sync_at < float(min_interval):
            return False

        self._last_approval_sync_at = now
        self._approval_sync_in_flight = True

        def _sync_worker():
            try:
                software = get_full_software_inventory(self.base_dir, include_filesystem=True)
                hardware_data = get_detailed_hardware_profile()
                sync_ok = self.sync_complete_inventory(software, hardware_data)
                if sync_ok:
                    logging.info("[AGENT] Approval-triggered full sync completed (reason=%s).", reason)
                else:
                    logging.info(
                        "[AGENT] Approval-triggered full sync did not complete (queued/retry path, reason=%s).",
                        reason,
                    )
            except Exception as exc:
                logging.error("[AGENT] Approval-triggered full sync failed: %s", exc)
            finally:
                self._approval_sync_in_flight = False

        threading.Thread(target=_sync_worker, daemon=True).start()
        return True

    def unlink_self(self):
        """Unlinks this device from the currently linked account using the agent JWT.
        Unlink is sovereign: if remote call fails (network, pin mismatch, 500, etc.),
        the agent always clears local state so the device is never trapped in limbo.
        """
        if not self.jwt:
            self.clear_local_state()
            return True, "Device was not linked; local state cleared."
        try:
            resp = self.session.delete(f"{AGENT_API_URL}/unlink-self", headers=self._auth_headers(), timeout=10)
            self.last_server_status = resp.status_code
            data = resp.json() if resp.content else {}
            if resp.ok and data.get("success"):
                self.clear_local_state()
                return True, None
            # Remote server responded with error/non-success: sovereign local clear
            err_msg = data.get("message", f"Server responded with status {resp.status_code}")
            logging.warning("[UNLINK] Remote unlink returned error: %s. Executing sovereign local reset.", err_msg)
            self.clear_local_state()
            return True, f"Device unlinked locally (server returned: {err_msg})"
        except Exception as e:
            logging.warning("[UNLINK] Remote unlink call failed (%s). Executing sovereign local reset.", e)
            self.clear_local_state()
            return True, f"Device unlinked locally (server unreachable: {e})"

    # ----------------------------------------------------------------
    # HEARTBEAT / LOGGING
    # ----------------------------------------------------------------
    def heartbeat(self):
        if not self.jwt: return False
        try:
            payload = {
                "device_id": self.device_id,
                "status": "active",
                "version": AGENT_VERSION,
                "username": self.operator_username,
                "asset_name": self.asset_name,
            }
            resp = self.session.post(f"{AGENT_API_URL}/heartbeat", headers=self._auth_headers(), json=payload, timeout=5)
            self.last_server_status = resp.status_code
            
            # 5xx = Server is down/restarting. Treat as "Offline" (None)
            if resp.status_code >= 500:
                return None
                
            data = self._parse_server_payload(resp)
            if self._handle_unlinked_response(resp, data):
                return "unlinked"
            # If 401/403, return False to increment safety latch
            if resp.status_code in {401, 403}:
                if resp.status_code == 403:
                    logging.warning(
                        "[HEARTBEAT] License policy rejected heartbeat: %s",
                        self.license_reason or "inactive license",
                    )
                return False
                
            return self._is_acknowledged_response(resp)
        except (requests.exceptions.ConnectionError, requests.exceptions.Timeout):
            return None  # None = offline/transient, False = server rejected auth
        except Exception:
            return None # Treat unknown errors as transient to be safe

    def check_license_reactivation(self, force=False):
        """Polls backend for license reactivation using license-status only."""
        if not self.jwt:
            return False
        if self.license_active:
            return True
        try:
            logging.info("[LICENSE] Recheck sent (expired mode) via /license-status.")
            resp = self.session.get(
                f"{AGENT_API_URL}/license-status",
                headers=self._auth_headers(),
                timeout=8,
            )
            self.last_server_status = resp.status_code
            logging.info(
                "[LICENSE] Recheck response status=%s (endpoint=/license-status).",
                resp.status_code,
            )

            data = self._parse_server_payload(resp)
            if self._handle_unlinked_response(resp, data):
                return "unlinked"
            if self.license_active:
                logging.info("[LICENSE] Recheck result: renewed (active=true).")
                return True
            logging.info("[LICENSE] Recheck result: still inactive.")
            return False
        except (requests.exceptions.ConnectionError, requests.exceptions.Timeout):
            logging.warning("[LICENSE] Recheck failed: backend unreachable during expired mode.")
            return None
        except Exception:
            logging.warning("[LICENSE] Recheck failed: unexpected error during expired mode.")
            return False

    def log_event(self, event_type, details):
        if not self.jwt or not self.license_active: return False
        payload = {
            "device_id": self.device_id,
            "username": self.operator_username,
            "event_type": event_type,
            "details": details,
        }
        try:
            resp = self.session.post(f"{AGENT_API_URL}/log", headers=self._auth_headers(), json=payload, timeout=5)
            self.last_server_status = resp.status_code
            data = self._parse_server_payload(resp)
            if self._handle_unlinked_response(resp, data):
                return False
            if self._is_acknowledged_response(resp):
                self._clear_queued_sync_requests()
                return True
            if not self.license_active:
                return False
            self._enqueue_offline("POST", f"{AGENT_API_URL}/log", {
                "device_id": self.device_id,
                "username": self.operator_username,
                "event_type": event_type,
                "details": {**details, "original_timestamp": datetime.datetime.now().isoformat()},
            })
            return False
        except (requests.exceptions.ConnectionError, requests.exceptions.Timeout):
            self._enqueue_offline("POST", f"{AGENT_API_URL}/log", {
                "device_id": self.device_id,
                "username": self.operator_username,
                "event_type": event_type,
                "details": {**details, "original_timestamp": datetime.datetime.now().isoformat()},
            })
            return False
        except Exception:
            return False

    def verify_kill(self, password):
        if not self.jwt:
            logging.warning("Kill verification rejected: Agent has no active authenticated session.")
            return False
        try:
            payload = {"device_id": self.device_id, "password": password}
            resp = self.session.post(f"{AGENT_API_URL}/verify-kill", headers=self._auth_headers(), json=payload, timeout=10)
            if resp.ok and resp.json().get("success"):
                return True
            logging.warning("Kill verification denied by backend server.")
            return False
        except Exception as e:
            logging.error(f"Verify kill error: {e}")
            return False

    def get_dashboard_stats(self):
        if not self.jwt: return None
        try:
            resp = self.session.get(f"{AGENT_API_URL}/metrics", headers=self._auth_headers(), timeout=10)
            data = self._parse_json_payload(resp)
            if self._handle_unlinked_response(resp, data):
                return "unlinked"
            if resp.ok:
                return data
            return None
        except Exception as e:
            logging.error(f"Failed to fetch dashboard stats: {e}")
            return None

    def get_asset_info(self):
        if not self.jwt:
            cached = self._load_dashboard_cache()
            if cached:
                data = cached.get("data", {})
                data["from_cache"] = True
                return data
            return None
        try:
            resp = self.session.get(f"{AGENT_API_URL}/info", headers=self._auth_headers(), timeout=10)
            data = self._parse_json_payload(resp)
            if self._handle_unlinked_response(resp, data):
                return "unlinked"
            if resp.ok:
                asset_data = data.get("data")
                if asset_data:
                    self._save_dashboard_cache({"data": asset_data})
                    team_payload = asset_data.get("teamInfo") or asset_data
                    if isinstance(team_payload, dict) and (team_payload.get("teamName") or team_payload.get("organizationName")):
                        self._update_team_info_from_payload(team_payload)
                return asset_data
            
            # Fallback to cache on server error
            cached = self._load_dashboard_cache()
            if cached:
                data = cached.get("data", {})
                data["from_cache"] = True
                return data
            return None
        except (ConnectionResetError, ConnectionAbortedError, OSError) as e:
            logging.warning(f"[TRANSIENT] Asset info fetch lost connection (will retry next cycle): {e}")
            cached = self._load_dashboard_cache()
            if cached:
                data = cached.get("data", {})
                data["from_cache"] = True
                return data
            return None
        except Exception as e:
            logging.error(f"Failed to fetch asset info: {e}")
            cached = self._load_dashboard_cache()
            if cached:
                data = cached.get("data", {})
                data["from_cache"] = True
                return data
            return None

    def _save_dashboard_cache(self, data):
        path = _state_path(self.base_dir, "dashboard_cache.dat")
        try:
            serialized = json.dumps(data).encode("utf-8")
            encrypted = encrypt_data(serialized, "dashboard_cache")
            if encrypted:
                with open(path, "wb") as f:
                    f.write(encrypted)
                _make_macos_shared_file(path)
        except Exception:
            pass

    def _load_dashboard_cache(self):
        path = _state_path(self.base_dir, "dashboard_cache.dat")
        if not os.path.exists(path):
            return None
        try:
            with open(path, "rb") as f:
                raw = f.read()
            decrypted = decrypt_data(raw, "dashboard_cache")
            if decrypted:
                return json.loads(decrypted.decode("utf-8"))
        except Exception:
            pass
        return None

    def _save_asset_info(self, asset_info):
        path = _state_path(self.base_dir, "asset_info.json")
        try:
            serialized = json.dumps(asset_info, indent=4).encode("utf-8")
            encrypted = encrypt_data(serialized, "asset_info")
            data_to_write = encrypted if encrypted else serialized
            with open(path, "wb") as f:
                f.write(data_to_write)
            _make_macos_shared_file(path)
        except Exception as e:
            logging.error(f"Failed to save asset info: {e}")

    def _load_asset_info(self):
        path = _state_path(self.base_dir, "asset_info.json")
        if not os.path.exists(path):
            return None
        try:
            with open(path, "rb") as f:
                raw = f.read()
            decrypted = decrypt_data(raw, "asset_info")
            if decrypted:
                return json.loads(decrypted.decode("utf-8"))
            return json.loads(raw.decode("utf-8"))
        except Exception:
            return None

    def get_detailed_stats(self):
        """High-fidelity stats for the new Dashboard GUI."""
        if not self.jwt: return None
        try:
            # We use the /metrics endpoint which returns the full stats object
            resp = self.session.get(f"{AGENT_API_URL}/metrics", headers=self._auth_headers(), timeout=10)
            data = self._parse_json_payload(resp)
            if self._handle_unlinked_response(resp, data):
                return None
            if resp.ok and data.get("success"):
                return data
            return None
        except Exception as e:
            logging.error(f"Failed to fetch detailed stats: {e}")
            return None

# ============================================================================

# ---------------------------------------------------------------------------
# Path Resolution: Works for both raw Python AND Nuitka-compiled .exe
# Nuitka does NOT set sys.frozen — it uses __compiled__ at module level.
# For --onefile, sys.executable points to the .exe, but we can also check sys.argv[0]
# ---------------------------------------------------------------------------
def get_exe_path():
    """Returns the absolute path to the current executable."""
    # 1. PyInstaller onefile: _MEIPASS is set to the temp extraction dir.
    #    sys.argv[0] is the real outer binary — always prefer it here.
    if getattr(sys, 'frozen', False) and hasattr(sys, '_MEIPASS'):
        return os.path.abspath(sys.argv[0])

    # 2. Try Nuitka's original argv0 first (most robust for onefile)
    try:
        if "__compiled__" in globals():
            orig = getattr(__compiled__, "original_argv0", None)
            if orig:
                return os.path.abspath(orig)
    except Exception:
        pass

    # 3. Try sys.modules['__main__'] __compiled__ original_argv0
    try:
        main_mod = sys.modules.get('__main__')
        compiled_obj = getattr(main_mod, '__compiled__', None)
        if compiled_obj:
            orig = getattr(compiled_obj, "original_argv0", None)
            if orig:
                return os.path.abspath(orig)
    except Exception:
        pass

    # 4. Fallback to sys.argv[0] if it looks like an executable (and is NOT a temp extraction folder)
    if sys.argv[0]:
        argv0_abs = os.path.abspath(sys.argv[0])
        # Reject PyInstaller onefile temp extraction paths (/tmp/onefile_* or Windows %TEMP%\onefile_*)
        is_pyinstaller_temp = (
            "/tmp/onefile_" in argv0_abs.replace("\\", "/")
            or "\\Temp\\onefile_" in argv0_abs
            or "\\tmp\\onefile_" in argv0_abs.lower()
        )
        is_zerowatch_temp = (
            "ZeroWatch/extracted" in argv0_abs.replace("\\", "/")
            or "ZeroWatch\\extracted" in argv0_abs
        )
        if (argv0_abs.endswith('.exe') or not argv0_abs.endswith('.py')) and not is_pyinstaller_temp and not is_zerowatch_temp:
            return argv0_abs

    # 5. Fallback to sys.executable if compiled
    if "__compiled__" in globals():
        return os.path.abspath(sys.executable)

    # 6. Ultimate fallback to __file__
    return os.path.abspath(__file__)



def get_base_dir():
    """Returns the directory where the executable (or .py script) lives on disk."""
    exe_path = get_exe_path()
    is_temp_path = "ZeroWatch/extracted" in exe_path.replace("\\", "/") or "ZeroWatch\\extracted" in exe_path
    if is_temp_path:
        # Fallback to sys.argv[0] dir
        if sys.argv[0]:
            argv0_dir = os.path.dirname(os.path.abspath(sys.argv[0]))
            if "ZeroWatch/extracted" not in argv0_dir.replace("\\", "/") and "ZeroWatch\\extracted" not in argv0_dir:
                return argv0_dir
        # Fallback to current working directory
        return os.getcwd()
    return os.path.dirname(exe_path)

# LOG_FILE is initialized in _configure_logging() during module import.

    def _load_asset_info(self):
        path = _state_path(self.base_dir, "asset_info.json")
        if not os.path.exists(path):
            return None
        try:
            with open(path, "rb") as f:
                raw = f.read()
            decrypted = decrypt_data(raw, "asset_info")
            if decrypted:
                return json.loads(decrypted.decode("utf-8"))
            return json.loads(raw.decode("utf-8"))
        except Exception:
            return None

# ============================================================================
# MODULE 1: BOOTSTRAP — Single Instance Mutex
# ============================================================================

def _windows_create_permissive_mutex(mutex_name: str, initial_owner: bool = True):
    """Create or probe a named Windows kernel mutex with a NULL DACL.
    
    A NULL DACL in the security descriptor explicitly grants access to ALL callers
    regardless of integrity level (Medium, High/Admin, SYSTEM). This ensures that
    non-elevated processes and elevated processes can detect each other without
    failing with ERROR_ACCESS_DENIED (5).
    Returns (handle, last_error).
    """
    if sys.platform != "win32":
        return None, 0

    class _SECURITY_ATTRIBUTES(ctypes.Structure):
        _fields_ = [
            ("nLength", ctypes.c_ulong),
            ("lpSecurityDescriptor", ctypes.c_void_p),
            ("bInheritHandle", ctypes.c_int),
        ]

    try:
        sd = (ctypes.c_byte * 64)()
        ctypes.windll.advapi32.InitializeSecurityDescriptor(ctypes.byref(sd), 1)
        ctypes.windll.advapi32.SetSecurityDescriptorDacl(ctypes.byref(sd), True, None, False)
        sa = _SECURITY_ATTRIBUTES()
        sa.nLength = ctypes.sizeof(_SECURITY_ATTRIBUTES)
        sa.lpSecurityDescriptor = ctypes.addressof(sd)
        sa.bInheritHandle = False
        h = ctypes.windll.kernel32.CreateMutexW(ctypes.byref(sa), initial_owner, mutex_name)
        err = ctypes.windll.kernel32.GetLastError()
        return h, err
    except Exception:
        h = ctypes.windll.kernel32.CreateMutexW(None, initial_owner, mutex_name)
        err = ctypes.windll.kernel32.GetLastError()
        return h, err


def enforce_single_instance():
    """
    Claims a named Windows kernel mutex or POSIX lock file. If one already exists from another 
    running instance, this process exits silently.
    """
    if sys.platform != "win32":
        import fcntl
        lock_path = _daemon_lock_path(get_base_dir())
        os.makedirs(os.path.dirname(lock_path), exist_ok=True)
        try:
            f = open(lock_path, "w")
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
            f.write(str(os.getpid()))
            f.flush()
            return f
        except (BlockingIOError, PermissionError):
            logging.info("Another instance is already running. Exiting silently.")
            sys.exit(0)

    mutex, last_err = _windows_create_permissive_mutex(MUTEX_NAME, True)
    if not mutex or last_err in (183, 5):  # 183=ERROR_ALREADY_EXISTS, 5=ERROR_ACCESS_DENIED
        if mutex:
            ctypes.windll.kernel32.CloseHandle(mutex)
        logging.info("Another instance is already running (err=%s). Exiting silently.", last_err)
        sys.exit(0)
    return mutex  # MUST keep reference alive — releasing frees the mutex


def enforce_single_daemon_instance():
    """
    Claims the daemon-specific named Windows kernel mutex or POSIX lock file.
    If a background daemon is already running, this process exits silently.
    """
    if sys.platform != "win32":
        import fcntl
        lock_path = _daemon_lock_path(get_base_dir())
        os.makedirs(os.path.dirname(lock_path), exist_ok=True)
        try:
            f = open(lock_path, "w")
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
            f.write(str(os.getpid()))
            f.flush()
            return f
        except (BlockingIOError, PermissionError):
            logging.info("Another daemon instance is already running. Exiting silently.")
            sys.exit(0)

    start_wait = time.monotonic()
    while True:
        mutex, last_err = _windows_create_permissive_mutex(DAEMON_MUTEX_NAME, True)
        if mutex and last_err not in (183, 5):  # Successfully acquired without collision
            return mutex
        if mutex:
            ctypes.windll.kernel32.CloseHandle(mutex)
        if time.monotonic() - start_wait >= 5.0:
            logging.info("Another daemon instance is already running (err=%s). Exiting silently.", last_err)
            sys.exit(0)
        time.sleep(0.5)


# ============================================================================
# MODULE 2: FINGERPRINT — Device Identity & UID Generation
# ============================================================================

def _read_reg_key(key_path, value_name, hive=None):
    """Safely reads a string registry value. Spawns zero subprocesses."""
    if winreg is None:
        return None
    if hive is None:
        hive = winreg.HKEY_LOCAL_MACHINE
    try:
        key = winreg.OpenKey(hive, key_path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY)
        value, _ = winreg.QueryValueEx(key, value_name)
        winreg.CloseKey(key)
        return str(value).strip()
    except Exception:
        return None

def _read_reg_subkeys(key_path, hive=None):
    """Enumerates subkeys of a registry key. Spawns zero subprocesses."""
    if winreg is None:
        return []
    if hive is None:
        hive = winreg.HKEY_LOCAL_MACHINE
    subkeys = []
    try:
        key = winreg.OpenKey(hive, key_path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY)
        num_subkeys, _, _ = winreg.QueryInfoKey(key)
        for i in range(num_subkeys):
            try:
                subkeys.append(winreg.EnumKey(key, i))
            except OSError:
                pass
        winreg.CloseKey(key)
    except Exception:
        pass
    return subkeys

class MEMORYSTATUSEX(ctypes.Structure):
    _fields_ = [
        ("dwLength", ctypes.c_ulong),
        ("dwMemoryLoad", ctypes.c_ulong),
        ("ullTotalPhys", ctypes.c_uint64),
        ("ullAvailPhys", ctypes.c_uint64),
        ("ullTotalPageFile", ctypes.c_uint64),
        ("ullAvailPageFile", ctypes.c_uint64),
        ("ullTotalVirtual", ctypes.c_uint64),
        ("ullAvailVirtual", ctypes.c_uint64),
        ("ullAvailExtendedVirtual", ctypes.c_uint64),
    ]

def get_total_ram_bytes():
    """Gets total physical RAM in bytes directly via Win32 API. Spawns zero subprocesses."""
    try:
        stat = MEMORYSTATUSEX()
        stat.dwLength = ctypes.sizeof(stat)
        if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):
            return stat.ullTotalPhys
    except Exception:
        pass
    return 0

def get_gpus_info():
    """Reads GPU devices from Registry display class. Spawns zero subprocesses."""
    gpus = []
    class_path = r"SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}"
    subkeys = _read_reg_subkeys(class_path)
    for sub in subkeys:
        if sub.isdigit():
            path = f"{class_path}\\{sub}"
            name = _read_reg_key(path, "DriverDesc")
            if name:
                vram_raw = _read_reg_key(path, "HardwareInformation.MemorySize")
                vram_bytes = None
                if vram_raw and vram_raw.isdigit():
                    vram_bytes = str(vram_raw)
                driver_version = _read_reg_key(path, "DriverVersion")
                provider = _read_reg_key(path, "ProviderName")
                gpus.append({
                    "name": name,
                    "vram_bytes": vram_bytes or "Unknown",
                    "driver_version": driver_version or "Unknown",
                    "chipset": provider or "Unknown"
                })
    if not gpus:
        gpus.append({
            "name": "Standard Display Adapter",
            "vram_bytes": "Unknown",
            "driver_version": "Unknown",
            "chipset": "Unknown"
        })
    return gpus

def get_disks_info():
    """Reads disk model names from Registry. Spawns zero subprocesses."""
    disks = []
    try:
        scsi_path = r"SYSTEM\CurrentControlSet\Enum\SCSI"
        devices = _read_reg_subkeys(scsi_path)
        for dev in devices:
            instance_path = f"{scsi_path}\\{dev}"
            instances = _read_reg_subkeys(instance_path)
            for inst in instances:
                full_path = f"{instance_path}\\{inst}"
                friendly_name = _read_reg_key(full_path, "FriendlyName")
                mfg = _read_reg_key(full_path, "Mfg")
                if friendly_name:
                    disks.append({
                        "Model": friendly_name,
                        "Manufacturer": mfg or "Unknown",
                        "Size": "Unknown",
                        "InterfaceType": "SCSI"
                    })
    except Exception:
        pass
    if not disks:
        disks.append({
            "Model": "System Disk",
            "Manufacturer": "Generic",
            "Size": "Unknown",
            "InterfaceType": "SATA/NVMe"
        })
    return disks

def get_sound_devices():
    """Reads sound devices from Registry. Spawns zero subprocesses."""
    devices = []
    class_path = r"SYSTEM\CurrentControlSet\Control\Class\{4d36e96c-e325-11ce-bfc1-08002be10318}"
    subkeys = _read_reg_subkeys(class_path)
    for sub in subkeys:
        if sub.isdigit():
            path = f"{class_path}\\{sub}"
            name = _read_reg_key(path, "DriverDesc")
            provider = _read_reg_key(path, "ProviderName")
            if name:
                devices.append({
                    "Name": name,
                    "Manufacturer": provider or "Unknown"
                })
    return devices

def get_printers():
    """Reads configured printers from Registry. Spawns zero subprocesses."""
    printers = []
    path = r"SYSTEM\CurrentControlSet\Control\Print\Printers"
    subkeys = _read_reg_subkeys(path)
    for sub in subkeys:
        printers.append({
            "Name": sub,
            "DriverName": "Unknown",
            "PortName": "Unknown"
        })
    return printers

def get_bios_info():
    """Reads BIOS details from Registry. Spawns zero subprocesses."""
    path = r"HARDWARE\DESCRIPTION\System\BIOS"
    return {
        "manufacturer": _read_reg_key(path, "BIOSVendor") or "Unknown",
        "name": _read_reg_key(path, "BIOSVersion") or "Unknown",
        "serial": "ANONYMIZED",
        "version": _read_reg_key(path, "BIOSReleaseDate") or "Unknown"
    }

def get_motherboard_info():
    """Reads Motherboard details from Registry. Spawns zero subprocesses."""
    path = r"HARDWARE\DESCRIPTION\System\BIOS"
    return {
        "manufacturer": _read_reg_key(path, "BaseBoardManufacturer") or "Unknown",
        "product": _read_reg_key(path, "BaseBoardProduct") or "Unknown",
        "serial": "ANONYMIZED",
        "version": "Unknown"
    }

def get_os_info():
    """Reads OS version information from Registry. Spawns zero subprocesses."""
    path = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"
    caption = _read_reg_key(path, "ProductName")
    if not caption:
        caption = "Windows"
    version = _read_reg_key(path, "DisplayVersion") or "Unknown"
    build = _read_reg_key(path, "CurrentBuild") or "Unknown"
    arch = "64-bit" if sys.maxsize > 2**32 else "32-bit"
    return {
        "caption": caption,
        "version": version,
        "build": build,
        "arch": arch
    }

def get_mac_address():
    """Generates a formatted MAC address string using standard library."""
    mac_num = hex(uuid.getnode()).replace('0x', '').upper()
    mac_num = mac_num.zfill(12)
    mac = '-'.join(mac_num[i: i + 2] for i in range(0, 11, 2))
    return mac

def get_machine_guid():
    """Fetches the Windows Machine GUID from the registry."""
    try:
        key = winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Cryptography",
            0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY
        )
        value, _ = winreg.QueryValueEx(key, "MachineGuid")
        winreg.CloseKey(key)
        return str(value).strip()
    except Exception:
        return "UNAVAILABLE"

def get_disk_serial():
    try:
        import wmi
        c = wmi.WMI()
        return c.Win32_DiskDrive()[0].SerialNumber.strip()
    except Exception:
        pass
    return "UNKNOWN_DISK_SERIAL"

def collect_fingerprint():
    """
    Collects a comprehensive device fingerprint from multiple hardware layers.
    Returns a dict with all hardware identifiers and a deterministic computed Device ID.
    """
    if sys.platform != "win32":
        try:
            from platforms import PlatformFactory
            plat = PlatformFactory.create()
            fp = plat.hardware_collector.collect_fingerprint()
            if isinstance(fp, dict) and "device_id" not in fp:
                fp["device_id"] = plat.hardware_collector.generate_device_id(fp)
            return fp
        except Exception as exc:
            logging.error(f"WSL/Linux fingerprint collection failed: {exc}")
            return {
                "bios_serial":        "UNAVAILABLE",
                "bios_uuid":          "UNAVAILABLE",
                "motherboard_serial": "UNAVAILABLE",
                "motherboard_product": "UNAVAILABLE",
                "cpu_id":             "UNAVAILABLE",
                "os_serial":          "UNAVAILABLE",
                "machine_guid":       "UNAVAILABLE",
                "mac_address":        get_mac_address(),
                "mac_addresses":      [get_mac_address()],
                "disk_serial":        "UNAVAILABLE",
                "collected_at":       datetime.datetime.now().isoformat(),
                "agent_version":      AGENT_VERSION,
                "device_id":          "0fea5a130097afd6ed65c3b02bfeac0104fe92fbfa5a0d596f7572d4c5a18ff1", # Fallback device id
            }

    import wmi
    try:
        c = wmi.WMI()
    except Exception:
        c = None

    def _get_wmi_val(obj_func, attr):
        if c:
            try:
                objs = obj_func()
                if objs:
                    return str(getattr(objs[0], attr)).strip()
            except Exception:
                pass
        return None

    # 1. Read raw values using WMI with fallback to Registry
    raw_bios_serial = _get_wmi_val(lambda: c.Win32_BIOS(), "SerialNumber") or _clean_hw(_read_reg_key(r"HARDWARE\DESCRIPTION\System\BIOS", "SystemSerialNumber")) or "UNAVAILABLE"
    raw_bios_uuid = _get_wmi_val(lambda: c.Win32_ComputerSystemProduct(), "UUID") or _clean_hw(_read_reg_key(r"SYSTEM\CurrentControlSet\Control\SystemInformation", "SystemUUID")) or "UNAVAILABLE"
    raw_motherboard_serial = _get_wmi_val(lambda: c.Win32_BaseBoard(), "SerialNumber") or _clean_hw(_read_reg_key(r"HARDWARE\DESCRIPTION\System\BIOS", "BaseBoardSerialNumber")) or "UNAVAILABLE"
    raw_cpu_id = _get_wmi_val(lambda: c.Win32_Processor(), "ProcessorId") or _clean_hw(_read_reg_key(r"HARDWARE\DESCRIPTION\System\CentralProcessor\0", "Identifier")) or "UNAVAILABLE"
    machine_guid = get_machine_guid()

    raw_fp = {
        "bios_serial": raw_bios_serial,
        "bios_uuid": raw_bios_uuid,
        "cpu_id": raw_cpu_id,
        "machine_guid": machine_guid,
        "motherboard_serial": raw_motherboard_serial
    }
    device_id = generate_device_id(raw_fp)

    fp = {
        "bios_serial":        raw_bios_serial,
        "bios_uuid":          raw_bios_uuid,
        "motherboard_serial": raw_motherboard_serial,
        "motherboard_product":_clean_hw(_read_reg_key(r"HARDWARE\DESCRIPTION\System\BIOS", "BaseBoardProduct")) or "UNAVAILABLE",
        "cpu_id":             raw_cpu_id,
        "os_serial":          _clean_hw(_read_reg_key(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "ProductId")) or "UNAVAILABLE",
        "machine_guid":       machine_guid,
        "mac_address":        get_mac_address(),
        "mac_addresses":      [get_mac_address()],
        "disk_serial":        get_disk_serial(),
        "collected_at":       datetime.datetime.now().isoformat(),
        "agent_version":      AGENT_VERSION,
        "device_id":          device_id,
    }

    return fp

def generate_device_id(fingerprint):
    """
    Creates a deterministic SHA-256 hash from the 5 most stable hardware identifiers.
    """
    STABLE_KEYS = ["bios_serial", "bios_uuid", "cpu_id", "machine_guid", "motherboard_serial"]
    combined = "|".join(
        str(fingerprint.get(k, "X")).strip().upper()
        for k in sorted(STABLE_KEYS)
    )
    return "SAGT-" + hashlib.sha256(combined.encode()).hexdigest().upper()[:32]


# ============================================================================
# MODULE 3: INVENTORY — Software & Hardware Enumeration
# ============================================================================

def _reg_val(key_handle, value_name):
    """Safely reads a single registry value, returns empty string on failure."""
    try:
        return str(winreg.QueryValueEx(key_handle, value_name)[0]).strip()
    except Exception:
        return ""


def _utc_now_iso():
    return datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat()


def _parse_registry_install_date(raw_value):
    """Parse Windows uninstall key dates to ISO-8601 UTC where possible."""
    raw = str(raw_value or "").strip()
    if not raw:
        return {
            "iso": None,
            "raw": "",
            "source": "missing",
            "confidence": "none",
        }

    # Common Windows uninstall format: YYYYMMDD
    if len(raw) == 8 and raw.isdigit():
        try:
            parsed = datetime.datetime.strptime(raw, "%Y%m%d")
            parsed = parsed.replace(tzinfo=datetime.timezone.utc)
            return {
                "iso": parsed.replace(microsecond=0).isoformat(),
                "raw": raw,
                "source": "registry_yyyymmdd",
                "confidence": "high",
            }
        except ValueError:
            pass

    # Handle unix timestamps sometimes found in custom uninstallers.
    if raw.isdigit():
        try:
            ts_num = int(raw)
            if ts_num > 0:
                if len(raw) >= 13:
                    parsed = datetime.datetime.fromtimestamp(ts_num / 1000, tz=datetime.timezone.utc)
                    source = "registry_unix_ms"
                else:
                    parsed = datetime.datetime.fromtimestamp(ts_num, tz=datetime.timezone.utc)
                    source = "registry_unix_s"
                return {
                    "iso": parsed.replace(microsecond=0).isoformat(),
                    "raw": raw,
                    "source": source,
                    "confidence": "medium",
                }
        except Exception:
            pass

    # Fallback: attempt ISO/date parsing without forcing local timezone assumptions.
    for fmt in ("%Y-%m-%d", "%Y/%m/%d", "%d-%m-%Y", "%d/%m/%Y"):
        try:
            parsed = datetime.datetime.strptime(raw, fmt).replace(tzinfo=datetime.timezone.utc)
            return {
                "iso": parsed.replace(microsecond=0).isoformat(),
                "raw": raw,
                "source": f"registry_{fmt}",
                "confidence": "medium",
            }
        except ValueError:
            continue

    return {
        "iso": None,
        "raw": raw,
        "source": "unparsed",
        "confidence": "low",
    }

def get_full_software_inventory(base_dir=None, include_filesystem=True):
    """
    Complete software scanner: executes Layer 0 (Registry, Store, drivers, OS)
    and Layer 1 + Layer 2 (PE binaries and manifests across the filesystem).
    """
    try:
        from scanner import ScanOrchestrator
        from platforms import PlatformFactory
        if not base_dir:
            base_dir = get_base_dir()
        platform = PlatformFactory.create(get_installed_software_registry)
        orch = ScanOrchestrator(
            base_dir=base_dir,
            existing_registry_fn=get_installed_software_registry,
            agent_version=AGENT_VERSION,
            software_collector=platform.software_collector,
            binary_inspector=platform.binary_inspector,
            filesystem_walker=platform.filesystem_walker,
        )
        orch.load_snapshot_from_cache()
        return orch.run_full_scan(include_filesystem=include_filesystem)
    except Exception as exc:
        logging.warning("Full software inventory scan fallback to registry: %s", exc)
        return get_installed_software_registry()

def get_installed_software_registry():
    """
    Primary software scanner: reads the Windows Registry Uninstall keys or Linux/macOS package databases.
    """
    if sys.platform != "win32":
        try:
            from platforms import PlatformFactory
            plat = PlatformFactory.create()
            raw_items = plat.software_collector.collect_software()
            results = []
            for item in raw_items:
                if hasattr(item, "to_api_dict"):
                    results.append(item.to_api_dict())
                elif hasattr(item, "to_dict"):
                    results.append(item.to_dict())
                elif isinstance(item, dict):
                    results.append(item)
                else:
                    results.append({
                        "name": getattr(item, "name", ""),
                        "version": getattr(item, "version", ""),
                        "vendor": getattr(item, "vendor", ""),
                        "source": getattr(item, "source", "package"),
                        "category": getattr(item, "category", "software"),
                        "install_date": getattr(item, "install_date", ""),
                        "install_location": getattr(item, "install_location", ""),
                    })
            return results
        except Exception as exc:
            logging.warning("Non-Windows software collection fallback failed: %s", exc)
            return []

    from common.scanner.normalizer import (
        extract_install_location,
        should_filter_registry_entry,
    )

    results = []
    registry_paths = [
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
    ]

    for scope_name, hive in [
        ("machine", winreg.HKEY_LOCAL_MACHINE),
        ("user", winreg.HKEY_CURRENT_USER),
    ]:
        for path in registry_paths:
            try:
                key = winreg.OpenKey(hive, path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY)
                for i in range(winreg.QueryInfoKey(key)[0]):
                    try:
                        sub_name = winreg.EnumKey(key, i)
                        sub = winreg.OpenKey(key, sub_name, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY)
                        name = _reg_val(sub, "DisplayName")
                        if name:
                            publisher = _reg_val(sub, "Publisher")
                            system_component = _reg_val(sub, "SystemComponent")
                            windows_installer = _reg_val(sub, "WindowsInstaller")
                            parent_key_name = _reg_val(sub, "ParentKeyName")
                            release_type = _reg_val(sub, "ReleaseType")

                            skip, filter_reason = should_filter_registry_entry(
                                name=name,
                                publisher=publisher,
                                system_component=system_component,
                                windows_installer=windows_installer,
                                parent_key_name=parent_key_name,
                                release_type=release_type,
                            )
                            if skip:
                                logging.debug(
                                    "[REGISTRY] Filtered internal entry %r (%s)",
                                    name,
                                    filter_reason,
                                )
                                sub.Close()
                                continue

                            install_location = extract_install_location(
                                install_location=_reg_val(sub, "InstallLocation"),
                                display_icon=_reg_val(sub, "DisplayIcon"),
                                uninstall_string=_reg_val(sub, "UninstallString"),
                                quiet_uninstall_string=_reg_val(sub, "QuietUninstallString"),
                            )
                            install_meta = _parse_registry_install_date(
                                _reg_val(sub, "InstallDate")
                            )
                            results.append({
                                "category": "software",
                                "name": name,
                                "vendor": publisher,
                                "version": _reg_val(sub, "DisplayVersion"),
                                "install_date": install_meta["iso"],
                                "install_date_raw": install_meta["raw"],
                                "install_date_source": install_meta["source"],
                                "install_date_confidence": install_meta["confidence"],
                                "install_location": install_location,
                                "scope": scope_name,
                                "source": "registry",
                                "last_seen": _utc_now_iso(),
                                "change_type": "initial",
                            })
                        sub.Close()
                    except OSError:
                        pass
                key.Close()
            except OSError:
                pass

    seen = set()
    unique = []
    for app in results:
        ident = (
            f"{app['name'].strip().lower()}::"
            f"{(app.get('version') or '').strip().lower()}::"
            f"{app.get('scope', '')}"
        )
        if ident not in seen:
            seen.add(ident)
            unique.append(app)
    return unique

def get_hardware_inventory():
    """
    Queries registry and ctypes to build a full hardware profile.
    Each item is returned as a flat dict row for CSV export (legacy format).
    Spawns zero subprocesses and anonymizes serial numbers.
    """
    if sys.platform != "win32":
        try:
            from platforms import PlatformFactory
            plat = PlatformFactory.create()
            return plat.hardware_collector.get_hardware_inventory()
        except Exception:
            return []

    results = []

    # 1. CPU
    cpu_name = _read_reg_key(r"HARDWARE\DESCRIPTION\System\CentralProcessor\0", "ProcessorNameString")
    cpu_mfg = _read_reg_key(r"HARDWARE\DESCRIPTION\System\CentralProcessor\0", "VendorIdentifier")
    results.append({
        "category": "cpu",
        "name": cpu_name or "Unknown CPU",
        "vendor": cpu_mfg or "Unknown",
        "version": "",
        "serial_number": "ANONYMIZED",
        "install_date": "",
        "extra_info": json.dumps({"cores": os.cpu_count()}),
        "source": "registry_cpu",
        "last_seen": datetime.datetime.now().isoformat(),
        "change_type": "initial",
    })

    # 2. RAM
    ram_bytes = get_total_ram_bytes()
    results.append({
        "category": "ram",
        "name": "Physical Memory",
        "vendor": "ANONYMIZED",
        "version": "",
        "serial_number": "ANONYMIZED",
        "install_date": "",
        "extra_info": json.dumps({"Capacity": str(ram_bytes)}),
        "source": "ctypes_ram",
        "last_seen": datetime.datetime.now().isoformat(),
        "change_type": "initial",
    })

    # 3. GPU
    for gpu in get_gpus_info():
        results.append({
            "category": "gpu",
            "name": gpu["name"],
            "vendor": gpu["chipset"],
            "version": gpu["driver_version"],
            "serial_number": "ANONYMIZED",
            "install_date": "",
            "extra_info": json.dumps({"vram_bytes": gpu["vram_bytes"]}),
            "source": "registry_gpu",
            "last_seen": datetime.datetime.now().isoformat(),
            "change_type": "initial",
        })

    # 4. Disks
    for disk in get_disks_info():
        results.append({
            "category": "disk",
            "name": disk["Model"],
            "vendor": disk["Manufacturer"],
            "version": "",
            "serial_number": "ANONYMIZED",
            "install_date": "",
            "extra_info": json.dumps({"InterfaceType": disk["InterfaceType"]}),
            "source": "registry_disk",
            "last_seen": datetime.datetime.now().isoformat(),
            "change_type": "initial",
        })

    # 5. Network
    results.append({
        "category": "network",
        "name": "Network Adapter",
        "vendor": "ANONYMIZED",
        "version": "",
        "serial_number": "ANONYMIZED",
        "install_date": "",
        "extra_info": json.dumps({}),
        "source": "uuid_network",
        "last_seen": datetime.datetime.now().isoformat(),
        "change_type": "initial",
    })

    # 6. Motherboard
    mboard = get_motherboard_info()
    results.append({
        "category": "motherboard",
        "name": mboard["product"],
        "vendor": mboard["manufacturer"],
        "version": mboard["version"],
        "serial_number": "ANONYMIZED",
        "install_date": "",
        "extra_info": json.dumps({}),
        "source": "registry_motherboard",
        "last_seen": datetime.datetime.now().isoformat(),
        "change_type": "initial",
    })

    # 7. BIOS
    bios = get_bios_info()
    results.append({
        "category": "bios",
        "name": bios["name"],
        "vendor": bios["manufacturer"],
        "version": bios["version"],
        "serial_number": "ANONYMIZED",
        "install_date": "",
        "extra_info": json.dumps({}),
        "source": "registry_bios",
        "last_seen": datetime.datetime.now().isoformat(),
        "change_type": "initial",
    })

    # 8. OS
    os_info = get_os_info()
    results.append({
        "category": "os",
        "name": os_info["caption"],
        "vendor": "Microsoft",
        "version": os_info["version"],
        "serial_number": "ANONYMIZED",
        "install_date": "",
        "extra_info": json.dumps({"build": os_info["build"], "arch": os_info["arch"]}),
        "source": "registry_os",
        "last_seen": datetime.datetime.now().isoformat(),
        "change_type": "initial",
    })

    # 9. Sound
    for snd in get_sound_devices():
        results.append({
            "category": "sound",
            "name": snd["Name"],
            "vendor": snd["Manufacturer"],
            "version": "",
            "serial_number": "ANONYMIZED",
            "install_date": "",
            "extra_info": json.dumps({}),
            "source": "registry_sound",
            "last_seen": datetime.datetime.now().isoformat(),
            "change_type": "initial",
        })

    # 10. Printer
    for prn in get_printers():
        results.append({
            "category": "printer",
            "name": prn["Name"],
            "vendor": "Generic",
            "version": "",
            "serial_number": "ANONYMIZED",
            "install_date": "",
            "extra_info": json.dumps({}),
            "source": "registry_printer",
            "last_seen": datetime.datetime.now().isoformat(),
            "change_type": "initial",
        })

    return results

def _clean_hw(value):
    """Returns None for missing/unavailable hardware values."""
    if value is None:
        return None
    s = str(value).strip()
    if not s or s.upper() in ("UNAVAILABLE", "N/A", "NONE", "NULL", "TO BE FILLED BY O.E.M.", "DEFAULT STRING"):
        return None
    return s

def get_detailed_hardware_profile():
    """
    Builds a structured hardware profile object matching the backend schema.
    Uses registry and ctypes to prevent subprocess spawns, and anonymizes serial numbers.
    """
    if sys.platform != "win32":
        try:
            from platforms import PlatformFactory
            plat = PlatformFactory.create()
            return plat.hardware_collector.get_detailed_hardware_profile()
        except Exception:
            return {}

    ram_total_bytes = get_total_ram_bytes()
    ram_total_kb = str(ram_total_bytes // 1024) if ram_total_bytes else "0"

    ram_modules = []
    try:
        ram_modules.append({
            "manufacturer": "ANONYMIZED",
            "part_number":  "ANONYMIZED",
            "serial":       "ANONYMIZED",
            "speed_mhz":    "Unknown",
            "capacity_bytes": str(ram_total_bytes),
            "memory_type":  "DDR",
        })
    except Exception:
        pass

    gpus = get_gpus_info()
    os_info = get_os_info()
    bios_info = get_bios_info()
    motherboard_info = get_motherboard_info()

    cpu_name = _clean_hw(_read_reg_key(r"HARDWARE\DESCRIPTION\System\CentralProcessor\0", "ProcessorNameString"))
    cpu_mfg = _clean_hw(_read_reg_key(r"HARDWARE\DESCRIPTION\System\CentralProcessor\0", "VendorIdentifier"))
    logical_proc = os.cpu_count()

    h = {
        "cpu": cpu_name,
        "cpu_details": {
            "cores":               logical_proc,
            "logical_processors":  logical_proc,
            "max_clock_mhz":       "Unknown",
            "manufacturer":        cpu_mfg,
            "processor_id":        "ANONYMIZED",
        },
        "ram": {
            "total_kb": ram_total_kb,
            "total_gb": round((float(ram_total_kb) / (1024 * 1024)), 2) if ram_total_kb != "0" else 0.0,
            "modules": ram_modules,
            "module_count": len(ram_modules),
        },
        "gpu": gpus[0]["name"] if gpus else "Unknown",
        "gpus": gpus,
        "motherboard": motherboard_info,
        "bios": bios_info,
        "os_info": os_info,
        "mac_addresses": ["ANONYMIZED"]
    }
    h["captured_at"] = datetime.datetime.now().isoformat()
    return h

def collect_full_inventory():
    """Combines software and hardware into a single list for CSV export (legacy)."""
    software = get_installed_software_registry()
    hardware = get_hardware_inventory()
    logging.info(f"Inventory: {len(software)} software, {len(hardware)} hardware items")
    return software + hardware


# ============================================================================
# MODULE 4: PROTECTION — Self-Defense Layers
# ============================================================================

def harden_process_acl():
    """
    Denies PROCESS_TERMINATE permission for Everyone on the current process.
    After this, Task Manager's 'End Task' will return ACCESS_DENIED.
    """
    try:
        import win32security
        import ntsecuritycon as con
        import win32api
        import win32con

        handle = win32api.OpenProcess(
            win32con.PROCESS_ALL_ACCESS, False, os.getpid()
        )
        sd = win32security.GetSecurityInfo(
            handle, win32security.SE_KERNEL_OBJECT,
            win32security.DACL_SECURITY_INFORMATION
        )
        dacl = sd.GetSecurityDescriptorDacl()

        everyone = win32security.CreateWellKnownSid(
            win32security.WinWorldSid, None
        )

        dacl.AddAccessDeniedAce(
            win32security.ACL_REVISION,
            getattr(con, "PROCESS_TERMINATE", 0x0001),
            everyone
        )

        win32security.SetSecurityInfo(
            handle, win32security.SE_KERNEL_OBJECT,
            win32security.DACL_SECURITY_INFORMATION,
            None, None, dacl, None
        )
        logging.info("DACL hardening applied — PROCESS_TERMINATE denied for Everyone.")
        return True
    except ImportError:
        logging.warning("pywin32 not available — DACL hardening SKIPPED.")
        return False
    except Exception as e:
        logging.warning(f"DACL hardening failed: {e}")
        return False

def install_ctrl_handler():
    """
    Intercepts Ctrl+C, Ctrl+Break, console close, logoff, and shutdown events.
    Returning True suppresses the default OS kill behavior.
    """
    HandlerRoutine = ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_ulong)

    @HandlerRoutine
    def _ctrl_handler(event):
        CTRL_C = 0; CTRL_BREAK = 1; CTRL_CLOSE = 2; CTRL_LOGOFF = 5; CTRL_SHUTDOWN = 6
        if event in (CTRL_C, CTRL_BREAK, CTRL_CLOSE, CTRL_LOGOFF, CTRL_SHUTDOWN):
            logging.info(f"Console control event {event} intercepted. Suppressing.")
            return True
        return False

    ctypes.windll.kernel32.SetConsoleCtrlHandler(_ctrl_handler, True)
    signal.signal(signal.SIGINT, lambda *_: None)
    signal.signal(signal.SIGTERM, lambda *_: None)
    
    logging.info("Console Ctrl handler and signal handlers installed.")
    return _ctrl_handler

def password_kill_cli():
    """
    Standalone password prompt that runs in its own visible console window.
    Exit code 0 = authorized kill, exit code 1 = denied.
    """
    ensure_interactive_console()
    print()
    print("=" * 62)
    print("  +========================================================+")
    print("  |    SENTINELAGENT - TERMINATION OVERRIDE REQUIRED        |")
    print("  |                                                          |")
    print("  |  An unauthorized attempt to terminate the ZeroWatch      |")
    print("  |  endpoint agent has been detected and blocked.           |")
    print("  |                                                          |")
    print("  |  Enter the administrative kill-code to proceed.          |")
    print("  +========================================================+")
    print("=" * 62)
    print()

    pwd = None
    try:
        pwd = input("  Enter termination password: ")
    except Exception:
        pass

    # Fetch fingerprint purely for device_id
    fingerprint = collect_fingerprint()
    base_dir = get_base_dir()
    hostname = resolve_hostname(base_dir)
    asset_name = resolve_asset_name(base_dir, prompt=False, default_hostname=hostname)
    zw_client = ZeroWatchClient(base_dir, fingerprint['device_id'], hostname, asset_name=asset_name)

    print("\n  [ WAIT ] Verifying kill-code with ZeroWatch Backend...")
    if zw_client.verify_kill(pwd):
        print("  [OK] Authentication successful.")
        print("  [OK] SentinelAgent will terminate in 3 seconds...")
        zw_client.log_event("SHUTDOWN", {"reason": "User provided valid termination key"})
        for i in range(3, 0, -1):
            print(f"      Stopping in {i}...")
            time.sleep(1)
            
        try:
            request_shutdown_signal(base_dir, "watchdog-override")
            unregister_windows_service()
            unregister_task_scheduler()
            unregister_startup_registry()
        except Exception as e:
            logging.error(f"Error during persistent unregistration: {e}")
            
        sys.exit(0)  # Exit code 0 = authorized
    else:
        print("\n  [!!] ERROR: Incorrect kill-code or backend denied access. Access DENIED.")
        print("  [!!] This window will close in 5 seconds. Agent continues running.")
        zw_client.log_event("TERMINATION_ATTEMPT", {"status": "denied"})
        time.sleep(5)
        sys.exit(1)  # Exit code 1 = denied


# ============================================================================
# MODULE 5: PERSISTENCE — Startup Registration
# ============================================================================

def register_startup_registry():
    """Adds SentinelAgent to Run so it starts at every login.

    Tries HKLM first (requires admin) and falls back to HKCU when not elevated.
    """
    if sys.platform != "win32":
        try:
            from platforms import PlatformFactory
            plat = PlatformFactory.create()
            plat.persistence_manager.register_startup(
                get_exe_path(), daemon_args=["--daemon"]
            )
            return
        except Exception as e:
            logging.warning("Linux autostart registration failed: %s", e)
            return

    exe_path = get_exe_path()

    # Try HKLM (requires admin)
    try:
        key = winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            0, winreg.KEY_SET_VALUE
        )
        daemon_cmd = " ".join(_daemon_args())
        winreg.SetValueEx(
            key,
            "SentinelAgent",
            0,
            winreg.REG_SZ,
            f'"{exe_path}" {daemon_cmd}',
        )
        winreg.CloseKey(key)
        logging.info(f"Registry startup registered (HKLM): {exe_path}")
        return
    except Exception as e:
        logging.warning(f"HKLM startup registration failed (likely non-admin): {e}")

    # Fallback to current user run key
    try:
        key = winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            0, winreg.KEY_SET_VALUE
        )
        daemon_cmd = " ".join(_daemon_args())
        winreg.SetValueEx(
            key,
            "SentinelAgent",
            0,
            winreg.REG_SZ,
            f'"{exe_path}" {daemon_cmd}',
        )
        winreg.CloseKey(key)
        logging.info(f"Registry startup registered (HKCU): {exe_path}")
    except Exception as e:
        logging.warning(f"HKCU startup registration failed: {e}")

def register_task_scheduler():
    """Register exactly one per-user daemon task.

    Multiple tasks with different identities create duplicate daemons and
    mixed SQLite ACL ownership. The GUI/daemon pair now has one supervisor.
    """
    if sys.platform != "win32":
        return True
    exe_path = get_exe_path()
    daemon_cmd = " ".join(_daemon_args())
    try:
        # Remove legacy identities before creating the one canonical task.
        for legacy in ("SentinelAgentStartup", "SentinelAgentResume"):
            run_hidden(["schtasks", "/delete", "/tn", legacy, "/f"])
        result = run_hidden([
            "schtasks", "/create", "/tn", "SentinelAgent",
            "/tr", f'"{exe_path}" {daemon_cmd}',
            "/sc", "ONLOGON", "/rl", "HIGHEST", "/f",
        ])
        if result.returncode == 0:
            logging.info("Canonical per-user logon task created.")
            return True
        logging.warning("Task registration failed: %s", result.stderr)
    except Exception as e:
        logging.warning(f"Task Scheduler registration failed: {e}")
    return False


# ============================================================================
# MODULE 5.5: DEEP SYSTEM INTEGRATION — Anti-Deletion & File Protection
# ============================================================================

def protect_agent_files():
    """
    Protects the agent's executable, data files and directory from deletion.
    Uses NTFS ACLs (icacls) to restrict modification to SYSTEM only.
    """
    if sys.platform != "win32":
        return

    base_dir = get_base_dir()
    exe_path = get_exe_path()

    # Files that must be protected
    protected = [exe_path]
    data_files = [
        _state_path(base_dir, "zerowatch_token.dat"),
        _state_path(base_dir, "zw_offline_queue.dat"),
        _fingerprint_json_path(base_dir),
        _state_path(base_dir, "products.csv"),
        _state_path(base_dir, "sentinel_agent.log"),
    ]
    for fp in data_files:
        if os.path.exists(fp):
            protected.append(fp)

    for filepath in protected:
        try:
            # Remove inherited permissions, grant SYSTEM full control
            # and current user full control (F) so the exe can be re-launched.
            # Without Execute permission the user cannot double-click the exe.
            subprocess.run(
                ["icacls", filepath, "/inheritance:r",
                 "/grant:r", "SYSTEM:(F)",
                 "/grant:r", f"{os.environ.get('USERNAME', 'SYSTEM')}:(F)"],
                capture_output=True,
                text=True,
                timeout=5,
                startupinfo=_windows_hidden_startupinfo(),
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
        except Exception as e:
            logging.warning(f"Failed to protect {filepath}: {e}")

    # Also make the token file hidden
    token_file = _state_path(base_dir, "zerowatch_token.dat")
    if os.path.exists(token_file):
        try:
            subprocess.run(["attrib", "+H", "+S", token_file],
                           capture_output=True,
                           text=True,
                           timeout=3,
                           startupinfo=_windows_hidden_startupinfo(),
                           creationflags=subprocess.CREATE_NO_WINDOW)
        except Exception:
            pass

    queue_file = _state_path(base_dir, "zw_offline_queue.dat")
    if os.path.exists(queue_file):
        try:
            subprocess.run(["attrib", "+H", "+S", queue_file],
                           capture_output=True,
                           text=True,
                           timeout=3,
                           startupinfo=_windows_hidden_startupinfo(),
                           creationflags=subprocess.CREATE_NO_WINDOW)
        except Exception:
            pass

    logging.info("Agent file protection applied.")


def register_windows_service():
    """
    Registers SentinelAgent as a Windows service for deeper OS integration.
    Uses sc.exe to create a service entry (runs as LocalSystem).
    """
    exe_path = get_exe_path()
    daemon_cmd = " ".join(_daemon_args())
    if not exe_path.endswith('.exe'):
        return  # Only register compiled executables as services

    try:
        # Check if service already exists
        check = subprocess.run(
            ["sc", "query", "SentinelAgent"],
            capture_output=True,
            text=True,
            timeout=5,
            startupinfo=_windows_hidden_startupinfo(),
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        if check.returncode == 0:
            logging.info("SentinelAgent service already registered.")
            subprocess.run(
                ["sc", "start", "SentinelAgent"],
                capture_output=True,
                text=True,
                timeout=10,
                startupinfo=_windows_hidden_startupinfo(),
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
            return

        result = subprocess.run(
            ["sc", "create", "SentinelAgent",
             "binPath=", f'"{exe_path}" {daemon_cmd}',
             "start=", "auto",
             "DisplayName=", "ZeroWatch SentinelAgent"],
            capture_output=True,
            text=True,
            timeout=10,
            startupinfo=_windows_hidden_startupinfo(),
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        if result.returncode == 0:
            logging.info("SentinelAgent Windows service registered.")
            # Set service description
            subprocess.run(
                ["sc", "description", "SentinelAgent",
                 "ZeroWatch endpoint protection and device monitoring agent."],
                capture_output=True,
                text=True,
                timeout=5,
                startupinfo=_windows_hidden_startupinfo(),
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
            # Set recovery: restart on failure
            subprocess.run(
                ["sc", "failure", "SentinelAgent",
                 "reset=", "86400", "actions=", "restart/60000/restart/60000/restart/60000"],
                capture_output=True,
                text=True,
                timeout=5,
                startupinfo=_windows_hidden_startupinfo(),
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
            subprocess.run(
                ["sc", "config", "SentinelAgent", "start=", "delayed-auto"],
                capture_output=True,
                text=True,
                timeout=5,
                startupinfo=_windows_hidden_startupinfo(),
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
            subprocess.run(
                ["sc", "start", "SentinelAgent"],
                capture_output=True,
                text=True,
                timeout=10,
                startupinfo=_windows_hidden_startupinfo(),
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
        else:
            logging.warning(f"Service registration failed: {result.stderr}")
    except Exception as e:
        logging.warning(f"Service registration failed: {e}")


def unregister_windows_service():
    """Removes the SentinelAgent Windows service."""
    try:
        subprocess.run(
            ["sc", "stop", "SentinelAgent"],
            capture_output=True,
            text=True,
            timeout=10,
            startupinfo=_windows_hidden_startupinfo(),
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        subprocess.run(
            ["sc", "delete", "SentinelAgent"],
            capture_output=True,
            text=True,
            timeout=10,
            startupinfo=_windows_hidden_startupinfo(),
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        logging.info("SentinelAgent Windows service removed.")
    except Exception as e:
        logging.warning(f"Service removal failed: {e}")

def is_inventory_scan_enabled():
    if sys.platform == "darwin":
        path = os.path.join(_secure_state_dir(get_base_dir()), "inventory_scan_enabled")
        try:
            with open(path, "r", encoding="utf-8") as handle:
                return handle.read().strip() != "0"
        except OSError:
            return True
    try:
        import winreg
        key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Zerowatch\Agent", 0, winreg.KEY_READ)
        val, _ = winreg.QueryValueEx(key, "InventoryScan")
        winreg.CloseKey(key)
        return val == 1
    except Exception:
        return True # Default to True

def set_inventory_scan_enabled(enabled):
    if sys.platform == "darwin":
        value = "1" if enabled else "0"
        script = (
            'do shell script "mkdir -p \'/Library/Application Support/ZeroWatch/state\'; '
            'printf \'%s\' ' + value + ' > \'/Library/Application Support/ZeroWatch/state/inventory_scan_enabled\'; '
            'chmod 644 \'/Library/Application Support/ZeroWatch/state/inventory_scan_enabled\'" '
            'with administrator privileges'
        )
        try:
            result = subprocess.run(
                ["/usr/bin/osascript", "-e", script],
                capture_output=True, text=True, timeout=60,
            )
            if result.returncode == 0:
                logging.info("macOS inventory setting updated with administrator authorization: %s", value)
                return True
            logging.error("macOS inventory setting authorization failed: %s", result.stderr.strip())
        except (OSError, subprocess.TimeoutExpired) as exc:
            logging.error("macOS inventory setting authorization failed: %s", exc)
        return False
    try:
        import winreg
        try:
            winreg.CreateKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Zerowatch")
        except Exception:
            pass
        key = winreg.CreateKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Zerowatch\Agent")
        winreg.SetValueEx(key, "InventoryScan", 0, winreg.REG_DWORD, 1 if enabled else 0)
        winreg.CloseKey(key)
    except Exception as e:
        logging.error(f"Failed to set InventoryScan registry: {e}")


def is_auto_start_enabled():
    """Check whether the agent has an active startup entry in the Registry Run key.

    Uses the canonical value name 'SentinelAgent' (matches register_startup_registry)
    and checks both HKLM and HKCU.
    """
    if sys.platform == "darwin":
        try:
            from platforms import PlatformFactory
            return PlatformFactory.create().persistence_manager.is_persistence_active()
        except Exception:
            return False
    if sys.platform != "win32":
        return True

    for hive in (winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER):
        try:
            key = winreg.OpenKey(hive, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", 0, winreg.KEY_READ)
            winreg.QueryValueEx(key, "SentinelAgent")
            winreg.CloseKey(key)
            return True
        except Exception:
            pass
    return False

def set_auto_start_enabled(enabled):
    """Enable or disable agent startup via the canonical persistence functions.

    Delegates to register_startup_registry() / unregister_startup_registry()
    so the registry value name ('SentinelAgent'), exe path resolution, and
    daemon arguments are always consistent.
    """
    if sys.platform == "darwin":
        try:
            from platforms import PlatformFactory
            manager = PlatformFactory.create().persistence_manager
            if enabled:
                result = manager.register_startup_authorized(
                    get_exe_path(), daemon_args=["--daemon"]
                )
            else:
                result = manager.unregister_startup_authorized()
            logging.info("macOS LaunchDaemon setting updated with administrator authorization: %s", result)
            return result
        except Exception as exc:
            logging.error("macOS LaunchDaemon authorization failed: %s", exc)
            return False
    try:
        if enabled:
            register_startup_registry()
        else:
            unregister_startup_registry()
    except Exception as e:
        logging.error(f"Failed to set auto start registry: {e}")


# ============================================================================
# MODULE 6: WATCHER — Change Detection (Safe Registry Polling)
# ============================================================================

def _comparable_hardware_profile(hw):
    """Strip volatile capture timestamp before hashing or diffing hardware."""
    if not isinstance(hw, dict):
        return {}
    return {k: v for k, v in hw.items() if k != "captured_at"}


def monitor_system_changes(base_dir, fingerprint, zw_client, orchestrator=None):
    """
    Background thread that polls every MONITOR_INTERVAL seconds.
    Detects software installs/uninstalls/updates AND hardware profile changes.
    Sends only deltas to the backend (no CSV, no full sync).

    When an orchestrator is provided (normal path), software delta is
    computed via orchestrator.run_registry_delta() which covers the
    Uninstall hive, Windows Store apps, and active drivers.

    When orchestrator is None (fallback / import failure), the original
    registry-only snapshot logic is used unchanged.
    """
    # ── Software snapshot initialisation ──────────────────────────────────
    # When using the orchestrator the snapshot is maintained inside it.
    # When falling back, we keep the local dict for diffing.
    if orchestrator is None:
        last_sw_snapshot = {
            f"{s['name']}::{s['version']}": s
            for s in get_installed_software_registry()
        }
    else:
        last_sw_snapshot = {}  # unused in orchestrator path

    # ── Hardware snapshot (shared by both paths) ───────────────────────────
    last_hardware_profile = get_detailed_hardware_profile()
    last_hardware_hash = hashlib.sha256(
        json.dumps(_comparable_hardware_profile(last_hardware_profile), sort_keys=True, default=str).encode("utf-8")
    ).hexdigest()
    # Hardware changes at most when hardware is physically swapped —
    # checking every 60s was wasteful.  15 minutes is more than sufficient.
    _HW_CHECK_INTERVAL = 900  # seconds
    last_hw_check_time = time.time()

    while True:
        try:
            time.sleep(MONITOR_INTERVAL)

            if not is_inventory_scan_enabled():
                continue

            # ── Software delta ─────────────────────────────────────────────
            if orchestrator is not None:
                # Orchestrator path: covers registry + Store + drivers.
                # Returns (added_list, removed_list) as API-ready dicts.
                sw_added_list, sw_removed_list = orchestrator.run_registry_delta()
                sw_added   = sw_added_list    # already tagged change_type="added"
                sw_removed = sw_removed_list  # already tagged change_type="removed"
            else:
                # Fallback path: original registry-only diffing (unchanged logic)
                current_list = get_installed_software_registry()
                current_sw_snapshot = {
                    f"{s['name']}::{s['version']}": s for s in current_list
                }
                added_keys   = set(current_sw_snapshot.keys()) - set(last_sw_snapshot.keys())
                removed_keys = set(last_sw_snapshot.keys()) - set(current_sw_snapshot.keys())

                for key in added_keys:
                    current_sw_snapshot[key]["change_type"] = "added"
                for key in removed_keys:
                    last_sw_snapshot[key]["change_type"] = "removed"

                sw_added   = [current_sw_snapshot[k] for k in added_keys]
                sw_removed = [last_sw_snapshot[k]    for k in removed_keys]
                last_sw_snapshot = current_sw_snapshot

            # ── Hardware delta (throttled to once per 15 minutes) ──────────
            now = time.time()
            hw_added   = []
            hw_removed = []

            if now - last_hw_check_time >= _HW_CHECK_INTERVAL:
                last_hw_check_time = now
                current_hardware_profile = get_detailed_hardware_profile()
                current_hardware_hash = hashlib.sha256(
                    json.dumps(_comparable_hardware_profile(current_hardware_profile), sort_keys=True, default=str).encode("utf-8")
                ).hexdigest()

                if current_hardware_hash != last_hardware_hash:
                    old_flat = flatten_hardware_profile(_comparable_hardware_profile(last_hardware_profile))
                    new_flat = flatten_hardware_profile(_comparable_hardware_profile(current_hardware_profile))

                    for key, value in new_flat.items():
                        if old_flat.get(key) != value:
                            hw_added.append({
                                "name": key,
                                "vendor": "Hardware",
                                "version": value,
                                "category": "profile",
                            })

                    for key, value in old_flat.items():
                        if new_flat.get(key) != value:
                            hw_removed.append({
                                "name": key,
                                "vendor": "Hardware",
                                "version": value,
                                "category": "profile",
                            })

                    last_hardware_profile = current_hardware_profile
                    last_hardware_hash    = current_hardware_hash
            else:
                # Not time for a hardware check — reuse the last known profile
                # so hw_added / hw_removed stay empty and we skip the sync.
                current_hardware_profile = last_hardware_profile

            # ── Sync if anything changed ───────────────────────────────────
            if sw_added or sw_removed or hw_added or hw_removed:
                logging.info(
                    f"System change detected: SW +{len(sw_added)} -{len(sw_removed)} | "
                    f"HW +{len(hw_added)} -{len(hw_removed)}"
                )

                if zw_client:
                    zw_client.sync_delta(
                        sw_added, sw_removed,
                        added_hw=hw_added   if hw_added   else None,
                        removed_hw=hw_removed if hw_removed else None,
                        hardware_snapshot=current_hardware_profile if (hw_added or hw_removed) else None,
                    )
                    event_detail = {
                        "sw_added":   len(sw_added),
                        "sw_removed": len(sw_removed),
                    }
                    if hw_added or hw_removed:
                        event_detail["hw_changes"] = len(hw_added) + len(hw_removed)
                    zw_client.log_event("SYSTEM_CHANGE", event_detail)

        except Exception as e:
            logging.error(f"Monitor error: {e}")
            time.sleep(MONITOR_INTERVAL)


def flatten_hardware_profile(data, parent=""):
    """Flattens nested hardware profile for lightweight key-level diff events."""
    flattened = {}

    if isinstance(data, dict):
        for key, value in data.items():
            next_key = f"{parent}.{key}" if parent else key
            flattened.update(flatten_hardware_profile(value, next_key))
        return flattened

    if isinstance(data, list):
        for idx, value in enumerate(data):
            next_key = f"{parent}[{idx}]"
            flattened.update(flatten_hardware_profile(value, next_key))
        return flattened

    flattened[parent] = str(data)
    return flattened


WIDTH = 62
BANNER = r"""
   ___             __  _            __   ___                    __
  / __/__ ___  _  / /_(_)__  ___ _/ /  / _ | ___ ____ ___  __ / /_
 _\ \/ -_) _ \| |/ / / _ \/ -_) / /  / __ |/ _ `/ -_) _ \/ // __/
/___/\__/_//_/|___/_/_//_/\__/_/_/  /_/ |_|\_, /\__/_//_/\_, /\__/
                                           /___/          /___/
"""


class C:
    ACCENT = "\033[1;96m"
    CYAN = "\033[96m"
    BLUE = "\033[94m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    RED = "\033[91m"
    WHITE = "\033[97m"
    GREY = "\033[90m"
    DIM = "\033[2m"
    BOLD = "\033[1m"
    SUCCESS = "\033[1;92m"
    WARN = "\033[1;93m"
    ERROR = "\033[1;91m"
    MUTED = "\033[2;37m"
    R = "\033[0m"


ANSI_ESCAPE_RE = re.compile(r"\x1B\[[0-9;]*m")


def _visible_len(text):
    return len(ANSI_ESCAPE_RE.sub("", str(text)))


def _clip_ansi(text, max_visible):
    if max_visible <= 0:
        return ""
    src = str(text)
    parts = re.split(r"(\x1B\[[0-9;]*m)", src)
    out = []
    visible = 0
    for part in parts:
        if not part:
            continue
        if ANSI_ESCAPE_RE.fullmatch(part):
            out.append(part)
            continue
        remain = max_visible - visible
        if remain <= 0:
            break
        chunk = part[:remain]
        out.append(chunk)
        visible += len(chunk)
        if visible >= max_visible:
            break
    return "".join(out)


def _align_ansi(text, inner_width, align="left"):
    clipped = _clip_ansi(text, inner_width)
    vis_len = _visible_len(clipped)
    pad = max(0, inner_width - vis_len)
    if align == "center":
        left = pad // 2
        right = pad - left
    elif align == "right":
        left = pad
        right = 0
    else:
        left = 0
        right = pad
    return (" " * left) + clipped + (" " * right)


def _enable_ansi():
    """Enable ANSI output in modern Windows terminals."""
    if os.name != "nt":
        return
    try:
        kernel32 = ctypes.windll.kernel32
        for std_handle in (-11, -12):  # stdout, stderr
            handle = kernel32.GetStdHandle(std_handle)
            mode = ctypes.c_ulong()
            if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
                kernel32.SetConsoleMode(handle, mode.value | 0x0004)
    except Exception:
        pass


def _cls():
    print("\033[H\033[J", end="")


def _print_banner():
    _cls()
    print(f"{C.ACCENT}{BANNER}{C.R}")


def _top(title=""):
    if title:
        raw_title = f"[ {title} ]"
        pad = max(0, WIDTH - len(raw_title))
        left = pad // 2
        right = pad - left
        print(f"{C.ACCENT}╔{'═' * left}{C.WHITE}{raw_title}{C.ACCENT}{'═' * right}╗{C.R}")
    else:
        print(f"{C.ACCENT}╔{'═' * WIDTH}╗{C.R}")


def _bot():
    print(f"{C.ACCENT}╚{'═' * WIDTH}╝{C.R}")


def _div():
    print(f"{C.ACCENT}╠{'═' * WIDTH}╣{C.R}")


def _row(text="", align="left"):
    inner = WIDTH - 2
    content = _align_ansi(text, inner, align=align)
    print(f"{C.ACCENT}║{C.R} {content} {C.ACCENT}║{C.R}")


def _blank():
    _row()


def _badge(label, value, ok=None):
    color = C.SUCCESS if ok is True else (C.ERROR if ok is False else C.CYAN)
    left = f"{C.WHITE}  {label}:{C.R}"
    right = f" {color}{value}{C.R}"
    composed = f"{left}{right}"
    _row(composed)


def _menu_item(key, label, danger=False):
    color = C.ERROR if danger else C.CYAN
    _row(f"  {color}[ {key} ]{C.R}  {C.WHITE}{label}{C.R}")


def _status_dot(active):
    return f"{C.SUCCESS}● ACTIVE{C.R}" if active else f"{C.ERROR}● INACTIVE{C.R}"


def _refresh_license_state_for_dashboard(zw_client):
    """Refreshes cached license status for interactive dashboard views."""
    if not zw_client or not zw_client.jwt:
        return
    try:
        if zw_client.license_active:
            zw_client.heartbeat()
        else:
            # Force recheck from interactive dashboard so UI reflects renewal immediately.
            zw_client.check_license_reactivation(force=True)
    except Exception:
        pass


def _dashboard_runtime_state(zw_client, service_running):
    has_token = _is_agent_active(zw_client)
    license_active = bool(has_token and zw_client and zw_client.license_active)
    enrolled = bool(has_token and license_active)
    protection_running = bool(service_running and license_active)
    return has_token, license_active, enrolled, protection_running


def _license_badge_text(has_token, license_active):
    if not has_token:
        return "UNLINKED"
    return "ACTIVE" if license_active else "LICENSE EXPIRED"


def _status_dot_text(has_token, license_active, protection_running):
    if not has_token:
        return f"{C.ERROR}● UNLINKED{C.R}"
    if not license_active:
        return f"{C.ERROR}● LICENSE EXPIRED{C.R}"
    if protection_running:
        return f"{C.SUCCESS}● ACTIVE{C.R}"
    return f"{C.WARN}● DEGRADED{C.R}"


def _input_row(prompt):
    print(f"{C.ACCENT}║{C.R}  {C.YELLOW}▶{C.R} {C.WHITE}{prompt}{C.R} ", end="")
    return input().strip()


def _secret_row(prompt):
    print(f"{C.ACCENT}║{C.R}  {C.YELLOW}▶{C.R} {C.WHITE}{prompt}{C.R} ", end="")
    return getpass.getpass("").strip()


def _spinner(message, duration=1.0):
    # Avoid noisy progress output when stdout is redirected/non-interactive.
    if not getattr(sys.stdout, "isatty", lambda: False)():
        time.sleep(duration)
        return

    frames = ["|", "/", "-", "\\"]
    end_time = time.time() + duration
    i = 0
    while time.time() < end_time:
        print(f"\r{C.CYAN}{frames[i % len(frames)]}{C.R} {C.DIM}{message}{C.R}", end="", flush=True)
        time.sleep(0.08)
        i += 1
    print(f"\r{C.SUCCESS}✔{C.R} {C.DIM}{message}{C.R}   ")


def _validate_team_code(team_code):
    """Validates team code format: 6 digits."""
    if not team_code:
        return False
    normalized = team_code.strip()
    return len(normalized) == 6 and normalized.isdigit()


def _fingerprint_json_path(base_dir):
    return _state_path(base_dir, FINGERPRINT_JSON_FILE)


def _read_fingerprint_json(base_dir):
    try:
        if sys.platform.startswith("linux"):
            _migrate_linux_shared_state(base_dir, _secure_state_dir(base_dir))
        raw = None
        source_path = None
        paths = [_fingerprint_json_path(base_dir)]
        if not sys.platform.startswith("linux"):
            paths.append(_legacy_state_path(base_dir, FINGERPRINT_JSON_FILE))
        for path in paths:
            if os.path.exists(path):
                with open(path, "rb") as handle:
                    raw = handle.read()
                source_path = path
                if raw:
                    break

        if not raw:
            return {}

        decrypted = decrypt_data(raw, "fingerprint")
        if decrypted:
            try:
                data = json.loads(decrypted.decode("utf-8"))
                if source_path and source_path != _fingerprint_json_path(base_dir):
                    _write_fingerprint_json(base_dir, data)
                    try:
                        os.remove(source_path)
                    except Exception:
                        pass
                return data if isinstance(data, dict) else {}
            except Exception:
                pass

        try:
            data = json.loads(raw.decode("utf-8"))
            if source_path and source_path != _fingerprint_json_path(base_dir):
                _write_fingerprint_json(base_dir, data)
                try:
                    os.remove(source_path)
                except Exception:
                    pass
            return data if isinstance(data, dict) else {}
        except Exception:
            return {}
    except Exception:
        return {}


def _write_fingerprint_json(base_dir, payload):
    path = _fingerprint_json_path(base_dir)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    serialized = json.dumps(payload, indent=4).encode("utf-8")
    encrypted = encrypt_data(serialized, "fingerprint")
    data_to_write = encrypted if encrypted else serialized
    temp_path = f"{path}.{uuid.uuid4().hex}.tmp"
    try:
        with open(temp_path, "wb") as handle:
            handle.write(data_to_write)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_path, path)
    except PermissionError as exc:
        # A legacy elevated installation may still have an old ACL on this
        # file.  Do not prevent the daemon/GUI from starting with the valid
        # existing fingerprint; the elevated ACL repair path will fix it.
        logging.warning("[ACL] Could not replace fingerprint file %s: %s", path, exc)
        try:
            if os.path.exists(temp_path):
                os.remove(temp_path)
        except OSError:
            pass
        return False
    _make_macos_shared_file(path)
    try:
        subprocess.run(
            ["attrib", "+H", "+S", path],
            capture_output=True,
            text=True,
            timeout=3,
            startupinfo=_windows_hidden_startupinfo(),
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
    except Exception:
        pass
    return True


def _save_identity_to_fingerprint(base_dir, username=None, asset_name=None, hostname=None, organization_name=None):
    try:
        payload = _read_fingerprint_json(base_dir)
        if username is not None:
            payload["username"] = _sanitize_username(username)
        if asset_name is not None:
            payload["asset_name"] = _sanitize_asset_name(asset_name)
        if hostname is not None:
            payload["hostname"] = _sanitize_hostname(hostname)
        if organization_name is not None:
            payload["organization_name"] = _sanitize_organization_name(organization_name)
        payload["identity_updated_at"] = datetime.datetime.now().isoformat()
        _write_fingerprint_json(base_dir, payload)
    except Exception as exc:
        logging.warning("Failed writing identity metadata to fingerprint json: %s", exc)


def _load_identity_from_fingerprint(base_dir):
    payload = _read_fingerprint_json(base_dir)
    username = _sanitize_username(payload.get("username") or "") if payload.get("username") else None
    asset_name = _sanitize_asset_name(payload.get("asset_name") or "") if payload.get("asset_name") else None
    hostname = _sanitize_hostname(payload.get("hostname") or "") if payload.get("hostname") else None
    organization_name = _sanitize_organization_name(payload.get("organization_name") or "") if payload.get("organization_name") else None
    return {"username": username, "asset_name": asset_name, "hostname": hostname, "organization_name": organization_name}


def _resolve_default_hostname():
    return _sanitize_hostname(os.environ.get("COMPUTERNAME") or socket.gethostname() or "Unknown")


def resolve_hostname(base_dir):
    identity = _load_identity_from_fingerprint(base_dir)
    if identity.get("hostname"):
        return identity["hostname"]
    default_hostname = _resolve_default_hostname()
    _save_identity_to_fingerprint(base_dir, hostname=default_hostname)
    return default_hostname


def resolve_asset_name(base_dir, prompt=False, default_hostname=None):
    identity = _load_identity_from_fingerprint(base_dir)
    cached = identity.get("asset_name")
    if cached:
        return cached

    default_asset_name = _sanitize_asset_name(default_hostname or resolve_hostname(base_dir))
    if not prompt:
        _save_identity_to_fingerprint(base_dir, asset_name=default_asset_name)
        return default_asset_name

    entered = input(f"{C.CYAN}Device Name [{default_asset_name}]: {C.R}").strip()
    final_asset_name = _sanitize_asset_name(entered or default_asset_name)
    _save_identity_to_fingerprint(base_dir, asset_name=final_asset_name)
    return final_asset_name


def resolve_agent_username(base_dir, prompt=False):
    identity = _load_identity_from_fingerprint(base_dir)
    cached = identity.get("username")
    if cached:
        return cached

    default_username = _sanitize_username(
        os.environ.get("USERNAME") or getpass.getuser() or "Unknown"
    )
    if not prompt:
        _save_identity_to_fingerprint(base_dir, username=default_username)
        return default_username

    _enable_ansi()
    _print_banner()
    _top("OPERATOR PROFILE")
    _blank()
    _row(f"  {C.GREY}Enter local username for this endpoint registration.{C.R}")
    _row(f"  {C.MUTED}Press ENTER to keep default: {default_username}{C.R}")
    _row(f"  {C.MUTED}Max length: {USERNAME_MAX_LENGTH} characters{C.R}")
    _blank()
    _bot()
    print()
    entered = input(f"{C.CYAN}Username [{default_username}]: {C.R}").strip()
    final_username = _sanitize_username(entered or default_username)
    _save_identity_to_fingerprint(base_dir, username=final_username)
    return final_username


def _is_agent_active(zw_client):
    return bool(zw_client and zw_client.jwt)


def _is_daemon_running():
    if sys.platform != "win32":
        base_dir = get_base_dir()
        shared_state = _secure_state_dir(base_dir)
        # Linux daemon now writes .zerowatch-daemon.lock (separate from GUI lock).
        # Also check legacy .zerowatch.lock and daemon.lock for older builds.
        lock_candidates = [
            os.path.join(shared_state, ".zerowatch-daemon.lock"),
            os.path.join(shared_state, ".zerowatch.lock"),
            "/Library/Application Support/ZeroWatch/state/.zerowatch-daemon.lock",
            "/Library/Application Support/ZeroWatch/state/.zerowatch.lock",
            "/var/lib/zerowatch/state/.zerowatch-daemon.lock",
            "/var/lib/zerowatch/state/.zerowatch.lock",
            _daemon_lock_path(base_dir),
        ]
        for lock_path in lock_candidates:
            if not os.path.exists(lock_path):
                continue
            try:
                with open(lock_path, "r", encoding="utf-8") as f:
                    pid = int(f.read().strip())
                os.kill(pid, 0)
                return True
            except (OSError, ValueError):
                continue

        # Final safety net: detect any already-running daemon process regardless
        # of owning user so sudo and non-sudo launches do not fork duplicates.
        if sys.platform.startswith("linux") or sys.platform == "darwin":
            try:
                exe_base = os.path.basename(get_exe_path()).lower()
                proc = subprocess.run(
                    ["ps", "-eo", "pid=,args="],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                if proc.returncode == 0:
                    self_pid = os.getpid()
                    for line in proc.stdout.splitlines():
                        row = line.strip()
                        if not row:
                            continue
                        parts = row.split(None, 1)
                        if len(parts) < 2:
                            continue
                        pid_str, cmd = parts
                        try:
                            pid = int(pid_str)
                        except ValueError:
                            continue
                        if pid == self_pid:
                            continue
                        cmd_l = cmd.lower()
                        if "--daemon" in cmd_l and ("sentinel_agent" in cmd_l or (exe_base and exe_base in cmd_l)):
                            return True
            except Exception:
                pass
        return False

    probe, err = _windows_create_permissive_mutex(DAEMON_MUTEX_NAME, True)
    if probe:
        ctypes.windll.kernel32.CloseHandle(probe)
    return err in (183, 5) or not probe


def _is_windows_mutex_held(mutex_name):
    """Return True when another process currently owns a named mutex."""
    if sys.platform != "win32":
        return False
    probe, err = _windows_create_permissive_mutex(mutex_name, True)
    if probe:
        ctypes.windll.kernel32.CloseHandle(probe)
    return err in (183, 5) or not probe


def _wait_for_auxiliary_processes(timeout=10.0):
    "Wait for the old daemon and watchdog to release their mutexes."
    if sys.platform != "win32":
        return True
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not (_is_windows_mutex_held(DAEMON_MUTEX_NAME) or
                _is_windows_mutex_held(WATCHDOG_MUTEX_NAME)):
            return True
        time.sleep(0.25)
    logging.warning("[OTA] Auxiliary process shutdown timed out.")
    return False


def _spawn_daemon_process():
    target_path = get_exe_path()
    if target_path.endswith('.py'):
        daemon_cmd = [sys.executable, target_path, *_daemon_args()]
    else:
        daemon_cmd = [target_path, *_daemon_args()]

    try:
        if sys.platform != "win32":
            if sys.platform == "darwin":
                os.makedirs(os.path.dirname(_daemon_lock_path(get_base_dir())), exist_ok=True)
            daemon_proc = subprocess.Popen(
                daemon_cmd,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
            time.sleep(1.5)
            return daemon_proc.poll() is None, daemon_proc.pid

        DETACHED = 0x00000008
        NEW_GROUP = 0x00000200
        daemon_proc = subprocess.Popen(
            daemon_cmd,
            creationflags=DETACHED | NEW_GROUP | subprocess.CREATE_NO_WINDOW,
            startupinfo=_windows_hidden_startupinfo(),
        )
        time.sleep(1.5)
        return daemon_proc.poll() is None, daemon_proc.pid
    except Exception as e:
        logging.error(f"Failed to spawn daemon: {e}")
        return False, None


def _detach_macos_daemon_from_terminal() -> None:
    """Route direct macOS daemon invocations through launchd.

    A direct ``sudo … --daemon`` call is an installation/bootstrap request,
    not a second service owner.  The process must ask launchd to load or
    kickstart the LaunchDaemon and then exit; only launchd may keep the agent
    process alive.  The launchd path (parent PID 1) continues into the real
    daemon loop.
    """
    if (
        sys.platform != "darwin"
        or "--daemon" not in sys.argv
        or os.environ.get("ZEROWATCH_DAEMON_DETACHED") == "1"
        or os.getppid() == 1
    ):
        return
    try:
        from platforms import PlatformFactory

        manager = PlatformFactory.create().persistence_manager
        if manager.ensure_running(get_exe_path(), daemon_args=_daemon_args()):
            logging.info("Direct macOS daemon invocation handed off to launchd.")
            raise SystemExit(0)
        logging.error("Could not hand direct macOS daemon invocation to launchd.")
        raise SystemExit(1)
    except Exception as exc:
        logging.error("macOS launchd handoff failed: %s", exc)
        raise SystemExit(1)


def _auto_bootstrap_background_agent() -> None:
    """Ensure startup persistence and background daemon are active for GUI sessions."""
    # macOS has a real service manager.  Once the LaunchDaemon is installed,
    # activation must go through launchd; spawning ``python sentinel_agent.py
    # --daemon`` from Tk creates a second agent and leaves its lifetime coupled
    # to the GUI/Terminal session.  Linux and Windows retain their existing
    # detached-process paths below.
    if sys.platform == "darwin":
        try:
            from platforms import PlatformFactory

            manager = PlatformFactory.create().persistence_manager
            daemon_args = _daemon_args()
            if manager.ensure_running(get_exe_path(), daemon_args=daemon_args):
                logging.info("macOS background agent is owned by launchd.")
                return

            # A normal GUI user cannot bootstrap /Library/LaunchDaemons.  The
            # sudo launcher installs it before handing control to Aqua; if a
            # user started the GUI directly, use the existing one-time admin
            # authorization flow rather than starting a user-owned duplicate.
            if manager.register_startup_authorized(
                get_exe_path(), daemon_args=daemon_args
            ):
                logging.info("macOS LaunchDaemon installed/repaired through administrator authorization.")
                return
            logging.warning("macOS LaunchDaemon is not running; administrator authorization may be required.")
        except Exception as exc:
            logging.warning("macOS launchd bootstrap failed: %s", exc)
        return

    global _last_daemon_spawn_at
    # Make startup persistence idempotent so a single GUI launch is enough.
    try:
        register_startup_registry()
    except Exception as exc:
        logging.warning("Autostart registration failed: %s", exc)

    # Start daemon if not already running.
    try:
        # This function is called from GUI notification/approval callbacks.
        # Serialize calls and rate-limit failed visibility probes so repeated
        # dashboard refreshes cannot create a daemon process storm.
        with _daemon_spawn_lock:
            if _is_daemon_running():
                return
            now = time.monotonic()
            if now - _last_daemon_spawn_at < _DAEMON_SPAWN_COOLDOWN:
                logging.debug("Daemon spawn suppressed by cooldown.")
                return
            _last_daemon_spawn_at = now
            started, pid = _spawn_daemon_process()
            if started:
                logging.info("Auto-started background daemon (pid=%s).", pid)
            else:
                # A failed child must be retryable from the window-close
                # handler.  Keeping the timestamp here suppresses the only
                # recovery attempt for the full cooldown period and leaves a
                # pending Premium Individual enrollment with no daemon.
                _last_daemon_spawn_at = 0.0
                logging.error("Daemon auto-start failed to stay alive (pid=%s).", pid)
    except Exception as exc:
        logging.warning("Background daemon auto-start failed: %s", exc)


def _gui_display_available() -> bool:
    """Return whether the current session can open the native GUI."""
    # Aqua does not use DISPLAY; requiring it makes every normal macOS
    # desktop session look headless. Linux uses X11 or Wayland variables.
    if sys.platform == "darwin":
        return True
    if sys.platform.startswith("linux"):
        return bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))
    return True


def _relaunch_macos_gui_as_console_user() -> bool:
    """Run a sudo-launched GUI inside the logged-in user's Aqua session.

    ``sudo`` changes the effective user to root, but root is not attached to
    the user's WindowServer session.  ``launchctl asuser`` selects that
    bootstrap namespace; the nested ``sudo -u`` also changes the process UID
    so Tk/Aqua and user-scoped services see the same user context.

    This helper is intentionally macOS-only and is called only for
    interactive launches.  Linux and Windows do not enter this code path.
    """
    if (
        sys.platform != "darwin"
        or not hasattr(os, "geteuid")
        or os.geteuid() != 0
        or "--daemon" in sys.argv
        or "--watchdog" in sys.argv
    ):
        return False

    import pwd
    import shutil

    username = os.environ.get("SUDO_USER", "").strip()
    if not username or username == "root":
        # SUDO_USER can be absent when the command was started through a
        # wrapper.  The console owner is the safest fallback for GUI launch.
        try:
            username = subprocess.check_output(
                ["/usr/sbin/stat", "-f", "%Su", "/dev/console"],
                text=True,
                stderr=subprocess.DEVNULL,
                timeout=3,
            ).strip()
        except (OSError, subprocess.SubprocessError):
            username = ""

    if not username or username == "root":
        logging.error(
            "macOS GUI cannot start as root: no logged-in console user was found. "
            "Run the GUI without sudo or use sudo --daemon for background mode."
        )
        return False

    try:
        console_uid = pwd.getpwnam(username).pw_uid
    except KeyError:
        logging.error("macOS GUI console user %r could not be resolved.", username)
        return False

    # Use the administrator authority from sudo to install the system daemon
    # before handing the visible GUI to the console user. This makes the
    # background service independent of the GUI and avoids asking for admin
    # authorization from Settings later.
    try:
        from platforms import PlatformFactory
        manager = PlatformFactory.create().persistence_manager
        if not manager.is_persistence_active():
            if manager.register_startup(get_exe_path(), daemon_args=["--daemon"]):
                logging.info("macOS sudo launch: installed system LaunchDaemon before GUI handoff")
            else:
                logging.warning("macOS sudo launch: could not install system LaunchDaemon")
    except Exception as exc:
        logging.warning("macOS sudo launch: LaunchDaemon setup failed: %s", exc)

    # In source mode argv[0] is the .py file and must be run by Python.  In a
    # Nuitka/PyInstaller build, argv[0] is the standalone executable.
    if sys.argv and sys.argv[0].lower().endswith(".py"):
        executable = os.path.abspath(sys.executable)
        child_args = [os.path.abspath(sys.argv[0]), *sys.argv[1:]]
    else:
        executable = get_exe_path()
        child_args = list(sys.argv[1:])

    launchctl = shutil.which("launchctl") or "/bin/launchctl"
    sudo = shutil.which("sudo") or "/usr/bin/sudo"
    command = [
        launchctl,
        "asuser",
        str(console_uid),
        sudo,
        "-u",
        username,
        "-H",
        "--",
        executable,
        *child_args,
    ]
    logging.info(
        "macOS GUI: launching as console user %r (uid=%d) via launchctl asuser",
        username,
        console_uid,
    )
    try:
        result = subprocess.run(command, check=False)
    except OSError as exc:
        logging.error("macOS GUI session launch failed: %s", exc)
        return False

    # The parent must not continue as root and create a second Tk window.
    raise SystemExit(result.returncode)



def unregister_startup_registry():
    """Removes SentinelAgent startup entry from the Run key.

    Tries both HKLM and HKCU to match whatever was created.
    Also removes the legacy 'ZerowatchSentinelAgent' orphan value
    that was created by an older version of set_auto_start_enabled().
    """
    if sys.platform != "win32":
        try:
            from platforms import PlatformFactory
            plat = PlatformFactory.create()
            plat.persistence_manager.unregister_startup()
            return
        except Exception as e:
            logging.warning("Linux autostart removal failed: %s", e)
            return

    # Remove canonical 'SentinelAgent' AND legacy 'ZerowatchSentinelAgent'
    # from both hives to ensure no orphan entries survive uninstall.
    _VALUE_NAMES = ("SentinelAgent", "ZerowatchSentinelAgent")
    for hive, hive_name in [
        (winreg.HKEY_LOCAL_MACHINE, "HKLM"),
        (winreg.HKEY_CURRENT_USER, "HKCU"),
    ]:
        try:
            key = winreg.OpenKey(
                hive,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
                0,
                winreg.KEY_SET_VALUE,
            )
            for vname in _VALUE_NAMES:
                try:
                    winreg.DeleteValue(key, vname)
                    logging.info("Registry startup entry '%s' removed (%s).", vname, hive_name)
                except FileNotFoundError:
                    pass
            winreg.CloseKey(key)
        except Exception as e:
            logging.warning("Failed to remove %s startup entries: %s", hive_name, e)


def unregister_task_scheduler():
    """Removes the Task Scheduler entry used for startup persistence."""
    try:
        run_hidden(
            ["schtasks", "/delete", "/tn", "SentinelAgent", "/f"],
        )
        run_hidden(
            ["schtasks", "/delete", "/tn", "SentinelAgentStartup", "/f"],
        )
        run_hidden(
            ["schtasks", "/delete", "/tn", "SentinelAgentResume", "/f"],
        )
        logging.info("Task Scheduler entry removed.")
    except Exception as e:
        logging.warning(f"Failed to remove scheduled task: {e}")


def _shutdown_signal_path(base_dir):
    return _state_path(base_dir, "shutdown.signal")


def request_shutdown_signal(base_dir, reason="manual-disable"):
    signal_path = _shutdown_signal_path(base_dir)
    payload = {
        "reason": reason,
        "requested_at": datetime.datetime.now().isoformat(),
    }
    serialized = json.dumps(payload).encode("utf-8")
    encrypted = encrypt_data(serialized, "shutdown_signal")
    data_to_write = encrypted if encrypted else serialized
    temp_path = f"{signal_path}.{uuid.uuid4().hex}.tmp"
    os.makedirs(os.path.dirname(signal_path), exist_ok=True)
    with open(temp_path, "wb") as handle:
        handle.write(data_to_write)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temp_path, signal_path)
    try:
        subprocess.run(
            ["attrib", "+H", "+S", signal_path],
            capture_output=True,
            text=True,
            timeout=3,
            startupinfo=_windows_hidden_startupinfo(),
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
    except Exception:
        pass


def consume_shutdown_signal(base_dir):
    signal_path = _shutdown_signal_path(base_dir)
    try:
        raw = None
        for candidate in [signal_path, _legacy_state_path(base_dir, "shutdown.signal")]:
            if os.path.exists(candidate):
                with open(candidate, "rb") as handle:
                    raw = handle.read()
                signal_path = candidate
                break
        if raw is None:
            return None
        payload = None
        decrypted = decrypt_data(raw, "shutdown_signal")
        if decrypted:
            try:
                payload = json.loads(decrypted.decode("utf-8"))
            except Exception:
                payload = None
        if payload is None:
            payload = json.loads(raw.decode("utf-8"))
    except Exception:
        payload = {"reason": "manual-disable"}
    try:
        os.remove(signal_path)
    except Exception:
        pass
    return payload


# ── Unlink signal: GUI → Daemon IPC ─────────────────────────────────────────
# The GUI writes this file atomically before calling clear_local_state() so the
# background daemon can detect the unlink and release its SQLite locks within
# the next polling tick (≤ 2 seconds) instead of waiting up to 30 seconds for
# the heartbeat loop to run.

def _unlink_signal_path(base_dir):
    return _state_path(base_dir, "unlink.signal")


def request_unlink_signal(base_dir):
    """Write an unlink signal file so the daemon releases its cache locks fast."""
    signal_path = _unlink_signal_path(base_dir)
    try:
        os.makedirs(os.path.dirname(signal_path), exist_ok=True)
        temp_path = f"{signal_path}.{uuid.uuid4().hex}.tmp"
        with open(temp_path, "wb") as handle:
            handle.write(b"unlink")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_path, signal_path)
    except Exception as _sig_err:
        logging.warning("[UNLINK] Failed writing unlink signal: %s", _sig_err)


def consume_unlink_signal(base_dir):
    """Return True and delete the signal file if it exists, else False."""
    signal_path = _unlink_signal_path(base_dir)
    if os.path.exists(signal_path):
        try:
            os.remove(signal_path)
        except Exception:
            pass
        return True
    return False


def _wait_for_enrollment(zw_client, base_dir):
    if zw_client.jwt:
        return True

    team_code = os.environ.get("TEAM_CODE") or os.environ.get("ZEROWATCH_TEAM_CODE")
    join_state_needs_verification = bool(zw_client.join_state_tampered)

    if zw_client.has_pending_join() or zw_client.join_state_tampered:
        refresh = zw_client.refresh_join_status_once()
        if refresh.get("status") == "approved":
            if not zw_client.jwt and refresh.get("jwt"):
                zw_client._save_jwt(refresh.get("jwt"))
            if not zw_client.jwt:
                zw_client.jwt = zw_client._load_jwt()
            if not zw_client.jwt:
                logging.warning(
                    "Pending join approved but no shared JWT is available yet; "
                    "keeping daemon alive and retrying enrollment."
                )
                return False
            logging.info("Pending join request approved after refresh; enrollment completed.")
            join_state_needs_verification = False
            return True
        elif refresh.get("status") == "denied":
            logging.info("Pending join request denied; resetting to first-run enrollment state.")
            zw_client.clear_join_state()
            join_state_needs_verification = False
        elif refresh.get("status") == "pending":
            logging.info("Pending join request still awaiting admin decision.")
            join_state_needs_verification = False
        elif refresh.get("status") == "unreachable":
            logging.warning("Backend unavailable while pending join exists; keeping request lock active.")

    if join_state_needs_verification and not zw_client.jwt:
        logging.warning("Join-state file requires backend verification; delaying enrollment actions.")
        if team_code:
            return False

    if not team_code:
        logging.warning("No enrollment token found for daemon mode. Waiting for manual enrollment.")
        while not zw_client.jwt:
            shutdown_request = consume_shutdown_signal(base_dir)
            if shutdown_request:
                logging.info("Shutdown signal received while waiting for enrollment.")
                return False

            if zw_client.has_pending_join() or zw_client.join_state_tampered:
                refresh = zw_client.refresh_join_status_once()
                if refresh.get("status") == "approved":
                    if not zw_client.jwt and refresh.get("jwt"):
                        zw_client._save_jwt(refresh.get("jwt"))
                    if not zw_client.jwt:
                        zw_client.jwt = zw_client._load_jwt()
                    if zw_client.jwt:
                        logging.info("Pending join approved while waiting; enrollment completed.")
                        join_state_needs_verification = False
                        return True
                    else:
                        logging.warning(
                            "Pending join approved but JWT is not readable; retrying shared-state load."
                        )
                elif refresh.get("status") == "denied":
                    logging.info("Pending join denied while waiting; cleared pending state.")
                    zw_client.clear_join_state()
                    join_state_needs_verification = False
                elif refresh.get("status") == "pending":
                    join_state_needs_verification = False

            # Approval can happen from the web UI after the local GUI has
            # been closed.  Keep the daemon responsive in that case; a
            # minute-long polling interval made enrollment appear stuck and
            # delayed the first inventory upload unnecessarily.
            time.sleep(5)
            zw_client.jwt = zw_client._load_jwt()

        return True

    if team_code and not zw_client.jwt:
        if zw_client.has_pending_join():
            logging.info("Pending join request already exists; skipping duplicate request creation.")
        else:
            logging.info("Requesting join for team code: %s", team_code)
            join_resp = zw_client.request_join(team_code)
            if not join_resp.get("success"):
                logging.error(
                    "Join request failed: %s",
                    join_resp.get("message", "Unknown error"),
                )
                return False

        logging.info("Join request submitted, awaiting approval...")
        status = zw_client.poll_join_status()
        if status.get("status") == "approved":
            logging.info("Join approved; agent is now enrolled.")
            return True
        if status.get("status") == "denied":
            logging.error("Join denied: %s", status.get("reason"))
            zw_client.clear_join_state()
            return False
        logging.error("Join request timed out waiting for approval.")
        return False

    return bool(zw_client.jwt)


def _run_post_enrollment_scan(zw_client, orchestrator, base_dir):
    """
    Runs the full post-enrollment scan sequence:
      1. Layer 0 registry sync (fast, immediate)
      2. Cache flush: push cached filesystem items as initial delta
      3. Reset orchestrator cold-start flag so the next periodic run starts
         with the fast priority scan
      4. Restart periodic scans; the full-drive scan remains scheduled later
    Called after every re-enrollment event (unlink, auth failure, license renewal).
    """
    try:
        # Publish a useful baseline first.  The previous implementation made
        # the daemon wait for a full-drive walk before doing any sync, so an
        # approval made from the frontend while the GUI was closed could take
        # several minutes and leave the UI showing only a partial inventory.
        hardware_data = get_detailed_hardware_profile()
        fast_software = get_installed_software_registry()
        if zw_client.sync_full(fast_software, hardware_data, inventory_scope="partial"):
            logging.info(
                "[RE-ENROLL] Immediate installed-software sync complete (%d items).",
                len(fast_software),
            )

        # A daemon re-enrollment closes the old cache before loading the new
        # token.  Recreate the scanner here so the deep scan and its cache are
        # valid even when the caller supplied no live orchestrator.
        if orchestrator is None:
            try:
                from scanner import ScanOrchestrator
                from platforms import PlatformFactory

                platform = PlatformFactory.create(get_installed_software_registry)
                orchestrator = ScanOrchestrator(
                    base_dir=base_dir,
                    existing_registry_fn=get_installed_software_registry,
                    agent_version=AGENT_VERSION,
                    software_collector=platform.software_collector,
                    binary_inspector=platform.binary_inspector,
                    filesystem_walker=platform.filesystem_walker,
                )
                orchestrator.load_snapshot_from_cache()
            except Exception as orch_exc:
                logging.warning("[RE-ENROLL] Fresh scanner setup failed: %s", orch_exc)

        def _on_fs_delta(added_items, removed_items):
            if (added_items or removed_items) and zw_client.jwt:
                zw_client.sync_delta(added_items, removed_items)

        # The expensive walk must not block enrollment or the daemon's main
        # loop.  First publish a bounded deep scan of software locations,
        # then continue with the exhaustive all-drive scan in this worker.
        def _deep_scan_worker():
            try:
                if orchestrator is not None:
                    orchestrator.stop_periodic_scans()
                    orchestrator.reset_for_reenrollment()
                    orchestrator.run_priority_scan(on_delta=_on_fs_delta)
                    # The completed replacement snapshot is uploaded once
                    # below; per-batch deltas here create request storms.
                    software = orchestrator.run_full_scan(include_filesystem=True)
                else:
                    # Re-enrollment can follow a deliberate cache close.  In
                    # that case build a fresh scanner instead of treating the
                    # closed instance as usable.
                    software = get_full_software_inventory(
                        base_dir, include_filesystem=True
                    )
                if zw_client.jwt:
                    zw_client.sync_complete_inventory(software, hardware_data)
                    logging.info(
                        "[RE-ENROLL] Background deep inventory sync complete (%d items).",
                        len(software),
                    )

                if orchestrator is not None:
                    orchestrator.start_periodic_scans(on_delta=_on_fs_delta)
                    logging.info("[RE-ENROLL] Periodic scans restarted after deep scan.")
            except Exception as exc:
                logging.error("[RE-ENROLL] Background deep scan failed: %s", exc)

        threading.Thread(
            target=_deep_scan_worker,
            name="post-enrollment-deep-scan",
            daemon=True,
        ).start()
        logging.info("[RE-ENROLL] Deep scan started in background.")
    except Exception as e:
        logging.error("[RE-ENROLL] Post-enrollment scan failed: %s", e)





def _append_gui_log(base_dir, message):
    try:
        path = _state_path(base_dir, "gui_startup.log")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        timestamp = datetime.datetime.now().isoformat()
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(f"{timestamp} {message}\n")
    except Exception:
        pass


def enrollment_cli(zw_client):
    """First-run flow: team code join request enrollment."""
    if zw_client.join_state_tampered:
        logging.warning("Join-state file appears tampered/corrupt; forcing backend status refresh.")

    if zw_client.has_pending_join() or zw_client.join_state_tampered:
        status = zw_client.refresh_join_status_once()
        if status.get("status") == "approved":
            return True
        if status.get("status") == "denied":
            zw_client.clear_join_state()
        elif status.get("status") in {"pending", "unreachable", "unknown"}:
            wait_interval = 5
            while True:
                _enable_ansi()
                _print_banner()
                _top("WAITING FOR ADMIN APPROVAL")
                _blank()
                if status.get("status") == "pending":
                    _row(f"  {C.WARN}Join request is still pending.{C.R}")
                    _row(f"  {C.MUTED}This window will keep checking automatically.{C.R}")
                elif status.get("status") == "unreachable":
                    _row(f"  {C.WARN}Backend currently unreachable (offline/network).{C.R}")
                    _row(f"  {C.MUTED}Auto-retrying until server is reachable.{C.R}")
                else:
                    _row(f"  {C.WARN}Join state could not be verified yet.{C.R}")
                    _row(f"  {C.MUTED}Auto-retrying backend verification.{C.R}")
                _blank()
                _row(f"  {C.MUTED}Status checks every {wait_interval}s...{C.R}")
                _row(f"  {C.MUTED}Do not enter team code again while this is pending.{C.R}")
                _blank()
                _bot()
                print()

                time.sleep(wait_interval)
                status = zw_client.refresh_join_status_once()

                if status.get("status") == "approved":
                    return True

                if status.get("status") == "denied":
                    zw_client.clear_join_state()
                    _print_banner()
                    _top("REQUEST DENIED")
                    _blank()
                    _row(f"  {C.ERROR}Admin denied the join request.{C.R}")
                    _row(f"  {C.MUTED}You can submit a new team code now.{C.R}")
                    _blank()
                    _bot()
                    print()
                    time.sleep(2)
                    break

                if status.get("status") == "unknown":
                    msg = str(status.get("message") or "").lower()
                    if "not found" in msg:
                        zw_client.clear_join_state()
                        break

    _enable_ansi()
    _print_banner()
    _top("DEVICE ENROLLMENT")
    _blank()
    _row(f"{C.WHITE}Welcome to ZeroWatch SentinelAgent{C.R}", align="center")
    _row(f"{C.MUTED}Enterprise endpoint protection and device monitoring{C.R}", align="center")
    _blank()
    _div()
    _blank()
    _row(f"  {C.GREY}This device is not yet enrolled.{C.R}")
    _row(f"  {C.GREY}Enter the Team Code provided by your team admin.{C.R}")
    _blank()
    _row(f"  {C.MUTED}Format: {C.CYAN}6 digits{C.R}")
    _blank()
    _bot()
    print()

    max_attempts = 5
    username_captured = False
    for attempt in range(1, max_attempts + 1):
        _top(f"TEAM CODE - Attempt {attempt} of {max_attempts}")
        _blank()
        team_code = _input_row("Enter Team Code:").strip()
        if not _validate_team_code(team_code):
            _blank()
            _row(f"  {C.ERROR}Invalid format. Expected 6 digits.{C.R}")
            _blank()
            _bot()
            print()
            continue

        _blank()
        _bot()
        print()

        # Capture operator username after team code entry (first valid attempt only).
        if not username_captured:
            default_username = _sanitize_username(zw_client.operator_username)
            entered_username = input(f"{C.CYAN}Username [{default_username}]: {C.R}").strip()
            final_username = _sanitize_username(entered_username or default_username)
            zw_client.operator_username = final_username
            _save_identity_to_fingerprint(zw_client.base_dir, username=final_username)

            default_asset_name = _sanitize_asset_name(
                getattr(zw_client, "asset_name", "") or zw_client.hostname
            )
            entered_asset_name = input(f"{C.CYAN}Device Name [{default_asset_name}]: {C.R}").strip()
            final_asset_name = _sanitize_asset_name(entered_asset_name or default_asset_name)
            zw_client.asset_name = final_asset_name
            _save_identity_to_fingerprint(zw_client.base_dir, asset_name=final_asset_name, hostname=zw_client.hostname)
            username_captured = True

        _spinner("Submitting join request...", duration=0.8)
        join_resp = zw_client.request_join(team_code)
        if not join_resp.get("success"):
            err = join_resp.get("message", "Unknown error")
            print()
            _top("REQUEST FAILED")
            _blank()
            _row(f"  {C.ERROR}Could not submit join request.{C.R}")
            _row(f"  {C.MUTED}{str(err)[:46]}{C.R}")
            _blank()
            _bot()
            print()
            continue

        _spinner("Waiting for admin approval...", duration=0.8)
        status = zw_client.poll_join_status(timeout=900, interval=5)

        if status.get("status") == "approved":
            print()
            _top("ENROLLMENT SUCCESSFUL")
            _blank()
            _row(f"  {C.SUCCESS}Device approved and enrolled successfully.{C.R}")
            _blank()
            _div()
            _badge("Protection", "READY", ok=True)
            _badge("Link State", "ACTIVE", ok=True)
            _blank()
            _bot()
            print()
            return True

        err = status.get("reason")
        if status.get("status") == "timeout":
            err = "Approval timeout. Please ask your admin to approve the request."
        elif status.get("status") == "denied":
            zw_client.clear_join_state()

        print()
        _top("ACTIVATION FAILED")
        _blank()
        _row(f"  {C.ERROR}Could not enroll this device.{C.R}")
        if err:
            _row(f"  {C.MUTED}{str(err)[:46]}{C.R}")
        if attempt < max_attempts:
            _row(f"  {C.GREY}{max_attempts - attempt} attempt(s) remaining.{C.R}")
        _blank()
        _bot()
        print()

    return False


def _show_status_screen(zw_client):
    _print_banner()
    _refresh_license_state_for_dashboard(zw_client)
    service_running = _is_daemon_running()
    has_token, license_active, enrolled, protection_running = _dashboard_runtime_state(zw_client, service_running)
    now_utc = datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")

    _top("AGENT STATUS")
    _blank()
    _row(f"  {_status_dot_text(has_token, license_active, protection_running)}")
    _blank()
    _div()
    _badge("License", _license_badge_text(has_token, license_active), ok=(license_active if has_token else None))
    _badge("Protection", "RUNNING" if protection_running else "STOPPED", ok=protection_running)
    _badge("Enrolled", "YES" if enrolled else "NO", ok=enrolled)
    _badge("Organization", zw_client.organization_display_name(), ok=None)
    _badge("Username", _sanitize_username(getattr(zw_client, "operator_username", "Unknown")), ok=None)
    _badge("Device Name", _sanitize_asset_name(getattr(zw_client, "asset_name", "Unknown")), ok=None)
    _badge("Agent version", AGENT_VERSION, ok=None)
    _badge("Timestamp", now_utc, ok=None)

    stats = zw_client.get_dashboard_stats() if enrolled else None
    asset_info = zw_client._load_asset_info() if enrolled else None
    
    if stats and stats.get("success"):
        totals = stats.get("totals", {})
        _badge("Open CVEs", str(totals.get("open", 0)), ok=None)
        _badge("Resolved", str(totals.get("resolved", 0)), ok=None)
        _badge("Ignored", str(totals.get("ignored", 0)), ok=None)

    if asset_info and "stats" in asset_info:
        a_stats = asset_info["stats"]
        _div()
        _row(f"  {C.CYAN}REAL-TIME DEVICE METRICS{C.R}")
        _badge("Top Severe", a_stats.get("topSevere", [{}])[0].get("cveId", "N/A"), ok=None)
        _badge("Most Affected", a_stats.get("mostAffectedProduct", "N/A"), ok=None)
        _badge("Critical", str(a_stats.get("open_critical", 0)), ok=None)

    _blank()
    _div()
    _blank()
    _row(f"  {C.MUTED}Press ENTER to return...{C.R}")
    _blank()
    _bot()
    print()
    input()


def invoke_disable_cli(zw_client):
    _print_banner()
    _top("DISABLE AGENT")
    _blank()
    _row(f"  {C.WARN}WARNING{C.R}")
    _blank()
    _row(f"  {C.GREY}This action stops local background protection.{C.R}")
    _row(f"  {C.MUTED}The action is logged for auditing.{C.R}")
    _blank()
    _div()
    _blank()
    _row(f"  {C.GREY}Enter administrator password to continue.{C.R}")
    _blank()
    _bot()
    print()

    _top("PASSWORD VERIFICATION")
    _blank()
    password = _secret_row("Administrator password:")
    _blank()
    _bot()
    print()

    if not zw_client.verify_kill(password):
        _top("ACCESS DENIED")
        _blank()
        _row(f"  {C.ERROR}Incorrect password. Agent remains active.{C.R}")
        _blank()
        _bot()
        time.sleep(2)
        return

    base_dir = get_base_dir()
    request_shutdown_signal(base_dir)
    unregister_startup_registry()
    unregister_task_scheduler()
    unregister_windows_service()
    zw_client.log_event("DISABLE_REQUESTED", {"reason": "operator-request"})

    _top("DISABLE SCHEDULED")
    _blank()
    _row(f"  {C.SUCCESS}Shutdown approved and queued.{C.R}")
    _row(f"  {C.MUTED}Background process will stop shortly.{C.R}")
    _blank()
    _bot()
    print()
    time.sleep(2)


def _run_cli_update(zw_client, version_str):
    """
    CLI option 4: download and apply the verified OTA update.

    Implements Section 5.2 of the OTA spec:
      - Renders progress indicator in terminal
      - Triggers detached restart cleanly via native service manager
    """
    if not _OTA_AVAILABLE:
        _print_banner()
        _top("UPDATE UNAVAILABLE")
        _blank()
        _row(f"  {C.ERROR}OTA update module not available in this build.{C.R}")
        _blank()
        _bot()
        time.sleep(2)
        return

    _print_banner()
    _top(f"UPDATE AGENT TO v{version_str}")
    _blank()
    _row(f"  {C.CYAN}Verifying update package...{C.R}")
    _blank()
    _bot()
    print()

    try:
        # Re-run full verification pipeline before downloading
        checker = _ota_updater.UpdateChecker(AGENT_VERSION)
        info    = checker.check_for_update(force=True)

        if info is None:
            _print_banner()
            _top("ALREADY UP TO DATE")
            _blank()
            _row(f"  {C.SUCCESS}Running latest version v{AGENT_VERSION}.{C.R}")
            _blank()
            _bot()
            time.sleep(2)
            return

        import tempfile
        tmp_dir  = tempfile.mkdtemp(prefix="sentinel_ota_")
        dest     = os.path.join(tmp_dir, info.target.filename)
        total_mb = info.target.size / (1024 * 1024)

        # Terminal progress renderer
        _last_pct = [-1]
        def _cli_progress(done, total):
            pct = int(done * 100 / total) if total > 0 else 0
            if pct != _last_pct[0]:
                _last_pct[0] = pct
                bar_len = 30
                filled  = int(bar_len * pct / 100)
                bar     = "█" * filled + "░" * (bar_len - filled)
                done_mb = done / (1024 * 1024)
                print(
                    f"\r  {C.CYAN}[{bar}] {pct:3d}%  "
                    f"{done_mb:.1f}/{total_mb:.1f} MB{C.R}",
                    end="", flush=True
                )

        print(f"  {C.CYAN}Downloading v{info.version} ({total_mb:.1f} MB)...{C.R}")
        downloader = _ota_updater.BinaryDownloader()
        downloader.download(info.target, dest, progress_cb=_cli_progress)
        print()  # newline after progress bar

        _print_banner()
        _top("APPLYING UPDATE")
        _blank()
        _row(f"  {C.CYAN}SHA-256 and Ed25519 verified. Staging new binary...{C.R}")
        _blank()
        _bot()
        print()

        from common.os_replacer import perform_update
        perform_update(dest, get_exe_path(), zw_client=zw_client)

        _print_banner()
        _top("UPDATE COMPLETE")
        _blank()
        _row(f"  {C.SUCCESS}v{info.version} installed. Agent will restart via service manager.{C.R}")
        _blank()
        _bot()
        time.sleep(3)

        # On Windows: binary swapped inline. The new agent will call
        # startup_bak_cleanup() on next start to remove .bak automatically.
        # On Linux/macOS: systemctl/launchctl restart was called.
        # Exit the CLI so the process exits cleanly.
        sys.exit(0)

    except _ota_updater.IntegrityError as exc:
        _print_banner()
        _top("INTEGRITY FAILURE")
        _blank()
        _row(f"  {C.ERROR}Binary tampered or corrupt. Download purged.{C.R}")
        _row(f"  {C.MUTED}{exc}{C.R}")
        _blank()
        _bot()
        time.sleep(3)

    except _ota_updater.BinarySignatureError as exc:
        _print_banner()
        _top("SIGNATURE FAILURE")
        _blank()
        _row(f"  {C.ERROR}Per-binary Ed25519 signature verification failed.{C.R}")
        _row(f"  {C.MUTED}{exc}{C.R}")
        _blank()
        _bot()
        time.sleep(3)

    except _ota_updater.ManifestVerificationError as exc:
        _print_banner()
        _top("MANIFEST VERIFICATION FAILED")
        _blank()
        _row(f"  {C.ERROR}Manifest signature invalid \u2014 possible tampering.{C.R}")
        _row(f"  {C.MUTED}{exc}{C.R}")
        _blank()
        _bot()
        time.sleep(3)

    except Exception as exc:
        _print_banner()
        _top("UPDATE FAILED")
        _blank()
        _row(f"  {C.ERROR}Update error: {exc}{C.R}")
        _blank()
        _bot()
        logging.error("CLI OTA update failed: %s", exc, exc_info=True)
        time.sleep(3)


def main_cli(zw_client):

    """Activated flow: status, start daemon, and disable controls."""
    _enable_ansi()
    while True:
        _print_banner()
        _refresh_license_state_for_dashboard(zw_client)
        service_running = _is_daemon_running()
        has_token, license_active, enrolled, protection_running = _dashboard_runtime_state(zw_client, service_running)

        _top("SENTINEL AGENT")
        _blank()
        _row(f"  {_status_dot_text(has_token, license_active, protection_running)}")
        _blank()
        _div()
        _badge("License", _license_badge_text(has_token, license_active), ok=(license_active if has_token else None))
        _badge("Protection", "RUNNING" if protection_running else "STOPPED", ok=protection_running)
        _badge("Enrolled", "YES" if enrolled else "NO", ok=enrolled)
        _badge("Organization", zw_client.organization_display_name(), ok=None)
        _badge("Username", _sanitize_username(getattr(zw_client, "operator_username", "Unknown")), ok=None)
        _badge("Device Name", _sanitize_asset_name(getattr(zw_client, "asset_name", "Unknown")), ok=None)
        _badge("Version", AGENT_VERSION, ok=None)
        _div()
        _blank()
        _menu_item("1", "View agent status")
        _menu_item("2", "Start background daemon")
        _menu_item("3", "Disable agent", danger=True)
        # Option 4: shown only when a verified update is detected
        _ota_available_version = None
        if _OTA_AVAILABLE:
            try:
                _checker = _ota_updater.UpdateChecker(AGENT_VERSION)
                # Use cached result only (no blocking network call in menu render)
                _cached = _checker._cached_result
                if _cached is not None:
                    _ota_available_version = _cached.version
                    _menu_item("4", f"Update Agent to v{_ota_available_version}")
            except Exception:
                pass
        _blank()
        _bot()
        print()

        _opt_max = "4" if _ota_available_version else "3"
        choice = input(f"{C.CYAN}Select option (1-{_opt_max}, Q to exit): {C.R}").strip().lower()
        if choice == "1":
            _show_status_screen(zw_client)
            continue
        if choice == "2":
            if service_running:
                _print_banner()
                _top("DAEMON ALREADY RUNNING")
                _blank()
                _row(f"  {C.SUCCESS}Background protection is already active.{C.R}")
                _blank()
                _bot()
                print()
                time.sleep(1.5)
                continue

            # Start daemon
            _print_banner()
            _top("STARTING DAEMON")
            _blank()
            _row(f"  {C.CYAN}Launching background agent...{C.R}")
            _blank()
            _bot()
            print()
            started, pid = _spawn_daemon_process()
            _print_banner()
            if started:
                _top("DAEMON STARTED")
                _blank()
                _row(f"  {C.SUCCESS}Background agent running (PID {pid}).{C.R}")
            else:
                _top("DAEMON FAILED")
                _blank()
                _row(f"  {C.ERROR}Could not start background agent.{C.R}")
            _blank()
            _bot()
            print()
            time.sleep(2)
            continue
        if choice == "3":
            invoke_disable_cli(zw_client)
            continue
        if choice == "4" and _ota_available_version and _OTA_AVAILABLE:
            _run_cli_update(zw_client, _ota_available_version)
            continue
        if choice in ("q", "quit", "x", "exit"):
            break





# ============================================================================
# MODULE 7: WATCHDOG — Detached Guardian Process (DACL Fallback)
# ============================================================================

def watchdog_process(target_exe_path):
    """
    Silent background guardian. Completely separate process tree from the main agent.
    If the main agent is killed (DACL failed or was bypassed), the watchdog:
      1. Detects the agent is gone within 5 seconds
      2. Acquires PROMPT_MUTEX so only ONE password prompt runs at a time
      3. Spawns a visible password CLI window
      4. If password correct  -> watchdog exits too (full shutdown)
      5. If password wrong    -> watchdog waits 30s cooldown, then revives agent with --no-watchdog
    """
    time.sleep(5)  # Let the main agent finish starting
    executable_name = os.path.basename(target_exe_path)
    
    logging.info(f"[WATCHDOG] Guardian started for '{executable_name}' (PID: {os.getpid()})")

    # Claim the watchdog mutex.  A daemon restart can briefly overlap the old
    # and new processes; without this check every restart leaves another
    # watchdog behind, which appears as extra SentinelAgent processes.
    wd_mutex, wd_error = _windows_create_permissive_mutex(WATCHDOG_MUTEX_NAME, True)
    if not wd_mutex or wd_error in (183, 5):  # 183=ERROR_ALREADY_EXISTS, 5=ERROR_ACCESS_DENIED
        if wd_mutex:
            ctypes.windll.kernel32.CloseHandle(wd_mutex)
        logging.info("[WATCHDOG] Another watchdog is already active (err=%s); exiting.", wd_error)
        return

    while True:
        try:
            # Check the main mutex before interpreting shutdown signals.  During
            # an OTA restart the old daemon writes an ``ota-restart`` signal
            # while it is still alive; returning here would make the watchdog
            # disappear before it can supervise the replacement process.
            base_dir = os.path.dirname(target_exe_path)
            # Check if main agent holds its mutex.
            # The GUI agent holds MUTEX_NAME; the daemon holds DAEMON_MUTEX_NAME.
            # The watchdog must check BOTH — if either is held, the agent is alive.
            agent_alive = False
            for probe_name in (MUTEX_NAME, DAEMON_MUTEX_NAME):
                probe_mutex, probe_err = _windows_create_permissive_mutex(probe_name, True)
                if probe_mutex:
                    ctypes.windll.kernel32.CloseHandle(probe_mutex)
                if probe_err in (183, 5):  # Mutex is held by the agent process
                    agent_alive = True
                    break

            if not agent_alive:
                # If the agent was intentionally shut down (via disable/stop), it will
                # create a shutdown signal file. In that case, the watchdog should
                # not pop up a password prompt.
                base_dir = os.path.dirname(target_exe_path)
                shutdown_file = _shutdown_signal_path(base_dir)
                if os.path.exists(shutdown_file):
                    # Read the signal to check if it's an OTA restart
                    shutdown_data = consume_shutdown_signal(base_dir)
                    shutdown_reason = (shutdown_data or {}).get("reason", "") if isinstance(shutdown_data, dict) else ""
                    if shutdown_reason == "ota-restart":
                        logging.info("[WATCHDOG] OTA restart signal detected. Waiting for replacement agent...")
                        # Fall through to OTA recovery below
                    else:
                        logging.info("[WATCHDOG] Shutdown signal detected (reason=%s); exiting watchdog.", shutdown_reason)
                        sys.exit(0)
                else:
                    shutdown_reason = ""

                # --- OTA Recovery ---
                # If a .bak file exists OR we got an ota-restart signal, the agent
                # is restarting for an OTA update. Wait for the replacement to
                # acquire the daemon mutex. If it never starts, relaunch or rollback.
                bak_path = target_exe_path + ".bak"
                has_bak = os.path.exists(bak_path)
                if has_bak or shutdown_reason == "ota-restart":
                    logging.info(
                        "[WATCHDOG] OTA update in progress (bak=%s, signal=%s). "
                        "Waiting up to 5 minutes for replacement agent...",
                        has_bak, shutdown_reason == "ota-restart",
                    )
                    replacement_started = False
                    for _wait_tick in range(60):  # 60 × 5s = 5 minutes
                        time.sleep(5)
                        # Check if the replacement agent acquired a mutex
                        for probe_name in (MUTEX_NAME, DAEMON_MUTEX_NAME):
                            probe_mutex, probe_err = _windows_create_permissive_mutex(probe_name, True)
                            if probe_mutex:
                                ctypes.windll.kernel32.CloseHandle(probe_mutex)
                            if probe_err in (183, 5):  # ERROR_ALREADY_EXISTS or ERROR_ACCESS_DENIED
                                replacement_started = True
                                break
                        if replacement_started:
                            break
                        # Also check if a new shutdown signal appeared
                        if os.path.exists(_shutdown_signal_path(base_dir)):
                            logging.info("[WATCHDOG] Shutdown signal during OTA wait; exiting.")
                            sys.exit(0)

                    if replacement_started:
                        logging.info("[WATCHDOG] Replacement agent started successfully. Exiting watchdog.")
                        sys.exit(0)

                    # Replacement never started — try to relaunch the current exe
                    logging.warning("[WATCHDOG] Replacement agent did not start within 5 minutes. Attempting relaunch...")
                    try:
                        from common.os_replacer import _relaunch_detached
                        if _relaunch_detached(target_exe_path, reopen_gui=False):
                            logging.info("[WATCHDOG] Relaunched agent from current exe. Exiting watchdog.")
                            sys.exit(0)
                    except Exception as relaunch_exc:
                        logging.error("[WATCHDOG] Relaunch failed: %s", relaunch_exc)

                    # Relaunch failed — rollback from .bak if available
                    if has_bak:
                        logging.warning("[WATCHDOG] Relaunch failed. Rolling back from .bak...")
                        try:
                            import shutil
                            shutil.copy2(bak_path, target_exe_path)
                            logging.info("[WATCHDOG] Rolled back to previous version from .bak.")
                            from common.os_replacer import _relaunch_detached
                            if _relaunch_detached(target_exe_path, reopen_gui=False):
                                logging.info("[WATCHDOG] Relaunched rolled-back agent. Exiting watchdog.")
                                sys.exit(0)
                        except Exception as rollback_exc:
                            logging.critical("[WATCHDOG] Rollback also failed: %s. Manual recovery needed.", rollback_exc)

                    logging.critical("[WATCHDOG] All OTA recovery attempts failed. Exiting.")
                    sys.exit(1)

                # Main agent terminated without an authorized shutdown signal.
                logging.warning(
                    "[WATCHDOG] Main agent terminated unexpectedly! "
                    "Self-protection guardian reviving SentinelAgent..."
                )
                try:
                    from common.os_replacer import _relaunch_detached
                    if _relaunch_detached(target_exe_path, reopen_gui=False):
                        logging.info("[WATCHDOG] SentinelAgent successfully revived by guardian watchdog.")
                        time.sleep(10)
                        continue
                    else:
                        logging.error("[WATCHDOG] Detached relaunch returned False. Retrying in 10s...")
                        time.sleep(10)
                        continue
                except Exception as revive_exc:
                    logging.error("[WATCHDOG] Failed to revive main agent: %s. Retrying in 10s...", revive_exc)
                    time.sleep(10)
                    continue

            time.sleep(5)  # Reduced polling frequency (was 3s)
        except Exception as e:
            logging.error(f"[WATCHDOG] Error: {e}")
            time.sleep(5)


# ============================================================================
# MODULE 8: FILE EXPORTS
# ============================================================================

def export_fingerprint_json(base_dir, fingerprint, username=None, asset_name=None, hostname=None, organization_name=None):
    """Exports merged fingerprint + identity metadata to device_fingerprint.json."""
    payload = dict(_read_fingerprint_json(base_dir))
    payload.update(fingerprint or {})
    if username is not None:
        payload["username"] = _sanitize_username(username)
    if asset_name is not None:
        payload["asset_name"] = _sanitize_asset_name(asset_name)
    if hostname is not None:
        payload["hostname"] = _sanitize_hostname(hostname)
    if organization_name is not None:
        payload["organization_name"] = _sanitize_organization_name(organization_name)
    payload["identity_updated_at"] = datetime.datetime.now().isoformat()
    filepath = _fingerprint_json_path(base_dir)
    if _write_fingerprint_json(base_dir, payload):
        logging.info(f"Fingerprint saved: {filepath}")
    else:
        logging.warning("Fingerprint metadata was not updated; existing fingerprint retained: %s", filepath)

def export_products_csv(base_dir, inventory):
    """Exports the full inventory to products.csv."""
    filepath = _state_path(base_dir, "products.csv")
    if not inventory:
        return

    fieldnames = ["category", "name", "vendor", "version", "serial_number",
                  "install_date", "install_location", "extra_info", "source",
                  "last_seen", "change_type"]

    from io import StringIO

    buffer = StringIO()
    writer = csv.DictWriter(buffer, fieldnames=fieldnames, extrasaction='ignore')
    writer.writeheader()
    writer.writerows(inventory)
    serialized = buffer.getvalue().encode("utf-8")
    encrypted = encrypt_data(serialized, "products_export")
    data_to_write = encrypted if encrypted else serialized
    os.makedirs(os.path.dirname(filepath), exist_ok=True)
    temp_path = f"{filepath}.{uuid.uuid4().hex}.tmp"
    with open(temp_path, "wb") as f:
        f.write(data_to_write)
        f.flush()
        os.fsync(f.fileno())
    os.replace(temp_path, filepath)
    _make_macos_shared_file(filepath)
    try:
        subprocess.run(
            ["attrib", "+H", "+S", filepath],
            capture_output=True,
            text=True,
            timeout=3,
            startupinfo=_windows_hidden_startupinfo(),
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
    except Exception:
        pass
    logging.info(f"Products CSV saved: {filepath} ({len(inventory)} items)")


# ============================================================================
# MODULE 9: MAIN ORCHESTRATOR
# ============================================================================

def show_windows_notification(title, message):
    """Shows a native Windows toast notification."""
    if sys.platform != "win32":
        return
    try:
        temp_dir = os.environ.get('TEMP', 'C:\\Windows\\Temp')
        ps_script = (
            '[void] [System.Reflection.Assembly]::LoadWithPartialName("System.Windows.Forms");'
            '$objNotifyIcon = New-Object System.Windows.Forms.NotifyIcon;'
            '$objNotifyIcon.Icon = [System.Drawing.SystemIcons]::Information;'
            f'$objNotifyIcon.BalloonTipTitle = "{title}";'
            f'$objNotifyIcon.BalloonTipText = "{message}";'
            '$objNotifyIcon.Visible = $True;'
            '$objNotifyIcon.ShowBalloonTip(5000);'
            'Start-Sleep -Seconds 5;'
            '$objNotifyIcon.Dispose();'
        )
        # Do not copy PowerShell into TEMP under the agent's name. Apart from
        # leaving an unnecessary executable behind, that made the onefile
        # extraction directory look like it contained a second agent.
        ps_path = os.path.join(
            os.environ.get("SystemRoot", r"C:\Windows"),
            "System32", "WindowsPowerShell", "v1.0", "powershell.exe",
        )
        if not os.path.isfile(ps_path):
            ps_path = "powershell.exe"

        # Run PowerShell detached.
        subprocess.Popen([ps_path, "-WindowStyle", "Hidden", "-Command", ps_script], 
                         creationflags=subprocess.CREATE_NO_WINDOW)
        
        logging.info(f"Showed notification: {title} - {message}")
    except Exception as e:
        logging.error(f"Failed to show notification: {e}")

def hide_console():
    """Hides the console window so the agent runs invisibly."""
    if sys.platform != "win32":
        return
    if "--dev" in sys.argv or "--no-hide" in sys.argv or os.environ.get("ZEROWATCH_DEV_MODE") == "1":
        print("[CONSOLE LOG] Skipping console hiding (debug/dev mode active).")
        return
    whnd = ctypes.windll.kernel32.GetConsoleWindow()
    if whnd != 0:
        ctypes.windll.user32.ShowWindow(whnd, 0)  # SW_HIDE

def main_agent():
    """
    The core agent loop. Runs silently in the background.
    """
    # --- Bootstrap ---
    mutex = enforce_single_daemon_instance()
    # Console hiding moved down so user can enroll on first run
    
    logging.info("=" * 50)
    logging.info(f"SentinelAgent v{AGENT_VERSION} starting (PID: {os.getpid()})")
    logging.info("=" * 50)

    hardened_mode = _is_hardened_mode()
    logging.info(
        "Hardening profile: %s",
        "enabled (--hardened)" if hardened_mode else "standard (default)",
    )

    # --- Self-Protection & Watchdog ---
    if sys.platform == "win32":
        ctrl_handler_ref = install_ctrl_handler()
        if hardened_mode:
            dacl_ok = harden_process_acl()
        else:
            dacl_ok = False
            logging.info("Skipping process ACL hardening in standard profile.")

        skip_watchdog = "--no-watchdog" in sys.argv
        
        def spawn_watchdog():
            exe_path = get_exe_path()
            if exe_path.endswith('.py'):
                watchdog_args = [sys.executable, exe_path, "--watchdog", exe_path]
            else:
                watchdog_args = [exe_path, "--watchdog", exe_path]
            DETACHED = 0x00000008
            NEW_GROUP = 0x00000200
            subprocess.Popen(
                watchdog_args,
                creationflags=DETACHED | NEW_GROUP | subprocess.CREATE_NO_WINDOW,
                startupinfo=_windows_hidden_startupinfo(),
            )
            logging.info("Watchdog guardian spawned as detached process.")

        if not skip_watchdog:
            if not _is_windows_mutex_held(WATCHDOG_MUTEX_NAME):
                spawn_watchdog()
            else:
                logging.info("[MAIN] Watchdog already active; skipping spawn.")
        else:
            logging.info("Skipping watchdog spawn (--no-watchdog mode, existing watchdog is monitoring).")

        # --- Persistence ---
        task_ok = register_task_scheduler()
        if not task_ok:
            logging.warning("Scheduled task setup failed, falling back to Run-key startup registration.")
            register_startup_registry()

        if hardened_mode:
            register_windows_service()
        else:
            logging.info("Skipping Windows service persistence in standard profile.")
    else:
        try:
            from platforms import PlatformFactory
            plat = PlatformFactory.create()
            if hasattr(plat, "persistence_manager") and hasattr(plat.persistence_manager, "register_startup"):
                plat.persistence_manager.register_startup(
                    get_exe_path(), daemon_args=["--daemon"]
                )
        except Exception as _p_err:
            logging.debug("Non-Windows persistence setup: %s", _p_err)

    # --- Working directory for output files ---
    base_dir = get_base_dir()
    operator_username = resolve_agent_username(base_dir, prompt=False)
    hostname = resolve_hostname(base_dir)
    asset_name = resolve_asset_name(base_dir, prompt=False, default_hostname=hostname)
    identity = _load_identity_from_fingerprint(base_dir)

    # --- Fingerprint ---
    logging.info("Collecting device fingerprint...")
    cached_fp = _read_fingerprint_json(base_dir)
    if cached_fp.get("device_id"):
        logging.info("Using cached device fingerprint.")
        fingerprint = cached_fp
    else:
        logging.info("No cached fingerprint; collecting fresh hardware ID.")
        fingerprint = collect_fingerprint()

    export_fingerprint_json(
        base_dir,
        fingerprint,
        username=operator_username,
        asset_name=asset_name,
        hostname=hostname,
        organization_name=identity.get("organization_name"),
    )
    logging.info(f"Device ID: {fingerprint['device_id']}")
    _append_gui_log(base_dir, f"Daemon Startup: device_id={fingerprint['device_id']}")

    # --- Initialize API Client ---
    zw_client = ZeroWatchClient(
        base_dir,
        fingerprint['device_id'],
        hostname,
        fingerprint_data=fingerprint,
        operator_username=operator_username,
        asset_name=asset_name,
    )

    # If no JWT, keep the daemon alive while the join request is pending or
    # while the backend is temporarily unavailable.  Exiting here leaves the
    # device stuck in linked_pending_sync until a user manually relaunches it.
    enrollment_attempt = 0
    while not zw_client.jwt:
        shutdown_request = consume_shutdown_signal(base_dir)
        if shutdown_request:
            logging.info(
                "Shutdown signal received while waiting for enrollment. Reason: %s",
                shutdown_request.get("reason", "unknown") if isinstance(shutdown_request, dict) else "unknown",
            )
            return "shutdown"
        if _wait_for_enrollment(zw_client, base_dir):
            break
        enrollment_attempt += 1
        retry_delay = min(30 * (2 ** min(enrollment_attempt - 1, 3)), 120)
        logging.warning(
            "Enrollment is not complete; retrying in %ds (attempt %d).",
            retry_delay,
            enrollment_attempt,
        )
        time.sleep(retry_delay)

    if not zw_client.jwt:
        return "waiting"

    def _send_immediate_daemon_heartbeat(reason):
        """Send a heartbeat before any potentially slow Windows work."""
        try:
            result = zw_client.heartbeat()
            logging.info(
                "[HEARTBEAT] Immediate daemon heartbeat (%s) result=%s status=%s.",
                reason,
                result,
                zw_client.last_server_status,
            )
            return result
        except Exception:
            logging.exception("[HEARTBEAT] Immediate daemon heartbeat failed (%s).", reason)
            return None

    # The GUI sends its first heartbeat from the dashboard refresh worker, but
    # the daemon must prove liveness before startup inventory/cache work.
    _send_immediate_daemon_heartbeat("authenticated")

    approval_sync_claimed = zw_client.claim_approval_sync()
    approval_sync_already_complete = zw_client.approval_sync_complete()
    if approval_sync_claimed:
        logging.info("[ENROLLMENT] Approval claimed by daemon; starting one complete inventory sync.")
    elif approval_sync_already_complete:
        logging.info("[ENROLLMENT] Approval sync already complete; skipping duplicate startup sync.")

    # Keep the endpoint alive while the initial inventory is running. Windows
    # inventory can take longer than one heartbeat interval, so the heartbeat
    # service must not wait for the scan to finish.
    scan_heartbeat_stop = threading.Event()
    def _scan_heartbeat_worker():
        while not scan_heartbeat_stop.is_set():
            result = zw_client.heartbeat()
            if result is False and zw_client.last_server_status in (401, 403):
                logging.warning(
                    "[HEARTBEAT] Backend rejected heartbeat: HTTP %s",
                    zw_client.last_server_status,
                )
            elif result is True:
                logging.info("[HEARTBEAT] Pre-scan heartbeat accepted (status=%s).", zw_client.last_server_status)
            scan_heartbeat_stop.wait(HEARTBEAT_INTERVAL)

    scan_heartbeat_thread = threading.Thread(
        target=_scan_heartbeat_worker, name="pre-scan-heartbeat", daemon=True
    )
    scan_heartbeat_thread.start()

    # --- Protect agent files on disk ---
    if hardened_mode:
        protect_agent_files()
    else:
        logging.info("Skipping file ACL protection in standard profile.")


    # Publish the approval baseline before initializing the scanner/cache.
    # Cache setup and filesystem enumeration can be slow or blocked by a
    # stale process; neither should delay the first inventory upload.
    if is_inventory_scan_enabled() and not approval_sync_already_complete:
        baseline_software = get_installed_software_registry()
        baseline_hardware = get_detailed_hardware_profile()
        logging.info(
            "Initial Windows Layer 0 baseline collected (%d installed-software items).",
            len(baseline_software),
        )
        if baseline_software and zw_client.jwt:
            try:
                zw_client.sync_full(baseline_software, baseline_hardware, inventory_scope="partial")
                logging.info("[STARTUP_SCAN] Initial Layer 0 baseline synced to backend immediately.")
            except Exception as e:
                logging.warning(f"[STARTUP_SCAN] Immediate Layer 0 baseline sync failed: {e}")
    else:
        baseline_software = []
        baseline_hardware = get_detailed_hardware_profile() if is_inventory_scan_enabled() else {}

    # --- Initialize Scan Orchestrator ---
    # Wraps the existing registry scanner + adds Store apps, drivers,
    # OS version, portable PE binaries, and manifest parsing.
    # The orchestrator is passed to the monitor thread so both share
    # the same SQLite cache and snapshot state.
    try:
        from scanner import ScanOrchestrator
        from platforms import PlatformFactory

        platform = PlatformFactory.create(get_installed_software_registry)

        _orchestrator = ScanOrchestrator(
            base_dir=base_dir,
            existing_registry_fn=get_installed_software_registry,
            agent_version=AGENT_VERSION,
            software_collector=platform.software_collector,
            binary_inspector=platform.binary_inspector,
            filesystem_walker=platform.filesystem_walker,
        )
        # Warm the delta snapshot from the previous session's cache so
        # the first run_registry_delta() doesn't treat everything as new.
        _orchestrator.load_snapshot_from_cache()
        logging.info("ScanOrchestrator initialized via PlatformFactory (scan cache warmed).")
    except Exception as _orch_err:
        logging.error(f"ScanOrchestrator init failed, falling back to registry only: {_orch_err}")
        _orchestrator = None

    # --- Daemon-owned post-enrollment synchronization ---
    # Publish the fast baseline above, then run one complete deep scan in a
    # long-lived worker.  No GUI callback owns this lifecycle and no timeout
    # starts a second scanner against the same SQLite cache.
    deep_scan_done = threading.Event()
    if is_inventory_scan_enabled() and _orchestrator is not None and not approval_sync_already_complete:
        def _on_fs_delta(added_items, removed_items):
            if (added_items or removed_items) and zw_client.jwt:
                try:
                    zw_client.sync_delta(added_items, removed_items)
                except Exception:
                    logging.exception("[SCAN] Background filesystem delta sync failed.")

        def _run_initial_deep_scan():
            started = time.perf_counter()
            logging.info("[STARTUP_SCAN] Initial priority scan started (daemon-owned).")
            sync_ok = False
            try:
                # Use startup scan: L0 + priority-path L1/L2 (parallelized).
                # Full disk walk is left to the periodic deep scan (24h cadence).
                deep_items = _orchestrator.run_startup_scan()
                if zw_client.jwt:
                    synced = zw_client.sync_complete_inventory(deep_items, baseline_hardware)
                    sync_ok = synced
                    if synced:
                        logging.info(
                            "[STARTUP_SCAN] Initial priority scan completed and synced: %d items in %.1fs.",
                            len(deep_items), time.perf_counter() - started,
                        )
                    else:
                        logging.warning("[STARTUP_SCAN] Priority scan completed but full sync was not accepted.")
            except Exception:
                logging.exception("[STARTUP_SCAN] Initial priority scan failed.")
            finally:
                if approval_sync_claimed:
                    zw_client.finish_approval_sync(sync_ok)
                deep_scan_done.set()
                if zw_client.jwt:
                    try:
                        _orchestrator.start_periodic_scans(on_delta=_on_fs_delta)
                        logging.info("[SCAN] Periodic filesystem scans enabled.")
                    except Exception:
                        logging.exception("[SCAN] Could not enable periodic filesystem scans.")

        threading.Thread(
            target=_run_initial_deep_scan,
            name="windows-initial-startup-scan",
            daemon=True,
        ).start()
        logging.info("[STARTUP_SCAN] Initial priority scan queued immediately after approval baseline.")
    else:
        if approval_sync_claimed:
            # No scanner means the claimed approval cannot be completed yet;
            # leave enrollment valid and allow the next daemon cycle to retry.
            zw_client.finish_approval_sync(False)
        deep_scan_done.set()
        if approval_sync_already_complete and _orchestrator is not None:
            try:
                _orchestrator.start_periodic_scans()
            except Exception:
                logging.exception("[SCAN] Could not resume periodic scans after completed approval sync.")
        if is_inventory_scan_enabled():
            logging.warning("[SCAN] Orchestrator unavailable; baseline-only sync used.")

    # --- Full Inventory ---
    # The legacy timeout/restart implementation is retained below for
    # reference, but is disabled.  It could overlap SQLite workers and make
    # the deep scan appear to be skipped.
    if False and is_inventory_scan_enabled():
        show_windows_notification("Zerowatch", "Sentinel Agent running in Background")
        logging.info("Running full software + hardware inventory...")
        inventory_scope = "complete"

        if _orchestrator is not None:
            # Phase A: Full scan including Layer 0 (registry, Store, drivers, OS)
            # and Layer 1 + 2 (deep filesystem, PE binaries, manifests). Keep
            # linking responsive and avoid blocking heartbeat service on a slow
            # or permission-heavy filesystem walk.
            scan_result = []
            scan_error = []
            scan_stop = threading.Event()
            scan_done = threading.Event()
            deep_scan_pending = False

            def _run_initial_scan():
                try:
                    scan_result.extend(_orchestrator.run_full_scan(
                        include_filesystem=True, stop_event=scan_stop
                    ))
                except Exception as exc:
                    scan_error.append(exc)
                finally:
                    scan_done.set()

            scan_thread = threading.Thread(
                target=_run_initial_scan, name="windows-initial-scan", daemon=True
            )
            scan_thread.start()
            scan_completed = scan_done.wait(timeout=55)
            if scan_completed and not scan_error:
                software = scan_result
            else:
                if not scan_completed:
                    logging.warning(
                        "Initial Windows deep scan exceeded 55 seconds; sending fast installed-software inventory."
                    )
                    # Hand the scanner over cleanly to the periodic deep
                    # scan.  Leaving this worker alive while starting a
                    # second scan causes concurrent SQLite/cache access and
                    # can prevent deep results from being uploaded.
                    scan_stop.set()
                    scan_thread.join(timeout=5)
                    scan_error.append(TimeoutError("initial deep scan timed out"))
                    deep_scan_pending = True
                else:
                    logging.warning(
                        "Initial Windows deep scan failed (%s); sending fast installed-software inventory.",
                        scan_error[0] if scan_error else "unknown error",
                    )
                software = get_installed_software_registry()
                inventory_scope = "partial"
        else:
            # Fallback: existing registry scanner (unchanged behaviour).
            software = get_installed_software_registry()
            inventory_scope = "partial"

        # Get high-fidelity hardware profile (unchanged)
        hardware_data = baseline_hardware

        logging.info("Syncing full inventory to backend via JSON...")
        zw_client.sync_full(software, hardware_data, inventory_scope=inventory_scope)

        show_windows_notification("Zerowatch", "Sentinel Agent stopped scanning")

        if _orchestrator is not None:
            # Phase B-1: Immediately flush cached items from previous session.
            # The scan cache already has 7,000+ items from the last completed scan.
            # Emit them as 'added' deltas right now so the backend shows the full
            # inventory within seconds — before any race condition can interrupt us.
            # The periodic scan will then only need to send *changes* since last run.
            try:
                cached_items = _orchestrator._cache.all_cached_items()
                if cached_items:
                    # Build additions: items in cache that are NOT already in the
                    # current snapshot (which only has Layer 0 registry items).
                    with _orchestrator._snapshot_lock:
                        existing_keys = set(_orchestrator._last_snapshot.keys())
                    new_additions = []
                    for item in cached_items:
                        if item.is_valid() and item.dedup_key() not in existing_keys:
                            d = item.to_api_dict()
                            d["change_type"] = "added"
                            new_additions.append(d)
                            with _orchestrator._snapshot_lock:
                                _orchestrator._last_snapshot[item.dedup_key()] = item
                    if new_additions:
                        logging.info(
                            "Flushing %d cached items to backend as initial delta.",
                            len(new_additions),
                        )
                        zw_client.sync_delta(new_additions, [])
                        logging.info("Cache flush complete: %d items pushed.", len(new_additions))
                    else:
                        logging.info("Cache flush: no new items beyond Layer 0.")
            except Exception as _flush_err:
                logging.warning("Cache flush failed (non-fatal): %s", _flush_err)

            # Phase B-2: periodic incremental filesystem scan (background daemon thread).
            # Priority scan runs every 4h covering well-known software locations.
            # Deep scan runs every 24h covering all fixed drives from root.
            # Results are submitted as sync_delta calls — additions and removals.
            def _on_fs_delta(added_items, removed_items):
                if (added_items or removed_items) and zw_client.jwt:
                    zw_client.sync_delta(added_items, removed_items)

            if deep_scan_pending:
                # The timed-out startup scan has already been stopped. Run one
                # clean, complete deep scan before enabling periodic scans and
                # replace the partial enrollment inventory with its result.
                def _run_deep_scan_after_baseline():
                    try:
                        # Publish the bounded deep/software-location pass
                        # first; the all-drive scan continues afterward.
                        _orchestrator.run_priority_scan(on_delta=_on_fs_delta)
                        deep_items = _orchestrator.run_full_scan(
                            include_filesystem=True,
                            on_delta=_on_fs_delta,
                        )
                        if zw_client.jwt:
                            sync_ok = zw_client.sync_complete_inventory(
                                deep_items, hardware_data
                            )
                            logging.info(
                                "Background Windows deep scan sync completed: %s (%d items).",
                                sync_ok,
                                len(deep_items),
                            )
                    except Exception as _deep_err:
                        logging.error(
                            "Background Windows deep scan failed after baseline: %s",
                            _deep_err,
                            exc_info=True,
                        )
                    finally:
                        if zw_client.jwt:
                            _orchestrator.start_periodic_scans(on_delta=_on_fs_delta)
                            logging.info(
                                "Periodic filesystem scan started after initial deep scan."
                            )

                threading.Thread(
                    target=_run_deep_scan_after_baseline,
                    name="windows-initial-deep-scan",
                    daemon=True,
                ).start()
                logging.info("Background Windows deep scan started after baseline sync.")
            else:
                _orchestrator.start_periodic_scans(on_delta=_on_fs_delta)
                logging.info("Periodic filesystem scan started (4h priority / 24h deep).")

    else:
        logging.info("Inventory scan is disabled in settings. Skipping initial full scan.")

    scan_heartbeat_stop.set()
    scan_heartbeat_thread.join(timeout=2)

    zw_client.log_event("STARTUP", {"version": AGENT_VERSION, "status": "active"})

    # --- Background Monitor ---
    # The monitor shares the orchestrator cache.  Do not let it race the
    # daemon-owned initial deep scan; it starts as soon as that scan has
    # finished (or immediately when inventory scanning is disabled).
    def _start_change_monitor():
        deep_scan_done.wait()
        logging.info("Starting background change monitor...")
        monitor = threading.Thread(
            target=monitor_system_changes,
            args=(base_dir, fingerprint, zw_client, _orchestrator),
            daemon=True,
            name="windows-change-monitor",
        )
        monitor.start()

    threading.Thread(
        target=_start_change_monitor,
        name="windows-monitor-bootstrap",
        daemon=True,
    ).start()

    ota_shutdown = threading.Event()
    ota_monitor = None
    if _OTA_AVAILABLE:
        try:
            from common.daemon_ota import start_daemon_ota_monitor
            ota_monitor = start_daemon_ota_monitor(
                get_exe_path(), AGENT_VERSION, ota_shutdown, check_interval=RESTART_CHECK_TIME
            )
        except Exception as exc:
            logging.warning("[OTA] Background update monitor unavailable: %s", exc)


    # --- Heartbeat & Mutual Monitoring Loop ---
    logging.info("Entering heartbeat loop. Agent is fully active.")
    last_heartbeat = 0
    last_watchdog_check = 0
    last_asset_poll = 0
    last_update_cleanup_check = 0
    last_reconcile = time.time()
    reconcile_in_flight = False
    was_offline = False

    pin_mismatch_backoff_idx = 0
    pin_mismatch_next_retry = 0.0

    while True:
        try:
            if ota_shutdown.is_set():
                request_shutdown_signal(base_dir, "ota-restart")
                logging.info("[OTA] Updated agent restart requested.")
                break
            shutdown_request = consume_shutdown_signal(base_dir)
            if shutdown_request:
                reason = shutdown_request.get("reason", "manual-disable")
                logging.info(f"Shutdown signal received. Reason: {reason}")
                zw_client.log_event("SHUTDOWN", {"reason": reason, "source": "shutdown-signal"})
                unregister_startup_registry()
                unregister_task_scheduler()
                unregister_windows_service()
                break

            now = time.time()
            if cert_pinning.get_pin_mismatch_detected():
                if now < pin_mismatch_next_retry:
                    time.sleep(10)
                    continue
                else:
                    logging.info("[PINNING] Retrying connection after pin mismatch backoff...")
                    cert_pinning.reset_pin_mismatch()

            # --- Responsive sleep: poll every 2 s for unlink/shutdown signals ---
            # This replaces a single time.sleep(30) so the daemon can react to an
            # unlink event within 2 seconds and release the SQLite file locks
            # before the GUI's clear_local_state() tries to delete the db files.
            _orchestrator_closed_for_unlink = False
            shutdown_during_sleep = False
            if not zw_client.jwt or zw_client.has_pending_join():
                # Fast reaction: if unlinked or waiting for join approval, do NOT
                # wait 30 seconds before reaching the enrollment polling handler.
                if consume_unlink_signal(base_dir):
                    logging.info("[MAIN] Unlink signal received: closing orchestrator to release db locks.")
                    if _orchestrator is not None:
                        try:
                            _orchestrator.stop_periodic_scans()
                            _orchestrator.close()
                        except Exception as _ce:
                            logging.warning("[MAIN] Error closing orchestrator: %s", _ce)
                    _orchestrator = None
                    zw_client.jwt = None
                if ota_shutdown.is_set():
                    request_shutdown_signal(base_dir, "ota-restart")
                    logging.info("[MAIN] OTA restart requested. Exiting heartbeat loop.")
                    shutdown_during_sleep = True
                elif consume_shutdown_signal(base_dir):
                    logging.info("[MAIN] Shutdown signal detected. Exiting.")
                    shutdown_during_sleep = True
            else:
                for _tick in range(15):  # 15 × 2 s = 30 s total base interval
                    time.sleep(2)
                    # Fast-path: check for an unlink signal written by the GUI
                    if consume_unlink_signal(base_dir):
                        logging.info("[MAIN] Unlink signal received: closing orchestrator to release db locks.")
                        if _orchestrator is not None:
                            try:
                                _orchestrator.stop_periodic_scans()
                                _orchestrator.close()
                            except Exception as _ce:
                                logging.warning("[MAIN] Error closing orchestrator: %s", _ce)
                        _orchestrator_closed_for_unlink = True
                        break
                    # Also respect OTA update restart or shutdown signal mid-sleep
                    if ota_shutdown.is_set():
                        request_shutdown_signal(base_dir, "ota-restart")
                        logging.info("[MAIN] OTA restart requested mid-sleep. Exiting heartbeat loop.")
                        shutdown_during_sleep = True
                        break
                    if consume_shutdown_signal(base_dir):
                        logging.info("[MAIN] Shutdown signal detected mid-sleep. Exiting.")
                        shutdown_during_sleep = True
                        break
            if shutdown_during_sleep:
                break
            if _orchestrator_closed_for_unlink:
                # Force the outer loop to reach the JWT-missing branch immediately
                zw_client.jwt = None
                continue
            now = time.time()

            if cert_pinning.get_pin_mismatch_detected():
                backoff_time = [30, 120, 300, 900, 3600][min(pin_mismatch_backoff_idx, 4)]
                logging.warning(f"[PINNING] Pin mismatch active. Backing off for {backoff_time} seconds...")
                pin_mismatch_next_retry = now + backoff_time
                pin_mismatch_backoff_idx += 1
                continue
            else:
                pin_mismatch_backoff_idx = 0

            # --- Dynamic JWT Reloading for Re-enrollment ---
            if not zw_client.jwt:
                # If we were previously active and had the orchestrator open,
                # close it to stop background scans and release the SQLite file locks.
                if _orchestrator is not None:
                    try:
                        logging.info("[MAIN] Agent unlinked: stopping scans and closing cache connection.")
                        _orchestrator.stop_periodic_scans()
                        _orchestrator.close()
                        # The closed instance must not be reused after the new
                        # JWT is loaded; the post-enrollment path will create
                        # a fresh scanner when this is None.
                        _orchestrator = None
                    except Exception as _close_err:
                        logging.warning("[MAIN] Error closing orchestrator (non-fatal): %s", _close_err)

                zw_client.jwt = zw_client._load_jwt()
                if not zw_client.jwt:
                    # After unlink/re-enrollment, the GUI may be closed before
                    # approval.  Do not wait only for a token file written by
                    # the GUI; the daemon must poll the persisted pending join
                    # request itself and save the JWT when the admin approves.
                    if _wait_for_enrollment(zw_client, base_dir):
                        zw_client.jwt = zw_client._load_jwt()
                if zw_client.jwt:
                    logging.info("[MAIN] Token dynamically re-loaded from disk. Re-enrolling agent.")
                    _send_immediate_daemon_heartbeat("re-enrolled")
                    _run_post_enrollment_scan(zw_client, _orchestrator, base_dir)
                    last_heartbeat = 0
                    was_offline = False
                else:
                    # Skip active heartbeat checks until token is available
                    time.sleep(2)
                    continue

            # --- Connectivity-aware offline queue flush ---
            network_ok = check_backend_connectivity()
            if not network_ok:
                if not was_offline:
                    was_offline = True
                    logging.warning("[OFFLINE] Backend network unavailable. Running local collection mode.")
                flush_result = {"flushed": 0, "pending": 0, "attempted": 0}
            else:
                flush_result = zw_client.flush_offline_queue(network_available=True)

            if flush_result.get("flushed", 0) > 0:
                if was_offline:
                    was_offline = False
                    logging.info(
                        "[ONLINE] Connection restored. Flushed %s queued requests.",
                        flush_result.get("flushed", 0),
                    )
                    zw_client.log_event("RECONNECTED", {"flushed_count": flush_result.get("flushed", 0)})

            # Periodic inventory reconciliation (every 24h) or after offline queue overflow
            if (
                network_ok
                and zw_client.jwt
                and zw_client.license_active
                and is_inventory_scan_enabled()
                and not reconcile_in_flight
                and (
                    zw_client._queue_overflowed
                    or (now - last_reconcile) >= INVENTORY_RECONCILE_INTERVAL
                )
            ):
                reconcile_reason = "queue_overflow" if zw_client._queue_overflowed else "periodic_24h"
                last_reconcile = now
                zw_client._queue_overflowed = False
                reconcile_in_flight = True

                def _run_reconcile(reason=reconcile_reason):
                    nonlocal reconcile_in_flight
                    try:
                        if _orchestrator is not None:
                            sw_full = _orchestrator.run_full_scan(include_filesystem=False)
                        else:
                            sw_full = get_installed_software_registry()
                        hw_full = get_detailed_hardware_profile()
                        zw_client.sync_complete_inventory(sw_full, hw_full)
                        logging.info("[RECONCILE] Periodic inventory reconciliation completed (reason=%s, items=%d).", reason, len(sw_full))
                    except Exception as rec_exc:
                        logging.warning("[RECONCILE] Periodic reconciliation failed (%s): %s", reason, rec_exc)
                    finally:
                        reconcile_in_flight = False

                threading.Thread(target=_run_reconcile, name="inventory-reconcile", daemon=True).start()
            
            # Check if Watchdog is still alive (every 60s) — Windows only
            if sys.platform == "win32" and not skip_watchdog and (now - last_watchdog_check) > 60:
                last_watchdog_check = now
                if not _is_windows_mutex_held(WATCHDOG_MUTEX_NAME):
                    if _is_windows_mutex_held(MUTEX_NAME):
                        logging.warning("[MAIN] Watchdog missing while GUI is active; reviving watchdog...")
                        spawn_watchdog()
                    else:
                        logging.debug("[MAIN] GUI is not active; watchdog revival suppressed.")

            # Poll asset info every 15 minutes
            if (now - last_asset_poll) >= 15 * 60:
                last_asset_poll = now
                logging.info("[MAIN] Polling asset info...")
                asset_info = zw_client.get_asset_info()
                if asset_info:
                    zw_client._save_asset_info(asset_info)
                    logging.info("[MAIN] Asset info updated.")

            # Heartbeat to backend every HEARTBEAT_INTERVAL
            if (now - last_heartbeat) >= HEARTBEAT_INTERVAL:
                last_heartbeat = now
                license_was_active = zw_client.license_active
                # Heartbeat remains a connectivity signal even while licensed
                # features are inactive; the backend persists lastSeen and
                # returns the current license state in the response.
                result = zw_client.heartbeat()
                license_is_active = zw_client.license_active

                if result is None:
                    if not was_offline:
                        was_offline = True
                        logging.warning("[OFFLINE] Lost connection to backend. Queuing events locally.")
                        zw_client.log_event("DISCONNECTED", {"reason": "heartbeat_failed"})
                elif license_was_active and not license_is_active:
                    logging.info("[LICENSE] License inactive. Pausing telemetry and heartbeat until renewed.")
                elif (not license_was_active) and license_is_active:
                    logging.info("[LICENSE] License renewed. Resuming heartbeat and data collection.")
                    _run_post_enrollment_scan(zw_client, _orchestrator, base_dir)
                    zw_client.log_event("LICENSE_RENEWED", {"status": "active"})
                elif result is True:
                    logging.info("[HEARTBEAT] Success (status=%s).", zw_client.last_server_status)
                    pin_mismatch_backoff_idx = 0

                    # The old OTA watchdog is launched from the renamed
                    # .bak image and may release that file only after it sees
                    # this replacement daemon alive.  Retry the commit after
                    # a real heartbeat so cleanup does not depend on opening
                    # the GUI later.
                    if now - last_update_cleanup_check >= 30:
                        last_update_cleanup_check = now
                        try:
                            current_exe = get_exe_path()
                            bak_path = current_exe + ".bak"
                            from common.os_replacer import (
                                _terminate_stale_windows_watchdogs,
                                startup_bak_cleanup,
                            )
                            if sys.platform == "win32" and os.path.exists(bak_path):
                                stale_watchdogs = _terminate_stale_windows_watchdogs(current_exe)
                                if stale_watchdogs and not skip_watchdog:
                                    # Restore exactly one watchdog after the
                                    # old image has been released.
                                    time.sleep(1)
                                    spawn_watchdog()
                            startup_bak_cleanup(current_exe)
                        except Exception as cleanup_exc:
                            logging.debug("[OTA] Deferred .bak cleanup skipped: %s", cleanup_exc)

                    if was_offline:
                        was_offline = False
                        logging.info("[ONLINE] Reconnected to backend.")
                        zw_client.log_event("RECONNECTED", {"reason": "heartbeat_success"})
                elif result == "unlinked":
                    logging.warning("[LINK] Device was unlinked remotely. Resetting local state.")
                    zw_client.clear_local_state()
                    if not _wait_for_enrollment(zw_client, base_dir):
                        break
                    _send_immediate_daemon_heartbeat("unlinked-and-relinked")
                    _run_post_enrollment_scan(zw_client, _orchestrator, base_dir)
                    zw_client.log_event("REENROLLED", {"status": "active"})
                    last_heartbeat = 0
                    was_offline = False
                elif result is False and zw_client.last_server_status in (401, 403):
                    if zw_client.last_server_status == 403 and not zw_client.license_active:
                        logging.warning("[LICENSE] Preserving enrollment after license rejection; retrying heartbeat.")
                        zw_client.auth_failure_count = 0
                        continue
                    # SAFETY LATCH: Only clear state if failure is persistent (3+ times)
                    # This prevents nuking enrollment on transient clock skew or proxy errors.
                    zw_client.auth_failure_count += 1
                    logging.warning(
                        "[AUTH] Server returned %s (%d/3). Retrying...",
                        zw_client.last_server_status, zw_client.auth_failure_count
                    )
                    if zw_client.auth_failure_count >= 3:
                        logging.error("[AUTH] Persistent authentication failure. Wiping enrollment for security.")
                        zw_client.clear_local_state()
                        if not _wait_for_enrollment(zw_client, base_dir):
                            break
                        # Reset state after successful re-enrollment
                        zw_client.auth_failure_count = 0
                        _send_immediate_daemon_heartbeat("auth-relinked")
                        _run_post_enrollment_scan(zw_client, _orchestrator, base_dir)
                        zw_client.log_event("REENROLLED", {"status": "active"})
                        last_heartbeat = 0
                        was_offline = False
                else:
                    # Successful heartbeat or non-auth error (e.g. 500), reset latch
                    if result is True:
                        zw_client.auth_failure_count = 0
        except Exception as e:
            logging.error(f"Heartbeat error: {e}")
            time.sleep(10)

    if ota_monitor is not None:
        ota_monitor.stop()
    logging.info("SentinelAgent shutdown completed.")
    return "stopped" if zw_client.jwt else "waiting"

class PrivilegeRequiredFrame(tk.Frame):
    """Displayed on macOS when the agent is launched by an unprivileged user
    on a machine that has already been enrolled by root/admin.
    """
    def __init__(self, master, zw_client):
        super().__init__(master)
        self.zw_client = zw_client
        self.configure(bg="#13171d")

        c_bg = "#13171d"
        c_card = "#181d24"
        c_white = "#ffffff"
        c_gray = "#94a3b8"
        c_yellow = "#fbbf24"

        container = tk.Frame(self, bg=c_bg)
        container.pack(expand=True, fill=tk.BOTH, padx=30, pady=30)

        card = tk.Frame(container, bg=c_card, bd=1, relief=tk.SOLID)
        card.pack(expand=True, fill=tk.BOTH, padx=15, pady=15)

        lbl_alert = tk.Label(
            card,
            text="ADMINISTRATIVE PRIVILEGES REQUIRED",
            font=("Courier New", 13, "bold"),
            fg=c_yellow,
            bg=c_card
        )
        lbl_alert.pack(pady=(25, 8))

        lbl_title = tk.Label(
            card,
            text="ZeroWatch is Already Enrolled",
            font=("Arial", 16, "bold"),
            fg=c_white,
            bg=c_card
        )
        lbl_title.pack(pady=(0, 16))

        msg = (
            "This endpoint has already been joined to your organization by an administrator.\n\n"
            "On macOS, ZeroWatch requires administrator privileges (sudo) to access Apple Keychain\n"
            "system credentials, read inventory, and maintain continuous security monitoring.\n\n"
            "Please launch the agent using sudo from your terminal:\n\n"
            "    sudo /Applications/ZeroWatch/SentinelAgent\n\n"
            "If the background daemon is already running, ZeroWatch is actively protecting your system."
        )

        lbl_body = tk.Label(
            card,
            text=msg,
            font=("Arial", 11),
            fg=c_gray,
            bg=c_card,
            justify=tk.CENTER
        )
        lbl_body.pack(pady=10, padx=20)

        btn_quit = tk.Button(
            card,
            text="Close Window",
            font=("Arial", 12, "bold"),
            bg="#2a313a",
            fg=c_white,
            activebackground="#3b4452",
            activeforeground=c_white,
            bd=0,
            padx=20,
            pady=8,
            cursor="hand2",
            command=master.destroy
        )
        btn_quit.pack(pady=(15, 25))

class EnrollmentFrame(tk.Frame):
    def __init__(self, master, zw_client):
        super().__init__(master)
        self.zw_client = zw_client
        self.configure(bg="#13171d")
        
        # Colors
        self.c_bg_main = "#13171d"
        self.c_cyan = "#00e5ff"
        self.c_cyan_hover = "#00c4db"
        self.c_white = "#ffffff"
        self.c_gray = "#79838c"
        self.c_card_bg = "#181d24"
        self.c_card_border = "#1d333b"
        self.c_input_bg = "#13171d"
        self.c_input_border = "#2a313a"
        
        # Fonts
        self.f_card_header = ("Courier New", 13, "bold")
        self.f_card_title = ("Arial", 16, "bold")
        self.f_card_sub = ("Arial", 12)
        self.f_badge = ("Arial", 14, "bold")
        self.f_btn = ("Arial", 14)
        self.f_input = ("Courier New", 20, "bold")
        self.f_normal = ("Arial", 11)
        
        if self.zw_client.has_pending_join():
            self.state = "PENDING"
            self.team_code = (self.zw_client.join_state or {}).get("teamCode") or ""
        else:
            self.state = "START" # START -> TEAM_CODE/INDIVIDUAL_CODE -> METADATA -> PENDING
            
        self.team_code = ""
        self.individual_code = ""
        self.is_individual = False
            
        self._polling_active = False
        self._stop_event = threading.Event()
        self.setup_ui()
        self._start_polling()

    def destroy(self):
        self._stop_event.set()
        super().destroy()
        
    def setup_ui(self):
        # Main Content Area
        main_content = tk.Frame(self, bg=self.c_bg_main)
        main_content.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        
        container = tk.Frame(main_content, bg=self.c_bg_main)
        container.place(relx=0.5, rely=0.45, anchor=tk.CENTER)
        
        title_label = tk.Label(container, text="Sentinel Agent", fg=self.c_white, bg=self.c_bg_main, font=("Arial", 36, "bold italic"))
        title_label.pack(pady=(0, 20))
        
        # Center Card
        self.card = tk.Frame(container, bg=self.c_card_bg, highlightbackground=self.c_cyan, highlightcolor=self.c_cyan, highlightthickness=1, padx=60, pady=60)
        self.card.pack()
        
        # Create screens as frames inside self.card
        self.screens = {}
        self.screens["START"] = self._create_start_screen()
        self.screens["TEAM_CODE"] = self._create_team_code_screen()
        self.screens["INDIVIDUAL_CODE"] = self._create_individual_code_screen()
        self.screens["METADATA"] = self._create_metadata_screen()
        self.screens["PENDING"] = self._create_pending_screen()
            
        self.show_screen(self.state)

        version_label = tk.Label(
            main_content,
            text=f"Agent version {AGENT_VERSION}",
            fg=self.c_gray,
            bg=self.c_bg_main,
            font=("Arial", 9),
        )
        version_label.pack(side=tk.BOTTOM, pady=(0, 18))

    def show_screen(self, state):
        self.state = state
        for name, frame in self.screens.items():
            if name == state:
                frame.pack(fill=tk.BOTH, expand=True)
            else:
                frame.pack_forget()

    def _create_start_screen(self):
        frame = tk.Frame(self.card, bg=self.c_card_bg)

        tk.Label(
            frame,
            text="WELCOME TO ZEROWATCH SENTINEL AGENT",
            fg=self.c_white,
            bg=self.c_card_bg,
            font=self.f_card_title,
        ).pack()
        tk.Label(
            frame,
            text="Choose how this device should be registered.",
            fg=self.c_gray,
            bg=self.c_card_bg,
            font=self.f_card_sub,
        ).pack(pady=(8, 36))

        options = tk.Frame(frame, bg=self.c_card_bg)
        options.pack(fill=tk.X)

        def create_option(parent, title, description, command):
            option = tk.Frame(
                parent,
                bg=self.c_input_bg,
                highlightbackground=self.c_input_border,
                highlightcolor=self.c_cyan,
                highlightthickness=1,
                padx=24,
                pady=20,
                cursor="hand2",
            )
            option.pack(fill=tk.X, pady=(0, 16))

            title_label = tk.Label(
                option,
                text=title,
                fg=self.c_white,
                bg=self.c_input_bg,
                font=("Arial", 14, "bold"),
                cursor="hand2",
            )
            title_label.pack(anchor="w")

            desc_label = tk.Label(
                option,
                text=description,
                fg=self.c_gray,
                bg=self.c_input_bg,
                font=self.f_normal,
                cursor="hand2",
            )
            desc_label.pack(anchor="w", pady=(8, 0))

            def on_enter(_event):
                option.configure(highlightbackground=self.c_cyan)

            def on_leave(_event):
                option.configure(highlightbackground=self.c_input_border)

            for widget in (option, title_label, desc_label):
                widget.bind("<Button-1>", lambda _event: command())
                widget.bind("<Enter>", on_enter)
                widget.bind("<Leave>", on_leave)

            return option

        create_option(
            options,
            "Personal Device",
            "Register this device to your ZeroWatch account.",
            lambda: self.show_screen("INDIVIDUAL_CODE"),
        )
        create_option(
            options,
            "Register under team",
            "Connect this device using a team code.",
            lambda: self.show_screen("TEAM_CODE"),
        )

        return frame

    def _create_team_code_screen(self):
        frame = tk.Frame(self.card, bg=self.c_card_bg)
        
        # Header
        header_frame = tk.Frame(frame, bg=self.c_card_bg)
        header_frame.pack(fill=tk.X, pady=(0, 20))
        
        canvas_line = tk.Canvas(header_frame, height=20, width=550, bg=self.c_card_bg, highlightthickness=0)
        canvas_line.pack()
        canvas_line.create_line(50, 10, 180, 10, fill=self.c_card_border)
        canvas_line.create_text(275, 10, text="[ DEVICE ENROLLMENT ]", fill=self.c_white, font=self.f_card_header)
        canvas_line.create_line(370, 10, 500, 10, fill=self.c_card_border)
        
        tk.Label(frame, text="WELCOME TO ZEROWATCH SENTINEL AGENT", fg=self.c_white, bg=self.c_card_bg, font=self.f_card_title).pack()
        tk.Label(frame, text="Enterprise Device Monitoring", fg=self.c_white, bg=self.c_card_bg, font=self.f_card_sub).pack(pady=(5, 40))
        
        tk.Label(frame, text="ENTER TEAM CODE", fg=self.c_cyan, bg=self.c_card_bg, font=self.f_badge).pack(pady=(0, 18))
        
        input_frame = tk.Frame(frame, bg=self.c_card_bg)
        input_frame.pack(pady=(0, 40))
        
        self.code_entries = []
        for i in range(6):
            f = tk.Frame(input_frame, bg=self.c_input_bg, highlightbackground=self.c_cyan, highlightthickness=1, width=55, height=65)
            f.pack(side=tk.LEFT, padx=(0, 10))
            f.pack_propagate(False)
            entry = tk.Entry(f, fg=self.c_cyan, bg=self.c_input_bg, font=self.f_input, justify='center', bd=0, highlightthickness=0, insertbackground=self.c_cyan)
            entry.pack(expand=True, fill=tk.BOTH, pady=12)
            self.code_entries.append(entry)
            
            def key_release(event, idx=i):
                if event.keysym in ("BackSpace", "Left", "Right", "Tab"): return
                content = self.code_entries[idx].get()
                if len(content) > 0:
                    if len(content) > 1:
                        self.code_entries[idx].delete(0, tk.END)
                        self.code_entries[idx].insert(0, content[-1])
                    if idx < 5: self.code_entries[idx+1].focus_set()

            def key_press(event, idx=i):
                if event.keysym == "BackSpace":
                    if len(self.code_entries[idx].get()) == 0 and idx > 0:
                        self.code_entries[idx-1].focus_set()
                        self.code_entries[idx-1].delete(0, tk.END)
                        
            entry.bind("<KeyRelease>", key_release)
            entry.bind("<KeyPress>", key_press)

        self.code_entries[0].focus_set()
        
        btn_frame = tk.Frame(frame, bg=self.c_cyan, pady=15, cursor="hand2")
        btn_frame.pack(fill=tk.X)
        btn_label = tk.Label(btn_frame, text="◎ NEXT", fg="black", bg=self.c_cyan, font=self.f_btn)
        btn_label.pack()

        link_label = tk.Label(frame, text="Back to registration options", fg=self.c_cyan, bg=self.c_card_bg, font=("Arial", 10, "underline"), cursor="hand2")
        link_label.pack(pady=(15, 0))
        def go_to_start(e): self.show_screen("START")
        link_label.bind("<Button-1>", go_to_start)

        self.status_label_team = tk.Label(frame, text="", fg=self.c_gray, bg=self.c_card_bg, font=("Arial", 10))
        self.status_label_team.pack(pady=(16, 0))
        
        def on_click(e): self._validate_team_code()
        btn_frame.bind("<Button-1>", on_click)
        btn_label.bind("<Button-1>", on_click)

        return frame

    def _create_metadata_screen(self):
        frame = tk.Frame(self.card, bg=self.c_card_bg)
        
        tk.Label(frame, text="DEVICE IDENTITY", fg=self.c_white, bg=self.c_card_bg, font=self.f_card_title).pack()
        tk.Label(frame, text="Configure how this device appears on your dashboard", fg=self.c_gray, bg=self.c_card_bg, font=self.f_card_sub).pack(pady=(5, 30))
        
        # User Name
        tk.Label(frame, text="USER NAME", fg=self.c_cyan, bg=self.c_card_bg, font=self.f_badge).pack(anchor="w")
        u_frame = tk.Frame(frame, bg=self.c_input_bg, highlightbackground=self.c_input_border, highlightthickness=1)
        u_frame.pack(fill=tk.X, pady=(10, 20))
        self.user_entry = tk.Entry(u_frame, fg=self.c_white, bg=self.c_input_bg, font=self.f_normal, bd=0, highlightthickness=0, insertbackground=self.c_cyan)
        self.user_entry.pack(fill=tk.X, padx=15, pady=10)
        self.user_entry.insert(0, self.zw_client.operator_username)

        # Device Name
        tk.Label(frame, text="DEVICE NAME", fg=self.c_cyan, bg=self.c_card_bg, font=self.f_badge).pack(anchor="w")
        d_frame = tk.Frame(frame, bg=self.c_input_bg, highlightbackground=self.c_input_border, highlightthickness=1)
        d_frame.pack(fill=tk.X, pady=(10, 40))
        self.device_entry = tk.Entry(d_frame, fg=self.c_white, bg=self.c_input_bg, font=self.f_normal, bd=0, highlightthickness=0, insertbackground=self.c_cyan)
        self.device_entry.pack(fill=tk.X, padx=15, pady=10)
        self.device_entry.insert(0, self.zw_client.asset_name)

        btn_frame = tk.Frame(frame, bg=self.c_cyan, pady=15, cursor="hand2")
        btn_frame.pack(fill=tk.X)
        btn_label = tk.Label(btn_frame, text="◎ COMPLETE ENROLLMENT", fg="black", bg=self.c_cyan, font=self.f_btn)
        btn_label.pack()

        self.status_label_meta = tk.Label(frame, text="", fg=self.c_gray, bg=self.c_card_bg, font=("Arial", 10))
        self.status_label_meta.pack(pady=(16, 0))

        def on_click(e): self._submit_enrollment()
        btn_frame.bind("<Button-1>", on_click)
        btn_label.bind("<Button-1>", on_click)

        back_label = tk.Label(
            frame,
            text="Back to registration options",
            fg=self.c_cyan,
            bg=self.c_card_bg,
            font=("Arial", 10, "underline"),
            cursor="hand2",
        )
        back_label.pack(pady=(15, 0))

        def go_to_start(_event):
            self.is_individual = False
            self.show_screen("START")

        back_label.bind("<Button-1>", go_to_start)

        return frame

    def _create_pending_screen(self):
        frame = tk.Frame(self.card, bg=self.c_card_bg)
        
        tk.Label(frame, text="ENROLLMENT PENDING", fg=self.c_cyan, bg=self.c_card_bg, font=self.f_card_title).pack()
        tk.Label(frame, text="Waiting for admin approval...", fg=self.c_white, bg=self.c_card_bg, font=self.f_card_sub).pack(pady=(20, 40))
        
        # Loading animation (simulated)
        self.loader = tk.Label(frame, text="⠿", fg=self.c_cyan, bg=self.c_card_bg, font=("Arial", 48))
        self.loader.pack()
        
        self.status_label_pending = tk.Label(frame, text="Your request has been submitted successfully.", fg=self.c_gray, bg=self.c_card_bg, font=self.f_normal)
        self.status_label_pending.pack(pady=(30, 0))
        
        def on_cancel():
            self._stop_event.set()
            self._polling_active = False
            self.zw_client.cancel_join_request() # notify server & clear local state
            self.show_screen("START")
            
        cancel_btn = tk.Button(frame, text="Cancel Request", bg=self.c_card_bg, fg=self.c_gray, font=self.f_normal, bd=0, relief=tk.FLAT, overrelief=tk.FLAT, highlightthickness=0, activebackground=self.c_card_bg, activeforeground=self.c_white, disabledforeground=self.c_gray, cursor="hand2", command=on_cancel)
        cancel_btn.pack(pady=(20, 0))
        
        return frame

    def _validate_team_code(self):
        code = "".join(e.get().strip() for e in self.code_entries)
        if len(code) != 6:
            self.status_label_team.config(text="Please enter a 6-digit code", fg="#f87171")
            return
        
        self.team_code = code
        self.show_screen("METADATA")

    def _create_individual_code_screen(self):
        frame = tk.Frame(self.card, bg=self.c_card_bg)
        
        # Header
        header_frame = tk.Frame(frame, bg=self.c_card_bg)
        header_frame.pack(fill=tk.X, pady=(0, 20))
        
        canvas_line = tk.Canvas(header_frame, height=20, width=550, bg=self.c_card_bg, highlightthickness=0)
        canvas_line.pack()
        canvas_line.create_line(50, 10, 180, 10, fill=self.c_card_border)
        canvas_line.create_text(275, 10, text="[ INDIVIDUAL ENROLLMENT ]", fill=self.c_white, font=self.f_card_header)
        canvas_line.create_line(390, 10, 500, 10, fill=self.c_card_border)
        
        tk.Label(frame, text="WELCOME TO ZEROWATCH SENTINEL AGENT", fg=self.c_white, bg=self.c_card_bg, font=self.f_card_title).pack()
        tk.Label(frame, text="Personal Device Registration", fg=self.c_white, bg=self.c_card_bg, font=self.f_card_sub).pack(pady=(5, 40))
        
        tk.Label(frame, text="ENTER DEVICE CODE", fg=self.c_cyan, bg=self.c_card_bg, font=self.f_badge).pack(pady=(0, 18))
        
        input_frame = tk.Frame(frame, bg=self.c_card_bg)
        input_frame.pack(pady=(0, 40))
        
        self.indiv_entries = []
        for i in range(6):
            f = tk.Frame(input_frame, bg=self.c_input_bg, highlightbackground=self.c_cyan, highlightthickness=1, width=55, height=65)
            f.pack(side=tk.LEFT, padx=(0, 10))
            f.pack_propagate(False)
            entry = tk.Entry(f, fg=self.c_cyan, bg=self.c_input_bg, font=self.f_input, justify='center', bd=0, highlightthickness=0, insertbackground=self.c_cyan)
            entry.pack(expand=True, fill=tk.BOTH, pady=12)
            self.indiv_entries.append(entry)
            
            def key_release(event, idx=i):
                if event.keysym in ("BackSpace", "Left", "Right", "Tab"): return
                content = self.indiv_entries[idx].get()
                if len(content) > 0:
                    if len(content) > 1:
                        self.indiv_entries[idx].delete(0, tk.END)
                        self.indiv_entries[idx].insert(0, content[-1])
                    if idx < 5: self.indiv_entries[idx+1].focus_set()

            def key_press(event, idx=i):
                if event.keysym == "BackSpace":
                    if len(self.indiv_entries[idx].get()) == 0 and idx > 0:
                        self.indiv_entries[idx-1].focus_set()
                        self.indiv_entries[idx-1].delete(0, tk.END)
                        
            entry.bind("<KeyRelease>", key_release)
            entry.bind("<KeyPress>", key_press)

        self.indiv_entries[0].focus_set()
        
        btn_frame = tk.Frame(frame, bg=self.c_cyan, pady=15, cursor="hand2")
        btn_frame.pack(fill=tk.X)
        btn_label = tk.Label(btn_frame, text="◎ NEXT", fg="black", bg=self.c_cyan, font=self.f_btn)
        btn_label.pack()

        link_label = tk.Label(frame, text="Back to registration options", fg=self.c_cyan, bg=self.c_card_bg, font=("Arial", 10, "underline"), cursor="hand2")
        link_label.pack(pady=(15, 0))
        def go_to_start(e): self.show_screen("START")
        link_label.bind("<Button-1>", go_to_start)

        self.status_label_indiv = tk.Label(frame, text="", fg=self.c_gray, bg=self.c_card_bg, font=("Arial", 10))
        self.status_label_indiv.pack(pady=(16, 0))
        
        def on_click(e): self._validate_individual_code()
        btn_frame.bind("<Button-1>", on_click)
        btn_label.bind("<Button-1>", on_click)
        
        return frame

    def _validate_individual_code(self):
        code = "".join(e.get().strip() for e in self.indiv_entries)
        if len(code) != 6:
            self.status_label_indiv.config(text="Please enter a 6-digit code", fg="#f87171")
            return
        
        self.individual_code = code
        self.is_individual = True
        self.show_screen("METADATA")


    def _submit_enrollment(self):
        if getattr(self, "_submitting", False):
            return
            
        u_name = self.user_entry.get().strip()
        d_name = self.device_entry.get().strip()
        
        if not u_name or not d_name:
            self.status_label_meta.config(text="Both names are required", fg="#f87171")
            return

        self.zw_client.operator_username = u_name
        self.zw_client.asset_name = d_name
        
        # Run join request in background
        self.status_label_meta.config(text="Connecting to server...", fg=self.c_cyan)
        self._submitting = True
        threading.Thread(target=self._run_join, daemon=True).start()

    def _run_join(self):
        try:
            # Write consent file now so the background daemon can start even if
            # the GUI is closed before the admin approves the join request.
            # This is defensive — prompt_consent() normally writes it, but on
            # some first-run paths the consent screen may not have been shown.
            try:
                _consent_path = os.path.join(
                    _secure_state_dir(self.zw_client.base_dir), "consent_accepted.dat"
                )
                if not os.path.exists(_consent_path):
                    os.makedirs(os.path.dirname(_consent_path), exist_ok=True)
                    with open(_consent_path, "w") as _cf:
                        _cf.write("1")
            except Exception as _ce:
                logging.debug("Could not write consent file during join: %s", _ce)

            if getattr(self, "is_individual", False):
                res = self.zw_client.request_individual_join(self.individual_code)
                if res.get("success"):
                    if res.get("status") == "pending":
                        self.after(0, lambda: self._goto_pending())
                    elif res.get("jwt"):
                        self.after(0, self._on_success)
                    else:
                        self.after(0, lambda: self._goto_pending())
                else:
                    msg = res.get("message", "Registration failed")
                    self.after(0, lambda: self.status_label_meta.config(text=msg, fg="#f87171"))
                self._submitting = False
                return

            res = self.zw_client.request_join(self.team_code)
            if res.get("success"):
                if res.get("status") == "approved":
                    self.after(0, self._on_success)
                else:
                    self.after(0, lambda: self._goto_pending())
            else:
                msg = res.get("message", "Network error")
                self.after(0, lambda: self.status_label_meta.config(text=msg, fg="#f87171"))
        finally:
            self._submitting = False

    def _goto_pending(self):
        self.show_screen("PENDING")
        self._start_polling()

        # Pending enrollment must be owned by a process independent of Tk.
        # macOS previously skipped this branch while deferring launchd
        # registration until approval; closing the GUI then killed the only
        # approval poller. The bootstrap is idempotent and uses the system
        # LaunchDaemon when available, otherwise a user LaunchAgent.
        if sys.platform == "darwin":
            try:
                _auto_bootstrap_background_agent()
            except Exception as exc:
                logging.warning("[GUI] macOS pending-state daemon bootstrap failed: %s", exc)
        else:
            # The daemon must own approval polling even after this window is
            # closed.  Use the same serialized bootstrap path as all other
            # GUI/startup triggers so the pending state cannot be left with
            # only the Tk polling thread alive.
            try:
                _auto_bootstrap_background_agent()
            except Exception as exc:
                logging.warning("[GUI] Pre-approval daemon bootstrap failed: %s", exc)

    def _start_polling(self):
        if self._polling_active:
            return
        self._polling_active = True
        self._stop_event.clear()

        def poll():
            while not self._stop_event.is_set(): # Keep polling even if not in PENDING, to handle auto-routing if server comes back
                res = self.zw_client.refresh_join_status_once()
                if res.get("status") == "approved" and self.zw_client.jwt:
                    self.after(0, self._on_success)
                    break
                elif res.get("status") == "denied":
                    if self.state == "PENDING":
                        self.after(0, lambda: self._on_denied(res.get("reason")))
                elif res.get("status") == "unknown":
                    pass
                
                # Check sleep in small increments
                for _ in range(20):
                    if self._stop_event.is_set():
                        break
                    time.sleep(0.5)
        threading.Thread(target=poll, daemon=True).start()

    def _on_success(self):
        """Handle successful enrollment: transition to dashboard and setup persistence in background."""
        if getattr(self, "_enrollment_completed", False):
            return
        self._enrollment_completed = True

        # 1. Immediate UI transition to Dashboard
        self.master.show_dashboard()

        # 2. Heavy system tasks in a background thread to prevent UI freeze
        def _post_enrollment_tasks():
            _append_gui_log(self.zw_client.base_dir, "Starting post-enrollment system integration...")
            
            # Send immediate baseline inventory sync so backend builds CVE
            # feed right away.  Skip on macOS where the background daemon
            # owns inventory collection — running a GUI scan here races
            # with the daemon and can upload an empty/partial result.
            if sys.platform != "darwin":
                try:
                    hardware_data = get_detailed_hardware_profile()
                    fast_software = get_installed_software_registry()
                    if fast_software and self.zw_client.jwt:
                        synced = self.zw_client.sync_full(fast_software, hardware_data, inventory_scope="partial")
                        logging.info("[GUI] Immediate post-enrollment Layer 0 sync: %s (%d items)", synced, len(fast_software))
                except Exception as exc:
                    logging.warning("[GUI] Post-enrollment initial inventory sync error: %s", exc)

            # Register startup persistence so daemon survives reboots
            try:
                task_ok = register_task_scheduler()
                if not task_ok:
                    register_startup_registry()
            except Exception as exc:
                logging.warning("Post-enrollment persistence registration failed: %s", exc)

            # Ensure the detached daemon process exists.
            try:
                _auto_bootstrap_background_agent()
            except Exception as exc:
                logging.warning("Post-enrollment daemon spawn failed: %s", exc)
                
            _append_gui_log(self.zw_client.base_dir, "Post-enrollment integration completed.")

        threading.Thread(target=_post_enrollment_tasks, daemon=True).start()

    def _on_denied(self, reason):
        self.show_screen("TEAM_CODE")
        self.status_label_team.config(text=f"Denied: {reason}", fg="#f87171")

class DashboardFrame(tk.Frame):
    def __init__(self, master, zw_client):
        super().__init__(master)
        self.zw_client = zw_client
        
        # Colors based on the ZeroWatch UI
        self.c_bg_base = "#0d0f14"      # Main background
        self.c_bg_sidebar = "#00011e"   # Sidebar background
        self.c_bg_card = "#0d0f14"      # Card background
        self.c_border = "#2a2d3d"       # Borders
        self.c_white = "#ffffff"        # Primary text
        self.c_gray = "#8b949e"         # Secondary text
        self.c_cyan = "#00e5ff"         # Accent cyan
        self.c_cyan_dark = "#005c66"    # Dark cyan for active states
        self.c_red = "#f85149"          # Critical
        self.c_orange = "#d29922"       # High
        self.c_yellow = "#ffd33d"       # Medium
        self.c_green = "#2ea043"        # System online/Resolved
        
        # Fonts
        self.f_menu = ("Arial", 10, "bold")
        self.f_card_sub = ("Arial", 12)
        self.f_metric_val = ("Arial", 22, "bold")
        self.f_metric_label = ("Arial", 9, "bold")
        self.f_normal_bold = ("Arial", 10, "bold")
        self.f_normal = ("Arial", 10)
        self.f_small = ("Arial", 8)
        
        self.metric_labels = {}
        self.metric_cards = {}
        self.cve_tables = {}
        self.bar_chart_widgets = {}
        self.pie_chart_widgets = {}
        self.line_chart_widgets = {}
        self.distribution_chart = {}

        self.setup_layout()
        self.build_sidebar()
        self.build_main_area()
        
        # Responsive binding
        self.bind("<Configure>", self.on_window_resize)
        
        # Load cached data immediately for zero-latency startup
        cached = self.zw_client._load_dashboard_cache()
        if cached:
            info = cached.get("data", {})
            stats = info.get("stats", {}) or {}
            self.after(50, lambda: self._update_ui(info, stats, status="Offline (Cached)"))
        
        # Initial data fetch
        self.after(200, self.fetch_dashboard_data)

    def on_window_resize(self, event):
        if event.widget == self:
            width = event.width
            if width < 800:
                self.sidebar.grid_remove()
            else:
                self.sidebar.grid()
            self.refresh_responsive_layout(width)

    def refresh_responsive_layout(self, width):
        if width < 1000:
            cols_metrics = 3
            cols_charts = 1
        elif width < 1400:
            cols_metrics = 4
            cols_charts = 2
        else:
            cols_metrics = 6
            cols_charts = 2
            
        if hasattr(self, 'metrics_frame'):
            for i in range(6):
                self.metrics_frame.grid_columnconfigure(i, weight=0, uniform="")
            for i in range(cols_metrics):
                self.metrics_frame.grid_columnconfigure(i, weight=1, uniform="metric")
            for i, key in enumerate(["products", "open", "ignored", "resolved", "resolution_spd", "avg_cvss"]):
                card = self.metric_cards.get(key)
                if card:
                    r = i // cols_metrics
                    c = i % cols_metrics
                    card.grid(row=r, column=c, sticky="nsew", padx=5, pady=5)

        self.adjust_chart_rows(cols_charts)

    def adjust_chart_rows(self, cols):
        chart_widgets = [
            getattr(self, 'bar_chart_card', None), 
            getattr(self, 'pie_chart_card', None), 
            getattr(self, 'dist_chart_card', None), 
            getattr(self, 'line_chart_card', None)
        ]
        if cols == 2:
            self.charts_container.grid_columnconfigure(0, weight=1, uniform="group1")
            self.charts_container.grid_columnconfigure(1, weight=1, uniform="group1")
        else:
            self.charts_container.grid_columnconfigure(0, weight=1, uniform="")
            self.charts_container.grid_columnconfigure(1, weight=0, uniform="")

        for i, card in enumerate(chart_widgets):
            if card:
                r = i // cols
                c = i % cols
                card.grid(row=r, column=c, sticky="nsew", padx=5, pady=5)
                
        list_widgets = [
            getattr(self, 'recent_list_card', None), 
            getattr(self, 'severe_list_card', None)
        ]
        if cols == 2:
            self.lists_container.grid_columnconfigure(0, weight=1, uniform="group1")
            self.lists_container.grid_columnconfigure(1, weight=1, uniform="group1")
        else:
            self.lists_container.grid_columnconfigure(0, weight=1, uniform="")
            self.lists_container.grid_columnconfigure(1, weight=0, uniform="")

        for i, card in enumerate(list_widgets):
            if card:
                r = i // cols
                c = i % cols
                card.grid(row=r, column=c, sticky="nsew", padx=5, pady=5)

    def setup_layout(self):
        self.grid_rowconfigure(0, weight=1)
        self.grid_columnconfigure(1, weight=1)

        self.sidebar = tk.Frame(self, bg=self.c_bg_sidebar, width=220)
        self.sidebar.grid(row=0, column=0, sticky="nsew")
        self.sidebar.grid_propagate(False)

        middle_wrapper = tk.Frame(self, bg=self.c_bg_base)
        middle_wrapper.grid(row=0, column=1, sticky="nsew")
        middle_wrapper.grid_rowconfigure(0, weight=1)
        middle_wrapper.grid_columnconfigure(0, weight=1)
        
        self.main_canvas = tk.Canvas(middle_wrapper, bg=self.c_bg_base, highlightthickness=0)
        self.main_scrollbar = tk.Scrollbar(middle_wrapper, orient="vertical", command=self.main_canvas.yview)
        
        self.main_area = tk.Frame(self.main_canvas, bg=self.c_bg_base, padx=20, pady=20)
        self.main_area.bind("<Configure>", lambda e: self.main_canvas.configure(scrollregion=self.main_canvas.bbox("all")))
        
        canvas_window = self.main_canvas.create_window((0, 0), window=self.main_area, anchor="nw")
        
        def on_canvas_configure(event):
            self.main_canvas.itemconfig(canvas_window, width=event.width)
            
        self.main_canvas.bind("<Configure>", on_canvas_configure)
        self.main_canvas.configure(yscrollcommand=self.main_scrollbar.set)
        
        self.main_canvas.grid(row=0, column=0, sticky="nsew")
        self.main_scrollbar.grid(row=0, column=1, sticky="ns")
        
        def _on_mousewheel(event):
            if event.delta:
                self.main_canvas.yview_scroll(int(-1*(event.delta/120)), "units")
        self.main_canvas.bind_all("<MouseWheel>", _on_mousewheel)

    def build_sidebar(self):
        tk.Frame(self.sidebar, bg=self.c_bg_sidebar, height=20).pack()
        self.sidebar_items = {}
        self._current_page = "dashboard"
        
        def switch_page(page_name):
            if page_name == "settings":
                try:
                    if sys.platform != "win32":
                        is_admin = os.getuid() == 0
                    else:
                        is_admin = ctypes.windll.shell32.IsUserAnAdmin() != 0
                except Exception:
                    is_admin = False
                if not is_admin:
                    import tkinter.messagebox as mb
                    mb.showerror("Access Denied", "This feature can only be accessed with administrator access.")
                    return
            
            self._current_page = page_name
            for name, (item_frame, indicator, label) in self.sidebar_items.items():
                if name == page_name:
                    item_frame.config(bg=self.c_cyan_dark, highlightthickness=1)
                    indicator.place(relheight=1.0, x=0, y=0)
                    label.config(fg=self.c_cyan, bg=self.c_cyan_dark)
                else:
                    item_frame.config(bg=self.c_bg_sidebar, highlightthickness=0)
                    indicator.place_forget()
                    label.config(fg=self.c_gray, bg=self.c_bg_sidebar)
            
            if page_name == "dashboard":
                self.page_info.pack_forget()
                if hasattr(self, 'page_team_details'):
                    self.page_team_details.pack_forget()
                if hasattr(self, 'page_settings'):
                    self.page_settings.pack_forget()
                self.page_dashboard.pack(fill=tk.BOTH, expand=True)
            elif page_name == "team_details":
                self.page_dashboard.pack_forget()
                self.page_info.pack_forget()
                if hasattr(self, 'page_settings'):
                    self.page_settings.pack_forget()
                if hasattr(self, 'page_team_details'):
                    self._refresh_team_details()
                    self.page_team_details.pack(fill=tk.BOTH, expand=True)
            elif page_name == "settings":
                self.page_dashboard.pack_forget()
                self.page_info.pack_forget()
                if hasattr(self, 'page_team_details'):
                    self.page_team_details.pack_forget()
                if hasattr(self, 'page_settings'):
                    self.page_settings.pack(fill=tk.BOTH, expand=True)
            else:
                self.page_dashboard.pack_forget()
                if hasattr(self, 'page_team_details'):
                    self.page_team_details.pack_forget()
                if hasattr(self, 'page_settings'):
                    self.page_settings.pack_forget()
                self.page_info.pack(fill=tk.BOTH, expand=True)
                
            self.main_canvas.yview_moveto(0)
            self.update_idletasks()
            self.main_canvas.configure(scrollregion=self.main_canvas.bbox("all"))

        self.switch_page = switch_page

        def create_menu_item(name, text, is_active=False):
            bg_col = self.c_cyan_dark if is_active else self.c_bg_sidebar
            fg_col = self.c_cyan if is_active else self.c_gray
            hl = 1 if is_active else 0
            
            item = tk.Frame(self.sidebar, bg=bg_col, pady=12, padx=20, highlightbackground=self.c_cyan, highlightthickness=hl, cursor="hand2")
            item.pack(fill=tk.X, pady=2)
            
            indicator = tk.Frame(item, bg=self.c_cyan, width=4)
            if is_active:
                indicator.place(relheight=1.0, x=0, y=0)
                
            label = tk.Label(item, text=text, fg=fg_col, bg=bg_col, font=self.f_menu, cursor="hand2")
            label.pack(anchor="w", padx=(10, 0))
            
            item.bind("<Button-1>", lambda e: switch_page(name))
            label.bind("<Button-1>", lambda e: switch_page(name))
            
            self.sidebar_items[name] = (item, indicator, label)
            
        create_menu_item("dashboard", "DASHBOARD", is_active=True)
        create_menu_item("team_details", "TEAM DETAILS", is_active=False)
        create_menu_item("info", "DATA INFO", is_active=False)
        create_menu_item("settings", "SETTINGS", is_active=False)

        self._update_sidebar_menu()

    def _is_individual_plan(self):
        team_info = getattr(self.zw_client, "team_info", None) or {}
        join_state = getattr(self.zw_client, "join_state", None)
        if not join_state or not isinstance(join_state, dict):
            try:
                join_state = self.zw_client._load_join_state() or {}
            except Exception:
                join_state = {}

        team_name = str(team_info.get("teamName") or join_state.get("teamName") or "").strip().lower()
        team_code = str(team_info.get("teamCode") or join_state.get("teamCode") or "").strip()
        plan_type = str(team_info.get("planType") or join_state.get("planType") or "").strip().lower()
        org_name = str(team_info.get("organizationName") or join_state.get("organizationName") or "").strip().lower()

        if plan_type in ("individual", "premium_individual", "free"):
            return True
        if team_name in ("individual", "individual plan") or org_name == "individual":
            return True
        if team_code == "000000":
            return True
        return False

    def _update_sidebar_menu(self):
        if not hasattr(self, "sidebar_items") or "team_details" not in self.sidebar_items:
            return
        
        item, indicator, label = self.sidebar_items["team_details"]
        if self._is_individual_plan():
            item.pack_forget()
            if getattr(self, "_current_page", "dashboard") == "team_details":
                self.switch_page("dashboard")
        else:
            if "info" in self.sidebar_items:
                info_item = self.sidebar_items["info"][0]
                item.pack(before=info_item, fill=tk.X, pady=2)
            else:
                item.pack(fill=tk.X, pady=2)

    def build_main_area(self):
        self.page_dashboard = tk.Frame(self.main_area, bg=self.c_bg_base)
        self.page_team_details = tk.Frame(self.main_area, bg=self.c_bg_base)
        self.page_info = tk.Frame(self.main_area, bg=self.c_bg_base)
        self.page_dashboard.pack(fill=tk.BOTH, expand=True)
        
        self._build_dashboard_content(self.page_dashboard)
        self._build_team_details_content(self.page_team_details)
        self._build_data_info_content(self.page_info)
        
        self.page_settings = tk.Frame(self.main_area, bg=self.c_bg_base)
        self._build_settings_content(self.page_settings)

    def _build_team_details_content(self, parent_frame):
        header = tk.Frame(parent_frame, bg=self.c_bg_base)
        header.pack(fill=tk.X, pady=(0, 20))
        tk.Label(
            header, text="TEAM DETAILS",
            fg=self.c_white, bg=self.c_bg_base, font=("Arial", 18, "bold")
        ).pack(side=tk.LEFT)

        desc = tk.Label(
            parent_frame,
            text="Organizational hierarchy and team enrollment information for this endpoint.",
            fg=self.c_gray, bg=self.c_bg_base, font=self.f_normal, justify=tk.LEFT, wraplength=760
        )
        desc.pack(anchor="w", pady=(0, 20))

        self.team_details_container = tk.Frame(parent_frame, bg=self.c_bg_base)
        self.team_details_container.pack(fill=tk.BOTH, expand=True)

        self._refresh_team_details()

    def _refresh_team_details(self):
        if not hasattr(self, "team_details_container"):
            return

        for widget in self.team_details_container.winfo_children():
            widget.destroy()

        # Load freshest team info and join state
        team_info = getattr(self.zw_client, "team_info", None) or {}
        join_state = getattr(self.zw_client, "join_state", None)
        if not join_state or not isinstance(join_state, dict):
            try:
                join_state = self.zw_client._load_join_state() or {}
            except Exception:
                join_state = {}

        team_name = str(team_info.get("teamName") or join_state.get("teamName") or "").strip()
        team_code = str(team_info.get("teamCode") or join_state.get("teamCode") or "").strip()
        org_name = str(team_info.get("organizationName") or join_state.get("organizationName") or "").strip()
        region_name = str(team_info.get("regionName") or join_state.get("regionName") or "").strip()
        branch_name = str(team_info.get("branchName") or join_state.get("branchName") or "").strip()
        plan_type = str(team_info.get("planType") or join_state.get("planType") or "").strip().lower()

        # Device name / hostname (avoid exposing raw DB device ID)
        device_name = str(getattr(self.zw_client, "asset_name", "") or getattr(self.zw_client, "hostname", "") or "Unknown").strip()

        # Enrollment status badge
        is_enrolled = False
        try:
            is_enrolled = self.zw_client.is_enrolled() or bool(self.zw_client.jwt)
        except Exception:
            is_enrolled = bool(getattr(self.zw_client, "jwt", None))

        has_pending = False
        try:
            has_pending = self.zw_client.has_pending_join()
        except Exception:
            has_pending = False

        if is_enrolled:
            status_text = "Active (Enrolled)"
            status_color = self.c_green
        elif has_pending:
            status_text = "Pending Approval"
            status_color = self.c_yellow
        else:
            status_text = "Not Enrolled"
            status_color = self.c_gray

        # Determine mode:
        is_individual = (plan_type == "individual" or team_name.lower() == "individual plan")
        is_premium_team = (plan_type == "premium_team" or (not org_name and not region_name and not branch_name and not is_individual))

        fields = []
        if is_individual:
            fields.append((
                "Organization Name",
                "Individual",
                "Personal workstation monitoring plan without organizational hierarchy.",
                self.c_white
            ))
            fields.append((
                "Team Name",
                "Individual Plan",
                "Workstation endpoint protection for individual user.",
                self.c_white
            ))
            fields.append((
                "Team Code",
                team_code or "000000",
                "Personal plan registration code.",
                self.c_white
            ))
        elif is_premium_team:
            # DO NOT SHOW Organization, Region, Branch fields for premium_team
            fields.append((
                "Team Name",
                team_name or "N/A",
                "The security team assigned to monitor and manage this device.",
                self.c_white if team_name else "#f85149"
            ))
            fields.append((
                "Team Code",
                team_code or "N/A",
                "Unique alphanumeric identifier for the enrolled team.",
                self.c_white if team_code else "#f85149"
            ))
        else:
            # Enterprise hierarchy mode
            fields.append((
                "Organization Name",
                org_name or "N/A",
                "Top-level enterprise organization governing this endpoint policy.",
                self.c_white if org_name and org_name != "N/A" else "#f85149"
            ))
            fields.append((
                "Region Name",
                region_name or "N/A",
                "Geographical or operational region assigned to this branch.",
                self.c_white if region_name and region_name != "N/A" else "#f85149"
            ))
            fields.append((
                "Branch Name",
                branch_name or "N/A",
                "Branch office or facility associated with this team.",
                self.c_white if branch_name and branch_name != "N/A" else "#f85149"
            ))
            fields.append((
                "Team Name",
                team_name or "N/A",
                "The security team assigned to monitor and manage this device.",
                self.c_white if team_name else "#f85149"
            ))
            fields.append((
                "Team Code",
                team_code or "N/A",
                "Unique alphanumeric identifier for the enrolled team.",
                self.c_white if team_code else "#f85149"
            ))

        # Always add Enrollment Status and Device Name
        fields.append((
            "Enrollment Status",
            status_text,
            "Current authorization and synchronization status with the ZeroWatch backend.",
            status_color
        ))
        fields.append((
            "Device Name",
            device_name,
            "Assigned device name / hostname for this endpoint device.",
            self.c_white
        ))

        # Render cards
        for title, val, explanation, val_color in fields:
            card = tk.Frame(
                self.team_details_container, bg=self.c_bg_card,
                highlightbackground=self.c_border, highlightthickness=1,
                padx=20, pady=15
            )
            card.pack(fill=tk.X, pady=5)

            top = tk.Frame(card, bg=self.c_bg_card)
            top.pack(fill=tk.X)

            tk.Label(
                top, text=title,
                fg=self.c_cyan, bg=self.c_bg_card, font=self.f_normal_bold
            ).pack(side=tk.LEFT)
            tk.Label(
                top, text=val,
                fg=val_color, bg=self.c_bg_card, font=self.f_normal_bold
            ).pack(side=tk.RIGHT)

            tk.Label(
                card, text=explanation,
                fg=self.c_gray, bg=self.c_bg_card,
                font=self.f_small, justify=tk.LEFT, wraplength=700
            ).pack(anchor="w", pady=(8, 0))

    def _build_settings_content(self, parent_frame):
        header = tk.Frame(parent_frame, bg=self.c_bg_base)
        header.pack(fill=tk.X, pady=(0, 12))
        tk.Label(header, text="SETTINGS", fg=self.c_white, bg=self.c_bg_base, font=("Arial", 22, "bold")).pack(side=tk.LEFT)
        
        settings_description = "Configure how this device operates. Changes require administrator privileges."
        desc = tk.Label(parent_frame, text=settings_description, fg=self.c_gray, bg=self.c_bg_base, font=self.f_normal, justify=tk.LEFT)
        desc.pack(anchor="w", pady=(0, 24))
        
        container = tk.Frame(parent_frame, bg=self.c_bg_base)
        container.pack(fill=tk.BOTH, expand=True)

        def make_toggle(parent, variable, command):
            """Create a large, high-contrast toggle without changing setting behavior."""
            holder = tk.Frame(parent, bg=self.c_bg_card, cursor="hand2")
            canvas = tk.Canvas(holder, width=64, height=36, bg=self.c_bg_card,
                               highlightthickness=0, bd=0, cursor="hand2")
            canvas.pack(side=tk.LEFT)
            state = tk.Label(holder, text="", bg=self.c_bg_card, fg=self.c_gray,
                             font=("Arial", 9, "bold"), width=3, anchor="w")
            state.pack(side=tk.LEFT, padx=(5, 0))

            def redraw(*_):
                enabled = bool(variable.get())
                canvas.delete("all")
                track = self.c_cyan if enabled else "#3a414d"
                knob = "#ffffff"
                canvas.create_oval(2, 2, 34, 34, fill=track, outline=track)
                canvas.create_rectangle(18, 2, 46, 34, fill=track, outline=track)
                canvas.create_oval(30, 2, 62, 34, fill=track, outline=track)
                x = 46 if enabled else 18
                canvas.create_oval(x - 11, 7, x + 11, 29, fill=knob, outline=knob)
                state.configure(text="ON" if enabled else "OFF",
                                fg=self.c_cyan if enabled else self.c_gray)

            def toggle(_event=None):
                variable.set(not variable.get())
                command()

            variable.trace_add("write", redraw)
            canvas.bind("<Button-1>", toggle)
            holder.bind("<Button-1>", toggle)
            redraw()
            return holder
        
        card = tk.Frame(container, bg=self.c_bg_card, highlightbackground=self.c_border, highlightthickness=1, padx=24, pady=18)
        card.pack(fill=tk.X, pady=(0, 10))
        
        top = tk.Frame(card, bg=self.c_bg_card)
        top.pack(fill=tk.X)
        tk.Label(top, text="Inventory Scan", fg=self.c_cyan, bg=self.c_bg_card, font=self.f_normal_bold).pack(side=tk.LEFT)
        
        inventory_enabled = tk.BooleanVar()
        inventory_enabled.set(is_inventory_scan_enabled())

        def toggle_inventory():
            enabled = inventory_enabled.get()
            setting_ok = set_inventory_scan_enabled(enabled)
            if sys.platform == "darwin" and not setting_ok:
                inventory_enabled.set(not enabled)
                from tkinter import messagebox
                messagebox.showerror("Administrator Authorization Required", "An administrator must authorize this inventory setting change.")

        make_toggle(top, inventory_enabled, toggle_inventory).pack(side=tk.RIGHT)
        tk.Label(card, text="Automatically scan and collect hardware and software inventory.", fg=self.c_gray, bg=self.c_bg_card, font=self.f_normal, justify=tk.LEFT).pack(anchor="w", pady=(12,0))
        
        card2 = tk.Frame(container, bg=self.c_bg_card, highlightbackground=self.c_border, highlightthickness=1, padx=24, pady=18)
        card2.pack(fill=tk.X, pady=(0, 10))
        
        top2 = tk.Frame(card2, bg=self.c_bg_card)
        top2.pack(fill=tk.X)
        tk.Label(top2, text="Auto Start Agent", fg=self.c_cyan, bg=self.c_bg_card, font=self.f_normal_bold).pack(side=tk.LEFT)
        
        auto_start_enabled = tk.BooleanVar()
        auto_start_enabled.set(is_auto_start_enabled())

        def toggle_auto_start():
            enabled = auto_start_enabled.get()
            setting_ok = set_auto_start_enabled(enabled)
            if sys.platform == "darwin" and not setting_ok:
                auto_start_enabled.set(not enabled)
                from tkinter import messagebox
                messagebox.showerror("Administrator Authorization Required", "Administrator authorization is required to change the auto-start setting.")

        make_toggle(top2, auto_start_enabled, toggle_auto_start).pack(side=tk.RIGHT)
        tk.Label(card2, text="Automatically start the agent in the background.", fg=self.c_gray, bg=self.c_bg_card, font=self.f_normal, justify=tk.LEFT).pack(anchor="w", pady=(12,0))

        card3 = tk.Frame(container, bg=self.c_bg_card, highlightbackground=self.c_border, highlightthickness=1, padx=24, pady=18)
        card3.pack(fill=tk.X, pady=(0, 10))
        
        top3 = tk.Frame(card3, bg=self.c_bg_card)
        top3.pack(fill=tk.X)
        tk.Label(top3, text="Unlink Device", fg=self.c_red, bg=self.c_bg_card, font=self.f_normal_bold).pack(side=tk.LEFT)
        
        def on_unlink_click():
            import tkinter.messagebox as messagebox
            if messagebox.askyesno("Confirm Unlink", "Are you sure you want to unlink this device from the team? This action cannot be undone."):
                try:
                    res = self.zw_client.unlink_self()
                    success = False
                    msg = ""
                    if isinstance(res, tuple):
                        success, msg = res
                    elif res == "unlinked":
                        success = True
                except Exception as _ue:
                    logging.warning("[GUI] Exception during unlink_self: %s", _ue)
                    self.zw_client.clear_local_state()
                    success = True
                
                if success:
                    show_windows_notification("Zerowatch", "Device successfully unlinked.")
                    if hasattr(self.winfo_toplevel(), 'show_enrollment'):
                        self.winfo_toplevel().show_enrollment()
                    else:
                        sys.exit(0)
                else:
                    self.zw_client.clear_local_state()
                    show_windows_notification("Zerowatch", "Device unlinked locally.")
                    if hasattr(self.winfo_toplevel(), 'show_enrollment'):
                        self.winfo_toplevel().show_enrollment()
                    else:
                        sys.exit(0)

        unlink_btn = tk.Button(top3, text="Unlink", bg=self.c_red, fg=self.c_white, font=self.f_normal_bold, bd=0, relief=tk.FLAT, overrelief=tk.FLAT, highlightthickness=0, activebackground="#da3633", activeforeground=self.c_white, disabledforeground=self.c_gray, cursor="hand2", command=on_unlink_click)
        unlink_btn.pack(side=tk.RIGHT)
        
        tk.Label(card3, text="Disconnect this device from the currently linked team.", fg=self.c_gray, bg=self.c_bg_card, font=self.f_normal, justify=tk.LEFT).pack(anchor="w", pady=(12,0))



        # ── Card 5: Software Update ───────────────────────────────────────────────
        if _OTA_AVAILABLE:
            self._build_update_card(container)

    def _build_update_card(self, container):
        """OTA Software Update card for the Settings page.

        Implements Section 5.1 of the OTA spec:
          - Background 4-hour check (driven by BackgroundUpdateMonitor)
          - Manual 'Check for Updates' button
          - Cyan banner: '⚡ New version vX.Y.Z available!'
          - 'Update Now' button with determinate progress bar
          - Restart prompt on completion
        """
        card5 = tk.Frame(container, bg=self.c_bg_card,
                         highlightbackground=self.c_border, highlightthickness=1,
                         padx=20, pady=15)
        card5.pack(fill=tk.X, pady=5)

        top5 = tk.Frame(card5, bg=self.c_bg_card)
        top5.pack(fill=tk.X)
        tk.Label(top5, text="Software Update", fg=self.c_cyan,
                 bg=self.c_bg_card, font=self.f_normal_bold).pack(side=tk.LEFT)

        # Control row: version badge + buttons
        ctrl_frame = tk.Frame(top5, bg=self.c_bg_card)
        ctrl_frame.pack(side=tk.RIGHT)

        self._ota_update_info = None       # holds UpdateInfo when available
        self._ota_download_active = False  # prevents concurrent downloads

        version_lbl = tk.Label(
            ctrl_frame, text=f"v{AGENT_VERSION}",
            fg=self.c_gray, bg=self.c_bg_card, font=self.f_small
        )
        version_lbl.pack(side=tk.LEFT, padx=(0, 8))

        # Update Now button (hidden until update detected)
        update_now_btn = tk.Button(
            ctrl_frame, text="⚡ Update Now",
            bg="#00c4db", fg="black", font=self.f_normal_bold, bd=0,
            relief=tk.FLAT, overrelief=tk.FLAT, highlightthickness=0,
            activebackground="#00a8bd", activeforeground="black",
            disabledforeground="#4f5964", cursor="hand2", state="disabled",
            pady=4, padx=8,
        )
        update_now_btn.pack(side=tk.LEFT, padx=4)

        check_btn = tk.Button(
            ctrl_frame, text="Check for Updates",
            bg=self.c_bg_sidebar, fg=self.c_white, font=self.f_small, bd=1,
            relief=tk.FLAT, overrelief=tk.FLAT, highlightthickness=0,
            activebackground=self.c_cyan, activeforeground="black",
            disabledforeground=self.c_gray,
            cursor="hand2", pady=4, padx=8,
        )
        check_btn.pack(side=tk.LEFT, padx=4)

        # Status / banner row
        status_frame = tk.Frame(card5, bg=self.c_bg_card)
        status_frame.pack(fill=tk.X, pady=(8, 0))

        banner_lbl = tk.Label(
            status_frame, text="",
            fg=self.c_cyan, bg=self.c_bg_card,
            font=self.f_normal_bold, justify=tk.LEFT
        )
        banner_lbl.pack(anchor="w")

        # Progress bar (hidden by default)
        from tkinter import ttk as _ttk2
        _style2 = _ttk2.Style()
        _style2.configure("OTA.Horizontal.TProgressbar", thickness=8, background=self.c_cyan)
        ota_progress = _ttk2.Progressbar(
            card5, style="OTA.Horizontal.TProgressbar",
            orient="horizontal", mode='determinate', maximum=100
        )
        ota_progress_lbl = tk.Label(
            card5, text="", fg=self.c_gray,
            bg=self.c_bg_card, font=self.f_small
        )

        # Description
        tk.Label(
            card5,
            text="Automatically checks for verified updates every 4 hours. "
                 "Updates are cryptographically signed and integrity-verified before installation.",
            fg=self.c_gray, bg=self.c_bg_card,
            font=self.f_small, justify=tk.LEFT
        ).pack(anchor="w", pady=(10, 0))

        # ── Callbacks ──────────────────────────────────────────────────────────

        def _on_update_detected(info):
            """Called from the background monitor thread — must schedule GUI update."""
            self._ota_update_info = info
            self.after(0, lambda: _show_update_banner(info))

        def _show_update_banner(info):
            banner_lbl.config(
                text=f"⚡ New version v{info.version} available! "
                     f"({info.target.size / (1024*1024):.1f} MB)"
            )
            update_now_btn.config(state="normal")

        def _do_check():
            """Manual 'Check for Updates' — runs in background thread."""
            if self._ota_download_active:
                return
            check_btn.config(state="disabled", text="Checking...")
            banner_lbl.config(text="")

            def _worker():
                try:
                    monitor = getattr(_ota_updater, 'BackgroundUpdateMonitor', None)
                    checker = _ota_updater.UpdateChecker(AGENT_VERSION)
                    info = checker.check_for_update(force=True)
                    if info:
                        self._ota_update_info = info
                        self.after(0, lambda: _show_update_banner(info))
                    else:
                        self.after(0, lambda: banner_lbl.config(
                            text=f"✓ You are running the latest version (v{AGENT_VERSION}).",
                            fg=self.c_green
                        ))
                except _ota_updater.RollbackRejectedError:
                    self.after(0, lambda: banner_lbl.config(
                        text=f"✓ Already on latest version (v{AGENT_VERSION}).",
                        fg=self.c_green
                    ))
                except _ota_updater.TimestampExpiredError as exc:
                    self.after(0, lambda e=exc: banner_lbl.config(
                        text=f"⚠ Manifest expired — freeze attack guard triggered. ({e})",
                        fg=self.c_orange
                    ))
                except _ota_updater.OTAError as exc:
                    err_str = str(exc)
                    if any(c in err_str for c in ("502", "503", "504", "Gateway Timeout", "temporarily unavailable")):
                        self.after(0, lambda: banner_lbl.config(
                            text="⚠ GitHub CDN is temporarily busy (504 Gateway Timeout). Please retry in a moment.",
                            fg=self.c_orange
                        ))
                    else:
                        self.after(0, lambda e=exc: banner_lbl.config(
                            text=f"✗ Update check failed: {e}",
                            fg=self.c_red
                        ))
                except Exception as exc:
                    self.after(0, lambda e=exc: banner_lbl.config(
                        text=f"✗ Network error: {e}",
                        fg=self.c_red
                    ))
                finally:
                    self.after(0, lambda: check_btn.config(
                        state="normal", text="Check for Updates"
                    ))

            threading.Thread(target=_worker, daemon=True, name="ota-check").start()

        def _do_update_now():
            """Download, verify, and apply the update. Runs in background thread."""
            if self._ota_download_active or self._ota_update_info is None:
                return

            self._ota_download_active = True
            update_now_btn.config(state="disabled")
            check_btn.config(state="disabled")

            info = self._ota_update_info
            ota_progress.config(value=0)
            ota_progress.pack(fill=tk.X, pady=(8, 0))
            ota_progress_lbl.config(text=f"Preparing download of v{info.version}...")
            ota_progress_lbl.pack(anchor="w", pady=(2, 0))

            def _progress_cb(done, total):
                pct = int(done * 100 / total) if total > 0 else 0
                label_text = (
                    f"Downloading v{info.version}: {pct}% "
                    f"({done // (1024*1024):.1f} / {total // (1024*1024):.1f} MB)"
                )
                self.after(0, lambda p=pct, t=label_text: (
                    ota_progress.config(value=p),
                    ota_progress_lbl.config(text=t)
                ))

            def _worker():
                import tempfile
                try:
                    downloader = _ota_updater.BinaryDownloader()
                    tmp_dir    = tempfile.mkdtemp(prefix="sentinel_ota_")
                    dest       = os.path.join(tmp_dir, info.target.filename)

                    downloader.download(info.target, dest, progress_cb=_progress_cb)

                    self.after(0, lambda: ota_progress_lbl.config(
                        text=f"Verified. Applying update v{info.version}..."
                    ))

                    from common.os_replacer import perform_update, _relaunch_detached
                    current_exe = get_exe_path()
                    perform_update(dest, current_exe, zw_client=self.zw_client)

                    self.after(0, lambda exe=current_exe: _show_restart_prompt(exe))

                except _ota_updater.IntegrityError as exc:
                    self.after(0, lambda e=exc: banner_lbl.config(
                        text=f"✗ INTEGRITY FAILURE — binary tampered or corrupt: {e}",
                        fg=self.c_red
                    ))
                except _ota_updater.BinarySignatureError as exc:
                    self.after(0, lambda e=exc: banner_lbl.config(
                        text=f"✗ SIGNATURE FAILURE — per-binary Ed25519 check failed: {e}",
                        fg=self.c_red
                    ))
                except Exception as exc:
                    self.after(0, lambda e=exc: banner_lbl.config(
                        text=f"✗ Update failed: {e}",
                        fg=self.c_red
                    ))
                    logging.error("OTA update failed: %s", exc, exc_info=True)
                finally:
                    self._ota_download_active = False
                    self.after(0, lambda: ota_progress.pack_forget())
                    self.after(0, lambda: ota_progress_lbl.pack_forget())
                    self.after(0, lambda: check_btn.config(state="normal"))

            threading.Thread(target=_worker, daemon=True, name="ota-download").start()

        def _show_restart_prompt(current_exe: str):
            from tkinter import messagebox
            from common.os_replacer import _relaunch_detached
            banner_lbl.config(
                text=f"✓ Update v{self._ota_update_info.version} applied. Restart to run the new version.",
                fg=self.c_green
            )
            if messagebox.askyesno(
                "Restart SentinelAgent",
                f"Update v{self._ota_update_info.version} is ready.\n\n"
                "Restart SentinelAgent now to apply the update?"
            ):
                logging.info("[OTA] User confirmed restart — launching new binary and exiting.")
                # 0. Signal the watchdog guardian to exit gracefully.
                #    Without this, the watchdog detects the mutex release from os._exit(0)
                #    and RESPAWNS the agent — causing 4+ ghost processes every update.
                try:
                    request_shutdown_signal(get_base_dir(), reason="ota-restart")
                    logging.info("[OTA] Shutdown signal written — watchdog will exit cleanly.")
                except Exception as _sig_exc:
                    logging.warning("[OTA] Could not write shutdown signal: %s", _sig_exc)

                # 1. Wait for auxiliary processes before scheduling relaunch.
                _wait_for_auxiliary_processes()
                success = _relaunch_detached(current_exe, reopen_gui=True)
                if not success:
                    # Relaunch failed — undo the shutdown signal so the watchdog keeps running
                    try:
                        consume_shutdown_signal(get_base_dir())
                    except Exception:
                        pass
                    banner_lbl.config(
                        text="✗ Relaunch failed — new binary was blocked or failed to start. (Check Antivirus)",
                        fg=self.c_red
                    )
                    messagebox.showerror(
                        "Restart Failed",
                        "Failed to launch the updated binary.\n\n"
                        "The file may have been blocked by antivirus or Windows Defender.\n"
                        "Please check your security software and launch SentinelAgent manually."
                    )
                    return

                # 2. Force immediate process termination to release mutexes & DLL handles
                try:
                    self.destroy()
                except Exception:
                    pass
                os._exit(0)

        check_btn.config(command=_do_check)
        update_now_btn.config(command=_do_update_now)

        # Wire up the background monitor callback to this card's banner
        global _ota_background_monitor
        if _ota_background_monitor is not None:
            # Re-register callback so this card picks up background detections
            _ota_background_monitor._callback = _on_update_detected


    def _build_data_info_content(self, parent_frame):
        header = tk.Frame(parent_frame, bg=self.c_bg_base)
        header.pack(fill=tk.X, pady=(0, 20))
        tk.Label(
            header, text="COLLECTED DATA",
            fg=self.c_white, bg=self.c_bg_base, font=("Arial", 18, "bold")
        ).pack(side=tk.LEFT)

        desc = tk.Label(
            parent_frame,
            text="The following are collected from your device to provide security analytics and vulnerability matching.",
            fg=self.c_gray, bg=self.c_bg_base, font=self.f_normal, justify=tk.LEFT, wraplength=760
        )
        desc.pack(anchor="w", pady=(0, 20))

        container = tk.Frame(parent_frame, bg=self.c_bg_base)
        container.pack(fill=tk.BOTH, expand=True)

        # ── Resolve fingerprint data ──────────────────────────────────────────
        # Priority: 1. zw_client.fingerprint_data (in-memory, freshest)
        #           2. fingerprint JSON on disk (survives restarts)
        #           3. empty dict (show N/A — no data collected yet)
        fp = getattr(self.zw_client, "fingerprint_data", None) or {}
        if not fp:
            try:
                fp = _read_fingerprint_json(self.zw_client.base_dir) or {}
            except Exception:
                fp = {}

        def _fval(key, *fallback_keys):
            """Read value from fp, checking multiple key aliases."""
            for k in (key,) + fallback_keys:
                v = fp.get(k)
                if v and str(v).strip() not in ("", "UNAVAILABLE", "Unknown", "None", "N/A"):
                    return str(v).strip()
            return "N/A"

        # ── Build field list based on platform + available data ───────────────
        fields = []
        plat = sys.platform

        # Device ID — shown on every platform
        fields.append((
            "Device ID",
            _fval("device_id"),
            "Unique deterministic identifier for this device, derived from hardware hashes.",
        ))

        # MAC Address — universal
        fields.append((
            "MAC Address",
            _fval("mac_address"),
            "Network interface hardware address used for device fingerprinting.",
        ))

        if plat == "win32":
            fields += [
                ("BIOS UUID",
                 _fval("bios_uuid"),
                 "Motherboard firmware unique identifier."),
                ("Motherboard Serial",
                 _fval("motherboard_serial"),
                 "Factory serial number of the motherboard."),
                ("Machine GUID",
                 _fval("machine_guid"),
                 "Windows OS unique identifier generated during installation."),
                ("CPU ID",
                 _fval("cpu_id"),
                 "Processor unique hardware identifier."),
                ("Disk Serial",
                 _fval("disk_serial"),
                 "Primary storage drive serial number."),
                ("OS Product ID",
                 _fval("os_serial"),
                 "Windows product ID from registry."),
            ]
        elif plat == "darwin":
            fields += [
                ("IOKit Platform UUID",
                 _fval("ioplatform_uuid", "bios_uuid"),
                 "Apple IOKit unique platform identifier (equivalent of BIOS UUID on macOS)."),
                ("Model Identifier",
                 _fval("model_identifier", "motherboard_product"),
                 "Apple hardware model identifier (e.g. MacBookPro18,3)."),
                ("Hardware Serial",
                 _fval("hardware_serial", "bios_serial"),
                 "Apple factory hardware serial number."),
                ("CPU Architecture",
                 _fval("cpu_arch"),
                 "Processor architecture (arm64 = Apple Silicon, x86_64 = Intel)."),
                ("macOS Version",
                 _fval("os_version"),
                 "Currently running macOS version."),
            ]
        else:
            # Linux
            fields += [
                ("DMI UUID",
                 _fval("bios_uuid"),
                 "System BIOS UUID from /sys/class/dmi/id (equivalent of BIOS UUID)."),
                ("Motherboard Serial",
                 _fval("motherboard_serial"),
                 "Factory serial from /sys/class/dmi/id/board_serial."),
                ("BIOS Serial",
                 _fval("bios_serial"),
                 "BIOS serial number from /sys/class/dmi/id/product_serial."),
                ("CPU Model",
                 _fval("cpu_id"),
                 "Processor model string from /proc/cpuinfo."),
                ("OS Release",
                 _fval("os_serial"),
                 "Distribution name and version from /etc/os-release."),
            ]

        # Hostname + username — always collected
        fields += [
            ("Hostname",
             _fval("hostname") or self.zw_client.hostname or "N/A",
             "Device network hostname used for device identification."),
            ("Username",
             _fval("username", "operator_username"),
             "Operating system user account name for the enrolled operator."),
        ]

        # ── Render cards ──────────────────────────────────────────────────────
        for title, val, explanation in fields:
            card = tk.Frame(
                container, bg=self.c_bg_card,
                highlightbackground=self.c_border, highlightthickness=1,
                padx=20, pady=15
            )
            card.pack(fill=tk.X, pady=5)

            top = tk.Frame(card, bg=self.c_bg_card)
            top.pack(fill=tk.X)

            # Color the label red if the value is N/A to draw attention
            label_color = self.c_cyan
            value_color = self.c_white if val != "N/A" else "#f85149"

            tk.Label(
                top, text=title,
                fg=label_color, bg=self.c_bg_card, font=self.f_normal_bold
            ).pack(side=tk.LEFT)
            tk.Label(
                top, text=val,
                fg=value_color, bg=self.c_bg_card, font=self.f_normal_bold
            ).pack(side=tk.RIGHT)

            tk.Label(
                card, text=explanation,
                fg=self.c_gray, bg=self.c_bg_card,
                font=self.f_small, justify=tk.LEFT, wraplength=700
            ).pack(anchor="w", pady=(8, 0))


    def _build_dashboard_content(self, parent_frame):
        header_frame = tk.Frame(parent_frame, bg=self.c_bg_base)
        header_frame.pack(fill=tk.X, pady=(0, 10))
        
        tk.Label(header_frame, text="ENDPOINT SECURITY MONITOR", fg=self.c_white, bg=self.c_bg_base, font=("Arial", 18, "bold")).pack(side=tk.LEFT)
        
        self.data_status_label = tk.Label(header_frame, text="Loading...", fg=self.c_gray, bg=self.c_bg_base, font=self.f_normal_bold)
        self.data_status_label.pack(side=tk.RIGHT)

        # Row 1: Top Metrics (6 cards)
        self.metrics_frame = tk.Frame(parent_frame, bg=self.c_bg_base)
        self.metrics_frame.pack(fill=tk.X, pady=(0, 20))
        self.metric_cards = {}

        self.create_mini_metric(self.metrics_frame, 0, "PRODUCTS", "0", self.c_cyan, key="products")
        self.create_mini_metric(self.metrics_frame, 1, "OPEN CVES", "0", self.c_red, key="open")
        self.create_mini_metric(self.metrics_frame, 2, "IGNORED CVES", "0", self.c_gray, key="ignored")
        self.create_mini_metric(self.metrics_frame, 3, "RESOLVED CVES", "0", self.c_green, key="resolved")
        self.create_mini_metric(self.metrics_frame, 4, "RESOLUTION SPD", "N/A", self.c_cyan, key="resolution_spd")
        self.create_mini_metric(self.metrics_frame, 5, "AVG CVSS SCORE", "N/A", self.c_orange, key="avg_cvss")

        # Container for Charts
        self.charts_container = tk.Frame(parent_frame, bg=self.c_bg_base)
        self.charts_container.pack(fill=tk.X, expand=True, pady=(0, 20))
        self.charts_container.grid_columnconfigure(0, weight=1)
        self.charts_container.grid_columnconfigure(1, weight=1)

        self.bar_chart_card = self.build_bar_chart(self.charts_container, 0, 0)
        self.pie_chart_card = self.build_pie_chart(self.charts_container, 0, 1)
        self.dist_chart_card = self.build_distribution_chart(self.charts_container, 1, 0)
        self.line_chart_card = self.build_line_chart(self.charts_container, 1, 1)

        # Container for Lists
        self.lists_container = tk.Frame(parent_frame, bg=self.c_bg_base)
        self.lists_container.pack(fill=tk.X, expand=True)
        self.lists_container.grid_columnconfigure(0, weight=1)
        self.lists_container.grid_columnconfigure(1, weight=1)

        self.recent_list_card = self.build_cve_list(self.lists_container, 0, 0, "Top 5 Recent CVEs", key="recent")
        self.severe_list_card = self.build_cve_list(self.lists_container, 0, 1, "Most Affected CVEs", key="severe")

    def create_mini_metric(self, parent, col, title, val, color, key=None):
        card = tk.Frame(parent, bg=self.c_bg_card, highlightbackground=self.c_border, highlightthickness=1, padx=15, pady=15)
        card.grid(row=0, column=col, sticky="nsew", padx=5, pady=5)
        
        tk.Label(card, text=title, fg=self.c_gray, bg=self.c_bg_card, font=self.f_small).pack(anchor="w")
        value_label = tk.Label(card, text=val, fg=color, bg=self.c_bg_card, font=self.f_metric_val)
        value_label.pack(anchor="w", pady=(5,0))
        if key:
            self.metric_labels[key] = value_label
            self.metric_cards[key] = card

    def refresh_data(self):
        """Manual trigger to refresh data immediately."""
        self._fetch_worker()

    def fetch_dashboard_data(self):
        """Background poll loop."""
        self._fetch_worker()
        # Reschedule next poll
        self.after(30000, self.fetch_dashboard_data)

    def _fetch_worker(self):
        """Internal threaded data fetch and heartbeat ping."""
        def _worker():
            try:
                # 1. Continuous heartbeat to backend so device stays Active on backend
                if self.zw_client.jwt:
                    try:
                        self.zw_client.heartbeat()
                    except Exception as hb_err:
                        logging.debug("GUI heartbeat ping error: %s", hb_err)

                info = self.zw_client.get_asset_info()
                if info == "unlinked":
                    logging.warning("Device unlinked by admin. Redirecting to enrollment.")
                    self.zw_client.clear_local_state()
                    self.after(0, self.master.show_enrollment)
                    return

                # 2. Ensure initial inventory scan & sync runs if server has no software.
                # On macOS, inventory is owned entirely by the background daemon
                # (managed by launchd).  Allowing the GUI to trigger scans races
                # with the daemon and can overwrite the deep-scan result with a
                # partial/empty registry-only scan.
                if sys.platform != "darwin" and not getattr(self, "inventory_synced", False):
                    product_count = (info.get("stats", {}) or {}).get("productCount") if isinstance(info, dict) else None
                    if product_count is None or product_count == 0:
                        logging.info("GUI: No server inventory detected. Syncing Layer 0 baseline immediately...")
                        hardware_data = get_detailed_hardware_profile()
                        l0_software = get_installed_software_registry()
                        if l0_software and self.zw_client.jwt:
                            try:
                                if self.zw_client.sync_full(l0_software, hardware_data, inventory_scope="partial"):
                                    self.inventory_synced = True
                                    logging.info("GUI: Layer 0 baseline synced successfully (%d items).", len(l0_software))
                            except Exception as fb_exc:
                                logging.error("GUI: Layer 0 baseline sync failed: %s", fb_exc)

                        # Deep filesystem scan in background (does not block UI)
                        def _run_full_bg():
                            try:
                                full_items = get_full_software_inventory(self.zw_client.base_dir, include_filesystem=True)
                                if isinstance(full_items, list) and full_items and self.zw_client.jwt:
                                    sync_ok = self.zw_client.sync_complete_inventory(full_items, hardware_data)
                                    logging.info("GUI: Deep scan sync completed: %s (%d items).", sync_ok, len(full_items))
                            except Exception as deep_err:
                                logging.debug("GUI deep scan error: %s", deep_err)

                        threading.Thread(target=_run_full_bg, daemon=True, name="gui-deep-scan-bg").start()

                        # Re-fetch asset info immediately to show fresh stats
                        try:
                            fresh_info = self.zw_client.get_asset_info()
                            if isinstance(fresh_info, dict):
                                info = fresh_info
                        except Exception:
                            pass
                    else:
                        self.inventory_synced = True

                if info:
                    stats = info.get("stats", {}) or {}
                    status = "Offline (Cached)" if info.get("from_cache") else "Live"
                    self.after(0, lambda: self._update_ui(info, stats, status=status))
                else:
                    self.after(0, lambda: self.data_status_label.config(text="Loading...", fg=self.c_gray))
            except Exception as e:
                logging.error(f"Dashboard fetch error: {e}")
        
        threading.Thread(target=_worker, daemon=True).start()

    def _update_ui(self, info, stats, status="Live"):
        fg = self.c_green if status == "Live" else self.c_gray
        self.data_status_label.config(text=status, fg=fg)
        
        product_count = stats.get("productCount")
        if product_count is None:
            product_count = info.get("softwareCount", 0)

        self._update_metric("products", product_count)
        self._update_metric("open", stats.get("open", 0))
        self._update_metric("ignored", stats.get("ignored", 0))
        self._update_metric("resolved", stats.get("resolved", 0))

        avg_cvss = stats.get("avgCvssOpen", 0)
        resolution_spd = stats.get("resolutionSpeedHours", 0)
        self._update_metric("avg_cvss", f"{float(avg_cvss):.2f}")
        self._update_metric("resolution_spd", f"{float(resolution_spd):.1f} hrs")

        self._update_bar_chart(stats)
        self._update_distribution_chart(stats)
        self._update_line_chart(stats)
        self._update_pie_chart(stats)
        self._update_cve_list("recent", stats.get("topRecent", []))
        self._update_cve_list("severe", stats.get("topSevere", []))
        self._update_sidebar_menu()
        self._refresh_team_details()

    def _update_metric(self, key, value):
        label = self.metric_labels.get(key)
        if label:
            label.config(text=str(value))

    def _update_bar_chart(self, stats):
        widgets = self.bar_chart_widgets
        if not widgets: return

        product = stats.get("mostAffectedProduct") or "--"
        count = stats.get("mostAffectedCount") or 0
        top_cve = "--"
        top_score = "0.0"
        top_severe = stats.get("topSevere") or []
        if top_severe:
            top = top_severe[0]
            top_cve = top.get("cveId") or "--"
            score = top.get("score")
            if score is not None:
                top_score = f"{float(score):.1f}"

        widgets["vendor_label"].config(text=product)
        widgets["product_label"].config(text=product)
        widgets["total_label"].config(text=str(count))
        widgets["total_sub_label"].config(text=f"{count} total")
        widgets["top_cve_label"].config(text=top_cve)
        widgets["cvss_label"].config(text=f"CVSS {top_score}")

        bg_width = widgets["bar_bg"].winfo_width() or 1
        bar_width = min(bg_width, max(0, int(bg_width * min(count / 10, 1))))
        widgets["bar_fg"].config(width=bar_width)

    def _update_distribution_chart(self, stats):
        top_products = stats.get("topProducts") or []
        data = []
        for entry in top_products[:5]:
            name = entry.get("name") or "Unknown"
            count = entry.get("count") or 0
            data.append((name, count, "")) 

        self.distribution_chart["data"] = data
        draw = self.distribution_chart.get("draw")
        if draw: draw()

    def _update_pie_chart(self, stats):
        widgets = self.pie_chart_widgets
        if not widgets: return

        counts = stats.get("attackVectorCounts") or {}
        total = sum(counts.values()) or 0
        primary_key = max(counts.keys(), key=lambda k: counts.get(k, 0)) if total else "AV:N"
        primary_count = counts.get(primary_key, 0)
        percent = int((primary_count / total) * 100) if total else 0

        canvas = widgets["canvas"]
        canvas.delete("slices")
        canvas.create_oval(10, 10, 150, 150, outline=self.c_border, width=12, tags="slices")

        start_angle = 90
        for key, color in [("AV:R", "#3b82f6"), ("AV:N", "#a855f7"), ("AV:AN", "#10b981"), ("AV:L", "#64748b")]:
            value = counts.get(key, 0)
            extent = int((value / total) * 360) if total else 0
            if extent > 0:
                canvas.create_arc(10, 10, 150, 150, start=start_angle, extent=-extent, style=tk.ARC, outline=color, width=12, tags="slices")
                start_angle -= extent

        canvas.itemconfig(widgets["percent_label"], text=f"{percent}%")
        canvas.itemconfig(widgets["vector_label"], text=primary_key)
        widgets["total_label"].config(text=str(total))

        for key, row in widgets["rows"].items():
            value = counts.get(key, 0)
            row["count_label"].config(text=str(value))
            relwidth = value / total if total else 0
            row["bar_fg"].place(relx=0, rely=0, relwidth=relwidth, relheight=1)

    def _update_cve_list(self, key, items):
        rows = self.cve_tables.get(key) or []
        severity_colors = {"CRITICAL": self.c_red, "HIGH": self.c_orange, "MEDIUM": self.c_yellow, "LOW": self.c_green}

        for idx, row in enumerate(rows):
            entry = items[idx] if idx < len(items) else {}
            cve_id = entry.get("cveId") or "--"
            severity = (entry.get("severity") or "--").upper()
            score = entry.get("score")
            score_text = f"{float(score):.1f}" if score is not None else "--"
            affected = entry.get("affectedProduct") or "--"
            color = severity_colors.get(severity, self.c_gray)

            row["cve_label"].config(text=cve_id)
            row["sev_label"].config(text=score_text, fg=color)
            row["aff_label"].config(text=affected)

    def build_line_chart(self, parent, row, col):
        card = tk.Frame(parent, bg=self.c_bg_card, highlightbackground=self.c_border, highlightthickness=1, padx=20, pady=20)
        card.grid(row=row, column=col, sticky="nsew", padx=5, pady=5)
        tk.Label(card, text="CVE Discovery vs Resolution", fg=self.c_white, bg=self.c_bg_card, font=("Arial", 14, "bold")).pack(anchor="w")
        tk.Label(card, text="Open vs Resolved", fg=self.c_gray, bg=self.c_bg_card, font=self.f_small).pack(anchor="w", pady=(0, 20))
        
        canvas = tk.Canvas(card, bg=self.c_bg_card, highlightthickness=0, height=200)
        canvas.pack(fill=tk.BOTH, expand=True)
        
        status_label = tk.Label(card, text="Waiting for data...", fg=self.c_white, bg=self.c_bg_card, font=self.f_normal_bold, justify=tk.LEFT)
        status_label.pack(anchor="w", pady=(10, 0))
        
        self.line_chart_widgets["status_label"] = status_label
        
        def draw():
            w, h = canvas.winfo_width(), canvas.winfo_height()
            if h < 50:
                self.after(200, draw)
                return
            canvas.delete("all")
            
            pad_left, pad_right, pad_top, pad_bottom = 20, 20, 10, 30
            chart_w, chart_h = w - pad_left - pad_right, h - pad_top - pad_bottom
            
            labels = ["Dec", "Jan", "Feb", "Mar", "Apr", "May"]
            dx = chart_w / (len(labels) - 1)
            for i, lbl in enumerate(labels):
                x = pad_left + i * dx
                canvas.create_text(x, h - pad_bottom + 15, text=lbl, fill=self.c_gray, font=self.f_small)
            
            discovery_timeline = self.line_chart_widgets.get("discovery_timeline") or [0, 0, 0, 0, 0, 0]
            resolution_timeline = self.line_chart_widgets.get("resolution_timeline") or [0, 0, 0, 0, 0, 0]
            max_val = max(max(discovery_timeline, default=0), max(resolution_timeline, default=0), 1)
            
            def get_y(val): return h - pad_bottom - (val / max_val) * chart_h
            
            disc_coords, res_coords = [], []
            for i in range(len(discovery_timeline)):
                x = pad_left + (i / (len(discovery_timeline) - 1)) * chart_w if len(discovery_timeline) > 1 else pad_left
                disc_coords.extend([x, get_y(discovery_timeline[i])])
            for i in range(len(resolution_timeline)):
                x = pad_left + (i / (len(resolution_timeline) - 1)) * chart_w if len(resolution_timeline) > 1 else pad_left
                res_coords.extend([x, get_y(resolution_timeline[i])])
            
            for coords, color, fill_color, is_filled in [(disc_coords, self.c_red, "#300a0a", True), (res_coords, self.c_green, "#0a2010", False)]:
                if is_filled and len(coords) >= 4:
                    poly_coords = [pad_left, h-pad_bottom] + coords + [w-pad_right, h-pad_bottom]
                    canvas.create_polygon(poly_coords, fill=fill_color, outline="")
                if len(coords) >= 4:
                    canvas.create_line(coords, fill=color, width=2)
            
            discovered, resolved = self.line_chart_widgets.get("discovered", 0), self.line_chart_widgets.get("resolved", 0)
            status_label.config(text=f"May: {discovered} discovered, {resolved} resolved in managed scope.")
            
        self.after(200, draw)
        self.line_chart_widgets["draw"] = draw
        return card

    def _update_line_chart(self, stats):
        discovered, resolved = stats.get("open", 0) or 0, stats.get("resolved", 0) or 0
        self.line_chart_widgets["discovered"] = discovered
        self.line_chart_widgets["resolved"] = resolved
        self.line_chart_widgets["discovery_timeline"] = stats.get("discoveryTimeline") or [0, 0, 0, 0, 0, discovered]
        self.line_chart_widgets["resolution_timeline"] = stats.get("resolutionTimeline") or [0, 0, 0, 0, 0, resolved]
        draw = self.line_chart_widgets.get("draw")
        if draw: draw()

    def build_distribution_chart(self, parent, row, col):
        card = tk.Frame(parent, bg=self.c_bg_card, highlightbackground=self.c_border, highlightthickness=1, padx=20, pady=20)
        card.grid(row=row, column=col, sticky="nsew", padx=5, pady=5)
        tk.Label(card, text="CVE Distribution Amongst Products", fg=self.c_white, bg=self.c_bg_card, font=("Arial", 14, "bold")).pack(anchor="w")
        tk.Label(card, text="Top 5 products by open CVE count", fg=self.c_gray, bg=self.c_bg_card, font=self.f_small).pack(anchor="w", pady=(0, 20))
        
        canvas = tk.Canvas(card, bg=self.c_bg_card, highlightthickness=0, height=200)
        canvas.pack(fill=tk.BOTH, expand=True)
        tk.Label(card, text="Visualized from scoped managed analytics.", fg=self.c_white, bg=self.c_bg_card, font=self.f_normal_bold, justify=tk.LEFT).pack(anchor="w", pady=(10, 0))

        self.distribution_chart["canvas"] = canvas
        self.distribution_chart["data"] = []
        
        def right_round_rect(x1, y1, x2, y2, color):
            r = (y2 - y1) / 2
            canvas.create_line(x1, y1, x2-r, y1, fill=color, width=2)
            canvas.create_line(x1, y2, x2-r, y2, fill=color, width=2)
            canvas.create_line(x1, y1, x1, y2+1, fill=color, width=2)
            canvas.create_arc(x2-2*r, y1, x2, y2, start=-90, extent=180, style=tk.ARC, outline=color, width=2)
        
        def draw():
            w, h = canvas.winfo_width(), canvas.winfo_height()
            if h < 50:
                self.after(200, draw)
                return
            canvas.delete("all")

            data = self.distribution_chart.get("data", [])
            if not data:
                canvas.create_text(w/2, h/2, text="No product CVE data", fill=self.c_gray, font=self.f_small)
                return

            max_val = max((item[1] for item in data), default=1)
            pad_left, pad_right, pad_top, pad_bottom = 120, 40, 10, 30
            chart_w, chart_h = w - pad_left - pad_right, h - pad_top - pad_bottom
            
            for i in range(5):
                x = pad_left + i * (chart_w / 4)
                canvas.create_line(x, pad_top, x, h - pad_bottom, fill=self.c_border)
                canvas.create_text(x, h - pad_bottom + 15, text=str(i), fill=self.c_gray, font=self.f_small)
            
            bar_h, colors = 16, [self.c_yellow] * 4 + [self.c_green]
            gap = (chart_h - (len(data) * bar_h)) / (len(data) + 1)
            y = pad_top + gap
            for i, (name, val, _) in enumerate(data):
                color = colors[i] if i < len(colors) else self.c_gray
                canvas.create_text(pad_left - 10, y + bar_h/2, text=name, fill=self.c_gray, font=self.f_small, anchor="e")
                bw = (val / max_val) * chart_w
                right_round_rect(pad_left, y, pad_left + bw, y + bar_h, color)
                canvas.create_text(pad_left + bw + 10, y + bar_h/2, text=str(val), fill=self.c_white, font=self.f_normal_bold, anchor="w")
                y += bar_h + gap
                
        self.after(200, draw)
        self.distribution_chart["draw"] = draw
        return card

    def build_bar_chart(self, parent, row, col):
        card = tk.Frame(parent, bg=self.c_bg_card, highlightbackground=self.c_border, highlightthickness=1, padx=20, pady=20)
        card.grid(row=row, column=col, sticky="nsew", padx=5, pady=5)
        tk.Label(card, text="Most Affected Product", fg=self.c_white, bg=self.c_bg_card, font=("Arial", 14, "bold")).pack(anchor="w", pady=(0, 15))
        
        content = tk.Frame(card, bg=self.c_bg_card)
        content.pack(fill=tk.BOTH, expand=True)
        content.grid_columnconfigure(0, weight=1); content.grid_columnconfigure(1, weight=0); content.grid_columnconfigure(2, weight=1)
        
        left_top = tk.Frame(content, bg=self.c_bg_card); left_top.grid(row=0, column=0, sticky="nw")
        tk.Label(left_top, text="VENDOR", fg=self.c_gray, bg=self.c_bg_card, font=self.f_small).pack(anchor="w")
        vendor_label = tk.Label(left_top, text="--", fg="#3b82f6", bg=self.c_bg_card, font=("Arial", 18, "bold")); vendor_label.pack(anchor="w")
        
        right_top = tk.Frame(content, bg=self.c_bg_card); right_top.grid(row=0, column=2, sticky="new")
        tk.Label(right_top, text="TOTAL CVES", fg=self.c_gray, bg=self.c_bg_card, font=self.f_small).pack(anchor="w")
        total_label = tk.Label(right_top, text="0", fg=self.c_yellow, bg=self.c_bg_card, font=("Arial", 20, "bold")); total_label.pack(anchor="w", pady=(2, 2))
        
        bar_bg = tk.Frame(right_top, bg=self.c_border, height=4, width=150); bar_bg.pack(anchor="w", pady=(0, 5)); bar_bg.pack_propagate(False)
        bar_fg = tk.Frame(bar_bg, bg=self.c_yellow, width=0); bar_fg.pack(side=tk.LEFT, fill=tk.Y)
        total_sub_label = tk.Label(right_top, text="0 total", fg=self.c_gray, bg=self.c_bg_card, font=self.f_small); total_sub_label.pack(anchor="w", pady=(0, 15))
        
        left_bot = tk.Frame(content, bg=self.c_bg_card); left_bot.grid(row=1, column=0, sticky="nw")
        tk.Label(left_bot, text="PRODUCT", fg=self.c_gray, bg=self.c_bg_card, font=self.f_small).pack(anchor="w")
        product_label = tk.Label(left_bot, text="--", fg=self.c_white, bg=self.c_bg_card, font=("Arial", 18, "bold")); product_label.pack(anchor="w")

        right_bot = tk.Frame(content, bg=self.c_bg_card); right_bot.grid(row=1, column=2, sticky="new")
        tk.Label(right_bot, text="TOP CVE", fg=self.c_gray, bg=self.c_bg_card, font=self.f_small).pack(anchor="w", pady=(0, 5))
        pill1 = tk.Frame(right_bot, bg="#112435", highlightbackground="#1b3f60", highlightthickness=1, padx=10, pady=5); pill1.pack(anchor="w", fill=tk.X, pady=(0, 5))
        top_cve_label = tk.Label(pill1, text="--", fg="#3b82f6", bg="#112435", font=self.f_normal_bold); top_cve_label.pack(anchor="w")
        pill2 = tk.Frame(right_bot, bg="#361718", highlightbackground="#592022", highlightthickness=1, padx=10, pady=5); pill2.pack(anchor="w", fill=tk.X)
        cvss_label = tk.Label(pill2, text="CVSS 0.0", fg=self.c_red, bg="#361718", font=self.f_normal_bold); cvss_label.pack(anchor="w")

        tk.Frame(content, bg=self.c_border, width=1).grid(row=0, column=1, rowspan=2, sticky="ns", padx=30)

        self.bar_chart_widgets = {"vendor_label": vendor_label, "total_label": total_label, "total_sub_label": total_sub_label, "product_label": product_label, "top_cve_label": top_cve_label, "cvss_label": cvss_label, "bar_fg": bar_fg, "bar_bg": bar_bg}
        return card

    def build_pie_chart(self, parent, row, col):
        card = tk.Frame(parent, bg=self.c_bg_card, highlightbackground=self.c_border, highlightthickness=1, padx=20, pady=20)
        card.grid(row=row, column=col, sticky="nsew", padx=5, pady=5)
        tk.Label(card, text="Attack Vector Distribution", fg=self.c_white, bg=self.c_bg_card, font=("Arial", 14, "bold")).pack(anchor="w", pady=(0, 25))
        
        content = tk.Frame(card, bg=self.c_bg_card); content.pack(fill=tk.BOTH, expand=True)
        left_frame = tk.Frame(content, bg=self.c_bg_card); left_frame.pack(side=tk.LEFT, fill=tk.Y, padx=(10, 30))
        donut_canvas = tk.Canvas(left_frame, width=160, height=160, bg=self.c_bg_card, highlightthickness=0); donut_canvas.pack(pady=(10, 0))
        donut_canvas.create_oval(10, 10, 150, 150, outline=self.c_border, width=12)
        percent_label = donut_canvas.create_text(80, 70, text="0%", fill="#a855f7", font=("Arial", 22, "bold"))
        vector_label = donut_canvas.create_text(80, 100, text="AV:N", fill=self.c_gray, font=self.f_small)
        
        right_frame = tk.Frame(content, bg=self.c_bg_card); right_frame.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        row_widgets = {}
        for name, key, color in [("AV:R", "AV:R", "#3b82f6"), ("AV:N", "AV:N", "#a855f7"), ("AV:AN", "AV:AN", "#10b981"), ("AV:L", "AV:L", "#64748b")]:
            row_f = tk.Frame(right_frame, bg=self.c_bg_card); row_f.pack(fill=tk.X, pady=(0, 12))
            top_row = tk.Frame(row_f, bg=self.c_bg_card); top_row.pack(fill=tk.X)
            tk.Frame(top_row, bg=color, width=10, height=10).pack(side=tk.LEFT, pady=5)
            tk.Label(top_row, text=name, fg=self.c_gray, bg=self.c_bg_card, font=self.f_small).pack(side=tk.LEFT, padx=(10, 0))
            cl = tk.Label(top_row, text="0", fg=self.c_white, bg=self.c_bg_card, font=self.f_normal_bold); cl.pack(side=tk.RIGHT)
            bb = tk.Frame(row_f, bg=self.c_border, height=6); bb.pack(fill=tk.X, pady=(5, 0), padx=(20, 0))
            bf = tk.Frame(bb, bg=color); bf.place(relx=0, rely=0, relwidth=0, relheight=1)
            row_widgets[key] = {"count_label": cl, "bar_fg": bf}
                
        total_label = tk.Label(right_frame, text="0", fg=self.c_white, bg=self.c_bg_card, font=("Arial", 12, "bold"))
        self.pie_chart_widgets = {"canvas": donut_canvas, "percent_label": percent_label, "vector_label": vector_label, "rows": row_widgets, "total_label": total_label}
        return card

    def build_cve_list(self, parent, row, col, title, key):
        card = tk.Frame(parent, bg=self.c_bg_card, highlightbackground=self.c_border, highlightthickness=1, padx=20, pady=20)
        card.grid(row=row, column=col, sticky="nsew", padx=5, pady=5)
        tk.Label(card, text=title, fg=self.c_white, bg=self.c_bg_card, font=("Arial", 14, "bold")).pack(anchor="w", pady=(0, 15))
        table = tk.Frame(card, bg=self.c_bg_card); table.pack(fill=tk.BOTH, expand=True)
        table.grid_columnconfigure(0, weight=3); table.grid_columnconfigure(1, weight=2); table.grid_columnconfigure(2, weight=3)
        tk.Label(table, text="CVE ID", fg=self.c_gray, bg=self.c_bg_card, font=self.f_small).grid(row=0, column=0, sticky="w")
        tk.Label(table, text="SCORE", fg=self.c_gray, bg=self.c_bg_card, font=self.f_small).grid(row=0, column=1, sticky="w")
        tk.Label(table, text="AFFECTED", fg=self.c_gray, bg=self.c_bg_card, font=self.f_small).grid(row=0, column=2, sticky="w")
        rows = []
        for r in range(1, 6):
            cl = tk.Label(table, text="--", fg="#3b82f6", bg=self.c_bg_card, font=self.f_normal_bold, anchor="w"); cl.grid(row=r, column=0, sticky="w", pady=8)
            sl = tk.Label(table, text="--", fg=self.c_gray, bg=self.c_bg_card, font=self.f_small, anchor="w"); sl.grid(row=r, column=1, sticky="w", pady=8)
            al = tk.Label(table, text="--", fg=self.c_gray, bg=self.c_bg_card, font=self.f_normal, anchor="w"); al.grid(row=r, column=2, sticky="w", pady=8)
            rows.append({"cve_label": cl, "sev_label": sl, "aff_label": al})
        self.cve_tables[key] = rows
        return card

def _apply_macos_button_theme(root) -> None:
    """Make Tk buttons readable under macOS Aqua rendering."""
    if sys.platform != "darwin":
        return

    def visit(widget):
        if isinstance(widget, tk.Button):
            text = str(widget.cget("text")).lower()
            if "decline" in text or "unlink" in text:
                bg, active_bg = "#b4232f", "#d93644"
                fg, active_fg = "#ffffff", "#ffffff"
            elif "accept" in text or "complete" in text:
                bg, active_bg = "#218739", "#2ea043"
                fg, active_fg = "#ffffff", "#ffffff"
            elif "update now" in text:
                bg, active_bg = "#00a9bd", "#00c4db"
                fg, active_fg = "#071217", "#071217"
            else:
                bg, active_bg = "#27313d", "#34475a"
                fg, active_fg = "#ffffff", "#ffffff"
            try:
                widget.configure(
                    background=bg,
                    foreground=fg,
                    activebackground=active_bg,
                    activeforeground=active_fg,
                    disabledforeground="#9aa4af",
                    highlightbackground=bg,
                    highlightcolor=bg,
                    borderwidth=0,
                    relief=tk.FLAT,
                    overrelief=tk.FLAT,
                )
            except tk.TclError:
                pass
        for child in widget.winfo_children():
            visit(child)

    visit(root)


class UnifiedSentinelGUI(tk.Tk):
    def __init__(self, zw_client, force_frame=None):
        try:
            import os
            base_dir = get_base_dir()
            _append_gui_log(base_dir, f"GUI init: before tk.Tk")
            _append_gui_log(base_dir, f"GUI init: __file__ is {__file__}")
            _append_gui_log(base_dir, f"GUI init: TCL_LIBRARY is {os.environ.get('TCL_LIBRARY')}")
            _append_gui_log(base_dir, f"GUI init: TK_LIBRARY is {os.environ.get('TK_LIBRARY')}")
        except Exception as e:
            _append_gui_log(get_base_dir(), f"GUI init: logging failed: {e}")
        super().__init__()
        self.withdraw()  # Hide window during construction to prevent flickering/jumping
        self.zw_client = zw_client
        try:
            _append_gui_log(get_base_dir(), "GUI init: tk.Tk initialized")
        except Exception:
            pass
        self.title("ZEROWATCH SENTINEL AGENT")
        self.geometry("1200x800")
        self.minsize(800, 600)
        self.resizable(True, True) # Allow resizing and maximizing
        self.configure(bg="#0d0f14")
        
        # Set icon if available
        try:
            import os
            
            # Possible locations for the icon file
            if sys.platform == "win32":
                possible_icon_paths = [
                    os.path.join(os.path.dirname(os.path.abspath(__file__)), "favicon.ico"),
                    os.path.join(os.path.dirname(os.path.abspath(sys.argv[0])), "favicon.ico"),
                    os.path.join(os.path.dirname(os.path.abspath(sys.executable)), "favicon.ico"),
                    os.path.join(get_base_dir(), "favicon.ico"),
                    os.path.join(os.path.dirname(os.path.abspath(__file__)), "resources", "favicon.ico"),
                    os.path.join(get_base_dir(), "resources", "favicon.ico"),
                    os.path.join(os.path.dirname(os.path.abspath(__file__)), "resources", "favicon.png"),
                    os.path.join(get_base_dir(), "resources", "favicon.png"),
                ]
            else:
                possible_icon_paths = [
                    os.path.join(os.path.dirname(os.path.abspath(__file__)), "resources", "favicon.png"),
                    os.path.join(get_base_dir(), "resources", "favicon.png"),
                    os.path.join(os.path.dirname(os.path.abspath(__file__)), "favicon.png"),
                    os.path.join(get_base_dir(), "favicon.png"),
                    os.path.join(os.path.dirname(os.path.abspath(__file__)), "favicon.ico"),
                    os.path.join(get_base_dir(), "favicon.ico"),
                ]
            
            icon_loaded = False
            for icon_path in possible_icon_paths:
                if os.path.exists(icon_path):
                    try:
                        if icon_path.endswith(".png"):
                            img = tk.PhotoImage(file=icon_path)
                            self.iconphoto(True, img)
                            self._icon_image = img  # Keep reference to prevent GC!
                            icon_loaded = True
                            break
                        else:
                            # Try iconbitmap first for taskbar grouping
                            if sys.platform == "win32":
                                self.iconbitmap(icon_path)
                            img = tk.PhotoImage(file=icon_path)
                            self.iconphoto(True, img)
                            self._icon_image = img  # Keep reference to prevent GC!
                            icon_loaded = True
                            break
                    except Exception:
                        try:
                            img = tk.PhotoImage(file=icon_path)
                            self.iconphoto(True, img)
                            self._icon_image = img  # Keep reference to prevent GC!
                            icon_loaded = True
                            break
                        except Exception:
                            continue
        except Exception as e:
            _append_gui_log(get_base_dir(), f"GUI icon load failed: {e}")

        # Final Taskbar Icon Force (Windows OS level)
        if sys.platform == "win32":
            try:
                icon_path = self._resolve_icon_path()
                if icon_path:
                    from ctypes import windll
                    hwnd = windll.user32.GetParent(self.winfo_id())
                    # Load icon using shell32 to ensure it is handled as a proper HICON
                    hicon = windll.user32.LoadImageW(0, icon_path, 1, 0, 0, 0x00000010)
                    if hicon:
                        windll.user32.SendMessageW(hwnd, 0x0080, 1, hicon) # ICON_BIG
                        windll.user32.SendMessageW(hwnd, 0x0080, 0, hicon) # ICON_SMALL
            except Exception:
                pass

        self.current_frame = None
        
        if force_frame == "enroll":
            self.show_enrollment()
        elif force_frame == "dashboard":
            self.show_dashboard()
        elif force_frame == "pending":
            # Reopen directly on the pending-approval screen so the user sees
            # the "waiting for admin approval" state rather than the enrollment
            # form asking for a code they already submitted.
            self.show_enrollment()   # builds the enrollment frame first
            # Then navigate to pending without re-submitting the join request
            enroll_frame = self.current_frame
            if hasattr(enroll_frame, "_goto_pending"):
                enroll_frame._goto_pending()
            else:
                # Fallback: show enrollment (user will see correct state via
                # the polling thread started by show_enrollment)
                logging.warning("[GUI] EnrollmentFrame has no _goto_pending — falling back to enrollment view.")
        else:
            # Default routing logic: strictly check enrollment status
            if self.zw_client.is_enrolled():
                self.show_dashboard()
            elif sys.platform == "darwin" and hasattr(os, "geteuid") and os.geteuid() != 0 and self.zw_client.has_root_enrollment():
                logging.info("macOS normal user launch on root-enrolled system: displaying privilege required screen.")
                self.show_privilege_required_screen()
            else:
                self.show_enrollment()

        # Start notification listener and socket
        self.zw_client.connect_socket()
        self.process_notifications()

        _apply_macos_button_theme(self)

        # On Windows, ensure the background daemon is spawned when the user
        # closes the GUI so the agent keeps running silently.  On macOS,
        # launchd manages daemon lifecycle — spawning here causes duplicates.
        if sys.platform != "darwin":
            self.protocol("WM_DELETE_WINDOW", self._on_window_close)

        self.after(50, self._bring_to_front)
        self.after(200, self._force_show_window)

    def _on_window_close(self):
        """Called when user clicks 'X' button to close the GUI window (Windows/Linux only)."""
        try:
            # If enrollment is pending or already enrolled, guarantee the
            # background daemon is running through the same idempotent path
            # used by approval notifications and startup repair.
            if self.zw_client and (self.zw_client.has_pending_join() or self.zw_client.is_enrolled()):
                _auto_bootstrap_background_agent()
        except Exception as exc:
            logging.warning("Background daemon bootstrap on GUI close failed: %s", exc)
        self.destroy()

    def _bring_to_front(self):
        try:
            self.deiconify()
            self.lift()
            self.attributes("-topmost", True)
            self.focus_force()
            self.after(150, lambda: self.attributes("-topmost", False))
        except Exception:
            pass

    def _force_show_window(self):
        if sys.platform != "win32":
            return
        try:
            hwnd = self.winfo_id()
            ctypes.windll.user32.ShowWindow(hwnd, 9)
            ctypes.windll.user32.SetForegroundWindow(hwnd)
            _append_gui_log(get_base_dir(), f"GUI init: forced show hwnd={hwnd}")
        except Exception:
            pass

    def report_callback_exception(self, exc, val, tb):
        try:
            _append_gui_log(get_base_dir(), f"GUI callback exception: {val}")
        except Exception:
            pass
        logging.error("GUI callback exception", exc_info=(exc, val, tb))

    def process_notifications(self):
        """Check the client's notification queue and react."""
        try:
            # Periodic fallback poll
            if hasattr(self.zw_client, "last_poll_at"):
                if time.time() - self.zw_client.last_poll_at > 30:
                    self.zw_client.poll_notifications()
                    self.zw_client.last_poll_at = time.time()
            else:
                self.zw_client.last_poll_at = time.time()
                self.zw_client.poll_notifications()

            while self.zw_client.notification_queue:
                notif = self.zw_client.notification_queue.pop(0)
                ntype = notif.get("type")
                data = notif.get("data")
                
                logging.info(f"[GUI] Processing notification: {ntype}")
                
                if ntype == "unlink":
                    # Proactive verification
                    _append_gui_log(self.zw_client.base_dir, "[GUI] Real-time unlink signal received. Verifying...")
                    if self.zw_client.heartbeat() == "unlinked":
                         _append_gui_log(self.zw_client.base_dir, "[GUI] Remote unlink VERIFIED by server.")
                         self.zw_client.clear_local_state()
                         from tkinter import messagebox
                         messagebox.showwarning(
                             "Security Update",
                             "This device has been unlinked by the administrator.\n\n"
                             "Local security data has been wiped and enrollment reset."
                         )
                         self.show_enrollment()
                    else:
                         _append_gui_log(self.zw_client.base_dir, "[GUI] Unlink signal could not be verified (Spoof?). Ignoring.")
                


                elif ntype == "feed_ready":
                    # Debounce: don't refresh more than once every 5 seconds from notifications
                    now = time.time()
                    last_refresh = getattr(self, "_last_notif_refresh", 0)
                    payload_status = ""
                    if isinstance(data, dict):
                        payload_status = str(data.get("status") or "").strip().lower()

                    if payload_status == "approved":
                        # Approval is a daemon concern. The GUI only repairs
                        # the daemon if necessary and never starts a scan.
                        _auto_bootstrap_background_agent()
                    
                    if now - last_refresh > 5:
                        self._last_notif_refresh = now
                        # If we are in enrollment waiting, switch to dashboard
                        if isinstance(self.current_frame, EnrollmentFrame):
                            status = self.zw_client.refresh_join_status_once()
                            if status.get("status") == "approved" and self.zw_client.jwt:
                                _auto_bootstrap_background_agent()
                                self.show_dashboard()
                        elif isinstance(self.current_frame, DashboardFrame):
                            # Just refresh the dashboard data
                            self.current_frame.refresh_data()
                    else:
                        logging.info("[GUI] Coalesced redundant feed_ready notification")
        except Exception as exc:
            logging.error("[GUI] Notification processing failed: %s", exc)
        self.after(2000, self.process_notifications)

    def show_privilege_required_screen(self):
        if isinstance(self.current_frame, PrivilegeRequiredFrame):
            return
        self.title("ZEROWATCH SENTINEL AGENT — PRIVILEGES REQUIRED")
        self._switch_frame(PrivilegeRequiredFrame)

    def show_enrollment(self):
        if isinstance(self.current_frame, EnrollmentFrame):
            return
        self.title("ZEROWATCH SENTINEL AGENT — ENROLLMENT")
        self._switch_frame(EnrollmentFrame)

    def show_dashboard(self):
        if isinstance(self.current_frame, DashboardFrame):
            return
        self.title("ZEROWATCH SENTINEL AGENT — DASHBOARD")
        self._switch_frame(DashboardFrame)

    def _switch_frame(self, frame_class):
        new_frame = frame_class(self, self.zw_client)
        if self.current_frame:
            self.current_frame.destroy()
        self.current_frame = new_frame
        self.current_frame.pack(fill=tk.BOTH, expand=True)



def prompt_consent(base_dir, force_show=False):
    consent_file = os.path.join(_secure_state_dir(base_dir), "consent_accepted.dat")
    if not force_show and os.path.exists(consent_file):
        return True

    root = tk.Tk()
    root.title("ZeroWatch Agent - Consent Required")
    root.geometry("660x460")
    root.configure(bg="#0d0f14")
    
    root.update_idletasks()
    x = (root.winfo_screenwidth() // 2) - (660 // 2)
    y = (root.winfo_screenheight() // 2) - (460 // 2)
    root.geometry(f"660x460+{x}+{y}")

    result = [False]

    def on_accept():
        try:
            os.makedirs(os.path.dirname(consent_file), exist_ok=True)
            with open(consent_file, "w") as f:
                f.write("1")
        except Exception:
            pass
        result[0] = True
        root.destroy()

    def on_decline():
        root.destroy()
        sys.exit(0)

    root.protocol("WM_DELETE_WINDOW", on_decline)

    tk.Label(root, text="DATA COLLECTION CONSENT", fg="#ffffff", bg="#0d0f14", font=("Arial", 16, "bold")).pack(pady=20)
    
    info_text = (
        "ZeroWatch Sentinel Agent collects the following data points to secure your endpoint:\n\n"
        "- Hostname & Username\n"
        "- MAC Address & IP Address\n"
        "- Hardware Identifiers (CPU ID, Disk Serial, BIOS UUID, Motherboard Serial)\n"
        "- Installed Software & Versions\n"
        "- Deep file scans of executable paths, package manifests, and binaries\n\n"
        "This data is securely transmitted to your organization's ZeroWatch dashboard.\n"
        "By clicking Accept, you consent to this data collection."
    )
    tk.Label(root, text=info_text, fg="#8b949e", bg="#0d0f14", font=("Arial", 10), justify=tk.LEFT).pack(padx=20, pady=10)

    btn_frame = tk.Frame(root, bg="#0d0f14")
    btn_frame.pack(side=tk.BOTTOM, pady=30)

    btn_accept = tk.Button(btn_frame, text="Accept & Continue", fg="#ffffff", bg="#2ea043", font=("Arial", 10, "bold"), width=15, relief=tk.FLAT, overrelief=tk.FLAT, highlightthickness=0, activebackground="#238636", activeforeground="#ffffff", disabledforeground="#8b949e", command=on_accept)
    btn_accept.pack(side=tk.LEFT, padx=10)

    btn_decline = tk.Button(btn_frame, text="Decline & Exit", fg="#ffffff", bg="#f85149", font=("Arial", 10, "bold"), width=15, relief=tk.FLAT, overrelief=tk.FLAT, highlightthickness=0, activebackground="#da3633", activeforeground="#ffffff", disabledforeground="#8b949e", command=on_decline)
    btn_decline.pack(side=tk.LEFT, padx=10)

    _apply_macos_button_theme(root)

    # Load icon if possible
    try:
        if sys.platform == "win32":
            possible_icon_paths = [
                os.path.join(os.path.dirname(os.path.abspath(__file__)), "favicon.ico"),
                os.path.join(os.path.dirname(os.path.abspath(sys.argv[0])), "favicon.ico"),
                os.path.join(os.path.dirname(os.path.abspath(sys.executable)), "favicon.ico"),
                os.path.join(base_dir, "favicon.ico"),
                os.path.join(os.path.dirname(os.path.abspath(__file__)), "resources", "favicon.png"),
                os.path.join(base_dir, "resources", "favicon.png"),
            ]
        else:
            possible_icon_paths = [
                os.path.join(os.path.dirname(os.path.abspath(__file__)), "resources", "favicon.png"),
                os.path.join(base_dir, "resources", "favicon.png"),
                os.path.join(os.path.dirname(os.path.abspath(__file__)), "favicon.png"),
                os.path.join(base_dir, "favicon.png"),
                os.path.join(os.path.dirname(os.path.abspath(__file__)), "favicon.ico"),
                os.path.join(base_dir, "favicon.ico"),
            ]
        for icon_path in possible_icon_paths:
            if os.path.exists(icon_path):
                if icon_path.endswith(".png"):
                    img = tk.PhotoImage(file=icon_path)
                    root.iconphoto(True, img)
                    root._icon_image = img  # Keep reference to prevent GC!
                else:
                    if sys.platform == "win32":
                        root.iconbitmap(icon_path)
                    else:
                        img = tk.PhotoImage(file=icon_path)
                        root.iconphoto(True, img)
                        root._icon_image = img  # Keep reference to prevent GC!
                break
    except:
        pass

    root.mainloop()

    if not result[0]:
        sys.exit(0)
    return True


def run_interactive():
    """Redesigned interactive entry point."""
    # ── Headless Linux / macOS guard ─────────────────────────────────────────
    # On Linux and macOS the binary is intended to run as a background daemon.
    # If no display server is available (headless server, SSH, WSL without
    # X-forwarding), do not attempt to open a tkinter window — give the user
    # a clear, actionable message instead of a cryptic TclError.
    if sys.platform != "win32" and not _gui_display_available():
        if sys.platform.startswith("linux"):
            exe = sys.argv[0] if sys.argv else "./SentinelAgent"
            print("")
            print("  ZeroWatch SentinelAgent — Headless / CLI mode detected")
            print("")
            print("  No display server found ($DISPLAY / $WAYLAND_DISPLAY not set).")
            print("  The agent runs as a background daemon on Linux and macOS.")
            print("")
            print("  ┌─ Quick Start ──────────────────────────────────────────────┐")
            print(f"  │  sudo {exe} --daemon                                      │")
            print("  └────────────────────────────────────────────────────────────┘")
            print("")
            print("  After the first run, start the background service with:")
            print("    sudo systemctl start zerowatch-agent     (Linux)")
            print("    (LaunchDaemon starts automatically on macOS)")
            print("")
        sys.exit(0)

    if tk is None:
        print("Interactive GUI mode requires tkinter. Please install python3-tk on Linux (e.g., sudo apt install python3-tk).")
        sys.exit(1)
    try:
        # Set AppUserModelID to ensure the taskbar icon matches the window icon
        # Use a unique but descriptive string
        import ctypes
        if sys.platform == "win32":
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("ZeroWatch.SentinelAgent.v2")
    except Exception:
        pass

    # CLI Reset Flag: Allows users to force-clear local state for re-enrollment
    if "--reset" in sys.argv:
        print("Resetting local state as requested...")
        base_dir = get_base_dir()
        # Create a minimal client to clear state
        client = ZeroWatchClient(base_dir, "reset-temp", "reset-temp")
        client.clear_local_state()
        # Also purge any cached dashboard data
        cache_path = os.path.join(_secure_state_dir(base_dir), "dashboard_cache.dat")
        if os.path.exists(cache_path):
            try: os.remove(cache_path)
            except: pass
        print("Local state cleared. Please restart the agent.")
        sys.exit(0)

    try:
        base_dir = get_base_dir()
        _append_gui_log(base_dir, "GUI startup: begin")
        hostname = resolve_hostname(base_dir)
        operator_username = resolve_agent_username(base_dir, prompt=False)
        asset_name = resolve_asset_name(base_dir, prompt=False, default_hostname=hostname)
        identity = _load_identity_from_fingerprint(base_dir)
        cached_fp = _read_fingerprint_json(base_dir)
        fingerprint = cached_fp if cached_fp.get("device_id") else collect_fingerprint()
        _append_gui_log(base_dir, "GUI startup: fingerprint ready")
        export_fingerprint_json(
            base_dir,
            fingerprint,
            username=operator_username,
            asset_name=asset_name,
            hostname=hostname,
            organization_name=identity.get("organization_name"),
        )
        zw_client = ZeroWatchClient(
            base_dir,
            fingerprint["device_id"],
            hostname,
            fingerprint_data=fingerprint,
            operator_username=operator_username,
            asset_name=asset_name,
        )
        _append_gui_log(base_dir, "GUI startup: client initialized")

        # Determine enrollment state before showing consent or routing the GUI.
        is_enrolled_locally = zw_client.is_enrolled()
        is_pending_locally = zw_client.has_pending_join()

        # Only force-show consent when the user has NEVER interacted with the
        # agent (no enrollment and no pending request).  If a join request is
        # already in-flight, the user already consented during the original
        # enrollment submission — reopening the GUI must not re-show consent.
        if not is_enrolled_locally and not is_pending_locally:
            prompt_consent(base_dir, force_show=True)
        else:
            prompt_consent(base_dir, force_show=False)

        # Default routing logic with a 2-second "Server Veto"
        
        if is_enrolled_locally:
            logging.info("Startup: Device enrolled locally. Starting background service...")
            # The background service owns server liveness on platforms that
            # have a native service supervisor.  The GUI must not perform a
            # destructive enrollment check while that service is starting:
            # a transient response can otherwise erase valid local state
            # before the agent has had a chance to send its heartbeat.
            if sys.platform == "darwin":
                verify_res = {"status": "local"}
            else:
                verify_res = zw_client.refresh_join_status_once() # This has a timeout
            
            # If server explicitly says we are NOT approved, wipe and show enrollment
            if verify_res.get("status") == "unlinked" or (
                sys.platform != "darwin" and verify_res.get("status") == "denied"
            ):
                logging.info("Startup: Server rejected enrollment. Wiping local state.")
                zw_client.clear_local_state()
                is_enrolled_locally = False
                is_pending_locally = False
            else:
                logging.info(f"Startup: Server verification result: {verify_res.get('status')}")
                # FIX: Daemon spawned only after server confirms enrollment valid.
                # Previously called before this check — caused a race where the daemon
                # spawned then state was wiped before it could load the JWT.
                _auto_bootstrap_background_agent()

        if is_enrolled_locally:
            logging.info("Startup: Proceeding to Dashboard.")
            app = UnifiedSentinelGUI(zw_client, force_frame="dashboard")
        elif is_pending_locally:
            # Enrollment was submitted before the GUI closed; reopen on the
            # pending-approval screen so the user sees progress instead of an
            # enrollment form asking for a code they already entered.
            logging.info("Startup: Pending enrollment detected — restoring Pending screen.")
            _auto_bootstrap_background_agent()   # ensure daemon is polling
            app = UnifiedSentinelGUI(zw_client, force_frame="pending")
        else:
            logging.info("Startup: Proceeding to Enrollment.")
            app = UnifiedSentinelGUI(zw_client, force_frame="enroll")
        
        _append_gui_log(base_dir, f"GUI startup: {'Dashboard' if is_enrolled_locally else 'Enrollment'} routing decided")
        _append_gui_log(base_dir, "GUI startup: window created")
        try:
            app.update_idletasks()
            app.update()
            _append_gui_log(
                base_dir,
                f"GUI startup: viewable={app.winfo_viewable()} state={app.state()}"
            )
        except Exception as exc:
            _append_gui_log(base_dir, f"GUI startup: update failed: {exc}")
        app.mainloop()
        _append_gui_log(base_dir, "GUI startup: mainloop exited")
    except Exception as e:
        try:
            _append_gui_log(get_base_dir(), f"GUI startup failed: {e}")
        except Exception:
            pass
        logging.error(f"Failed to start interactive mode: {e}", exc_info=True)
        print(f"Error starting interactive GUI mode: {e}", file=sys.stderr)
        # Show a message box if possible (Windows only)
        if sys.platform == "win32" and hasattr(ctypes, "windll"):
            try:
                import ctypes
                ctypes.windll.user32.MessageBoxW(0, f"Failed to start Sentinel Agent:\n{e}\n\nCheck logs for details.", "Error", 0x10)
            except Exception:
                pass
        sys.exit(1)

def _wait_for_restart_parent() -> None:
    """On Windows, defer startup until the OTA parent process has exited."""
    flag = "--restart-wait-pid"
    if sys.platform != "win32" or flag not in sys.argv:
        return
    try:
        index = sys.argv.index(flag)
        parent_pid = int(sys.argv[index + 1])
        del sys.argv[index:index + 2]
    except (IndexError, ValueError):
        logging.warning("[OTA] Ignoring malformed restart parent argument.")
        return

    if parent_pid <= 0 or parent_pid == os.getpid():
        return
    try:
        SYNCHRONIZE = 0x00100000
        WAIT_TIMEOUT = 0x00000102
        parent = ctypes.windll.kernel32.OpenProcess(SYNCHRONIZE, False, parent_pid)
        if not parent:
            return  # The parent already exited before this process started.
        try:
            result = ctypes.windll.kernel32.WaitForSingleObject(parent, 30000)
            if result == WAIT_TIMEOUT:
                logging.warning("[OTA] Timed out waiting for restart parent PID %s.", parent_pid)
            else:
                # Allow a brief moment for OS to clean up kernel handles and mutexes
                time.sleep(0.5)
        finally:
            ctypes.windll.kernel32.CloseHandle(parent)
    except Exception as exc:
        logging.warning("[OTA] Could not wait for restart parent PID %s: %s", parent_pid, exc)


def full_uninstall():
    """Remove ALL persistence artifacts created by the agent.

    This is the nuclear cleanup option — removes every registry entry,
    scheduled task, Windows service, and state file created by the agent.
    Used by the --uninstall CLI flag and by external uninstallers.
    """
    print("[SentinelAgent] Removing all persistence artifacts...")

    # 1. Registry Run keys (canonical + legacy orphan)
    try:
        unregister_startup_registry()
        print("  [OK] Registry startup entries removed.")
    except Exception as e:
        print(f"  [WARN] Registry cleanup partial: {e}")

    # 2. Scheduled tasks
    try:
        unregister_task_scheduler()
        print("  [OK] Scheduled tasks removed.")
    except Exception as e:
        print(f"  [WARN] Task scheduler cleanup partial: {e}")

    # 3. Windows service
    try:
        unregister_windows_service()
        print("  [OK] Windows service removed.")
    except Exception as e:
        print(f"  [WARN] Service cleanup partial: {e}")

    # 4. ZeroWatch agent registry keys (SOFTWARE\Zerowatch\Agent)
    if sys.platform == "win32":
        for hive, hive_name in [
            (winreg.HKEY_LOCAL_MACHINE, "HKLM"),
            (winreg.HKEY_CURRENT_USER, "HKCU"),
        ]:
            for subkey in (r"SOFTWARE\Zerowatch\Agent", r"SOFTWARE\Zerowatch"):
                try:
                    winreg.DeleteKey(hive, subkey)
                    logging.info("Removed registry key %s\\%s.", hive_name, subkey)
                except FileNotFoundError:
                    pass
                except Exception:
                    pass  # Key may have subkeys — ignore
        print("  [OK] ZeroWatch registry keys cleaned.")

    # 5. State directory (%PROGRAMDATA%\ZeroWatch\state)
    try:
        base_dir = get_base_dir()
        state_dir = _secure_state_dir(base_dir)
        if os.path.isdir(state_dir):
            shutil.rmtree(state_dir, ignore_errors=True)
            print(f"  [OK] State directory removed: {state_dir}")
        # Also try to remove the parent ZeroWatch folder if empty
        parent = os.path.dirname(state_dir)
        if os.path.isdir(parent) and not os.listdir(parent):
            os.rmdir(parent)
    except Exception as e:
        print(f"  [WARN] State directory cleanup partial: {e}")

    # 6. Shutdown signal (prevent watchdog from reviving)
    try:
        base_dir = get_base_dir()
        request_shutdown_signal(base_dir, "uninstall")
    except Exception:
        pass

    print("\n[SentinelAgent] Uninstall complete. All agent persistence removed.")
    print("  Reboot to confirm no agent processes start automatically.")


def main():
    """
    Entry point resolver. The same binary serves multiple purposes:
      --enroll            -> Force Enrollment screen
      --dashboard         -> Force Dashboard screen
      --daemon            -> Silent background agent (detached)
      --password-prompt   -> Show the visible kill CLI
      --watchdog          -> Internal watchdog process
      --uninstall         -> Remove all persistence artifacts
      (default)           -> Interactive routing (Enroll -> Dashboard)
    """
    # A Windows OTA child starts immediately, then waits here until the old
    # process releases all executable and agent resources.
    _wait_for_restart_parent()

    # 0. Full uninstall (must run before console hiding)
    if "--uninstall" in sys.argv:
        full_uninstall()
        return

    # A direct macOS ``--daemon`` launch must have the same lifecycle as a
    # launchd service.  This runs before GUI routing and before any terminal
    # cleanup trap can turn a terminal hangup into an agent shutdown.
    _detach_macos_daemon_from_terminal()

    # 1. Immediate Console Hiding
    if "--password-prompt" not in sys.argv and "--reset" not in sys.argv:
        hide_console()

    # 1.1 macOS sudo → user session re-launch.  This is deliberately isolated
    # from the Linux and Windows entry paths.
    if (
        sys.platform == "darwin"
        and hasattr(os, "geteuid")
        and os.geteuid() == 0
        and "--daemon" not in sys.argv
        and "--watchdog" not in sys.argv
    ):
        if not _relaunch_macos_gui_as_console_user():
            logging.warning(
                "macOS GUI is still running as root; run without sudo for the GUI "
                "or use sudo --daemon for background mode."
            )

    # 1.5  Post-update .bak cleanup — runs in the NEW agent after an OTA swap.
    #      startup_bak_cleanup() is a no-op if no .bak exists (normal start).
    #      It starts a 30-second daemon thread that deletes the .bak once the
    #      agent proves it has started stably. No subprocess spawning.
    try:
        from common.os_replacer import startup_bak_cleanup
        startup_bak_cleanup(get_exe_path())
    except Exception:
        pass  # Never block startup

    # 1.55 Repair state file ACLs after an OTA update.
    #      Files in %PROGRAMDATA%\ZeroWatch\state created by an admin-elevated
    #      process inherit only admin-level ACLs.  When the OTA-spawned daemon
    #      restarts as the normal user, it cannot write to these files and dies.
    #      This step grants the current user FullControl on every existing file
    #      in the state directory so the agent can operate normally.
    try:
        _repair_state_file_acls()
    except Exception:
        pass  # Never block startup

    # 1.6  Consume any leftover OTA shutdown signal from the previous agent.
    #      During OTA restart, the OLD agent writes shutdown.signal so its watchdog
    #      exits cleanly. The NEW agent must delete it so ITS watchdog starts normally
    #      (otherwise the new watchdog would immediately detect the signal and exit).
    try:
        consume_shutdown_signal(get_base_dir())
    except Exception:
        pass  # Never block startup

    # 2. Force enrollment (CLI flag)
    if "--enroll" in sys.argv:
        base_dir = get_base_dir()
        fp = collect_fingerprint()
        hn = resolve_hostname(base_dir)
        client = ZeroWatchClient(base_dir, fp['device_id'], hn)
        # Keep approval polling alive if this enrollment window is closed.
        _auto_bootstrap_background_agent()
        app = UnifiedSentinelGUI(client, force_frame="enroll")
        app.mainloop()
        return

    # 2. Force dashboard (CLI flag)
    if "--dashboard" in sys.argv:
        base_dir = get_base_dir()
        fp = collect_fingerprint()
        hn = resolve_hostname(base_dir)
        client = ZeroWatchClient(base_dir, fp['device_id'], hn)
        if not client.jwt:
            logging.error("Agent not enrolled. Use --enroll first.")
            return
        if sys.platform == "darwin":
            _auto_bootstrap_background_agent()
        app = UnifiedSentinelGUI(client, force_frame="dashboard")
        app.mainloop()
        return

    # 3. Visible kill utility
    if "--password-prompt" in sys.argv:
        password_kill_cli()
        return

    # 5. Internal anti-kill watchdog
    if "--watchdog" in sys.argv:
        wd_idx = sys.argv.index("--watchdog")
        target_exe = sys.argv[wd_idx + 1] if len(sys.argv) > wd_idx + 1 else sys.executable
        watchdog_process(target_exe)
        return
          
    # 5. Background Daemon Mode (The real 'Agent')
       # 5. Background Daemon Mode (The real 'Agent')
    if "--daemon" in sys.argv:
        base_dir = get_base_dir()
        consent_file = os.path.join(
            _secure_state_dir(base_dir),
            "consent_accepted.dat"
        )

        # Check if the agent is already linked (has JWT) OR has a pending enrollment
        token_win = _state_path(base_dir, "zerowatch_token.dat")
        token_nix = os.path.join(
            _secure_state_dir(base_dir),
            "agent_token.enc"
        )
        join_state_win = _state_path(base_dir, TEAM_JOIN_STATE_FILE)
        join_state_nix = os.path.join(_secure_state_dir(base_dir), "join_state.json")

        is_linked = os.path.exists(token_win) or os.path.exists(token_nix)
        has_join_state = os.path.exists(join_state_win) or os.path.exists(join_state_nix)

        # macOS launchd must be allowed to start before enrollment.  The
        # daemon owns pending-request polling and waits for shared enrollment
        # state; exiting here makes a fresh LaunchDaemon repeatedly die before
        # the GUI has submitted its first request.  Windows/Linux retain their
        # existing consent gate.
        if (
            sys.platform != "darwin"
            and not is_linked
            and not os.path.exists(consent_file)
            and not has_join_state
        ):
            logging.info(
                "Daemon blocked: No enrollment in progress and consent not accepted yet."
            )
            sys.exit(0)

        logging.info("Starting background daemon agent.")
        if sys.platform.startswith("linux"):
            from sentinel_agent_linux import LinuxSentinelAgent
            agent = LinuxSentinelAgent()
            agent.run()
        elif sys.platform == "darwin":
            from sentinel_agent_macos import MacOSSentinelAgent
            # ── Ensure daemon output is captured to a file ──────────────────
            # launchd swallows stdout/stderr if the plist has no
            # StandardOutPath/StandardErrorPath.  Redirect early so every log
            # line — including __init__ crashes — is visible.
            _daemon_log_dir = "/Library/Application Support/ZeroWatch/state/logs"
            try:
                os.makedirs(_daemon_log_dir, mode=0o777, exist_ok=True)
                _daemon_log_path = os.path.join(_daemon_log_dir, "agent-daemon.log")
                _daemon_fh = open(_daemon_log_path, "a", buffering=1)
                # Add a file handler so the logging module writes here too
                _file_handler = logging.FileHandler(_daemon_log_path, mode="a")
                _file_handler.setFormatter(logging.Formatter(
                    "%(asctime)s [%(levelname)s] %(name)s: %(message)s"
                ))
                logging.getLogger().addHandler(_file_handler)
                # Also capture raw print() / traceback output
                sys.stdout = _daemon_fh
                sys.stderr = _daemon_fh
                try:
                    os.chmod(_daemon_log_path, 0o666)
                except OSError:
                    pass
            except OSError:
                pass  # Best-effort; don't prevent daemon startup
            logging.info(
                "[DAEMON_ENTRY] macOS daemon process starting (pid=%d, ppid=%d, uid=%d)",
                os.getpid(), os.getppid(), os.geteuid() if hasattr(os, "geteuid") else -1,
            )
            # launchd may start the daemon while the GUI is rotating shared
            # state.  Keep the launchd-owned process alive and log the actual
            # exception instead of letting it disappear after kickstart.
            while True:
                try:
                    agent = MacOSSentinelAgent()
                    agent.run()
                    break
                except SystemExit:
                    raise
                except Exception:
                    logging.exception(
                        "macOS background daemon crashed; retrying startup in 10 seconds."
                    )
                    if consume_shutdown_signal(get_base_dir()):
                        break
                    time.sleep(10)
        else:
            # A transient state/ACL/network exception must not leave the
            # endpoint permanently without a daemon.  The watchdog supervises
            # the executable, but it intentionally exits when the daemon
            # mutex disappears; retry daemon startup here instead.
            while True:
                try:
                    daemon_result = main_agent()
                    if daemon_result == "shutdown":
                        break
                    if daemon_result == "waiting":
                        # Keep the detached daemon alive while approval/JWT
                        # state is being written by another process.  The old
                        # behavior exited here, so no heartbeat was possible
                        # until the GUI was opened again.
                        logging.info(
                            "Background daemon is waiting for enrollment state; retrying in 5 seconds."
                        )
                        time.sleep(5)
                        continue
                    break
                except Exception:
                    logging.exception("Background daemon crashed; retrying startup in 10 seconds.")
                    if consume_shutdown_signal(get_base_dir()):
                        break
                    time.sleep(10)
        return

    # Default interactive routing
    run_interactive()

if __name__ == "__main__":
    main()
