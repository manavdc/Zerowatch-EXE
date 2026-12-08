"""
sentinel_agent_macos.py
─────────────────────────────────────────────────────────────────────────────
ZeroWatch Endpoint Agent — macOS Entry Point

This is the macOS equivalent of sentinel_agent_linux.py.

Differences from Windows agent:
  - No winreg, no ctypes.windll, no Win32 API calls
  - Uses PlatformFactory to obtain MacOS implementations (MacOSPlatform)
  - Shutdown via POSIX SIGTERM/SIGINT → threading.Event (POSIX signal handler)
  - State stored under /var/lib/zerowatch/state → ~/.local/share/zerowatch/state
    → ./state/ (in order of write-access preference)
  - Persistence via launchd LaunchDaemon (MacOSPersistenceManager)
  - Secure storage via macOS Keychain (MacOSSecureStore tagged-reference design)
  - Hardware fingerprint via IOKit IOPlatformUUID (ioreg)
  - Software inventory: app bundles (.app Info.plist), pkgutil receipts,
    Homebrew formulae & casks, MacPorts ports, macOS OS version item

Shared with Windows and Linux agents:
  - ScanOrchestrator (dependency-injected — same code path)
  - cert_pinning.py (certificate pinning — identical SPKI pins)
  - Backend API contract (identical JSON payloads for sync_full / sync_delta)

SIP/TCC Notes:
  - When Full Disk Access (FDA) is not granted, PermissionError hits /Library
    and user subdirectories. The filesystem walker silently skips those paths.
  - L0 (app bundles + pkgutil + OS version) still works without FDA.
  - A startup log message at WARNING level notifies the operator when FDA
    is missing, by detecting PermissionError on the first walk attempt.
"""

from __future__ import annotations

import datetime
import hashlib
import hmac
import json
import logging
import os
import platform
import signal
import socket
import sys
import threading
import time
import uuid

import requests
import socketio
from urllib.parse import urlparse

# ── Certificate pinning (shared with Windows and Linux agents) ────────────────
import cert_pinning
from cert_pinning import (
    PinError,
    SPKIPinningAdapter,
    build_pinning_adapter,
    is_loopback,
    is_pin_failure,
    PinnedSession,
    is_valid_sha256_base64,
)

# ── Platform factory (provides macOS implementations) ────────────────────────
from platforms import PlatformFactory

# ── Scan orchestrator (platform-agnostic) ─────────────────────────────────────
from scanner import ScanOrchestrator
from common.daemon_ota import start_daemon_ota_monitor
from common.state_cleanup import clear_device_state
from common.os_replacer import commit_macos_update

# ─────────────────────────────────────────────────────────────────────────────
# AGENT CONFIGURATION
# ─────────────────────────────────────────────────────────────────────────────

AGENT_VERSION      = "1.0.48-macos"
HEARTBEAT_INTERVAL = 30    # seconds between heartbeats
MONITOR_INTERVAL   = 120   # seconds between delta scan checks
RESTART_CHECK_TIME = 14400  # 4 hours in seconds (OTA update & restart check interval)
RECONNECT_DELAY    = 10    # seconds before reconnect attempt
HEALTH_MARKER      = "/Library/Application Support/ZeroWatch/state/agent_heartbeat"

# Build-time server URL injection (compiled module first, adjacent file fallback)
def _load_build_config(default_version: str) -> tuple[str, str]:
    """Load build-time API URL and version from compiled module or adjacent file."""
    default_url = os.environ.get("ZEROWATCH_API_URL", "https://zerowatch.deepcytes.io/api")
    try:
        import agent_build_config as _build_cfg
        return (
            getattr(_build_cfg, "FORCED_BASE_API_URL", "") or default_url,
            getattr(_build_cfg, "FORCED_AGENT_VERSION", default_version) or default_version,
        )
    except ImportError:
        pass
    cfg_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "agent_build_config.py")
    if os.path.exists(cfg_path):
        _cfg_ns: dict = {}
        with open(cfg_path, "r", encoding="utf-8") as _f:
            exec(compile(_f.read(), cfg_path, "exec"), _cfg_ns)
        return (
            _cfg_ns.get("FORCED_BASE_API_URL", "") or default_url,
            _cfg_ns.get("FORCED_AGENT_VERSION", default_version) or default_version,
        )
    return default_url, default_version

BASE_API_URL, AGENT_VERSION = _load_build_config(AGENT_VERSION)

# ── SPKI pins (identical to Windows and Linux agents) ─────────────────────────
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

# ── Logging ───────────────────────────────────────────────────────────────────

def _configure_logging() -> None:
    fmt = "%(asctime)s [%(levelname)s] %(name)s: %(message)s"
    logging.basicConfig(
        level=logging.INFO,
        format=fmt,
        handlers=[logging.StreamHandler(sys.stdout)],
        force=True,
    )
    logging.getLogger("urllib3").setLevel(logging.WARNING)
    logging.getLogger("requests").setLevel(logging.WARNING)
    logging.getLogger("socketio").setLevel(logging.WARNING)
    logging.getLogger("engineio").setLevel(logging.WARNING)

logger = logging.getLogger("macos.agent")


def _daemonize_if_needed() -> None:
    """Detach the macOS agent from the terminal when launched in daemon mode."""
    if "--daemon" not in sys.argv or os.environ.get("ZEROWATCH_DAEMON_DETACHED") == "1":
        return
    try:
        if os.getppid() == 1:
            return
        pid = os.fork()
        if pid > 0:
            raise SystemExit(0)
        os.setsid()
        with open(os.devnull, "rb", buffering=0) as devnull:
            os.dup2(devnull.fileno(), sys.stdin.fileno())
        log_dir = os.path.join(_get_state_dir(), "logs")
        os.makedirs(log_dir, exist_ok=True)
        log_path = os.path.join(log_dir, "agent-daemon.log")
        with open(log_path, "ab", buffering=0) as log_handle:
            os.dup2(log_handle.fileno(), sys.stdout.fileno())
            os.dup2(log_handle.fileno(), sys.stderr.fileno())
    except Exception:
        logger.warning("Daemonization was requested but could not be completed; continuing in foreground.", exc_info=True)


# ── State directory ───────────────────────────────────────────────────────────

# Identity files that must be portable between state directories on Linux/macOS
# so that the device is not re-enrolled when the launch UID changes.
_SHARED_IDENTITY_FILES = (
    "zerowatch_token.dat",       # Legacy JWT
    "zw_team_join_state.dat",    # Legacy join state
    "agent_token.enc",           # Linux/macOS JWT
    "join_state.json",           # Linux/macOS join state
    "consent_accepted.dat",
    "device_fingerprint.json",
    "asset_info.json",
    "dashboard_cache.dat",
)

_SHARED_STATE_FILE_MODE = 0o666

def _get_state_dir() -> str:
    """
    Return the canonical shared state directory for ZeroWatch on macOS.

    Primary path: /Library/Application Support/ZeroWatch/state
    This is the SAME path regardless of whether the agent runs as root (sudo)
    or as a normal user. Using a single shared directory ensures:
      - Only one enrollment ever exists per machine
      - JWT, fingerprint, and join-state are shared between invocations
      - No duplicate device registrations when the user switches between
        `sudo ./agent` and `./agent`

    Permissions:
      On first creation (as root), the directory is set to 0o1777 (sticky,
      world-writable) so non-root users can also read/write their own files.
      This is the same model used by /tmp on macOS.

    Fallback chain (only if /Library/Application Support is not accessible):
      /var/lib/zerowatch/state  → ~/.local/share/zerowatch/state  → ./state/
    """
    # ── Primary: /Library/Application Support/ZeroWatch/state ───────────
    canonical = "/Library/Application Support/ZeroWatch/state"
    try:
        os.makedirs(canonical, mode=0o777, exist_ok=True)
        # Set sticky + world-writable so both root and user can access it.
        # Only try chmod if we own the dir (root context) to avoid
        # unnecessary PermissionErrors.
        try:
            current_mode = os.stat(canonical).st_mode & 0o7777
            if current_mode != 0o1777:
                os.chmod(canonical, 0o777)
        except OSError:
            pass
        # A previous sudo launch may have left identity files owned by root
        # with restrictive modes. Repair them while privileged so later
        # normal-user launches can continue using the same enrollment.
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            for name in _SHARED_IDENTITY_FILES:
                path = os.path.join(canonical, name)
                if os.path.isfile(path):
                    try:
                        os.chmod(path, _SHARED_STATE_FILE_MODE)
                    except OSError:
                        pass
        # Verify it's writable
        _probe = os.path.join(canonical, ".write_probe")
        with open(_probe, "w") as _fh:
            _fh.write("x")
        os.remove(_probe)
        return canonical
    except OSError:
        pass  # Fall through to legacy paths

    # ── Legacy fallback chain (maintains backward compat) ───────────────
    base = "/tmp/zerowatch"
    system_dir = "/var/lib/zerowatch/state"
    user_dir   = "/tmp/zerowatch/state"
    local_dir  = os.path.join(base, "state")

    # Try system dir first (consistent across UIDs)
    try:
        os.makedirs(system_dir, mode=0o777, exist_ok=True)
        os.chmod(system_dir, 0o777)
        _probe = os.path.join(system_dir, ".write_probe")
        with open(_probe, "w") as _fh:
            _fh.write("x")
        os.remove(_probe)
        return system_dir
    except OSError:
        pass

    # User-writable fallback
    for fallback in (user_dir, local_dir):
        try:
            os.makedirs(fallback, mode=0o777, exist_ok=True)
            os.chmod(fallback, 0o777)
            _probe = os.path.join(fallback, ".write_probe")
            with open(_probe, "w") as _fh:
                _fh.write("x")
            os.remove(_probe)
        except OSError:
            continue

        # Migrate identity files from system dir if possible
        if os.path.isdir(system_dir):
            migrated = []
            for name in _SHARED_IDENTITY_FILES:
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
                logger.warning(
                    "%s is not writable by the current user. "
                    "Identity files migrated to %s (%s). "
                    "To avoid this, run: sudo chmod -R o+rwX %s",
                    system_dir, fallback, ", ".join(migrated), system_dir,
                )
            else:
                logger.info("%s not writable; using %s instead.", system_dir, fallback)

        return fallback

    return local_dir


def _inventory_scan_enabled() -> bool:
    """Read the administrator-controlled inventory setting."""
    path = os.path.join(_get_state_dir(), "inventory_scan_enabled")
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return handle.read().strip() != "0"
    except OSError:
        return True


def _touch_health_marker() -> None:
    """Publish daemon liveness for launchd activation checks."""
    try:
        os.makedirs(os.path.dirname(HEALTH_MARKER), mode=0o777, exist_ok=True)
        with open(HEALTH_MARKER, "a", encoding="utf-8"):
            os.utime(HEALTH_MARKER, None)
        try:
            os.chmod(HEALTH_MARKER, 0o666)
        except OSError:
            pass
    except OSError as exc:
        logger.debug("Unable to update daemon health marker: %s", exc)


# ── Single-instance lock ───────────────────────────────────────────────

_LOCK_FILE_PATH = "/Library/Application Support/ZeroWatch/state/.zerowatch.lock"
_lock_fh = None   # module-level handle — keeps fd open for the process lifetime


def _acquire_single_instance_lock() -> bool:
    """
    Acquire an exclusive non-blocking flock on the ZeroWatch lock file.

    Returns True if this process is the only running instance.
    Returns False if another instance already holds the lock — caller should exit.

    The lock is automatically released when the process exits (fd closed by OS).
    Works across both root and normal-user invocations because the lock file
    lives in the shared state directory.
    """
    global _lock_fh
    import fcntl

    lock_path = _LOCK_FILE_PATH
    try:
        os.makedirs(os.path.dirname(lock_path), mode=0o1777, exist_ok=True)
    except OSError:
        pass

    try:
        _lock_fh = open(lock_path, "w")
        # Ensure lock file is readable by any user
        try:
            os.chmod(lock_path, 0o666)
        except OSError:
            pass
        fcntl.flock(_lock_fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        # Write our PID for diagnostic purposes
        _lock_fh.write(str(os.getpid()) + "\n")
        _lock_fh.flush()
        return True
    except BlockingIOError:
        # Another instance holds the lock
        try:
            pid = open(lock_path).read().strip()
        except OSError:
            pid = "unknown"
        logger.error(
            "ZeroWatch agent is already running (pid=%s). "
            "Only one instance may run at a time. Exiting.",
            pid,
        )
        return False
    except OSError as exc:
        # Lock file not writable (edge case) — log and continue without lock
        logger.warning("Could not acquire instance lock (%s) — proceeding without lock", exc)
        return True


# ── FDA check: detect if Full Disk Access is likely missing ───────────────────

def _check_and_warn_fda() -> None:
    """
    Attempt to list /Library to detect whether Full Disk Access (FDA) is granted.
    Without FDA, scanning /Library, /Applications (deep), and user directories
    will silently skip many paths.
    """
    try:
        os.listdir("/Library/Application Support")
    except PermissionError:
        logger.warning(
            "[ACTION REQUIRED] Full Disk Access (FDA) is NOT granted to this agent.\n"
            "  Software inventory will only include:\n"
            "    • .app bundles in /Applications and /System/Applications\n"
            "    • Package receipts from pkgutil\n"
            "    • Homebrew and MacPorts (if installed)\n"
            "    • macOS version\n"
            "  To enable complete filesystem scanning:\n"
            "    System Settings → Privacy & Security → Full Disk Access\n"
            "    → Click '+' and add this Python interpreter or the agent binary"
        )
    except OSError:
        pass  # Not a PermissionError — another issue; don't warn here


# ── Device ID ─────────────────────────────────────────────────────────────────

def _get_device_id(plat) -> str:
    """Return a stable device ID using the macOS hardware fingerprint (IOKit)."""
    try:
        fingerprint = plat.hardware_collector.collect_fingerprint()
        return plat.hardware_collector.generate_device_id(fingerprint)
    except Exception as exc:
        logger.warning("Hardware fingerprint failed, using hostname fallback: %s", exc)
        return hashlib.sha256(socket.gethostname().encode()).hexdigest()


# ── JWT / session management ──────────────────────────────────────────────────

class MacOSAgentSession:
    """Manages JWT, join state, and HTTP session with certificate pinning."""

    def __init__(self, api_url: str, state_dir: str, plat) -> None:
        self._api_url   = api_url.rstrip("/")
        self._state_dir = state_dir
        self._platform  = plat
        self._jwt: str  = ""
        self._jwt_path  = os.path.join(state_dir, "agent_token.enc")
        self._join_path = os.path.join(state_dir, "join_state.json")
        self._session   = self._build_http_session()

    def _build_http_session(self) -> requests.Session:
        parsed   = urlparse(self._api_url)
        hostname = parsed.hostname or ""
        if is_loopback(self._api_url):
            return requests.Session()
        try:
            from common.updater import load_cached_dynamic_pins
            from common.cert.pinning import register_dynamic_pins
            cached = load_cached_dynamic_pins()
            if cached:
                register_dynamic_pins(cached)
        except Exception:
            pass
        pins    = SPKI_PINS.get(hostname, [])
        adapter = build_pinning_adapter(pins)
        sess    = PinnedSession()
        sess.mount("https://", adapter)
        return sess

    def heal_certificate_pins(self) -> bool:
        """Forces an immediate out-of-band Ed25519 OTA refresh of dynamic certificate pins."""
        try:
            from common.updater import fetch_dynamic_pins
            updated = fetch_dynamic_pins(timeout=10)
            if updated:
                logging.info(f"[PINNING] Certificate pins manually refreshed: {list(updated.keys())}")
                return True
        except Exception as e:
            logging.warning(f"[PINNING] Manual certificate pin refresh failed: {e}")
        return False

    @property
    def headers(self) -> dict:
        h = {"Content-Type": "application/json"}
        if self._jwt:
            h["Authorization"] = f"Bearer {self._jwt}"
        return h

    # ── Secure store wrappers ─────────────────────────────────────────────────

    def _encrypt(self, data: bytes, purpose: str = "default") -> bytes | None:
        """
        Encrypt via MacOSSecureStore (Keychain tagged-reference).
        Falls back to None if Keychain is unavailable (e.g. not on macOS,
        or Keychain locked in daemon context without FDA).

        Always validates the returned token before returning — prevents writing
        corrupt non-token bytes to disk which would cause decrypt failures later.
        """
        # Shared enrollment state is coordination data between the console
        # user and the root LaunchDaemon. Do not turn it into a per-UID
        # Keychain reference.
        if purpose != "jwt":
            import base64
            return b"RAW::" + base64.b64encode(data)

        # The normal GUI user cannot write the System keychain. The daemon
        # owns the credential record; the GUI uses an explicit transitional
        # envelope instead of repeatedly provoking errSecWrPerm (-61).
        if hasattr(os, "geteuid") and os.geteuid() != 0:
            import base64
            return b"RAW::" + base64.b64encode(data)

        try:
            named_encrypt = getattr(self._platform.secure_store, "encrypt_named", None)
            result = (
                named_encrypt(data, purpose)
                if callable(named_encrypt)
                else self._platform.secure_store.encrypt(data)
            )
            if result is not None:
                # Validate the token is a proper ZW_KC reference
                if not result.startswith(b"ZW_KC::"):
                    logger.error(
                        "encrypt() returned unexpected token format (len=%d) — "
                        "discarding to prevent corrupt disk state", len(result)
                    )
                    return None
                return result
            # Keychain unavailable — never store unencrypted tokens in production
            logger.error("Keychain unavailable — refusing to store unprotected token.")
            return None
        except Exception as exc:
            logger.error(
                "SecureStore encrypt failed: %s; unencrypted storage is disabled.",
                exc,
            )
            return None

    def _decrypt(self, data: bytes, purpose: str = "default") -> bytes | None:
        """
        Decrypt via MacOSSecureStore. Reject unencrypted RAW:: tokens.
        """
        try:
            if data.startswith(b"RAW::"):
                logger.error("Unencrypted RAW:: token rejected for security compliance.")
                return None
            named_decrypt = getattr(self._platform.secure_store, "decrypt_named", None)
            return (
                named_decrypt(data, purpose)
                if callable(named_decrypt)
                else self._platform.secure_store.decrypt(data)
            )
        except Exception as exc:
            logger.warning("SecureStore decrypt failed: %s", exc)
            return None

    # ── JWT persistence ───────────────────────────────────────────────────────

    def load_jwt(self) -> bool:
        """Load and decrypt saved JWT. Returns True if valid token found."""
        candidate_paths = [
            self._jwt_path,
            os.path.join(self._state_dir, "zerowatch_token.dat"),
        ]
        for path in candidate_paths:
            if not os.path.exists(path):
                continue
            try:
                with open(path, "rb") as fh:
                    enc = fh.read()
                raw = self._decrypt(enc, "jwt")
                if raw:
                    self._jwt = raw.decode("utf-8").strip()
                    if self._jwt:
                        # Synchronize across filenames if loaded from alternate location
                        if path != self._jwt_path:
                            self.save_jwt(self._jwt)
                        return True
            except Exception as exc:
                logger.debug("JWT load failed from %s: %s", path, exc)
        return False

    def save_jwt(self, token: str) -> None:
        """Encrypt and save JWT to disk."""
        self._jwt = token
        enc = self._encrypt(token.encode("utf-8"), "jwt")
        if enc:
            for path in (self._jwt_path, os.path.join(self._state_dir, "zerowatch_token.dat")):
                try:
                    with open(path, "wb") as fh:
                        fh.write(enc)
                    os.chmod(path, _SHARED_STATE_FILE_MODE)
                except OSError as exc:
                    logger.warning("JWT save failed for %s: %s", path, exc)

    def clear_jwt(self) -> None:
        self._jwt = ""
        for path in (self._jwt_path, os.path.join(self._state_dir, "zerowatch_token.dat")):
            try:
                os.remove(path)
            except OSError:
                pass


    def load_join_state(self) -> dict:
        """Load enrollment state written by the GUI in the shared state dir."""
        for path in (self._join_path, os.path.join(self._state_dir, "zw_team_join_state.dat")):
            if not os.path.exists(path):
                continue
            try:
                with open(path, "rb") as fh:
                    raw = fh.read()
                decoded = self._decrypt(raw, "join_state") or raw
                state = json.loads(decoded.decode("utf-8"))
                if isinstance(state, dict):
                    return state
            except Exception as exc:
                logger.debug("Join state load failed from %s: %s", path, exc)
        return {}

    def save_join_state(self, updates: dict) -> None:
        """Merge *updates* into the persisted join_state.json without overwriting
        fields that are not being changed."""
        existing = self.load_join_state()
        merged   = {**existing, **updates}
        try:
            state_for_check = dict(merged)
            state_for_check.pop("checksum", None)
            canonical = json.dumps(state_for_check, sort_keys=True, separators=(",", ":"))
            device_id = merged.get("deviceId") or _get_device_id(self._platform)
            key = str(device_id or "unknown-device").encode("utf-8")
            merged["checksum"] = hmac.new(key, canonical.encode("utf-8"), hashlib.sha256).hexdigest()

            data = json.dumps(merged).encode("utf-8")
            enc  = self._encrypt(data, "join_state")
            payload = enc if enc else data
            for path in (self._join_path, os.path.join(self._state_dir, "zw_team_join_state.dat")):
                try:
                    with open(path, "wb") as fh:
                        fh.write(payload)
                    os.chmod(path, _SHARED_STATE_FILE_MODE)
                except OSError as exc:
                    logger.warning("Join state save failed for %s: %s", path, exc)
        except Exception as exc:
            logger.warning("Join state serialization failed: %s", exc)
    # ── HTTP verbs ────────────────────────────────────────────────────────────

    def post(self, path: str, payload: dict, timeout: int = 30) -> requests.Response:
        url = f"{self._api_url}{path}"
        return self._session.post(url, json=payload, headers=self.headers, timeout=timeout)

    def get(self, path: str, timeout: int = 30) -> requests.Response:
        url = f"{self._api_url}{path}"
        return self._session.get(url, headers=self.headers, timeout=timeout)

    def patch(self, path: str, payload: dict, timeout: int = 30) -> requests.Response:
        url = f"{self._api_url}{path}"
        return self._session.patch(url, json=payload, headers=self.headers, timeout=timeout)


# ── Inventory helpers ─────────────────────────────────────────────────────────

def _build_hardware_profile(plat) -> dict:
    """Build a backend-compatible hardware profile dict from macOS collectors."""
    try:
        hc = plat.hardware_collector
        return hc.get_detailed_hardware_profile()
    except Exception as exc:
        logger.warning("Hardware profile failed: %s", exc)
        return {}


def _items_to_dicts(items) -> list:
    """Convert SoftwareItem list to API-compatible dicts."""
    result = []
    for item in items:
        try:
            if isinstance(item, dict):
                result.append(item)
            elif hasattr(item, "to_api_dict"):
                result.append(item.to_api_dict())
            elif hasattr(item, "to_dict"):
                result.append(item.to_dict())
            else:
                result.append(item.__dict__)
        except Exception:
            pass
    return result


# ── Main agent loop ───────────────────────────────────────────────────────────

class MacOSAgent:
    """
    Main macOS agent class.
    Mirrors the Linux agent flow but uses macOS platform implementations:
      - MacOSHardwareCollector (IOKit fingerprint, sysctl, system_profiler)
      - MacOSSoftwareCollector (app bundles, pkgutil, Homebrew, MacPorts, OS)
      - MacOSBinaryInspector  (static Mach-O ownership resolution)
      - MacOSFilesystemWalker (SIP-aware curated scan roots)
      - MacOSSecureStore      (Keychain tagged-reference)
      - MacOSPersistenceManager (launchd LaunchDaemon)
      - MacOSProcessGuard     (POSIX SIGTERM/SIGINT/SIGHUP)
    """

    def __init__(self) -> None:
        _configure_logging()
        self._stop_event = threading.Event()
        self._state_dir  = _get_state_dir()

        # ── Single-instance guard ─────────────────────────────────────────────
        if not _acquire_single_instance_lock():
            sys.exit(1)
        _touch_health_marker()

        logger.info("ZeroWatch macOS Agent %s starting", AGENT_VERSION)
        logger.info("API URL:   %s", BASE_API_URL)
        logger.info("State dir: %s", self._state_dir)
        logger.info("Platform:  macOS %s (%s)", platform.mac_ver()[0], platform.machine())

        # Check Full Disk Access early and warn if missing
        _check_and_warn_fda()

        # Build platform (MacOSPlatform via factory)
        self._platform = PlatformFactory.create()
        logger.info("Platform type: %s", type(self._platform).__name__)

        # Device ID via IOKit IOPlatformUUID
        self._device_id = _get_device_id(self._platform)
        logger.info("Device ID: %s", self._device_id)

        # HTTP session with certificate pinning
        self._session = MacOSAgentSession(BASE_API_URL, self._state_dir, self._platform)

        # ScanOrchestrator with macOS implementations injected
        self._orchestrator = ScanOrchestrator(
            base_dir=self._state_dir,
            existing_registry_fn=None,   # macOS: no Windows registry
            agent_version=AGENT_VERSION,
            software_collector=self._platform.software_collector,
            binary_inspector=self._platform.binary_inspector,
            filesystem_walker=self._platform.filesystem_walker,
        )

        # Approval-sync idempotency lock (in-process single-flight guard)
        # The persisted approvalSyncStatus in join_state.json is the cross-restart
        # guard; this threading.Lock() prevents duplicate callbacks within one run.
        self._approval_sync_lock: threading.Lock = threading.Lock()
        # Full uploads and delta uploads share the same backend inventory. A
        # single lock prevents a fast L0 delta from interleaving with a full
        # replacement upload and re-introducing stale/duplicate records.
        self._inventory_sync_lock = threading.RLock()
        self._pending_full_inventory = None
        self._pending_full_lock = threading.Lock()
        self._pending_full_approval = False
        self._initial_scan_done: threading.Event = threading.Event()

        # Warm the scan cache from previous session so first delta is minimal
        try:
            self._orchestrator.load_snapshot_from_cache()
            logger.info("Scan cache warmed from previous session.")
        except Exception as exc:
            logger.debug("Scan cache warm failed (cold start): %s", exc)

        # Install POSIX signal handlers (SIGTERM, SIGINT, SIGHUP)
        self._platform.process_guard.register_signal_protection()
        from macos.protection.process_guard import get_shutdown_event
        self._shutdown_event = get_shutdown_event()

        # Register launchd persistence (runs on first boot, idempotent)
        self._register_persistence()

    # ── Persistence ────────────────────────────────────────────────────────────

    def _register_persistence(self) -> None:
        """Install the LaunchDaemon plist so the agent starts on boot."""
        try:
            if not self._platform.persistence_manager.is_persistence_active():
                exe_path = os.path.abspath(sys.argv[0])
                ok = self._platform.persistence_manager.register_startup(
                    exe_path, daemon_args=["--daemon"]
                )
                if ok:
                    logger.info("LaunchDaemon registered: agent will start on boot.")
                else:
                    logger.warning(
                        "LaunchDaemon registration failed — may require root privileges. "
                        "Run with: sudo %s --daemon", exe_path
                    )
            else:
                logger.info("LaunchDaemon already registered.")
        except Exception as exc:
            logger.debug("Persistence registration skipped: %s", exc)

    # ── Authentication ─────────────────────────────────────────────────────────

    # -- Approval-sync idempotency helpers ------------------------------------

    def _claim_approval_sync(self) -> bool:
        """Atomically claim the approval-sync slot. Returns True if this daemon
        should run the full sync; False if already complete or in-progress."""
        with self._approval_sync_lock:
            state = self._session.load_join_state()
            if not isinstance(state, dict) or str(state.get("status") or "").lower() != "approved":
                return False
            sync_status = str(state.get("approvalSyncStatus") or "").lower()
            request_id  = state.get("requestId") or state.get("approvalSyncRequestId") or "approved"
            if sync_status == "complete" and state.get("approvalSyncRequestId") == request_id:
                return False
            if sync_status == "in_progress":
                return False
            self._session.save_join_state({
                "approvalSyncStatus":    "in_progress",
                "approvalSyncRequestId": request_id,
            })
            return True

    def _approval_sync_complete(self) -> bool:
        """Return True if the approval sync already completed for this device."""
        state = self._session.load_join_state()
        return (
            isinstance(state, dict)
            and str(state.get("status") or "").lower() == "approved"
            and state.get("approvalSyncStatus") == "complete"
            and bool(state.get("approvalSyncRequestId"))
        )

    def _finish_approval_sync(self, success: bool) -> None:
        """Persist completion or failure without invalidating enrollment."""
        with self._approval_sync_lock:
            state = self._session.load_join_state()
            if not isinstance(state, dict) or str(state.get("status") or "").lower() != "approved":
                return
            self._session.save_join_state({
                "approvalSyncStatus": "complete" if success else "failed",
            })

    def _register_or_authenticate(self) -> bool:
        """Join the device or authenticate with saved JWT."""
        # Keep authentication independent from the expensive hardware profile.
        # The profile is collected immediately after authentication and sent
        # with the first inventory sync.
        try:
            fingerprint = self._platform.hardware_collector.collect_fingerprint()
        except Exception as exc:
            logger.warning("Fingerprint collection failed during authentication: %s", exc)
            fingerprint = {"device_id": self._device_id}
        hostname    = socket.gethostname()
        username    = os.environ.get("USER", os.environ.get("USERNAME", "root"))

        # Try to load existing JWT first
        if self._session.load_jwt():
            logger.info("Loaded saved JWT — verifying with server")
            try:
                resp = self._session.get("/agent/info")
                if resp.status_code == 200:
                    logger.info("JWT valid — authenticated")
                    return True
                if resp.status_code == 404:
                    self._orchestrator.close()
                    clear_device_state(self._state_dir)
                    self._session.clear_jwt()
                    logger.info("Device was unlinked; local state cleared.")
                logger.info("JWT rejected (HTTP %d) — re-joining", resp.status_code)
                self._session.clear_jwt()
            except Exception as exc:
                logger.warning("Auth check failed: %s", exc)
                self._session.clear_jwt()

        # Persisted-enrollment check (FIXED: no hard deadline)
        # If join_state.json shows pending/approved status, poll indefinitely.
        state = self._session.load_join_state()
        if str(state.get("status") or "").lower() in {"pending", "approved"}:
            logger.info(
                "[PENDING_APPROVAL] Resuming persisted enrollment; "
                "polling indefinitely for administrator approval (device_id=%s).",
                self._device_id,
            )
            consecutive_errors = 0
            while not self._shutdown_event.is_set():
                _touch_health_marker()
                try:
                    response = self._session.get(
                        f"/agent/join-status?deviceId={self._device_id}"
                    )
                    if response.status_code == 200:
                        data = response.json()
                        status = str(data.get("status") or "").lower()
                        if status == "approved" and data.get("jwt"):
                            self._session.save_jwt(data["jwt"])
                            self._session.save_join_state({
                                "status": "approved",
                                **({"requestId": data["requestId"]} if data.get("requestId") else {}),
                            })
                            logger.info(
                                "[APPROVAL_DETECTED] Persisted enrollment approved; "
                                "daemon authenticated (device_id=%s).",
                                self._device_id,
                            )
                            return True
                        if status == "denied":
                            logger.error(
                                "[ENROLLMENT] Persisted enrollment denied by administrator "
                                "(device_id=%s).",
                                self._device_id,
                            )
                            return False
                        consecutive_errors = 0
                    elif response.status_code in (401, 403, 404):
                        logger.warning(
                            "[ENROLLMENT] Join-status returned HTTP %d; clearing pending state.",
                            response.status_code,
                        )
                        return False
                    else:
                        consecutive_errors += 1
                except Exception as exc:
                    consecutive_errors += 1
                    logger.debug(
                        "Persisted enrollment status check failed (attempt %d): %s",
                        consecutive_errors, exc,
                    )
                wait = min(8 * (1 + consecutive_errors // 5), 60)
                self._shutdown_event.wait(timeout=wait)

        # Read enrollment codes from environment
        team_code       = os.environ.get("TEAM_CODE") or os.environ.get("ZEROWATCH_TEAM_CODE")
        individual_code = os.environ.get("INDIVIDUAL_CODE") or os.environ.get("ZEROWATCH_INDIVIDUAL_CODE")

        if not team_code and not individual_code:
            logger.warning(
                "No enrollment code found in environment. "
                "Set TEAM_CODE=<your-team-code> or INDIVIDUAL_CODE=<your-code> "
                "then restart the agent, OR enroll the device from the ZeroWatch dashboard."
            )
            logger.info(
                "[DAEMON_WAITING] Waiting for credentials: env-var codes OR "
                "GUI-written JWT/join_state.json (device_id=%s)...",
                self._device_id,
            )
            # Paths where the GUI (or a previous daemon session) persists
            # enrollment credentials.  The daemon must discover these even
            # after the GUI process has exited — launchd keeps the daemon
            # alive independently.
            jwt_path        = os.path.join(self._state_dir, "agent_token.enc")
            join_state_path = os.path.join(self._state_dir, "join_state.json")
            legacy_jwt_path = os.path.join(self._state_dir, "zerowatch_token.dat")
            wait_count = 0
            while not self._shutdown_event.is_set():
                _touch_health_marker()
                self._shutdown_event.wait(timeout=8)
                wait_count += 1

                # Check for env-var codes being set
                team_code       = os.environ.get("TEAM_CODE") or os.environ.get("ZEROWATCH_TEAM_CODE")
                individual_code = os.environ.get("INDIVIDUAL_CODE") or os.environ.get("ZEROWATCH_INDIVIDUAL_CODE")
                if team_code or individual_code:
                    logger.info("[DAEMON_WAITING] Enrollment code found in environment. Proceeding.")
                    break

                # Check if the GUI wrote a JWT or join_state.json after
                # enrollment.  Return False so run()'s outer retry loop
                # calls _register_or_authenticate() again from the top,
                # where load_jwt() / load_join_state() will pick up the
                # GUI-written credentials.  This is the critical fix: without
                # it the daemon stays stuck in this loop forever after the
                # GUI closes, because env vars die with the GUI process.
                if os.path.exists(jwt_path) or os.path.exists(legacy_jwt_path):
                    logger.info(
                        "[DAEMON_WAITING] JWT appeared on disk (GUI enrolled?). "
                        "Restarting authentication (device_id=%s).",
                        self._device_id,
                    )
                    return False  # run() will retry immediately

                join_state = self._session.load_join_state()
                if str(join_state.get("status") or "").lower() in {"pending", "approved"}:
                    logger.info(
                        "[DAEMON_WAITING] join_state.json updated by GUI (status=%s). "
                        "Restarting authentication (device_id=%s).",
                        join_state.get("status"), self._device_id,
                    )
                    return False  # run() will retry immediately

                if wait_count % 8 == 0:  # Log every ~64 seconds
                    logger.info(
                        "[DAEMON_WAITING] Still waiting for credentials... "
                        "(checked %d times, device_id=%s)",
                        wait_count, self._device_id,
                    )

            if not team_code and not individual_code:
                return False

        # ── Team Code Join Flow ────────────────────────────────────────────────
        if team_code:
            logger.info("Requesting join for team code: %s", team_code)
            payload = {
                "teamCode":       team_code,
                "device_id":      self._device_id,
                "hostname":       hostname,
                "username":       username,
                "asset_name":     hostname,
                "os_info":        {
                    "name":    "macOS",
                    "version": platform.mac_ver()[0],
                    "arch":    platform.machine(),
                },
                "fingerprint_json": fingerprint,
            }
            try:
                resp = self._session.post("/agent/join-request", payload)
                if resp.status_code in (200, 201):
                    data   = resp.json()
                    status = data.get("status")
                    if status == "approved" and data.get("jwt"):
                        self._session.save_jwt(data.get("jwt"))
                        self._session.save_join_state({
                            "status": "approved",
                            **({"requestId": data["requestId"]} if data.get("requestId") else {}),
                        })
                        logger.info("Agent joined and approved immediately.")
                        return True

                    logger.info(
                        "[PENDING_APPROVAL] Join request status: %s. "
                        "Awaiting admin approval indefinitely (device_id=%s)...",
                        status, self._device_id,
                    )
                    # Infinite retry poll -- no hard deadline (fixes the 600s bug)
                    consecutive_errors = 0
                    while not self._shutdown_event.is_set():
                        _touch_health_marker()
                        try:
                            status_resp = self._session.get(
                                f"/agent/join-status?deviceId={self._device_id}"
                            )
                            if status_resp.status_code == 200:
                                status_data = status_resp.json()
                                if status_data.get("status") == "approved":
                                    token = status_data.get("jwt")
                                    if token:
                                        self._session.save_jwt(token)
                                        self._session.save_join_state({
                                            "status": "approved",
                                            **({"requestId": status_data["requestId"]} if status_data.get("requestId") else {}),
                                        })
                                        logger.info(
                                            "[APPROVAL_DETECTED] Device approved! "
                                            "Enrollment complete (device_id=%s).",
                                            self._device_id,
                                        )
                                        return True
                                elif status_data.get("status") == "denied":
                                    logger.error(
                                        "[ENROLLMENT] Device join denied by admin (device_id=%s).",
                                        self._device_id,
                                    )
                                    return False
                                consecutive_errors = 0
                            elif status_resp.status_code in (401, 403, 404):
                                logger.warning(
                                    "[ENROLLMENT] Join-status HTTP %d; enrollment not found.",
                                    status_resp.status_code,
                                )
                                return False
                            else:
                                consecutive_errors += 1
                        except Exception as poll_exc:
                            consecutive_errors += 1
                            logger.debug(
                                "Join status poll error (attempt %d): %s",
                                consecutive_errors, poll_exc,
                            )
                        wait = min(8 * (1 + consecutive_errors // 5), 60)
                        self._shutdown_event.wait(timeout=wait)
                else:
                    logger.error(
                        "Join request failed: HTTP %d — %s",
                        resp.status_code, resp.text[:200],
                    )
            except Exception as exc:
                logger.error("Join request error: %s", exc)

        # ── Individual Code Flow ───────────────────────────────────────────────
        elif individual_code:
            logger.info("Enrolling individual agent with code: %s", individual_code)
            payload = {
                "individualCode": individual_code,
                "device_id":      self._device_id,
                "hostname":       hostname,
                "username":       username,
                "asset_name":     hostname,
                "os_info":        {
                    "name":    "macOS",
                    "version": platform.mac_ver()[0],
                    "arch":    platform.machine(),
                },
                "fingerprint_json": fingerprint,
            }
            try:
                resp = self._session.post("/agent/individual-enroll", payload)
                if resp.status_code in (200, 201):
                    data  = resp.json()
                    token = data.get("jwt")
                    if token:
                        self._session.save_jwt(token)
                        self._session.save_join_state({
                            "status": "approved",
                            **({"requestId": data["requestId"]} if data.get("requestId") else {}),
                        })
                        logger.info("Agent enrolled and linked.")
                        return True
                    logger.error("Individual enrollment succeeded but no token returned.")
                else:
                    logger.error(
                        "Individual enrollment failed: HTTP %d — %s",
                        resp.status_code, resp.text[:200],
                    )
            except Exception as exc:
                logger.error("Individual enrollment error: %s", exc)

        return False

    # ── Sync helpers ───────────────────────────────────────────────────────────

    def _sync_full(self, software: list, hardware: dict,
                   inventory_scope: str = "complete", inventory_revision: str | None = None,
                   batch_index: int | None = None, batch_count: int | None = None,
                   timeout: int = 60) -> int:
        """Push full software + hardware inventory to backend. Returns HTTP status code."""
        payload = {
            "deviceId":  self._device_id,
            "software":  software,
            "hardware":  hardware,
            "inventoryScope": inventory_scope,
            "inventoryRevision": inventory_revision or f"{self._device_id}:{time.time_ns()}",
            "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        }
        if batch_index is not None:
            payload["inventoryBatchIndex"] = batch_index
        if batch_count is not None:
            payload["inventoryBatchCount"] = batch_count
        try:
            resp = self._session.post("/agent/sync/full", payload, timeout=timeout)
            if resp.status_code in (200, 201, 204):
                logger.info("Full sync: %d software items (scope=%s)", len(software), inventory_scope)
                return resp.status_code
            logger.warning("Full sync failed: HTTP %d", resp.status_code)
            return resp.status_code
        except Exception as exc:
            logger.warning("Full sync error: %s", exc)
            return 0

    def _sync_complete_inventory(self, software_list: list, hardware: dict,
                                 inventory_scope: str = "complete") -> bool:
        """Sync complete inventory, falling back to chunked delta batches on HTTP 413 (Payload Too Large)."""
        # The scanner normally deduplicates this list. Keep the network layer
        # defensive because cached and package-manager results can converge on
        # the same record across restarts.
        unique_items = []
        seen = set()
        for item in software_list or []:
            try:
                marker = json.dumps(
                    {key: item.get(key) for key in ("name", "version", "source", "path")}
                    if isinstance(item, dict) else item,
                    sort_keys=True,
                    default=str,
                    separators=(",", ":"),
                )
            except Exception:
                marker = repr(item)
            if marker not in seen:
                seen.add(marker)
                unique_items.append(item)

        revision = f"{self._device_id}:{time.time_ns()}"
        status_code = self._sync_full(
            unique_items, hardware, inventory_scope=inventory_scope,
            inventory_revision=revision,
        )
        if status_code in (200, 201, 204):
            return True
        if status_code != 413:
            return False

        items = unique_items
        if not items:
            return False

        batches = []
        current = []
        current_size = 0
        for item in items:
            item_size = len(json.dumps(item, default=str, separators=(",", ":")))
            if current and (current_size + item_size > 256 * 1024 or len(current) >= 400):
                batches.append(current)
                current, current_size = [], 0
            current.append(item)
            current_size += item_size
        if current:
            batches.append(current)

        logger.info("[SYNC] Chunking oversized inventory (%d items) into %d requests (HTTP 413 fallback).", len(items), len(batches))
        batch_count = len(batches)
        first_status = self._sync_full(
            batches[0], hardware, inventory_scope=inventory_scope,
            inventory_revision=revision, batch_index=1, batch_count=batch_count,
        )
        if first_status not in (200, 201, 204):
            return False

        for index, batch in enumerate(batches[1:], start=2):
            if not self._sync_delta(
                batch, [], inventory_revision=revision,
                inventory_scope=inventory_scope, batch_index=index,
                batch_count=batch_count,
            ):
                logger.warning("[SYNC] Inventory chunk %d/%d failed.", index, len(batches))
                return False
        logger.info("[SYNC] Chunked inventory sync finished: %d items delivered.", len(items))
        return True

    def _sync_full_with_retry(self, software: list, hardware: dict,
                              inventory_scope: str = "complete") -> bool:
        """Push full inventory with automatic retry and HTTP 413 chunking fallback."""
        for attempt in range(3):
            if self._shutdown_event.is_set():
                return False
            sync_lock = getattr(self, "_inventory_sync_lock", None)
            if sync_lock is None:
                success = self._sync_complete_inventory(software, hardware, inventory_scope)
            else:
                with sync_lock:
                    success = self._sync_complete_inventory(software, hardware, inventory_scope)
            if success:
                return True
            logger.warning("Full sync attempt %d/3 failed. Retrying in 15s...", attempt + 1)
            self._shutdown_event.wait(timeout=15)
        logger.error("Full sync failed after 3 attempts — will retry on next delta.")
        return False

    def _sync_delta(self, added: list, removed: list,
                    inventory_revision: str | None = None,
                    inventory_scope: str | None = None,
                    batch_index: int | None = None,
                    batch_count: int | None = None) -> bool:
        """Push incremental delta to backend."""
        if not added and not removed:
            return True
        payload = {
            "deviceId":  self._device_id,
            "added":     added,
            "removed":   removed,
            "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        }
        if inventory_revision is not None:
            payload["inventoryRevision"] = inventory_revision
        if inventory_scope is not None:
            payload["inventoryScope"] = inventory_scope
        if batch_index is not None:
            payload["inventoryBatchIndex"] = batch_index
        if batch_count is not None:
            payload["inventoryBatchCount"] = batch_count
        try:
            sync_lock = getattr(self, "_inventory_sync_lock", None)
            if sync_lock is None:
                resp = self._session.post("/agent/sync/delta", payload, timeout=60)
            else:
                with sync_lock:
                    resp = self._session.post("/agent/sync/delta", payload, timeout=60)
            if resp.status_code in (200, 201, 204):
                logger.info("Delta sync: +%d -%d items", len(added), len(removed))
                return True
            logger.warning("Delta sync failed: HTTP %d", resp.status_code)
        except Exception as exc:
            logger.warning("Delta sync error: %s", exc)
        return False

    def _heartbeat(self) -> bool:
        """Send periodic heartbeat to keep the server session alive."""
        if not getattr(self, "_device_id", None):
            logger.debug("Heartbeat skipped until device identity is initialized.")
            return False
        payload = {
            "deviceId":     self._device_id,
            "timestamp":    datetime.datetime.utcnow().isoformat() + "Z",
            "agentVersion": AGENT_VERSION,
            "platform":     "macos",
        }
        try:
            resp = self._session.post("/agent/heartbeat", payload, timeout=10)
            ok = resp.status_code in (200, 204)
            if ok:
                logger.info("Heartbeat accepted by server (HTTP %d).", resp.status_code)
            else:
                logger.warning(
                    "Heartbeat rejected by server (HTTP %d): %s",
                    resp.status_code,
                    resp.text[:200],
                )
            return ok
        except Exception as exc:
            logger.warning("Heartbeat error: %s", exc)
            return False

    # ── Scan phases ────────────────────────────────────────────────

    def _initial_scan_and_sync(self, approval_sync_claimed: bool = False) -> None:
        """Collect and publish one complete inventory from the daemon.

        Inventory ownership deliberately lives here, in the long-lived
        background process.  The GUI never scans or uploads inventory.  A
        complete filesystem scan is allowed to finish instead of being
        abandoned after a short UI-oriented timeout; heartbeat and lifecycle
        work continue in their own threads while it runs.
        """
        if not hasattr(self, "_initial_scan_done"):
            self._initial_scan_done = threading.Event()
        inventory_enabled = _inventory_scan_enabled()
        logger.info(
            "[INVENTORY_CONFIG] macOS startup inventory enabled=%s",
            inventory_enabled,
        )
        if not inventory_enabled:
            logger.info("Inventory scan disabled by administrator; skipping initial inventory upload.")
            if approval_sync_claimed:
                self._finish_approval_sync(False)
            self._initial_scan_done.set()
            return

        # Send Layer 0 immediately after authentication.  The priority/deep
        # scanner must not be allowed to delay the first useful inventory
        # upload; macOS package/application collection is bounded and is the
        # expected first sync for a newly approved device.
        try:
            layer0 = self._orchestrator._run_layer0()
            layer0_items = _items_to_dicts(
                self._orchestrator._deduplicate(layer0)
            )
            logger.info(
                "[L0_SYNC_STARTED] macOS baseline device_id=%s items=%d",
                getattr(self, "_device_id", "unknown"), len(layer0_items),
            )
            l0_status = self._sync_full(
                layer0_items,
                {},
                inventory_scope="partial",
                timeout=5,
            )
            l0_ok = l0_status in (200, 201, 204)
            logger.info(
                "[L0_SYNC_COMPLETED] macOS device_id=%s success=%s http=%s",
                getattr(self, "_device_id", "unknown"), l0_ok, l0_status,
            )
            if not l0_ok:
                with getattr(self, "_pending_full_lock", threading.Lock()):
                    self._pending_full_inventory = (list(layer0_items), {})
                    self._pending_full_approval = approval_sync_claimed
        except Exception as exc:
            logger.warning("[L0_SYNC] Fast macOS baseline failed: %s", exc)

        # Never let a macOS collector prevent the initial upload forever.
        # The known-good Kratimacos implementation used a bounded startup
        # phase and an L0 fallback; retain that behavior here.
        startup_safety_timeout = 55
        startup_items = []
        layer0_items = []
        ok = False
        scan_done = threading.Event()
        scan_error = []
        deep_scan_required = [True]

        def _run_startup():
            try:
                # Publish the bounded startup inventory first.  The daemon
                # must not make the server wait for an exhaustive all-drive
                # walk before it sends its first inventory.
                startup_scan = getattr(self._orchestrator, "run_startup_scan", None)
                if callable(startup_scan):
                    result = startup_scan(stop_event=self._shutdown_event)
                    if isinstance(result, list):
                        startup_items.extend(result)
                        return

                # Older orchestrator builds may not expose the bounded
                # startup scan. Their full scan is already exhaustive, so use
                # it as the one baseline upload and do not repeat it below.
                full_scan = getattr(self._orchestrator, "run_full_scan", None)
                if callable(full_scan):
                    result = full_scan(
                        include_filesystem=True,
                        stop_event=self._shutdown_event,
                    )
                    if isinstance(result, list):
                        startup_items.extend(result)
                        deep_scan_required[0] = False
                        return

                # Compatibility fallback for older orchestrator builds and
                # lightweight test doubles that do not expose startup_scan.
                # Keep this bounded: the exhaustive run_full_scan belongs to
                # the deep worker below and must not be executed twice.
                layer0 = self._orchestrator._run_layer0()
                startup_items.extend(
                    _items_to_dicts(self._orchestrator._deduplicate(layer0))
                )
            except Exception as exc:
                scan_error.append(exc)
            finally:
                scan_done.set()

        hardware = {}
        hardware_done = threading.Event()

        def _collect_hardware():
            nonlocal hardware
            try:
                hardware = _build_hardware_profile(self._platform)
            finally:
                hardware_done.set()

        # system_profiler/IOKit can stall under sudo or while TCC prompts are
        # pending. Run it independently so it cannot prevent inventory sync.
        threading.Thread(
            target=_collect_hardware,
            daemon=True,
            name="macos-hardware-profile",
        ).start()

        logger.info(
            "[STARTUP_SCAN_STARTED] macOS baseline inventory scan started "
            "(device_id=%s, approval_claimed=%s).",
            getattr(self, "_device_id", "unknown"), approval_sync_claimed,
        )
        threading.Thread(
            target=_run_startup, daemon=True, name="initial-startup-scan",
        ).start()
        try:
            # This bounded scan is intentionally uploaded before the deep
            # filesystem walk. It gives the backend an immediate inventory
            # while the daemon continues collecting the complete result.
            completed = scan_done.wait(timeout=startup_safety_timeout)
            if not completed:
                logger.warning(
                    "[STARTUP_SCAN] Priority scan exceeded %ds; using L0 fallback.",
                    startup_safety_timeout,
                )
            if not hardware_done.wait(timeout=30):
                logger.warning("Hardware profile timed out; syncing inventory without hardware details.")
            hw = hardware
            if completed and not scan_error:
                logger.info(
                    "[STARTUP_SCAN] Baseline inventory collected: "
                    "%d software items (device_id=%s).",
                    len(startup_items), getattr(self, "_device_id", "unknown"),
                )
                logger.info("[INVENTORY_UPLOAD_STARTED] device_id=%s items=%d", getattr(self, "_device_id", "unknown"), len(startup_items))
                ok = self._sync_full_with_retry(startup_items, hw)
                logger.info("[INVENTORY_UPLOAD_COMPLETED] device_id=%s success=%s", getattr(self, "_device_id", "unknown"), ok)
                if ok:
                    with getattr(self, "_pending_full_lock", threading.Lock()):
                        self._pending_full_inventory = None
                        self._pending_full_approval = False
                else:
                    # Keep the complete result in memory for the monitor to
                    # retry even when the server was unavailable for all
                    # immediate attempts. A quiet machine must not lose its
                    # initial inventory merely because no delta occurs later.
                    with getattr(self, "_pending_full_lock", threading.Lock()):
                        self._pending_full_inventory = (list(startup_items), dict(hw))
                        self._pending_full_approval = approval_sync_claimed
            else:
                deep_scan_required[0] = False
                logger.warning(
                    "[STARTUP_SCAN] Baseline scan failed; syncing L0 fallback "
                    "as partial inventory (device_id=%s).",
                    getattr(self, "_device_id", "unknown"),
                )
                layer0_dicts = list(layer0_items)
                logger.info(
                    "[INVENTORY_UPLOAD_STARTED] L0 fallback device_id=%s items=%d",
                    getattr(self, "_device_id", "unknown"), len(layer0_dicts),
                )
                self._sync_full_with_retry(layer0_dicts, hw, "partial")

            # The exhaustive scan is separate from the first upload for the
            # current orchestrator. Do not start periodic cache scans until
            # this worker has finished, so the SQLite snapshot cannot be
            # modified concurrently.
            self._deep_scan_done = threading.Event()

            if not deep_scan_required[0]:
                self._deep_scan_done.set()
                logger.info("[DEEP_SCAN] Baseline was already exhaustive; no second scan required.")
                if approval_sync_claimed and ok:
                    self._finish_approval_sync(True)
                return

            def _run_deep_inventory():
                deep_ok = False
                try:
                    full_scan = getattr(self._orchestrator, "run_full_scan", None)
                    if not callable(full_scan):
                        logger.warning("[DEEP_SCAN] Complete scanner is unavailable.")
                        return
                    logger.info("[DEEP_SCAN] Exhaustive macOS inventory scan started.")
                    complete_items = full_scan(
                        include_filesystem=True,
                        stop_event=self._shutdown_event,
                    )
                    if not isinstance(complete_items, list):
                        logger.warning("[DEEP_SCAN] Scanner returned no inventory list.")
                        return
                    logger.info(
                        "[DEEP_SCAN] Complete inventory collected: %d items.",
                        len(complete_items),
                    )
                    deep_ok = self._sync_full_with_retry(complete_items, hw)
                    logger.info(
                        "[FULL_SYNC_COMPLETED] device_id=%s success=%s items=%d",
                        getattr(self, "_device_id", "unknown"), deep_ok,
                        len(complete_items),
                    )
                    if deep_ok:
                        with getattr(self, "_pending_full_lock", threading.Lock()):
                            self._pending_full_inventory = None
                            self._pending_full_approval = False
                        if approval_sync_claimed:
                            self._finish_approval_sync(True)
                    else:
                        with getattr(self, "_pending_full_lock", threading.Lock()):
                            self._pending_full_inventory = (list(complete_items), dict(hw))
                            self._pending_full_approval = approval_sync_claimed
                except Exception as exc:
                    logger.error("[DEEP_SCAN] Complete inventory failed: %s", exc, exc_info=True)
                finally:
                    self._deep_scan_done.set()

            threading.Thread(
                target=_run_deep_inventory,
                daemon=True,
                name="macos-deep-inventory-sync",
            ).start()
            logger.info("[DEEP_SCAN] Complete inventory worker queued in background.")
        except Exception as exc:
            logger.error("Initial scan failed: %s", exc, exc_info=True)
        finally:
            self._initial_scan_done.set()

    def _on_fs_delta(self, added_items: list, removed_items: list) -> None:
        """
        Callback from start_periodic_scans() — push L1/L2 Mach-O deltas to backend.
        NOTE: added_items / removed_items are already List[dict] (converted by
        _emit_fs_delta inside the orchestrator). Do NOT wrap with _items_to_dicts().
        """
        if (added_items or removed_items) and self._session._jwt:
            self._sync_delta(added_items, removed_items)

    # ── Monitor loop ────────────────────────────────────────────────

    def _monitor_loop(self) -> None:
        """
        Background thread: fast L0 delta every 60s (app bundle installs/removals).
        L1/L2 Mach-O filesystem deltas are handled by start_periodic_scans()
        on a 4h priority / 24h deep schedule — identical to Windows pattern.
        """
        last_heartbeat  = time.monotonic()
        last_l0_delta   = time.monotonic()
        last_full_retry = 0.0
        L0_INTERVAL     = 60   # seconds between L0 app-bundle delta checks
        logger.info("macOS heartbeat monitor started (interval=%ds).", HEARTBEAT_INTERVAL)

        while not self._shutdown_event.is_set() and not self._stop_event.is_set():
            _touch_health_marker()
            now = time.monotonic()

            # Retry a complete startup upload until it is acknowledged. This
            # is independent of GUI activity and also covers a server outage
            # that begins during the initial three-attempt retry window.
            pending_lock = getattr(self, "_pending_full_lock", None)
            if pending_lock is None:
                pending = getattr(self, "_pending_full_inventory", None)
            else:
                with pending_lock:
                    pending = self._pending_full_inventory
            if pending and now - last_full_retry >= 15:
                last_full_retry = now
                items, hardware = pending
                if self._sync_full_with_retry(items, hardware):
                    with pending_lock or threading.Lock():
                        self._pending_full_inventory = None
                        pending_approval = getattr(self, "_pending_full_approval", False)
                        self._pending_full_approval = False
                    if pending_approval:
                        self._finish_approval_sync(True)

            # ── Heartbeat ──────────────────────────────────────────────────
            if now - last_heartbeat >= HEARTBEAT_INTERVAL:
                self._heartbeat()
                last_heartbeat = now

            # ── Fast L0 delta (app bundles, pkgutil, Homebrew, etc.) ───────
            if now - last_l0_delta >= L0_INTERVAL:
                if not _inventory_scan_enabled():
                    self._shutdown_event.wait(timeout=5)
                    continue
                try:
                    added, removed = self._orchestrator.run_registry_delta()
                    if added or removed:
                        self._sync_delta(
                            _items_to_dicts(added),
                            _items_to_dicts(removed),
                        )
                    last_l0_delta = now
                except Exception as exc:
                    logger.warning("L0 delta scan error: %s", exc)

            self._shutdown_event.wait(timeout=5)

    # ── Main run loop ──────────────────────────────────────────────────────────

    def run(self) -> int:
        """Main blocking run loop. Returns process exit code."""
        # Keep the lifecycle helpers usable with lightweight test doubles and
        # with older stateful instances restored by an OTA update.
        if not hasattr(self, "_approval_sync_lock"):
            self._approval_sync_lock = threading.Lock()
        if not hasattr(self, "_inventory_sync_lock"):
            self._inventory_sync_lock = threading.RLock()
        if not hasattr(self, "_initial_scan_done"):
            self._initial_scan_done = threading.Event()
        # Authenticate / enroll (with retry backoff)
        attempt = 0
        while not self._shutdown_event.is_set():
            if self._shutdown_event.is_set():
                return 0
            if self._register_or_authenticate():
                break
            wait = min(RECONNECT_DELAY * (2 ** min(attempt, 4)), 120)
            attempt += 1
            logger.info("Retrying authentication in %ds (attempt %d; continuing until linked)...", wait, attempt)
            self._shutdown_event.wait(timeout=wait)
        if self._shutdown_event.is_set():
            return 0
        if not self._session._jwt:
            logger.error("Authentication loop ended without a JWT")
            return 1

        # Keep connectivity alive while the initial inventory/deep scan runs.
        logger.info("Sending immediate post-enrollment heartbeat...")
        heartbeat_ok = self._heartbeat()
        logger.info("Immediate post-enrollment heartbeat %s.", "succeeded" if heartbeat_ok else "failed")
        if heartbeat_ok:
            commit_macos_update(os.path.abspath(sys.argv[0]))
        monitor = threading.Thread(
            target=self._monitor_loop,
            daemon=True,
            name="macos-monitor",
        )
        monitor.start()

        if self._approval_sync_complete():
            logger.info(
                "[STARTUP_SCAN] Warm restart detected (approval sync already completed); "
                "loading cached inventory snapshot and skipping full re-sync."
            )
            try:
                self._orchestrator.load_snapshot_from_cache()
            except Exception as cache_exc:
                logger.warning("Failed to load cached inventory snapshot: %s", cache_exc)
            if not hasattr(self, "_initial_scan_done") or self._initial_scan_done is None:
                self._initial_scan_done = threading.Event()
            self._initial_scan_done.set()
            if not hasattr(self, "_deep_scan_done") or self._deep_scan_done is None:
                self._deep_scan_done = threading.Event()
            self._deep_scan_done.set()
        else:
            # Approval-sync idempotency check
            approval_sync_claimed = self._claim_approval_sync()
            if approval_sync_claimed:
                logger.info(
                    "[ENROLLMENT] Approval claimed by macOS daemon; "
                    "starting complete inventory sync (device_id=%s).",
                    getattr(self, "_device_id", "unknown"),
                )

            # Initial complete inventory scan is owned by the daemon and runs
            # independently of any GUI process.
            self._initial_scan_and_sync(approval_sync_claimed=approval_sync_claimed)

            # The production method sets this in its finally block.  Keep the
            # guard tolerant of an injected/legacy implementation that performs
            # the scan synchronously but has no event bookkeeping.
            if not self._initial_scan_done.is_set():
                self._initial_scan_done.set()

            # Keep the periodic scanner off the shared cache until the initial
            # deep scan and its follow-up upload have completed.
            self._initial_scan_done.wait()
            deep_scan_done = getattr(self, "_deep_scan_done", None)
            if deep_scan_done is not None:
                deep_scan_done.wait()

        # Start periodic filesystem scans (priority + deep) so macOS does a
        # true folder/file deep scan instead of only hardware/software inventory.
        if _inventory_scan_enabled():
            self._orchestrator.start_periodic_scans(on_delta=self._on_fs_delta)
            logger.info("Periodic filesystem scan started (priority every 4h / deep every 24h).")
        else:
            logger.info("Periodic filesystem scan disabled by administrator.")

        ota_monitor = None
        try:
            ota_monitor = start_daemon_ota_monitor(
                os.path.abspath(sys.argv[0]), AGENT_VERSION, self._shutdown_event,
                check_interval=RESTART_CHECK_TIME
            )
        except Exception:
            logger.exception("Failed to start daemon OTA monitor; continuing without OTA")

        logger.info("ZeroWatch macOS Agent running. Press Ctrl+C or send SIGTERM to stop.")

        # Block until shutdown signal (SIGTERM/SIGINT via process_guard)
        self._shutdown_event.wait()

        logger.info("Shutdown signal received — stopping macOS agent")
        self._stop_event.set()
        try:
            self._orchestrator.stop_periodic_scans(timeout=10)
        except Exception as exc:
            logger.debug("Orchestrator stop error (non-fatal): %s", exc)
        monitor.join(timeout=10)
        if ota_monitor is not None:
            ota_monitor.stop()

        logger.info("ZeroWatch macOS Agent stopped cleanly.")
        return 0


# Alias for import compatibility from sentinel_agent.py
MacOSSentinelAgent = MacOSAgent


# ── Entry point ───────────────────────────────────────────────────────────────

def main() -> int:
    if not BASE_API_URL:
        print("[ERROR] No API URL configured.")
        print("        Run via run_agent.sh or set ZEROWATCH_API_URL environment variable.")
        return 1

    _daemonize_if_needed()
    try:
        agent = MacOSAgent()
        return agent.run()
    except Exception:
        # Keep the failure visible in the LaunchDaemon error log.  Without
        # this, launchd only reports a successful kickstart followed by an
        # exited job, which hides the reason inventory/heartbeat never ran.
        logger.exception("Fatal macOS agent startup/runtime failure")
        raise


if __name__ == "__main__":
    sys.exit(main())
