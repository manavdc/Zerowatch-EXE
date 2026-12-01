# SentinelAgent OTA Updates: Current Implementation

**Status:** Active Production / Current Implementation  
**Scope:** Over-the-Air (OTA) Binary Updates, TUF-Inspired Manifest Verification, OS-Specific Binary Swap, and Dynamic SPKI Pin Recovery  
**Primary Source Files:**
- `common/updater.py` — TUF-inspired verification pipeline, binary downloader, background monitor, and dynamic SPKI pin recovery
- `common/os_replacer.py` — Platform-specific atomic binary swap and post-update watchdog/rollback
- `common/daemon_ota.py` — Headless daemon OTA coordinator (`DaemonOTAMonitor`)
- `common/cert/pinning.py` / `cert_pinning.py` — Embedded `OTA_ED25519_PUBLIC_KEY_B64` trust anchor
- `sentinel_agent.py` — GUI/CLI OTA integration, `shutdown.signal` handoff, and startup `.bak` cleanup
- `.github/workflows/release.yml` — CI/CD build, Ed25519 signing, and GitHub Releases publishing


---

## 1. Current Distribution Architecture

SentinelAgent currently distributes OTA updates via **GitHub Releases** static asset URLs (no GitHub REST API calls, avoiding API rate-limit issues):

- **Repository:** `manavdc/Zerowatch-EXE` (`GITHUB_REPO` in `common/updater.py`)
- **Base URL:** `https://github.com/manavdc/Zerowatch-EXE/releases/latest/download`
- **Artifacts:**
  - `release-manifest.json` — Signed release metadata and per-platform targets
  - `release-manifest.json.sig` — Detached 64-byte Ed25519 signature over `release-manifest.json`
  - `SentinelAgent-windows-x64.exe` (`win32`)
  - `SentinelAgent-linux-x64` (`linux`)
  - `SentinelAgent-macos-arm64` (`darwin`, note: macOS distribution is currently on hold per [decisions/01-macos-agent-status-and-security-blockers.md](decisions/01-macos-agent-status-and-security-blockers.md))

Requests to GitHub Releases use plain `requests` sessions (`_HTTP_TIMEOUT = 30` seconds) without TLS certificate pinning; the **Ed25519 cryptographic signature** is the trust anchor rather than TLS.

### Local / DEV-OTA Mode
When running against a local development server, `common/updater.py` supports a `DEV_BYPASS` sentinel signature (`b"DEV_BYPASS"`) in `_TUFLayers.verify_root` and skips timestamp expiry so local manifests can be tested without production signing keys.

---

## 2. Release Pipeline & Manifest Schema

The `.github/workflows/release.yml` (`sign-and-release` job) builds all three platform binaries, signs them using `secrets.OTA_SIGNING_KEY_HEX` (falling back to an ephemeral Ed25519 key if the secret is unset), and publishes the GitHub Release.

### `release-manifest.json` Structure
```json
{
  "version": "1.2.3",
  "released_at": "2026-01-01T00:00:00Z",
  "min_required_version": "1.0.0",
  "snapshot_hash": "<sha256-of-canonical-targets>",
  "spki_pins": {
    "domain": ["<base64-spki-sha256-pin>"]
  },
  "targets": {
    "win32": {
      "filename": "SentinelAgent-windows-x64.exe",
      "sha256": "<hex-sha256>",
      "ed25519_sig": "<hex-ed25519-signature>",
      "size": 12345678
    },
    "linux": { "...": "..." },
    "darwin": { "...": "..." }
  }
}
```

---

## 3. TUF-Inspired 4-Layer Verification Pipeline

Before any binary is downloaded or executed, `UpdateChecker` (`common/updater.py`) runs `_TUFLayers` in strict order against the embedded public key `OTA_ED25519_PUBLIC_KEY_B64`:

1. **Root (`verify_root`):**
   - Verifies `release-manifest.json.sig` (normalized from raw 64-byte, 128-char hex, or 88-char base64) against the raw `release-manifest.json` bytes using `Ed25519PublicKey.verify()`.
   - Defends against CDN compromise or manifest tampering (`ManifestVerificationError`).
2. **Timestamp (`verify_timestamp`):**
   - Parses `released_at` (ISO-8601 UTC) and rejects manifests older than `MANIFEST_MAX_AGE_DAYS = 3` days.
   - Defends against freeze/replay attacks (`TimestampExpiredError`).
3. **Snapshot (`verify_snapshot`):**
   - Validates that every target entry includes `filename`, `sha256` (64 hex chars), `ed25519_sig`, and `size`.
   - Recomputes the deterministic SHA-256 digest over the sorted canonical target entries (`filename`, `sha256`, `size`) and compares it to `snapshot_hash`.
   - Defends against mix-and-match attacks (`SnapshotBindingError`).
4. **Targets (`verify_targets`):**
   - Enforces SemVer monotonicity: `candidate_version > current_version` and `current_version >= min_required_version`.
   - Defends against rollback/downgrade attacks (`RollbackRejectedError`).

### Binary Download & Post-Download Verification (`BinaryDownloader`)
1. Streams the target binary in `128 KiB` (`_CHUNK_SIZE`) chunks to a temporary file while computing its **SHA-256** digest (`IntegrityError` on mismatch).
2. Verifies the **per-binary detached Ed25519 signature** (`ed25519_sig`) over the downloaded bytes (`BinarySignatureError` on failure).
3. On **Windows (`win32`)**, runs `_verify_authenticode_windows()` via `WinVerifyTrust` as a best-effort check; if the binary is not Authenticode-signed, it logs a warning and proceeds using Ed25519 + SHA-256 as the authoritative trust anchor.

---

## 4. Update Triggers & Polling

- **Background Poll:** `BackgroundUpdateMonitor` (GUI) and `DaemonOTAMonitor` (`common/daemon_ota.py` for headless agents) check for updates every **`14400` seconds (4 hours)** (`RESTART_CHECK_TIME` / `UPDATE_CHECK_INTERVAL_SECS`).
- **Manual Check:** `UpdateChecker.check_for_update(force=True)` or CLI option 4 in `sentinel_agent.py`.

---

## 5. OS-Specific Atomic Swap & Watchdog Rollback

Once downloaded and verified, `common/os_replacer.py` (`perform_update`) executes the platform-specific replacement:

| Platform | Swap Mechanics | Service / Process Restart |
| :--- | :--- | :--- |
| **Windows (`win32`)** | Stages binary to `.new`, renames running `.exe` → `.exe.bak`, copies `.new` → `.exe`. Writes `shutdown.signal` (`reason="ota-restart"`) so the existing watchdog stands down cleanly. | Spawns detached child (`--post-update-check --parent-pid <PID>`) via `_relaunch_detached` (with `_trigger_windows_daemon_task` scheduled-task fallback if `CreateProcess` fails) and exits. |
| **Linux (`linux`)** | Copies current binary to `.bak`, performs POSIX atomic `os.replace()`, sets `chmod 755`, and runs SELinux `restorecon` if applicable. | Restarts `zerowatch-agent.service` via `systemctl restart`. |
| **macOS (`darwin`)** | Strips `com.apple.quarantine` extended attribute, verifies `codesign --verify`, and swaps via `os.replace()`. | Restarts `io.deepcytes.zerowatch.agent` via `launchctl kickstart -k`. |

### Post-Update Watchdog & Rollback
- After `--post-update-check`, the watchdog monitors liveness for **`120` seconds** (`WATCHDOG_TIMEOUT_SECS = 120`, polled every `10` seconds).
- **Success:** Once the new agent reports a healthy heartbeat, `startup_bak_cleanup` removes the `.bak` backup.
- **Failure / Crash:** If no heartbeat is observed within 120 seconds, the watchdog restores `.bak` → original binary path and restarts the agent via the native service manager.

---

## 6. Dynamic SPKI Pin Recovery (Out-of-Band)

Because `release-manifest.json` embeds `spki_pins` from `sentinel_agent.SPKI_PINS`, `common/updater.py` also provides `fetch_dynamic_pins()` and `verify_and_extract_pins()` to recover from backend TLS certificate rotations out-of-band:
- Downloads `release-manifest.json` + `.sig`, verifies the Ed25519 signature, extracts `spki_pins`, and caches them locally in `dynamic_pins.json` (`%PROGRAMDATA%\ZeroWatch\dynamic_pins.json` on Windows, or `ZEROWATCH_STATE_DIR` / `LOCALAPPDATA`).
- `sentinel_agent.py` merges cached dynamic pins with hardcoded pins on startup.
