# Option C: Parent/Child Component Inventory — Future Architecture Plan

> [!IMPORTANT]
> **Implementation Status**: This document describes the **proposed future Option C architecture**. Only **Option A** (top-level duplicate suppression, `common/scanner/normalizer.py`, `SoftwareItem.scope`, and `SoftwareItem.components` placeholder field) is currently implemented and tested. **Component-level CVE matching, Authenticode extraction, SHA-256 hashing, and `components[]` backend/frontend rendering are NOT yet implemented.**

---

## 1. Proposed Architecture

Option C evolves ZeroWatch from **suppressing** correlated L1/L2 discoveries (Option A) to **attaching** them as structured child `components[]` under an authoritative parent `SoftwareItem`.

**Design principle**:
> **One real-world application = One top-level product with associated child components.**

Example (`Google Chrome`):
- **Parent**: `Google Chrome` (`158.0.8127.108`, `source="registry"`, `scope="machine"`)
- **Child Components (`components[]`)**:
  - Core binaries: `chrome.exe`, `chrome_proxy.exe`, `chrome.dll`, `chrome_elf.dll` (`type="core_binary"`)
  - Bundled 3rd-party libraries: `widevinecdm.dll` (`4.10.3112.0`), `vk_swiftshader.dll` (`5.0.0`), bundled OpenSSL (`type="bundled_library"`)
  - Installers / helpers: `setup.exe`, `elevation_service.exe` (`type="helper"`)
  - Embedded manifests (L2): `package.json` / `requirements.txt` inside the app tree (`type="manifest_dependency"`)
- **Independent products**: `Google Updater (x64)` (`159.0.8140.0`) remains a separate top-level product unless explicitly configured otherwise, because it has an independent install root and version lifecycle.

### Current Foundation (Already Implemented in Option A)
- [`common/scanner/normalizer.py`](file:///e:/Deepcytes/Endpoint-Agent/common/scanner/normalizer.py) provides `normalize_vendor()`, `normalize_product_name()`, `versions_compatible()`, `extract_install_location()`, and `correlate_item_to_l0() -> (parent, reason)`.
- [`SoftwareItem`](file:///e:/Deepcytes/Endpoint-Agent/common/scanner/models.py#L65-L90) already includes `scope` and a reserved `components: List[dict]` field.
- [`agentController.js`](file:///e:/Deepcytes/CVE-Engine-V2/backend/controllers/agentController.js#L804-L806) already defines `originalFilename`, `authenticodePublisher`, and `sha256Hash` fields on normalized software records.

---

## 2. Data Model

### Agent `SoftwareItem` & `ComponentItem` (Proposed)
```python
@dataclass
class ComponentItem:
    name: str
    version: str = ""
    vendor: str = ""
    component_type: str = "binary"   # core_binary | bundled_library | helper | manifest_dependency
    source: str = "pe_dll"           # pe_binary | pe_dll | npm_manifest | pip_requirements | ...
    path: str = ""                   # scan_path on disk
    original_filename: str = ""      # PE OriginalFilename
    sha256_hash: str = ""            # Hex SHA-256 of the file
    authenticode_publisher: str = "" # Verified signer CN (Windows WinVerifyTrust)
    correlation_reason: str = ""     # install_location_containment | authenticode_path | ...
```

`SoftwareItem.to_api_dict()` will include `"components": [c.to_api_dict() for c in self.components]` once the backend schema is ready (bounded/deduplicated by `(name, version, component_type)` or `sha256_hash` to avoid payload bloat).

---

## 3. Parent Identification & Component Ownership Strategy

1. **Authoritative Parents**:
   - L0 entries (`registry`, `windows_store`, `deb_package`, `rpm_package`, `app_bundle`, `homebrew_cask`, etc.) form the primary parent set, after Option A's internal sub-component filtering (`should_filter_registry_entry()`) and Store-alias collapsing.
   - Standalone L1 `.exe` files outside any L0 `install_location` (portable apps, independent updaters) are promoted to top-level parent products.
2. **Component Ownership Signals (Ordered by Confidence)**:
   - **Signal 1 — Install-root containment**: `scan_path` resides under a parent's validated `install_location` (longest prefix match).
   - **Signal 2 — Authenticode signer + directory grouping**: For portable apps (no L0 entry), group sibling `.exe`/`.dll` files in the same app folder that share a valid Authenticode signer or PE `CompanyName` under the primary `.exe` parent.
   - **Signal 3 — Exact / normalized name + vendor + compatible version**: Fallback when `install_location` is empty.
3. **Safety Guardrail**: Never correlate across unrelated apps solely by `vendor` (e.g., do not attach `Google Updater` to `Google Chrome` by vendor alone).

---

## 4. Handling Key Edge Cases

- **Shared DLLs (e.g., `System32`, `WinSxS`, shared VC++ / .NET runtimes)**:
  - Files under `C:\Windows\System32`, `SysWOW64`, or `WinSxS` are **never** attached to an arbitrary user app; they either remain excluded by OS path rules or attach to the OS / runtime parent (`Microsoft Windows`, `Visual C++ Redistributable`).
- **Portable Applications**:
  - A standalone `rufus-4.5.exe` in `Downloads` has no L0 parent, so it becomes a top-level `pe_binary` product; any DLLs in its folder attach as its `components[]`.
- **Multiple Versions & Installation Scopes**:
  - `scope` (`"machine"` vs `"user"`) and distinct `install_location`s keep per-user (`HKCU`) and per-machine (`HKLM`) installations separate. Each installation gets its own `components[]` scoped to its install tree.

---

## 5. CVE Matching & Risk Rollup (Proposed — Not Yet Implemented)

1. **Component-Level CVE Matching**:
   - In `CVE-Engine-V2`, the CPE matching pipeline evaluates both the parent `(name, version, vendor)` and eligible child `components[]` (prioritizing `bundled_library` and `manifest_dependency` entries such as `OpenSSL`, `Widevine`, `libwebp`, `zlib`, `npm`/`pip` packages, while skipping redundant `core_binary` entries that share the parent's exact name/version).
2. **Parent-Level Risk Rollup**:
   - Each CVE match records `matchedComponent: { name, version, path, sha256Hash } | null`.
   - The parent product aggregates `totalCves`, `maxSeverity`, and `componentCveCount` so vulnerabilities in bundled libraries surface on the parent without inflating top-level product counts.

---

## 6. Required Backend & Frontend Changes (`CVE-Engine-V2`)

### Backend (`CVE-Engine-V2/backend`)
1. **Schema & Ingestion (`agentController.js`)**:
   - Update `normalizeSoftwareItem()` to persist `components: Array` (bounded/sanitized) and `scope`.
   - Update `syncDelta()` to handle component additions/removals or full parent replacement on component change.
   - Ensure `last_inventory_hash` includes component digests so component updates trigger feed rebuilds.
2. **CPE Matching & Feed Builder (`services/agentFeedService.js` / `cpeMatchingCascadeService.js`)**:
   - Match `bundled_library` and `manifest_dependency` components against NVD/CPE dictionaries and roll up CVEs to the parent product.

### Frontend (`CVE-Engine-V2/frontend`)
1. **Device / Asset Inventory Table**:
   - Keep **1 row per top-level product**; display a component count badge (e.g., `14 components`) and CVE rollup badge (`3 High · 1 via component`).
   - Add expandable sub-rows / detail drawer (`components/ui/accordion.jsx`, `drawer.jsx`, `tabs.jsx`) grouping `Core Binaries`, `Bundled Libraries`, and `Package Manifests` with SHA-256 and signer metadata.
2. **Search & Filters**:
   - Extend search to match child component names/paths/hashes and show `"Matched in component: <name> (<version>)"`.

---

## 7. Migration & Backward Compatibility
- **Additive Payload**: `components` defaults to `[]` on older agents; `agentController.js` treats missing `components` as `[]`.
- **Payload Size Protection**: Deduplicate identical core binaries inside `components[]` (or cap verbose `core_binary` lists) and rely on `sync_complete_inventory()`'s existing 512 KB HTTP `413` chunking.
- **No Breaking API Changes**: Existing `/sync/full` and `/sync/delta` endpoints remain backward-compatible.

---

## 8. Phased Implementation Plan
1. **Phase 1 (Complete — Option A)**: `normalizer.py`, Registry `InstallLocation` inference, `SystemComponent` filtering, Store alias dedup, `_emit_fs_delta()` L0 protection, `scope` preservation.
2. **Phase 2 (Agent Enrichment)**: Add `OriginalFilename`, `sha256_hash`, and `authenticode_publisher` extraction in `windows/scanner/layer1_paths.py` (cached in `ScanCache`), and populate `SoftwareItem.components[]` in `ScanOrchestrator`.
3. **Phase 3 (Backend Ingestion & CVE Rollup)**: Persist `components[]` in `agentController.js` and enable component-level CPE matching + parent rollup in `CVE-Engine-V2`.
4. **Phase 4 (Frontend UI)**: Add expandable component drawers, component-aware search, and `"Matched in component"` CVE badges.

---

## 9. Technical Risks & Unresolved Decisions
1. **Payload & DB Growth**: Storing every DLL across 50+ apps per endpoint can grow `Agent_Inventory` documents rapidly. *Decision needed*: store all DLLs vs. only `bundled_library` + `manifest_dependency` + primary `.exe`s (plus a digest of core binaries).
2. **Authenticode Verification Cost**: Calling `WinVerifyTrust` on thousands of DLLs during a cold scan can add significant latency; it must be cached in `ScanCache` keyed by `(path, mtime_ns, size_bytes)`.
3. **Component-Only Uninstall/Patch Deltas**: When a single bundled DLL is patched without changing the parent app's Registry version, `sync_delta` must support updating `parent.components[]` cleanly.
4. **Updater Ownership Policy**: Confirm whether `Google Updater` and `Microsoft Edge Update` should remain standalone top-level products (current Option A behavior) or become child components in Option C.
