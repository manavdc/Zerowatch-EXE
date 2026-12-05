"""
common/scanner/normalizer.py
─────────────────────────────────────────────────────────────────────────────
Deterministic normalization, Windows Registry path inference, internal
sub-component filtering, and cross-layer correlation helpers (Option A).

Designed so the correlation result `(parent_item, reason)` can evolve into
Option C (parent/child `components[]` attachment) without rewriting the
orchestrator pipeline.
"""

from __future__ import annotations

import os
import re
from typing import Any, Dict, List, Optional, Sequence, Tuple

# ── Vendor normalization ─────────────────────────────────────────────────────

_VENDOR_NOISE_RE = re.compile(
    r"(?:\b(?:inc\.?|incorporated|llc|ltd\.?|limited|corp\.?|corporation|"
    r"gmbh|co\.?|s\.?a\.?|plc|pty)\b|[®™©]|\(r\)|\(tm\))",
    re.IGNORECASE,
)

_VENDOR_ALIASES: Dict[str, str] = {
    "google": "google",
    "microsoft": "microsoft",
    "mozilla": "mozilla",
    "adobe": "adobe",
    "adobe systems": "adobe",
    "oracle": "oracle",
    "apple": "apple",
    "python software foundation": "python software foundation",
    "zoom video communications": "zoom",
    "zoom communications": "zoom",
}


def normalize_vendor(vendor: str) -> str:
    """Normalize a publisher/vendor string for conservative matching."""
    v = (vendor or "").strip().lower()
    if not v:
        return ""
    v = _VENDOR_NOISE_RE.sub(" ", v)
    v = re.sub(r"[,.;:]+", " ", v)
    v = re.sub(r"\s+", " ", v).strip()
    return _VENDOR_ALIASES.get(v, v)


def vendors_compatible(v1: str, v2: str) -> bool:
    """Return True if either vendor is empty or both normalize to the same vendor."""
    n1 = normalize_vendor(v1)
    n2 = normalize_vendor(v2)
    if not n1 or not n2:
        return True
    return n1 == n2 or n1 in n2 or n2 in n1


# ── Product name normalization & explicit aliases ────────────────────────────

_TM_RE = re.compile(r"(?:[®™©]|\(r\)|\(tm\))", re.IGNORECASE)

_PRODUCT_ALIASES: Dict[str, str] = {
    "microsoftedge": "microsoft edge",
    "microsoftedge stable": "microsoft edge",
    "microsoft edge stable": "microsoft edge",
    "google chrome stable": "google chrome",
    "visual studio code (user)": "visual studio code",
}


def normalize_product_name(name: str) -> str:
    """Normalize a product name while preserving architecture/edition tokens."""
    n = (name or "").strip().lower()
    if not n:
        return ""
    n = _TM_RE.sub("", n)
    n = re.sub(r"\s+", " ", n).strip()
    return _PRODUCT_ALIASES.get(n, n)


# ── Version normalization & compatibility ────────────────────────────────────

def normalize_version(version: str) -> str:
    """Normalize a version string (strip leading 'v' and trailing '.0' groups)."""
    v = (version or "").strip().lower()
    if v.startswith("v") and len(v) > 1 and v[1].isdigit():
        v = v[1:]
    return v


def _version_tuple(version: str) -> Optional[Tuple[int, ...]]:
    v = normalize_version(version)
    if not v:
        return None
    parts = re.findall(r"\d+", v)
    if not parts:
        return None
    nums = [int(p) for p in parts[:4]]
    while len(nums) > 1 and nums[-1] == 0:
        nums.pop()
    return tuple(nums)


def versions_compatible(v1: str, v2: str) -> bool:
    """
    Check whether two versions are compatible (equal after trailing-.0 trim,
    or one is empty). Distinct major/minor versions return False so multiple
    installed versions are never merged.
    """
    n1 = normalize_version(v1)
    n2 = normalize_version(v2)
    if not n1 or not n2:
        return True
    if n1 == n2:
        return True
    t1 = _version_tuple(n1)
    t2 = _version_tuple(n2)
    if t1 is not None and t2 is not None:
        return t1 == t2
    return False


# ── Install location extraction & validation ─────────────────────────────────

_UNSAFE_INSTALL_ROOTS = {
    "",
    "windows",
    "windows\\system32",
    "windows\\syswow64",
    "windows\\installer",
    "windows\\winsxs",
    "program files",
    "program files (x86)",
    "programdata",
    "users",
    "temp",
    "tmp",
}

_SYSTEM_EXE_NAMES = {
    "msiexec.exe",
    "rundll32.exe",
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "regsvr32.exe",
    "control.exe",
}


def is_unsafe_install_root(path: str) -> bool:
    """Return True if path is a drive root, OS system dir, or generic Program Files root."""
    p = (path or "").strip().strip('"').strip("'").rstrip("\\/")
    if not p or len(p) <= 3:
        return True
    norm = p.replace("/", "\\").lower()
    # Strip drive letter prefix like 'c:\'
    if len(norm) >= 3 and norm[1:3] == ":\\":
        rel = norm[3:]
    elif norm.startswith("\\\\"):
        return True
    else:
        rel = norm.lstrip("\\")
    if rel in _UNSAFE_INSTALL_ROOTS:
        return True
    if "\\appdata\\local\\temp" in norm or norm.endswith("\\temp") or norm.endswith("\\tmp"):
        return True
    return False


def _parse_exe_path_from_command(raw: str) -> str:
    """
    Extract an executable file path from a Registry DisplayIcon, UninstallString,
    or QuietUninstallString value (handling quotes, args, and ',0' icon index).
    """
    s = (raw or "").strip()
    if not s:
        return ""
    # Handle quoted path: "C:\Path\app.exe" --args or "C:\Path\app.exe",0
    if s.startswith('"'):
        end_q = s.find('"', 1)
        if end_q > 1:
            candidate = s[1:end_q].strip()
            candidate = re.sub(r",-?\d+$", "", candidate).strip()
            return candidate
    # Unquoted: strip trailing icon index like ',0' or ',-1'
    s_no_idx = re.sub(r",-?\d+$", "", s).strip()
    # Match up to .exe/.msi/.bat/.cmd
    m = re.match(r"^([A-Za-z]:\\[^\r\n]*?\.(?:exe|dll|ico|msi))(?:\s|$)", s_no_idx, re.IGNORECASE)
    if m:
        return m.group(1).strip()
    # Fallback: if there are no spaces or file exists directly
    if s_no_idx.lower().endswith((".exe", ".dll", ".ico")):
        return s_no_idx
    return ""


def extract_install_location(
    install_location: str = "",
    display_icon: str = "",
    uninstall_string: str = "",
    quiet_uninstall_string: str = "",
) -> str:
    """
    Return a validated installation directory, using InstallLocation first and
    falling back to DisplayIcon / UninstallString / QuietUninstallString.
    """
    loc = (install_location or "").strip().strip('"').rstrip("\\/")
    if loc and not is_unsafe_install_root(loc):
        return loc

    for cmd in (display_icon, quiet_uninstall_string, uninstall_string):
        exe_path = _parse_exe_path_from_command(cmd)
        if not exe_path:
            continue
        exe_base = os.path.basename(exe_path).lower()
        if exe_base in _SYSTEM_EXE_NAMES:
            continue
        parent = os.path.dirname(exe_path).rstrip("\\/")
        if parent and not is_unsafe_install_root(parent):
            return parent

    return ""


# ── Registry internal sub-component filtering ────────────────────────────────

_PRESERVED_SYSTEM_COMPONENT_KEYWORDS: Tuple[str, ...] = (
    "webview2",
    "python launcher",
    "visual c++",
    ".net",
    "openjdk",
    "java",
)

_PYTHON_INTERNAL_SUBPACKAGES: Tuple[str, ...] = (
    "standard library",
    "executables",
    "test suite",
    "utility scripts",
    "pip bootstrap",
    "core interpreter",
    "tcl/tk support",
    "add to path",
    "documentation",
    "development libraries",
)

_VCREDIST_INTERNAL_RUNTIMES: Tuple[str, ...] = (
    "minimum runtime",
    "additional runtime",
)

_UPDATE_RELEASE_TYPES = {"update", "hotfix", "security update", "service pack"}


def should_filter_registry_entry(
    name: str,
    publisher: str = "",
    system_component: str = "",
    windows_installer: str = "",
    parent_key_name: str = "",
    release_type: str = "",
) -> Tuple[bool, str]:
    """
    Decide whether a Windows Registry Uninstall entry is an internal MSI
    sub-component or patch that should be filtered from top-level products.

    Returns (should_filter, reason).
    """
    n_low = (name or "").strip().lower()
    if not n_low:
        return True, "empty_display_name"

    if (parent_key_name or "").strip():
        return True, "has_parent_key_name"

    if (release_type or "").strip().lower() in _UPDATE_RELEASE_TYPES:
        return True, "patch_release_type"

    is_sys_comp = str(system_component or "").strip() == "1"
    is_msi = str(windows_installer or "").strip() == "1"

    if not is_sys_comp:
        return False, "user_visible_entry"

    # Filter Python MSI internal sub-packages while keeping Python & Python Launcher
    if n_low.startswith("python ") and any(sub in n_low for sub in _PYTHON_INTERNAL_SUBPACKAGES):
        return True, "python_msi_subpackage"

    # Filter VC++ Minimum/Additional Runtime sub-MSIs while keeping Redistributable bundles
    if "visual c++" in n_low and any(rt in n_low for rt in _VCREDIST_INTERNAL_RUNTIMES):
        return True, "vcredist_internal_runtime"

    # Preserve explicitly allowlisted security-relevant standalone runtimes
    if any(kw in n_low for kw in _PRESERVED_SYSTEM_COMPONENT_KEYWORDS):
        return False, "preserved_standalone_runtime"

    # Filter remaining hidden MSI sub-components (SystemComponent=1 & WindowsInstaller=1)
    if is_msi:
        return True, "hidden_msi_system_component"

    return False, "non_msi_system_component"


# ── Cross-layer correlation (Option A now, Option C-ready) ───────────────────

def correlate_item_to_l0(
    item: Any,
    l0_by_exact_name: Dict[str, List[Any]],
    l0_by_norm_name: Dict[str, List[Any]],
    l0_by_location: Sequence[Tuple[str, Any]],
) -> Tuple[Optional[Any], str]:
    """
    Correlate an L1/L2 item against authoritative L0 products.
    Returns (parent_item, reason) if correlated, or (None, "standalone") if not.
    """
    scan_path = (getattr(item, "scan_path", "") or "").strip().lower().replace("/", "\\")
    item_name = (getattr(item, "name", "") or "").strip()
    item_vendor = (getattr(item, "vendor", "") or "").strip()
    item_version = (getattr(item, "version", "") or "").strip()

    # 1. Path containment inside a known L0 install_location
    if scan_path:
        for loc, parent in l0_by_location:
            if scan_path.startswith(loc + "\\"):
                return parent, "install_location_containment"

    # 2. Exact lowercase name match (with version compatibility guard so distinct
    #    installed major/minor versions are not collapsed when path is unknown)
    exact_key = item_name.lower()
    if exact_key in l0_by_exact_name:
        for parent in l0_by_exact_name[exact_key]:
            if versions_compatible(getattr(parent, "version", ""), item_version):
                return parent, "exact_name_match"

    # 3. Normalized name + compatible vendor + compatible version
    norm_key = normalize_product_name(item_name)
    if norm_key and norm_key in l0_by_norm_name:
        for parent in l0_by_norm_name[norm_key]:
            if (
                vendors_compatible(getattr(parent, "vendor", ""), item_vendor)
                and versions_compatible(getattr(parent, "version", ""), item_version)
            ):
                return parent, "normalized_name_vendor_match"

    return None, "standalone"
