"""
tests/test_windows_inventory_pipeline.py
─────────────────────────────────────────────────────────────────────────────
Comprehensive tests for Windows agent inventory collection and synchronization.
Verifies:
  1. Single-request atomic delivery for complete inventories.
  2. Bounded fallback chunking on HTTP 413 with batch_index/batch_count headers.
  3. Preservation of inventory_scope="complete" across all chunked requests.
"""

from unittest.mock import MagicMock, patch
import pytest

from sentinel_agent import ZeroWatchClient


class TestWindowsInventoryPipeline:
    """Test suite for Windows agent inventory synchronization."""

    def test_sync_complete_inventory_single_request_success(self):
        """Standard complete inventories are delivered atomically via sync_full in a single request."""
        client = ZeroWatchClient.__new__(ZeroWatchClient)
        client.jwt = "test-token"
        client.device_id = "test-win-dev-1"
        client.sync_full = MagicMock(return_value=True)
        client.sync_delta = MagicMock(return_value=True)

        items = [{"name": f"win_app_{i}", "version": "1.0"} for i in range(350)]
        res = client.sync_complete_inventory(items, hardware_info={"os": "Windows 11"})

        assert res is True
        client.sync_full.assert_called_once_with(items, {"os": "Windows 11"}, inventory_scope="complete")
        client.sync_delta.assert_not_called()

    def test_sync_complete_inventory_chunking_on_413(self):
        """HTTP 413 triggers fallback chunking with batch_index, batch_count, and scope='complete'."""
        client = ZeroWatchClient.__new__(ZeroWatchClient)
        client.jwt = "test-token"
        client.device_id = "test-win-dev-2"
        client.last_server_status = 413

        # First call (atomic single request) fails with 413; chunk 1 call succeeds
        client.sync_full = MagicMock(side_effect=[False, True])
        client.sync_delta = MagicMock(return_value=True)

        # Create enough items to generate multiple chunks (> 512KB)
        large_desc = "x" * 2000
        items = [{"name": f"win_app_{i}", "version": "1.0", "description": large_desc} for i in range(300)]

        res = client.sync_complete_inventory(items, hardware_info={"os": "Windows 11"})

        assert res is True
        assert client.sync_full.call_count == 2
        # Verify chunk 1 was sent with inventory_scope="complete" and batch_index=1
        first_chunk_call = client.sync_full.call_args_list[1]
        assert first_chunk_call[1]["inventory_scope"] == "complete"
        assert first_chunk_call[1]["batch_index"] == 1
        assert first_chunk_call[1]["batch_count"] > 1

        # Verify subsequent chunks sent via sync_delta had scope="complete" and incrementing batch_index
        assert client.sync_delta.call_count >= 1
        delta_call = client.sync_delta.call_args_list[0]
        assert delta_call[1]["inventory_scope"] == "complete"
        assert delta_call[1]["batch_index"] == 2

    def test_sync_full_payload_structure(self):
        """sync_full builds request payload containing batch_index, batch_count, and inventoryScope."""
        client = ZeroWatchClient.__new__(ZeroWatchClient)
        client.jwt = "test-token"
        client.device_id = "test-win-dev-3"
        client.operator_username = "admin"
        client.license_active = True
        client.session = MagicMock()

        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = {"success": True}
        client.session.post.return_value = mock_resp
        client._auth_headers = MagicMock(return_value={"Authorization": "Bearer test-token"})
        client._parse_server_payload = MagicMock(return_value={"success": True})
        client._handle_unlinked_response = MagicMock(return_value=False)
        client._is_acknowledged_response = MagicMock(return_value=True)

        items = [{"name": "app1", "version": "1.0"}]
        ok = client.sync_full(items, hardware_info={"cpu": "Intel"}, inventory_scope="complete", batch_index=2, batch_count=5)

        assert ok is True
        call_json = client.session.post.call_args[1]["json"]
        assert call_json["inventoryScope"] == "complete"
        assert call_json["batch_index"] == 2
        assert call_json["batch_count"] == 5
        assert len(call_json["software"]) == 1

    def test_sync_delta_payload_structure(self):
        """sync_delta builds request payload containing batch_index, batch_count, and inventoryScope."""
        client = ZeroWatchClient.__new__(ZeroWatchClient)
        client.jwt = "test-token"
        client.device_id = "test-win-dev-4"
        client.operator_username = "admin"
        client.license_active = True
        client.session = MagicMock()

        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = {"success": True}
        client.session.post.return_value = mock_resp
        client._auth_headers = MagicMock(return_value={"Authorization": "Bearer test-token"})
        client._parse_server_payload = MagicMock(return_value={"success": True})
        client._handle_unlinked_response = MagicMock(return_value=False)
        client._is_acknowledged_response = MagicMock(return_value=True)

        added = [{"name": "new_app", "version": "2.0"}]
        ok = client.sync_delta(added, [], inventory_scope="complete", batch_index=3, batch_count=5)

        assert ok is True
        call_json = client.session.post.call_args[1]["json"]
        assert call_json["inventoryScope"] == "complete"
        assert call_json["batch_index"] == 3
        assert call_json["batch_count"] == 5
        assert len(call_json["added"]) == 1

    def test_orchestrator_deduplicates_sub_binaries(self):
        """Orchestrator must not create duplicate software items from sub-binaries in registered app paths."""
        from scanner.orchestrator import ScanOrchestrator
        from common.scanner.models import SoftwareItem

        reg_chrome = SoftwareItem(
            name="Google Chrome",
            version="157.0.8103.51",
            vendor="Google LLC",
            source="registry",
            install_location=r"C:\Program Files\Google\Chrome\Application"
        )
        pe_chrome_helper = SoftwareItem(
            name="Google Chrome",
            version="153.0.8002.0",
            vendor="Google LLC",
            source="pe_binary",
            scan_path=r"C:\Program Files\Google\Chrome\Application\PlatformExperienceHelper\platform_experience_helper.exe"
        )

        deduped = ScanOrchestrator._deduplicate([reg_chrome, pe_chrome_helper])
        assert len(deduped) == 1
        assert deduped[0].version == "157.0.8103.51"
        assert deduped[0].source == "registry"

    def test_fs_walker_skips_ide_internal_extensions(self):
        """fs_walker must skip internal IDE language grammar directories."""
        from windows.scanner.fs_walker import _should_skip_dir
        import os

        class MockDirEntry:
            def __init__(self, name):
                self.name = name

        # Path inside IDE resources/app/extensions
        entry = MockDirEntry("python")
        path = r"c:\users\admin\appdata\local\programs\antigravity ide\resources\app\extensions\python"
        assert _should_skip_dir(entry, path) is True

        # Normal project directory
        entry_proj = MockDirEntry("myproject")
        path_proj = r"c:\projects\myproject"
        assert _should_skip_dir(entry_proj, path_proj) is False

    def test_registry_delta_evicts_removed_keys_from_snapshot(self, tmp_path):
        """run_registry_delta must evict removed keys so uninstalls do not re-fire every poll."""
        from scanner.orchestrator import ScanOrchestrator
        from common.scanner.interfaces import SoftwareCollector
        from common.scanner.models import SoftwareItem

        class MutableCollector(SoftwareCollector):
            def __init__(self, items):
                self.items = items
            def collect_software(self):
                return list(self.items)

        items = [SoftwareItem(name="SampleApp", version="1.0.0", vendor="Acme", source="registry")]
        orch = ScanOrchestrator(base_dir=str(tmp_path), software_collector=MutableCollector(items))
        try:
            orch.run_full_scan(include_filesystem=False)
            items.clear()

            added1, removed1 = orch.run_registry_delta()
            assert len(added1) == 0
            assert len(removed1) == 1
            assert removed1[0]["name"] == "SampleApp"

            added2, removed2 = orch.run_registry_delta()
            assert added2 == []
            assert removed2 == []
        finally:
            orch.close()

    def test_emit_fs_delta_protects_l0_items_and_prevents_l0_deletion(self, tmp_path):
        """_emit_fs_delta must suppress L1 duplicates of L0 apps and never emit removals for L0 items."""
        from scanner.orchestrator import ScanOrchestrator
        from common.scanner.interfaces import SoftwareCollector
        from common.scanner.models import SoftwareItem

        class StaticCollector(SoftwareCollector):
            def collect_software(self):
                return [
                    SoftwareItem(
                        name="Google Chrome",
                        version="158.0.8127.108",
                        vendor="Google LLC",
                        source="registry",
                        install_location=r"C:\Program Files\Google\Chrome\Application",
                    )
                ]

        orch = ScanOrchestrator(base_dir=str(tmp_path), software_collector=StaticCollector())
        try:
            orch.run_full_scan(include_filesystem=False)

            emitted = []
            l1_chrome = SoftwareItem(
                name="Google Chrome",
                version="158.0.8127.108",
                vendor="Google LLC",
                source="pe_binary",
                scan_path=r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            )
            l1_widevine = SoftwareItem(
                name="Widevine Content Decryption Module",
                version="4.10.3112.0",
                vendor="Google LLC",
                source="pe_dll",
                scan_path=r"C:\Program Files\Google\Chrome\Application\158.0.8127.108\WidevineCdm\widevinecdm.dll",
            )
            l1_portable = SoftwareItem(
                name="PortableTool",
                version="2.0.0",
                vendor="Indie",
                source="pe_binary",
                scan_path=r"C:\Tools\PortableTool.exe",
            )

            # Both Chrome binaries are inside L0 install_location and must be suppressed;
            # removing l1_chrome must NOT delete the active L0 Google Chrome entry.
            orch._emit_fs_delta(
                [l1_chrome, l1_widevine, l1_portable],
                [l1_chrome],
                on_delta=lambda a, r: emitted.append((a, r)),
            )

            assert len(emitted) == 1
            added, removed = emitted[0]
            assert [x["name"] for x in added] == ["PortableTool"]
            assert removed == []
            assert "system::google chrome::158.0.8127.108" in orch._last_snapshot
        finally:
            orch.close()

    def test_sync_full_preserves_install_location_and_sync_delta_sends_revision(self, tmp_path):
        """sync_full must preserve install_location and sync_delta must include inventoryRevision."""
        from sentinel_agent import ZeroWatchClient

        client = ZeroWatchClient(str(tmp_path), "dev-123", "host-1")
        client.jwt = "fake-jwt"
        client.license_active = True
        client.session = MagicMock()
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        client.session.post.return_value = mock_resp
        client._auth_headers = MagicMock(return_value={"Authorization": "Bearer test"})
        client._parse_server_payload = MagicMock(return_value={"success": True})
        client._handle_unlinked_response = MagicMock(return_value=False)
        client._is_acknowledged_response = MagicMock(return_value=True)

        ok_full = client.sync_full(
            [{"name": "Chrome", "version": "1.0", "vendor": "Google", "install_location": r"C:\Program Files\Google\Chrome"}],
            hardware_info={"cpu": "x64"},
        )
        assert ok_full is True
        full_json = client.session.post.call_args[1]["json"]
        assert full_json["software"][0]["install_location"] == r"C:\Program Files\Google\Chrome"

        ok_delta = client.sync_delta([{"name": "App", "version": "2.0"}], [])
        assert ok_delta is True
        delta_json = client.session.post.call_args[1]["json"]
        assert isinstance(delta_json.get("inventoryRevision"), int)
        assert delta_json["inventoryRevision"] > 0

    def test_offline_queue_bounded_and_coalesces_full_sync(self, tmp_path):
        """Offline queue must prune expired items, cap size, and coalesce superseded syncs on sync/full."""
        import datetime
        from sentinel_agent import ZeroWatchClient, OFFLINE_QUEUE_MAX_ITEMS

        client = ZeroWatchClient(str(tmp_path), "dev-123", "host-1")
        now_iso = datetime.datetime.now().isoformat()
        stored_queue = [
            {
                "method": "POST",
                "url": "https://example/api/agent/sync/delta",
                "payload": {"i": -1},
                "queued_at": (datetime.datetime.now() - datetime.timedelta(days=10)).isoformat(),
                "retry_count": 0,
                "next_retry_at": 0,
            }
        ] + [
            {
                "method": "POST",
                "url": "https://example/api/agent/sync/delta",
                "payload": {"i": i},
                "queued_at": now_iso,
                "retry_count": 0,
                "next_retry_at": 0,
            }
            for i in range(OFFLINE_QUEUE_MAX_ITEMS)
        ]
        client._load_queue = lambda: list(stored_queue)
        client._save_queue = lambda q: stored_queue.__setitem__(slice(None), q)

        client._enqueue_offline("POST", "https://example/api/agent/sync/delta", {"i": 999})

        assert len(stored_queue) == OFFLINE_QUEUE_MAX_ITEMS
        assert client._queue_overflowed is True
        assert stored_queue[-1]["payload"] == {"i": 999}

        # Enqueuing a full sync coalesces all older sync/full and sync/delta items
        client._enqueue_offline("POST", "https://example/api/agent/sync/full", {"full": True})
        assert len(stored_queue) == 1
        assert stored_queue[0]["payload"] == {"full": True}

    def test_01_full_scan_duplicate_suppression(self, tmp_path):
        """Test 1: Registry Chrome + chrome.exe/chrome.dll/chrome_proxy.exe/chrome_elf.dll -> 1 product."""
        import os
        from scanner.orchestrator import ScanOrchestrator
        from common.scanner.interfaces import SoftwareCollector, BinaryInspector, FilesystemWalker
        from common.scanner.models import SoftwareItem
        from scanner.fs_walker import EntryKind

        chrome_dir = r"C:\Program Files\Google\Chrome\Application"
        files = [
            chrome_dir + r"\chrome.exe",
            chrome_dir + r"\158.0.8127.108\chrome.dll",
            chrome_dir + r"\chrome_proxy.exe",
            chrome_dir + r"\158.0.8127.108\chrome_elf.dll",
        ]

        class SW(SoftwareCollector):
            def collect_software(self):
                return [
                    SoftwareItem(
                        name="Google Chrome",
                        version="158.0.8127.108",
                        vendor="Google LLC",
                        source="registry",
                        install_location=chrome_dir,
                    )
                ]

        class BI(BinaryInspector):
            def inspect_binary(self, filepath, cache=None):
                src = "pe_dll" if filepath.endswith(".dll") else "pe_binary"
                return [
                    SoftwareItem(
                        name="Google Chrome",
                        version="158.0.8127.108",
                        vendor="Google LLC",
                        source=src,
                        install_location=os.path.dirname(filepath),
                        scan_path=filepath,
                    )
                ]

        class FW(FilesystemWalker):
            def walk_filesystem(self, extra_dirs=None):
                for f in files:
                    yield (f, EntryKind.BINARY)

        orch = ScanOrchestrator(
            base_dir=str(tmp_path),
            software_collector=SW(),
            binary_inspector=BI(),
            filesystem_walker=FW(),
        )
        try:
            # Avoid os.stat failing on non-existent mocked paths by testing _deduplicate directly
            # with the exact L0 + L1 outputs produced by SW and BI.
            l0 = SW().collect_software()
            l1 = []
            for f in files:
                l1.extend(BI().inspect_binary(f))
            result = orch._deduplicate(l0 + l1)
            assert len(result) == 1
            assert result[0].name == "Google Chrome"
            assert result[0].source == "registry"
        finally:
            orch.close()

    def test_02_delta_scan_duplicate_suppression(self, tmp_path):
        """Test 2: Seeded L0 Chrome in _last_snapshot suppresses newly discovered Chrome binaries in _emit_fs_delta."""
        from scanner.orchestrator import ScanOrchestrator
        from common.scanner.interfaces import SoftwareCollector
        from common.scanner.models import SoftwareItem

        chrome_dir = r"C:\Program Files\Google\Chrome\Application"

        class SW(SoftwareCollector):
            def collect_software(self):
                return [
                    SoftwareItem(
                        name="Google Chrome",
                        version="158.0.8127.108",
                        vendor="Google LLC",
                        source="registry",
                        install_location=chrome_dir,
                    )
                ]

        orch = ScanOrchestrator(base_dir=str(tmp_path), software_collector=SW())
        orch._cache.all_cached_items = lambda: []
        try:
            orch.run_full_scan(include_filesystem=False)
            emitted = []
            l1_items = [
                SoftwareItem(name="Google Chrome", version="158.0.8127.108", vendor="Google LLC", source="pe_binary", scan_path=chrome_dir + r"\chrome.exe"),
                SoftwareItem(name="Google Chrome", version="158.0.8127.108", vendor="Google LLC", source="pe_dll", scan_path=chrome_dir + r"\158.0.8127.108\chrome.dll"),
                SoftwareItem(name="Google Chrome Installer", version="158.0.8127.108", vendor="Google LLC", source="pe_binary", scan_path=chrome_dir + r"\158.0.8127.108\Installer\setup.exe"),
            ]
            orch._emit_fs_delta(l1_items, [], on_delta=lambda a, r: emitted.append((a, r)))
            assert emitted == []
        finally:
            orch.close()

    def test_03_empty_install_location_inference_and_suppression(self, tmp_path):
        """Test 3: Infer install_location from DisplayIcon / UninstallString (handling quotes, args, ',0') and reject unsafe roots."""
        from common.scanner.normalizer import extract_install_location
        from common.scanner.models import SoftwareItem
        from scanner.orchestrator import ScanOrchestrator

        inferred_icon = extract_install_location(
            install_location="",
            display_icon=r'"C:\Program Files\Google\Chrome\Application\chrome.exe",0',
        )
        assert inferred_icon == r"C:\Program Files\Google\Chrome\Application"

        inferred_uninst = extract_install_location(
            install_location="",
            uninstall_string=r'"C:\Program Files\Notepad++\uninstall.exe" /S',
        )
        assert inferred_uninst == r"C:\Program Files\Notepad++"

        unsafe = extract_install_location(
            install_location="",
            uninstall_string=r'MsiExec.exe /I{12345678-1234-1234-1234-1234567890AB}',
        )
        assert unsafe == ""

        reg_chrome = SoftwareItem(
            name="Google Chrome",
            version="158.0.8127.108",
            vendor="Google LLC",
            source="registry",
            install_location=inferred_icon,
        )
        pe_widevine = SoftwareItem(
            name="Widevine Content Decryption Module",
            version="4.10.3112.0",
            vendor="Google LLC",
            source="pe_dll",
            scan_path=r"C:\Program Files\Google\Chrome\Application\158.0.8127.108\WidevineCdm\widevinecdm.dll",
        )
        deduped = ScanOrchestrator._deduplicate([reg_chrome, pe_widevine])
        assert len(deduped) == 1
        assert deduped[0].name == "Google Chrome"

    def test_04_system_component_and_msi_subpackages(self):
        """Test 4: Filter Python/VC++ internal MSI sub-packages while preserving Python, Python Launcher, VC++ x64/x86, and WebView2."""
        from common.scanner.normalizer import should_filter_registry_entry

        # Filtered internal entries
        assert should_filter_registry_entry("Python 3.11.7 Standard Library (64-bit)", "Python Software Foundation", "1", "1")[0] is True
        assert should_filter_registry_entry("Python 3.11.7 Executables (64-bit)", "Python Software Foundation", "1", "1")[0] is True
        assert should_filter_registry_entry("Microsoft Visual C++ 2022 X64 Minimum Runtime - 14.50.35719", "Microsoft Corporation", "1", "1")[0] is True
        assert should_filter_registry_entry("Microsoft Visual C++ 2022 X86 Additional Runtime - 14.50.35719", "Microsoft Corporation", "1", "1")[0] is True

        # Preserved standalone products & runtimes
        assert should_filter_registry_entry("Python 3.11.7 (64-bit)", "Python Software Foundation", "", "")[0] is False
        assert should_filter_registry_entry("Python Launcher", "Python Software Foundation", "", "1")[0] is False
        assert should_filter_registry_entry("Microsoft Edge WebView2 Runtime", "Microsoft Corporation", "1", "")[0] is False
        assert should_filter_registry_entry("Microsoft Visual C++ v14 Redistributable (x64) - 14.50.35719", "Microsoft Corporation", "", "")[0] is False
        assert should_filter_registry_entry("Microsoft Visual C++ v14 Redistributable (x86) - 14.50.35719", "Microsoft Corporation", "", "")[0] is False

    def test_05_windows_store_vs_registry_dedup(self):
        """Test 5: MicrosoftEdge Stable (windows_store) collapses into Microsoft Edge (registry)."""
        from common.scanner.models import SoftwareItem
        from scanner.orchestrator import ScanOrchestrator

        reg_edge = SoftwareItem(
            name="Microsoft Edge",
            version="158.0.4370.61",
            vendor="Microsoft Corporation",
            source="registry",
            install_location=r"C:\Program Files (x86)\Microsoft\Edge\Application",
        )
        store_edge = SoftwareItem(
            name="MicrosoftEdge Stable",
            version="152.0.4191.53",
            vendor="Microsoft",
            source="windows_store",
        )
        deduped = ScanOrchestrator._deduplicate([reg_edge, store_edge])
        assert len(deduped) == 1
        assert deduped[0].source == "registry"
        assert deduped[0].name == "Microsoft Edge"

    def test_06_portable_application_preservation(self):
        """Test 6: Standalone EXE with no matching Registry entry remains a top-level product."""
        from common.scanner.models import SoftwareItem
        from scanner.orchestrator import ScanOrchestrator

        reg_chrome = SoftwareItem(
            name="Google Chrome",
            version="158.0.8127.108",
            vendor="Google LLC",
            source="registry",
            install_location=r"C:\Program Files\Google\Chrome\Application",
        )
        portable_exe = SoftwareItem(
            name="Rufus",
            version="4.5.2180",
            vendor="Akeo Consulting",
            source="pe_binary",
            scan_path=r"C:\Users\Admin\Downloads\rufus-4.5.exe",
        )
        deduped = ScanOrchestrator._deduplicate([reg_chrome, portable_exe])
        assert {x.name for x in deduped} == {"Google Chrome", "Rufus"}

    def test_07_independent_updater_preservation(self):
        """Test 7: Google Chrome and Google Updater remain separate products."""
        from common.scanner.models import SoftwareItem
        from scanner.orchestrator import ScanOrchestrator

        reg_chrome = SoftwareItem(
            name="Google Chrome",
            version="158.0.8127.108",
            vendor="Google LLC",
            source="registry",
            install_location=r"C:\Program Files\Google\Chrome\Application",
        )
        pe_updater = SoftwareItem(
            name="Google Updater (x64)",
            version="159.0.8140.0",
            vendor="Google LLC",
            source="pe_binary",
            scan_path=r"C:\Program Files (x86)\Google\GoogleUpdater\159.0.8140.0\updater.exe",
        )
        deduped = ScanOrchestrator._deduplicate([reg_chrome, pe_updater])
        assert {x.name for x in deduped} == {"Google Chrome", "Google Updater (x64)"}

    def test_08_per_user_vs_per_machine_installations(self):
        """Test 8: Per-user (HKCU) and per-machine (HKLM) installs of same app stay separate."""
        from common.scanner.models import SoftwareItem
        from scanner.orchestrator import ScanOrchestrator

        machine_app = SoftwareItem(
            name="Slack",
            version="4.40.0",
            vendor="Slack Technologies",
            source="registry",
            install_location=r"C:\Program Files\Slack",
            scope="machine",
        )
        user_app = SoftwareItem(
            name="Slack",
            version="4.40.0",
            vendor="Slack Technologies",
            source="registry",
            install_location=r"C:\Users\Alice\AppData\Local\slack",
            scope="user",
        )
        deduped = ScanOrchestrator._deduplicate([machine_app, user_app])
        assert len(deduped) == 2
        assert {x.scope for x in deduped} == {"machine", "user"}

    def test_09_multiple_versions_preserved(self):
        """Test 9: Genuinely independent installed versions are not merged."""
        from common.scanner.models import SoftwareItem
        from scanner.orchestrator import ScanOrchestrator

        py_311 = SoftwareItem(name="Python", version="3.11.7", vendor="Python Software Foundation", source="registry")
        py_314 = SoftwareItem(name="Python", version="3.14.3", vendor="Python Software Foundation", source="registry")
        pe_py_314 = SoftwareItem(name="Python", version="3.14.3", vendor="Python Software Foundation", source="pe_binary", scan_path=r"C:\Python314\python.exe")

        deduped = ScanOrchestrator._deduplicate([py_311, py_314, pe_py_314])
        assert [(x.name, x.version) for x in deduped] == [("Python", "3.11.7"), ("Python", "3.14.3")]

    def test_10_delta_vs_full_scan_consistency(self, tmp_path):
        """Test 10: Full scan and delta scan produce identical top-level product sets."""
        from scanner.orchestrator import ScanOrchestrator
        from common.scanner.interfaces import SoftwareCollector
        from common.scanner.models import SoftwareItem

        l0_items = [
            SoftwareItem(
                name="Google Chrome",
                version="158.0.8127.108",
                vendor="Google LLC",
                source="registry",
                install_location=r"C:\Program Files\Google\Chrome\Application",
            ),
            SoftwareItem(
                name="Microsoft Edge",
                version="158.0.4370.61",
                vendor="Microsoft Corporation",
                source="registry",
                install_location=r"C:\Program Files (x86)\Microsoft\Edge\Application",
            ),
            SoftwareItem(
                name="MicrosoftEdge Stable",
                version="152.0.4191.53",
                vendor="Microsoft",
                source="windows_store",
            ),
        ]
        fs_items = [
            SoftwareItem(name="Google Chrome", version="158.0.8127.108", vendor="Google LLC", source="pe_binary", scan_path=r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
            SoftwareItem(name="Google Chrome", version="158.0.8127.108", vendor="Google LLC", source="pe_dll", scan_path=r"C:\Program Files\Google\Chrome\Application\158.0.8127.108\chrome.dll"),
            SoftwareItem(name="Google Updater (x64)", version="159.0.8140.0", vendor="Google LLC", source="pe_binary", scan_path=r"C:\Program Files (x86)\Google\GoogleUpdater\159.0.8140.0\updater.exe"),
            SoftwareItem(name="PortableApp", version="1.2.0", vendor="Indie", source="pe_binary", scan_path=r"C:\Tools\PortableApp.exe"),
        ]

        class SW(SoftwareCollector):
            def collect_software(self):
                return list(l0_items)

        full_set = {(x.name, x.version, x.source) for x in ScanOrchestrator._deduplicate(l0_items + fs_items)}

        orch = ScanOrchestrator(base_dir=str(tmp_path), software_collector=SW())
        orch._cache.all_cached_items = lambda: []
        try:
            orch.run_full_scan(include_filesystem=False)
            orch._emit_fs_delta(fs_items, [], on_delta=None)
            delta_set = {(x.name, x.version, x.source) for x in orch._last_snapshot.values()}
            assert delta_set == full_set
        finally:
            orch.close()

    def test_sync_full_clears_queued_sync_requests_and_overflow_flag(self, tmp_path):
        """Successful sync_full (including chunk 1/N) must clear stale queued syncs and _queue_overflowed."""
        from unittest.mock import MagicMock
        from sentinel_agent import ZeroWatchClient

        client = ZeroWatchClient(str(tmp_path), "dev-win-q", "host-win")
        client.jwt = "fake-jwt"
        client.license_active = True
        client._queue_overflowed = True
        stored_queue = [
            {"method": "POST", "url": "https://example/api/agent/sync/delta", "payload": {"i": 1}},
            {"method": "POST", "url": "https://example/api/agent/event", "payload": {"ev": "keep"}},
        ]
        client._load_queue = lambda: list(stored_queue)
        client._save_queue = lambda q: stored_queue.__setitem__(slice(None), q)

        client.session = MagicMock()
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        client.session.post.return_value = mock_resp
        client._auth_headers = MagicMock(return_value={"Authorization": "Bearer test"})
        client._parse_server_payload = MagicMock(return_value={"success": True})
        client._handle_unlinked_response = MagicMock(return_value=False)
        client._is_acknowledged_response = MagicMock(return_value=True)

        ok = client.sync_full([{"name": "Chrome", "version": "1.0"}], hardware_info={"cpu": "x64"}, batch_index=1, batch_count=3)

        assert ok is True
        assert client._queue_overflowed is False
        assert len(stored_queue) == 1
        assert stored_queue[0]["url"].endswith("/agent/event")

    def test_hardware_comparable_profile_strips_captured_at(self):
        """Hardware hashing/diffing must ignore volatile captured_at timestamps."""
        import hashlib, json
        from sentinel_agent import _comparable_hardware_profile

        hw1 = {"cpu": "Intel i7", "ram_gb": 16, "captured_at": "2026-12-08T10:00:00"}
        hw2 = {"cpu": "Intel i7", "ram_gb": 16, "captured_at": "2026-12-08T10:15:00"}
        hw3 = {"cpu": "Intel i7", "ram_gb": 32, "captured_at": "2026-12-08T10:30:00"}

        h1 = hashlib.sha256(json.dumps(_comparable_hardware_profile(hw1), sort_keys=True).encode()).hexdigest()
        h2 = hashlib.sha256(json.dumps(_comparable_hardware_profile(hw2), sort_keys=True).encode()).hexdigest()
        h3 = hashlib.sha256(json.dumps(_comparable_hardware_profile(hw3), sort_keys=True).encode()).hexdigest()

        assert h1 == h2
        assert h1 != h3





