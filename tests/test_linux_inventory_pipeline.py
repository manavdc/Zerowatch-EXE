"""
tests/test_linux_inventory_pipeline.py
─────────────────────────────────────────────────────────────────────────────
Comprehensive tests for Linux inventory scanning, chunking, and sync pipeline.
Verifies:
  1. Two-phase sync: immediate L0 baseline ('partial') followed by background
     L1+L2 startup scan ('complete').
  2. Single-request atomic delivery (no premature proactive chunking at 400 items).
  3. Proper HTTP 413 fallback chunking with scope preservation.
  4. Streamlined PRIORITY_DIRS excluding heavy system library directories.
"""

import sys
import threading
import time
from unittest.mock import MagicMock, patch, call
import pytest

from linux.scanner.fs_walker import PRIORITY_DIRS


class TestLinuxInventoryPipeline:
    """Test suite for Linux agent inventory collection and synchronization."""

    def test_priority_dirs_streamlined(self):
        """PRIORITY_DIRS must only contain binary execution roots, not 100k+ system libs."""
        assert "/usr/lib" not in PRIORITY_DIRS
        assert "/usr/lib64" not in PRIORITY_DIRS
        assert "/var/lib" not in PRIORITY_DIRS
        assert "/usr/bin" in PRIORITY_DIRS
        assert "/opt" in PRIORITY_DIRS

    @patch("sentinel_agent_linux.LinuxAgentSession")
    def test_sync_complete_inventory_single_request_for_large_payload(self, mock_session_cls):
        """Inventories >= 400 items must attempt a single sync_full request first (no proactive chunking)."""
        from sentinel_agent_linux import LinuxAgent

        agent = LinuxAgent.__new__(LinuxAgent)
        agent._device_id = "test-device-1"
        agent._sync_full = MagicMock(return_value=200)
        agent._sync_delta = MagicMock(return_value=True)

        items = [{"name": f"pkg_{i}", "version": "1.0"} for i in range(500)]
        res = agent._sync_complete_inventory(items, hardware={"cpu": "x86"}, inventory_scope="complete")

        assert res is True
        agent._sync_full.assert_called_once_with(items, {"cpu": "x86"}, inventory_scope="complete")
        agent._sync_delta.assert_not_called()

    @patch("sentinel_agent_linux.LinuxAgentSession")
    def test_sync_complete_inventory_falls_back_to_chunking_on_413(self, mock_session_cls):
        """HTTP 413 triggers bounded chunking and preserves inventory_scope."""
        from sentinel_agent_linux import LinuxAgent

        agent = LinuxAgent.__new__(LinuxAgent)
        agent._device_id = "test-device-2"
        # First call (full payload) returns 413, subsequent calls (chunk 1) return 200
        agent._sync_full = MagicMock(side_effect=[413, 200])
        agent._sync_delta = MagicMock(return_value=True)

        items = [{"name": f"pkg_{i}", "version": "1.0"} for i in range(450)]
        res = agent._sync_complete_inventory(items, hardware={}, inventory_scope="complete")

        assert res is True
        assert agent._sync_full.call_count == 2
        # Check that the first batch of chunks preserves inventory_scope="complete"
        assert agent._sync_full.call_args_list[1][1]["inventory_scope"] == "complete"
        assert agent._sync_delta.call_count >= 1

    @patch("sentinel_agent_linux.LinuxAgentSession")
    def test_initial_scan_and_sync_two_stage_ordering(self, mock_session_cls):
        """_initial_scan_and_sync must sync L0 'partial' immediately, then L1+L2 'complete' in background."""
        from sentinel_agent_linux import LinuxAgent

        agent = LinuxAgent.__new__(LinuxAgent)
        agent._device_id = "test-device-3"
        agent._shutdown_event = threading.Event()
        agent._initial_scan_done = threading.Event()

        # Mock platform collectors
        mock_l0_item = MagicMock()
        mock_l0_item.to_api_dict.return_value = {"name": "dpkg_app", "version": "1.0", "source": "dpkg"}
        mock_l0_item.dedup_key.return_value = "dpkg_app:1.0"

        agent._platform = MagicMock()
        agent._platform.software_collector.collect_software.return_value = [mock_l0_item]
        agent._platform.hardware_collector.get_detailed_hardware_profile.return_value = {"cores": 4}

        # Mock orchestrator
        agent._orchestrator = MagicMock()
        agent._orchestrator._snapshot_lock = threading.Lock()
        agent._orchestrator._last_snapshot = {}
        deep_items = [
            {"name": "dpkg_app", "version": "1.0", "source": "dpkg"},
            {"name": "custom_binary", "version": "2.0", "source": "elf"},
        ]
        agent._orchestrator.run_startup_scan.return_value = deep_items

        # Mock sync tracking
        sync_calls = []
        def track_sync(items, hw, inventory_scope="complete"):
            sync_calls.append((inventory_scope, len(items)))
            return True

        agent._sync_full_with_retry = MagicMock(side_effect=track_sync)
        agent._finish_approval_sync = MagicMock()
        agent._session = MagicMock()
        agent._session._jwt = "valid-token"

        # Execute
        agent._initial_scan_and_sync(approval_sync_claimed=True)

        # Stage 1 (L0 baseline) must be executed immediately
        assert len(sync_calls) >= 1
        assert sync_calls[0] == ("partial", 1)

        # Wait for Stage 2 background thread to complete
        finished = agent._initial_scan_done.wait(timeout=5.0)
        assert finished is True

        # Stage 2 must have synced complete inventory with 2 items
        assert len(sync_calls) == 2
        assert sync_calls[1] == ("complete", 2)
        agent._finish_approval_sync.assert_called_once_with(True)

    def test_load_build_config_prefers_compiled_module(self, monkeypatch):
        """Frozen Linux builds must pick up compiled agent_build_config version cleanly."""
        import sys
        import types
        import sentinel_agent_linux

        fake_cfg = types.SimpleNamespace(
            FORCED_BASE_API_URL="https://example.invalid/api",
            FORCED_AGENT_VERSION="3.0.1",
        )
        monkeypatch.setitem(sys.modules, "agent_build_config", fake_cfg)
        api_url, version = sentinel_agent_linux._load_build_config("1.0.0-linux")
        assert api_url == "https://example.invalid/api"
        assert version == "3.0.1"

    def test_warm_restart_skips_initial_scan_when_approval_sync_complete(self, monkeypatch):
        """Restarting an already-synced Linux agent must reuse cached snapshot instead of full re-sync."""
        import sentinel_agent_linux

        agent = sentinel_agent_linux.LinuxAgent.__new__(sentinel_agent_linux.LinuxAgent)
        agent._device_id = "dev-linux-warm-01"
        agent._shutdown_event = threading.Event()
        agent._stop_event = threading.Event()
        agent._approval_sync_lock = threading.Lock()
        agent._session = MagicMock()
        agent._session._jwt = "valid-jwt"
        agent._orchestrator = MagicMock()
        agent._register_or_authenticate = MagicMock(return_value=True)
        agent._heartbeat = MagicMock(return_value=True)
        agent._approval_sync_complete = MagicMock(return_value=True)
        agent._initial_scan_and_sync = MagicMock()
        agent._on_fs_delta = MagicMock()

        def stop_soon(*args, **kwargs):
            agent._shutdown_event.set()
            return None

        monkeypatch.setattr(sentinel_agent_linux, "start_daemon_ota_monitor", stop_soon)
        exit_code = agent.run()

        assert exit_code == 0
        agent._orchestrator.load_snapshot_from_cache.assert_called_once()
        agent._initial_scan_and_sync.assert_not_called()
        agent._orchestrator.start_periodic_scans.assert_called_once()

    def test_start_periodic_scans_thread_safe_single_worker(self, tmp_path):
        """Concurrent start_periodic_scans calls must create only one background worker thread."""
        from scanner.orchestrator import ScanOrchestrator

        orch = ScanOrchestrator(base_dir=str(tmp_path))
        orch._cache.set_meta("last_fs_scan_at", "2026-12-08T00:00:00Z")
        try:
            barrier = threading.Barrier(2)
            threads_seen = []

            def caller():
                barrier.wait()
                orch.start_periodic_scans(on_delta=None)
                threads_seen.append(orch._bg_thread)

            t1 = threading.Thread(target=caller)
            t2 = threading.Thread(target=caller)
            t1.start()
            t2.start()
            t1.join(timeout=5)
            t2.join(timeout=5)

            assert threads_seen[0] is not None
            assert threads_seen[0] is threads_seen[1]
        finally:
            orch.stop_periodic_scans(timeout=5)
            orch.close()


