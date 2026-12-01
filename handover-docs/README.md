# SentinelAgent (Zerowatch-EXE) Master Handover Documentation

Welcome to the engineer handover documentation suite for **SentinelAgent (`Zerowatch-EXE` / `Endpoint-Agent`)**.

This folder contains comprehensive architectural overviews, cross-platform specifications, operational runbooks, and strategic decision records for engineering successors.

---

## 🧭 Documentation Index

### 1. Platform Implementation Guides
- **[Windows Sentinel Agent](platforms/windows-agent.md)**: Architecture, Tkinter Command Center, headless daemon mode, DPAPI key storage, Layer 0 Registry + Layer 1 Authenticode scanning, persistence, watchdog self-defense, and OTA auto-updates.
- **[Linux Sentinel Agent](platforms/linux-agent.md)**: Architecture, systemd service units, multi-distro package managers (`dpkg`, `rpm`, `pacman`, `apk`), `inotify` dynamic file monitoring, Secret Service encryption, and Linux capabilities.
- **[macOS Agent Status & Security Blockers](decisions/01-macos-agent-status-and-security-blockers.md)**: Exhaustive analysis of why macOS agent distribution is currently on hold (Gatekeeper code signing, Apple Notary Service, Apple Developer Program requirements, TCC permissions, SIP, LaunchDaemons), what works today, and the exact step-by-step resumption roadmap once Apple Developer credentials are provided.

---

### 2. Core Protocol & Architecture Specifications
- **[OTA Update Current Implementation](OTA_UPDATE_CURRENT_IMPLEMENTATION.md)**: Active GitHub Releases OTA distribution, TUF-inspired 4-layer Ed25519/SHA-256 verification, OS-specific atomic binary swap, watchdog rollback, and dynamic SPKI pin recovery.
- **[Agent Architecture & Reference Guide](AGENT_DOCUMENTATION.md)**: In-depth reference for all classes, methods, and thread loops in `sentinel_agent.py`.
