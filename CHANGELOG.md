# Changelog

All notable changes to `awboot` will be documented in this file.

## [0.1.0] - 2026-12-29

### Added

- Initial public release of `awboot`: verifiable PXE, iPXE, UEFI HTTP Boot, and in-place `bootc` bare-metal provisioning for `x86_64` and `aarch64` fleets.
- Coexisting RFC 4578 ProxyDHCP server, read-only jailed RFC 2348 TFTP server, dynamic per-MAC iPXE + SHA-256 seed HTTP server with `greenboot` ack lifecycle, SQLite state store, and remote SSH `bootc` reimage runner.
