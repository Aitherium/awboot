# awboot

**Verifiable PXE, iPXE, UEFI HTTP Boot, and in-place `bootc` bare-metal provisioning for `x86_64` and `aarch64` fleets.**

Instead of trusting a USB stick and hoping a bare-metal machine comes back onto your network, `awboot` makes every netboot script, chainloader, image digest, and first-boot seed MAC-bound, content-addressed, and auditable.

## What it does

- **Coexisting ProxyDHCP (`awboot/proxydhcp.py`)** — answers RFC 4578 UEFI PXE (`0x0007` `x86_64`, `0x000B` `aarch64`) and UEFI HTTP Boot (`0x0010` / `0x0013`) with `yiaddr=0.0.0.0` so your existing router keeps owning IP leases.
- **Read-only jailed TFTP (`awboot/tftp.py`)** — serves `ipxe-x86_64.efi` / `ipxe-arm64.efi` with RFC 2348 `blksize` + `tsize` negotiation and strict path traversal refusal.
- **Dynamic per-MAC iPXE + first-boot seed HTTP server (`awboot/http_server.py`)**:
  - `GET /boot/<mac>.ipxe` — renders `#!ipxe` for `pxe_once`/`staged` hosts and automatically flips `pxe_once` → `installing` so machines never boot-loop.
  - `GET /seed/<mac>.json` — serves deterministic, SHA-256-hashed `awnix-seed.json` (SSH keys, Wi-Fi/Ethernet, Tailscale, SELinux relabel paths).
  - `POST /api/v1/boot/ack` — `greenboot` first-boot callback that flips the host back to `localboot` on `"status": "ok"`.
- **In-place remote `bootc` reimage (`awboot/reimage.py`)** — runs `preflight` or `apply` over SSH, streams user→root `podman` storage via `save | load`, preserves interface-agnostic NetworkManager Wi-Fi/Ethernet profiles, `/var/lib/tailscale`, and `root:root` SSH keys, installs a first-boot SELinux `restorecon` unit, and warns upfront when UEFI Secure Boot is enabled.

## Quick start

```bash
pip install -e AitherOS/packages/awboot

# 1. Register an aarch64 awnix-hypr-gpu image
awboot image register awnix-hypr-gpu-arm64 \
  --arch aarch64 --layer hypr-gpu \
  --kernel vmlinuz-6.19.14-arm64 --initrd initramfs-6.19.14-arm64.img \
  --oci-ref localhost/awnix-hypr-gpu:arm64

# 2. Enroll a machine by MAC and arm one-shot PXE
awboot host add 02:00:5e:00:53:01 --hostname spark-node-1 --arch aarch64 --image awnix-hypr-gpu-arm64
awboot host pxe-once 02:00:5e:00:53:01

# 3. Serve HTTP Boot + ProxyDHCP + TFTP
awboot serve --server-ip 192.168.1.10 --http-port 8141

# 4. Or run an in-place remote bootc preflight / reimage
awboot reimage ops@100.64.0.10 --image localhost/awnix-hypr-gpu:arm64
```

## Honest Secure Boot boundary

UEFI Secure Boot is enforced by firmware before the OS starts. If a board's UEFI DB only trusts vendor keys (for example, NVIDIA/Canonical keys on a DGX Spark rejecting a Fedora `shimaa64.efi`), UEFI refuses third-party chainloaders with `Invalid signature detected` and falls through to PXE. Either disable Secure Boot in UEFI Setup or serve a chainloader signed by a key present in the board's DB / MOK.
