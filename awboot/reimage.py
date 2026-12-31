"""In-place remote bootc reimage runner (with Wi-Fi/Tailscale/SSH/SELinux preservation)."""
from __future__ import annotations

import shlex
import subprocess
from dataclasses import dataclass
from typing import Any, Dict, List


@dataclass
class ReimageSpec:
    ssh_target: str  # e.g. user@100.64.0.10
    image: str  # e.g. localhost/awnix-hypr-gpu:arm64
    confirm_serial: str = ""
    ssh_key: str = ""
    reboot: bool = False
    dry_run: bool = True
    check_secure_boot: bool = True


def build_remote_reimage_script(spec: ReimageSpec) -> str:
    """Build a self-contained remote shell script for preflight or apply.

    Key lessons encoded from the DGX Spark (Ubuntu 24.04 -> Fedora 42 bootc aarch64) rollout:
    1. Always check UEFI Secure Boot state upfront: vendor DBs (e.g. NVIDIA/Canonical on Spark)
       reject third-party Fedora/awnix shims until Secure Boot is disabled or MOK enrolled.
    2. Stream user podman store -> root podman store via `podman save | sudo podman load`
       instead of `podman image scp root@localhost::`.
    3. Preserve NetworkManager profiles from BOTH `/etc/NetworkManager/system-connections/` AND
       `/run/NetworkManager/system-connections/netplan-NM-*.nmconnection`, stripping `interface-name=`
       so predictable PCI renames across kernels do not drop Wi-Fi.
    4. Preserve `/var/lib/tailscale` and SSH `authorized_keys` with explicit `chown 0:0`.
    5. Drop a first-boot `awboot-relabel.service` unit that runs `restorecon -RF` on the copied
       NetworkManager/Tailscale/SSH trees before NetworkManager/tailscaled start under SELinux enforcing.
    """
    img_q = shlex.quote(spec.image)
    serial_q = shlex.quote(spec.confirm_serial)
    reboot_flag = "1" if spec.reboot else "0"
    mode = "preflight" if spec.dry_run else "apply"

    return (
        f"""set -euo pipefail
IMAGE={img_q}
CONFIRM_SERIAL={serial_q}
MODE={mode}
REBOOT={reboot_flag}

ARCH=$(uname -m)
SERIAL=$(cat /sys/class/dmi/id/product_serial 2>/dev/null || sudo -n cat /sys/class/dmi/id/product_serial 2>/dev/null || echo unknown)
SB_STATE=$(mokutil --sb-state 2>/dev/null || echo "unknown")
IMG_ARCH=$(podman image inspect "$IMAGE" --format '{{{{.Architecture}}}}' 2>/dev/null || sudo -n podman image inspect "$IMAGE" --format '{{{{.Architecture}}}}' 2>/dev/null || echo "missing")
FREE_GIB=$(df -Pk / | awk 'NR==2{{print int($4/1048576)}}')

echo "AWBOOT_PREFLIGHT arch=$ARCH serial=$SERIAL sb=$SB_STATE image=$IMAGE img_arch=$IMG_ARCH free_gib=$FREE_GIB"

if [ "$IMG_ARCH" = "missing" ]; then
  echo "ERROR: image $IMAGE not present in podman" >&2
  exit 2
fi
if [ "$MODE" = "preflight" ]; then
  exit 0
fi
if [ -n "$CONFIRM_SERIAL" ] && [ "$CONFIRM_SERIAL" != "$SERIAL" ]; then
  echo "ERROR: confirm_serial=$CONFIRM_SERIAL != host serial=$SERIAL" >&2
  exit 1
fi

WANT_ID=$(podman image inspect "$IMAGE" --format '{{{{.Id}}}}' 2>/dev/null || true)
ROOT_ID=$(sudo -n podman image inspect "$IMAGE" --format '{{{{.Id}}}}' 2>/dev/null || true)
if [ -n "$WANT_ID" ] && [ "$WANT_ID" != "$ROOT_ID" ]; then
  podman save "$IMAGE" | sudo -n podman load
  LOADED=$(sudo -n podman images --format '{{{{.Repository}}}}:{{{{.Tag}}}} {{{{.ID}}}}' | awk -v id="${{WANT_ID#sha256:}}" 'index(id,$2)==1 {{print $1; exit}}')
  if [ -n "$LOADED" ] && [ "$LOADED" != "$IMAGE" ]; then
    sudo -n podman tag "$LOADED" "$IMAGE"
  fi
fi

SSH_KEYS_SRC="$HOME/.ssh/authorized_keys"
KEY_ARG=""
if [ -f "$SSH_KEYS_SRC" ]; then
  KEY_ARG="--root-ssh-authorized-keys=/target$SSH_KEYS_SRC"
fi

sudo -n podman run --rm --privileged --pid=host --security-opt label=disable \\
  -v /dev:/dev -v /var/lib/containers:/var/lib/containers -v /:/target \\
  "$IMAGE" bootc install to-existing-root --acknowledge-destructive $KEY_ARG

DEPLOY=$(sudo -n sh -c 'ls -d /ostree/deploy/*/deploy/*.0 | head -n1')
VAR=$(sudo -n sh -c 'ls -d /ostree/deploy/*/var | head -n1')
sudo -n mkdir -p "$DEPLOY/etc/NetworkManager/system-connections" "$DEPLOY/etc/ssh/sshd_config.d" "$DEPLOY/etc/systemd/system/multi-user.target.wants" "$VAR/lib/tailscale" "$VAR/roothome/.ssh"

for src in /etc/NetworkManager/system-connections/*.nmconnection /run/NetworkManager/system-connections/netplan-NM-*.nmconnection; do
  [ -f "$src" ] || continue
  base=$(basename "$src")
  sudo -n sh -c "grep -v '^interface-name=' \\"\\$1\\" > \\"\\$2\\" """
        """&& chmod 600 \\"\\$2\\"" _"""
        """ "$src" "$DEPLOY/etc/NetworkManager/system-connections/$base"
done

if sudo -n test -d /var/lib/tailscale; then
  sudo -n cp -a /var/lib/tailscale/. "$VAR/lib/tailscale/"
fi
if [ -f "$SSH_KEYS_SRC" ]; then
  sudo -n cp -a "$SSH_KEYS_SRC" "$VAR/roothome/.ssh/authorized_keys"
  sudo -n chmod 700 "$VAR/roothome/.ssh"
  sudo -n chmod 600 "$VAR/roothome/.ssh/authorized_keys"
fi
sudo -n sh -c 'printf "PermitRootLogin prohibit-password\\n"""
        """PubkeyAuthentication yes\\n" > "$1"' _"""
        """ "$DEPLOY/etc/ssh/sshd_config.d/99-awboot-ssh.conf"
sudo -n chown -R 0:0 "$DEPLOY/etc/NetworkManager/system-connections" "$DEPLOY/etc/ssh/sshd_config.d/99-awboot-ssh.conf" "$VAR/lib/tailscale" "$VAR/roothome/.ssh"

# First-boot SELinux relabel unit so copied NM/Tailscale/SSH trees work under SELinux enforcing
sudo -n tee "$DEPLOY/etc/systemd/system/awboot-firstboot-relabel.service" >/dev/null <<'UNIT'
[Unit]
Description=awboot first-boot SELinux relabel for carried-over network/mesh/ssh state
DefaultDependencies=no
Before=NetworkManager.service tailscaled.service sshd.service
ConditionPathExists=!/var/lib/awboot-relabel.done

[Service]
Type=oneshot
ExecStart=/sbin/restorecon -RF /etc/NetworkManager/system-connections /var/lib/tailscale /var/roothome/.ssh
ExecStartPost=/usr/bin/touch /var/lib/awboot-relabel.done
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
UNIT
sudo -n ln -sf ../awboot-firstboot-relabel.service "$DEPLOY/etc/systemd/system/multi-user.target.wants/awboot-firstboot-relabel.service"

echo "AWBOOT_REIMAGE_STAGED_OK deploy=$DEPLOY sb=$SB_STATE"
if [ "$REBOOT" = "1" ]; then
  sudo -n nohup sh -c 'sleep 2 && systemctl reboot' >/dev/null 2>&1 &
  echo "AWBOOT_REBOOT_TRIGGERED"
fi
"""
    )


def run_remote_reimage(spec: ReimageSpec, *, timeout: int = 900) -> Dict[str, Any]:
    """Execute preflight or apply on a remote host via SSH."""
    if not spec.ssh_target or spec.ssh_target.strip().startswith("-"):
        raise ValueError(f"invalid ssh_target: {spec.ssh_target!r}")
    script = build_remote_reimage_script(spec)
    cmd: List[str] = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10"]
    if spec.ssh_key:
        cmd += ["-i", spec.ssh_key]
    cmd += ["--", spec.ssh_target, "bash", "-s"]
    try:
        proc = subprocess.run(
            cmd,
            input=script,
            text=True,
            encoding="utf-8",
            errors="replace",
            capture_output=True,
            timeout=timeout,
            check=False,
        )
    except (subprocess.TimeoutExpired, OSError) as exc:
        return {
            "ok": False,
            "returncode": -1,
            "dry_run": spec.dry_run,
            "ssh_target": spec.ssh_target,
            "image": spec.image,
            "secure_boot_warning": "",
            "stdout": "",
            "stderr": str(exc),
        }
    sb_warning = ""
    if "SecureBoot enabled" in proc.stdout:
        sb_warning = (
            "Target reports SecureBoot enabled: vendor UEFI DB (e.g. NVIDIA/Canonical on DGX Spark) "
            "may reject unsigned or third-party shims on reboot until Secure Boot is disabled in UEFI Setup "
            "or a MOK is enrolled."
        )
    return {
        "ok": proc.returncode == 0,
        "returncode": proc.returncode,
        "dry_run": spec.dry_run,
        "ssh_target": spec.ssh_target,
        "image": spec.image,
        "secure_boot_warning": sb_warning,
        "stdout": proc.stdout,
        "stderr": proc.stderr,
    }
