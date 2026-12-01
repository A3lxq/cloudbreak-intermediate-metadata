# VM / OVA -- Metadata

Guest OS: **Ubuntu Server 24.04 LTS** (official cloud image), via
QEMU/KVM + cloud-init (NoCloud). Native build -- the box's own four
real Flask services (`app.py`, `internal_health.py`, `imds.py`,
`secretsmgr.py`) run as four separate systemd services instead of
supervisord, no Docker anywhere, matching this box's own Dockerfile's
package list exactly (`python3`, `python3-venv`, `python3-pip`,
`openssh-server`, `sudo`, `nmap`, `iproute2`).

Flags are **static**, baked in once at provisioning time from a fixed
release secret (not a per-deployment secret like the Docker build
uses) -- every copy of the exported OVA has the same flags. The
release secret itself is never committed; `organizer/release-secret.txt`
(gitignored) holds it, and `organizer/verify.py` uses it to check
submissions.

The fake cloud instance metadata service (IMDS) needs the real
link-local address `169.254.169.254` added to the guest's own loopback
-- the Docker build needed `NET_ADMIN` for this because of container
network-namespace restrictions; a VM guest running as root has no such
restriction, so this is a plain `ip addr add`. That command alone
doesn't survive a reboot (unlike a container, rebuilt fresh every
start), so it's also wired in as the `imds` systemd service's own
`ExecStartPre` (with a `-` prefix so a service *restart*, which hits
"address already exists" since it's still on `lo` from the first add,
doesn't block the service from coming back up).

`verify.sh` proves the real SSRF chain end-to-end -- flags 3-6 are
fetched through the main app's own vulnerable `/fetch` proxy, never by
hitting the internal/IMDS/Secrets-Manager services directly (none of
them have a published port in the original Docker build either, so
going through the SSRF is the actual required path, not a shortcut
this script takes around it). The final privesc uses nmap's real
`--checkpoint-action`-style GTFOBins escape -- an `.nse` script's
`os.execute()` call runs as a side effect of nmap merely *loading* the
module, before it's rejected as an invalid script (missing an
`action` function) and exits non-zero regardless -- so a marker string
in stdout is the real success signal, not the exit code. That
escape's `.nse` content uses Lua's quote-free `[[...]]` long-bracket
string form rather than ordinary `"..."`/`'...'` quoting, since this
command already nests three levels of shell quoting (local -> the
outer provisioning SSH session -> the inner `sshpass`/`ssh` as
`svc-deploy`) and an ordinary Lua string's own quote characters would
collide with the outer shell quoting around it.

## Layout

```
vm/
    images/            base cloud image (downloaded, gitignored, large)
    cloud-init/        user-data.yaml, meta-data.yaml, network-config.yaml
                       (committed -- this IS the reproducible setup)
    seed/              generated cloud-init seed.img (gitignored)
    disks/             the VM's writable qcow2 disk (gitignored, large)
    keys/              build-only SSH keypair (gitignored -- never shared
                       with players; regenerate your own if rebuilding)
    scripts/
        box.sh                full build in one command (create -> boot
                               -> provision -> verify -> export -> OVA)
        create-disk.sh         build the disk + seed from the base image
        boot-vm.sh             start the VM (host-only networking)
        stop-vm.sh             clean shutdown
        provision.sh           (host) deploy the challenge via SSH
        remote-provision.sh    (runs inside the VM) actual setup logic --
                               a direct translation of this box's own
                               docker/entrypoint.sh + supervisord.conf,
                               no Docker involved
        verify.sh               proves all 10 flags work, over SSH, incl.
                               the real SSRF chain and the nmap GTFOBins
                               escape
        export-vm.sh            snapshot + flatten to a standalone qcow2
        export-ova.sh           package that into a standard OVA
```

## Build from source

```
cd vm
# put ubuntu-24.04-server-cloudimg-amd64.img in images/ first
# put your own ed25519 keypair in keys/ctfbuilder_ed25519[.pub],
# and reference the .pub in cloud-init/user-data.yaml
# generate a release secret: openssl rand -hex 32 > ../organizer/release-secret.txt
./scripts/box.sh
```

Or run the individual steps by hand (same sequence `box.sh` runs):
`create-disk.sh` -> `boot-vm.sh` -> `provision.sh` -> `verify.sh` ->
`export-vm.sh` -> `export-ova.sh`.

Before committing or uploading, run `../scripts/check-flag-leak.sh`
from the repo root to confirm no real flag value ever landed in the
tracked source tree.

## Using the pre-built OVA

Download the `.ova` from this repo's Releases page, then File > Import
Appliance in VirtualBox (or Open in VMware Workstation/Fusion). Power
it on and wait for boot (a minute or so) -- everything is already set
up, nothing to configure. Find its IP (depends on your chosen
networking mode) and browse to HTTP (5000) or SSH (22). The internal
services (5001, 8600, the IMDS) are deliberately unreachable except
via the main app's own SSRF, same as the original Docker build.

**This is an intentionally vulnerable machine. Import it only on an
isolated network.**
