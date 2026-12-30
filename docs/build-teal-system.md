## Installation & Development

This guide intentionally pins the build environment instead of supporting arbitrary kernel/Rust/bindgen combinations.
It has been verified with Ubuntu 24.04 LTS, Linux 6.8.12, LLVM/Clang 17, rustc 1.74.1, and bindgen-cli 0.65.1 installed via cargo.
Before building the kernel, run the following command from the top-level Linux kernel source tree.
The `O=../kernel_build_v6.8` option points to the external kernel build output directory.

```bash
cd ~/linux-6.8.12/
make LLVM=-17 O=../kernel_build_v6.8 rustavailable
```

If `make rustavailable` fails, treat the environment as unsupported for this quick install guide. Do not continue by mixing arbitrary Rust or bindgen versions; use the verified environment or prepare a separate build adaptation.

## Quick Install

TEAL is implemented as an experimental Linux Security Module (LSM) integrated into a custom Linux kernel build. This document describes a source-tree build for development and evaluation, not an out-of-tree DKMS installation.

### 1 Prerequisites

* OS: Ubuntu 24.04 LTS
* Kernel source: Linux 6.8.12
* Rust: version required by `scripts/min-tool-version.sh rustc` for the selected kernel
* LLVM/Clang: LLVM 17 / Clang 17
* SSH Server: OpenSSH Server (strongly recommended for remote administration, testing, and system recovery)
* Required packages:
  `build-essential`, `bc`, `bison`, `flex`, `libssl-dev`, `libelf-dev`, `dwarves`, `clang-17`, `llvm-17`, `lld-17`, `rustup`, `curl`, `wget`, `git`, `openssh-server`

### 2 Installation

The installation commands below target a fresh evaluation host. On an existing TEAL installation, source checkout and compilation may be performed separately, but do not install replacement kernels, binaries, PAM modules, service units or active configuration before completing the applicable authorized change and maintenance procedure in the [Operational Guide](./operational-guide-poc.md), sections 8.1 and 9. Qualify the exact release in a separate environment first.

First, install the necessary build tools (excluding Rust):

```bash
sudo apt update
sudo apt install -y \
    build-essential \
    bc \
    bison \
    flex \
    libssl-dev \
    libelf-dev \
    libncurses-dev \
    dwarves \
    clang-17 \
    llvm-17 \
    lld-17 \
    libclang-17-dev \
    curl \
    wget \
    git \
    xz-utils \
    rsync \
    cpio \
    jq \
    ripgrep \
    pkg-config \
    libtss2-dev \
    libpam0g-dev
```

Next, install rustup via the official installer to manage the Rust toolchain. When prompted, choose "1) Proceed with installation (default)".

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
. "$HOME/.cargo/env"
rustup install stable
rustup default stable
cargo install bindgen-cli --version 0.65.1 --locked
```

Clone the repository:

```bash
cd ~
git clone https://github.com/toshiyuki-igarashi/TEAL.git
```

Download the Linux kernel source and copy the TEAL LSM components into the tree:

```bash
cd ~
# Download and extract Linux v6.8.12 source
wget https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-6.8.12.tar.xz
tar -xf linux-6.8.12.tar.xz

# Copy TEAL modules to the kernel tree
cp -r ~/TEAL/kernel/security/teal ~/linux-6.8.12/security/
cp -r ~/TEAL/kernel/include/linux ~/linux-6.8.12/include/

cd ~/linux-6.8.12/
```

Register TEAL with the kernel build system (Kbuild):

* Edit and append to **`security/Kconfig`**:
  `source "security/teal/Kconfig"`
* Edit and append to the LSM list in **`security/Makefile`**:
  `obj-$(CONFIG_SECURITY_TEAL) += teal/`

Force the Rust version to `1.74.1` for **both the source and external build directories**. The C compiler will use **LLVM 17** to match the Rust backend.

```bash
# Verify and pin the required Rust version (1.74.1)
cd ~/linux-6.8.12
rustup override set $(scripts/min-tool-version.sh rustc)
rustup component add rust-src

# Set the version for the external build directory
mkdir ../kernel_build_v6.8
cd ../kernel_build_v6.8
rustup override set 1.74.1
```

Enable Rust and TEAL support via the configuration script:

```bash
cd ~/linux-6.8.12

# Generate default configuration
make LLVM=-17 O=../kernel_build_v6.8 defconfig

# Enable Rust and TEAL
./scripts/config --file ../kernel_build_v6.8/.config --enable CONFIG_RUST
./scripts/config --file ../kernel_build_v6.8/.config --enable CONFIG_SECURITY_TEAL
make LLVM=-17 O=../kernel_build_v6.8 olddefconfig
```

Enable TEAL in the LSM Initialization List

Check the generated kernel configuration and make sure that `teal` is included in `CONFIG_LSM`:

```bash
grep '^CONFIG_LSM=' ../kernel_build_v6.8/.config
```

The value should include `teal` exactly once, for example:

```text
CONFIG_LSM="landlock,lockdown,yama,integrity,apparmor,bpf,teal"
```

If `teal` is missing, edit `../kernel_build_v6.8/.config` manually and append `teal` to the comma-separated list. Do not add it more than once.

Launch the menu configuration tool from the source directory to configure additional required kernel options:

```bash
cd ~/linux-6.8.12
make LLVM=-17 O=../kernel_build_v6.8 menuconfig
```

#### Enabling Required Security Options

Within the `menuconfig` interface (you can press the `/` key to search for specific items):

1. Select **`Security options`**.
2. Verify that **`Enable different security models`** (or direct `CONFIG_SECURITY` related entries) is enabled.
3. Locate **`Security hooks for pathname based access control`** (which corresponds to `CONFIG_SECURITY_PATH`) and enable it by ensuring it is marked as `[*]` or `<*>`.

#### TPM 2.0 Support (Required for TPM-Based TEAL Experiments)

TPM support is **optional for the basic TEAL LSM build**, but **required** for experiments involving TPM PCRs, sealing, and the planned Trusted Process bootstrap. The following configuration was tested on Ubuntu 24.04.5 LTS with the custom Linux 6.8.12 kernel and a QEMU/KVM guest using an emulated TPM 2.0 CRB device.

**Kernel configuration**

Under `make LLVM=-17 O=../kernel_build_v6.8 menuconfig`, navigate to **Device Drivers → Character devices → TPM Hardware Support**, and enable the following options as built-ins (`y`):

| Kconfig option | Setting | Purpose |
| --- | --- | --- |
| `CONFIG_TCG_TPM` | `y` | TPM subsystem; required |
| `CONFIG_TCG_CRB` | `y` | TPM 2.0 Command Response Buffer driver; required for the `tpm-crb` VM device |
| `CONFIG_TCG_TIS` | `y` | TPM FIFO/TIS driver; optional for the present CRB VM, useful for compatibility |
| `CONFIG_TCG_TIS_CORE` | `y` | Core TIS support, automatically selected by `CONFIG_TCG_TIS` |
| `CONFIG_HW_RANDOM_TPM` | `y` | TPM hardware-random interface; optional |

The verified build also used `CONFIG_ACPI=y` and `CONFIG_HW_RANDOM=y`, required for the corresponding CRB/random options. Only `CONFIG_TCG_TPM=y` and `CONFIG_TCG_CRB=y` are essential for the current CRB-based guest configuration.

To configure the external build directory without navigating `menuconfig`:

```bash
cd ~/linux-6.8.12
./scripts/config --file ../kernel_build_v6.8/.config --enable TCG_TPM
./scripts/config --file ../kernel_build_v6.8/.config --enable TCG_CRB
./scripts/config --file ../kernel_build_v6.8/.config --enable TCG_TIS
./scripts/config --file ../kernel_build_v6.8/.config --enable HW_RANDOM_TPM
make LLVM=-17 O=../kernel_build_v6.8 olddefconfig

grep -E '^CONFIG_(ACPI|HW_RANDOM|TCG_TPM|TCG_CRB|TCG_TIS|TCG_TIS_CORE|HW_RANDOM_TPM)=' \
    ../kernel_build_v6.8/.config
```

> **Build-directory note:** All changes must target `../kernel_build_v6.8/.config`, because this guide builds the kernel with `O=../kernel_build_v6.8`. Changing only the source tree's `.config` has no effect on this external build.

For QEMU/KVM development guests, see **Appendix G: QEMU/KVM and libvirt guest configuration (development VM only)** for virtual TPM setup and verification.

### Optional: Enable Lock Debugging (Development Only)

When building a kernel for TEAL development and debugging, enable lock dependency checking to detect potential deadlocks, incorrect lock ordering, and other locking issues.

In `make menuconfig`:

1. Select **`Kernel hacking`**.
2. Select **`Lock Debugging (spinlocks, mutexes, etc...)`**.
3. Enable **`Lock debugging: prove locking correctness`** (`CONFIG_PROVE_LOCKING`) by setting it to `[*]`.

This option requires `CONFIG_DEBUG_KERNEL=y` and `CONFIG_LOCK_DEBUGGING_SUPPORT=y`. Enabling `CONFIG_PROVE_LOCKING` also enables related lock debugging features, including `LOCKDEP`, `DEBUG_SPINLOCK`, and `DEBUG_MUTEXES`.

**Note:** This option is recommended only for development and debugging builds, as it introduces runtime overhead. For production use and performance benchmarking, leave `CONFIG_PROVE_LOCKING` disabled (`n`).

Save your changes and exit the interface. When executing the build, ensure that you accept the default values for any unconfigured option prompts.

```bash
# Example: choose a distinct suffix for this build.
./scripts/config --file ../kernel_build_v6.8/.config --set-str LOCALVERSION "-teal-eval1"
LIBCLANG_PATH=/usr/lib/llvm-17/lib make LLVM=-17 O=../kernel_build_v6.8 olddefconfig
make LLVM=-17 O=../kernel_build_v6.8 rustavailable
make -s LLVM=-17 O=../kernel_build_v6.8 kernelrelease

# Final build using LLVM 17
LIBCLANG_PATH=/usr/lib/llvm-17/lib make LLVM=-17 O=../kernel_build_v6.8 -j$(nproc)
make -s LLVM=-17 O=../kernel_build_v6.8 kernelrelease
cat ../kernel_build_v6.8/include/generated/utsrelease.h
```

#### Install Kernel and Modules

Use the actual reported kernelrelease, not the source directory name, to identify the build. Verify that the release is distinct from installed fallback kernels before installation. Check the corresponding vmlinuz, initrd and modules directory after installation; retain a known-good boot entry. Install the compiled kernel and modules, then update the GRUB bootloader.

```bash
# Install modules
# Using LLVM=17 ensures consistency with the build environment
sudo make LLVM=-17 O=../kernel_build_v6.8 modules_install

# Install kernel
sudo make LLVM=-17 O=../kernel_build_v6.8 install

# Update GRUB to recognize the new kernel
sudo update-grub
```

#### Build and Install the `teald` Daemon

```bash
cd ~/TEAL/src

# Use the qualified user-space toolchain (separate from the kernel Rust toolchain).
rustup show active-toolchain
rustc --version
cargo --version
git rev-parse HEAD
cargo build --locked --release

# Deploy binaries with correct ownership (root) and permissions (755)
sudo install -o root -g root -m 0755 target/release/libpam_teal.so /lib/x86_64-linux-gnu/security/pam_teal.so
sudo install -o root -g root -m 0755 target/release/teald /usr/local/sbin/
sudo install -o root -g root -m 0755 target/release/teal-cli /usr/local/bin/
sudo install -o root -g root -m 0755 target/release/teal-logview /usr/local/bin/
sudo install -o root -g root -m 0755 target/release/teal-bench /usr/local/bin/
```

#### Prepare Accounts and Install the Reference Configuration

These instructions are for a **fresh, isolated Ubuntu 24.04 evaluation installation**, not an existing TEAL policy tree. Start in AUDIT. For policy semantics, target adaptation and production readiness, see [Operational Guide](./operational-guide-poc.md).

##### 1. Prepare accounts and groups

Use separate human accounts for TEAL administration (`tealadmin`) and approval (`tealofficer` in this guide; the reference VM used `toshiyuki`). Use an existing trusted sudo-capable account for OS administration (the VM used `sysadmin`). Root is `system_admin`, not `admin`. Do not grant sudo merely to enable TEAL administration or approval.

```bash
sudo apt install -y acl vim less openssh-server
getent group teal >/dev/null || sudo groupadd --system teal
getent group teal-review >/dev/null || sudo groupadd --system teal-review
id tealadmin >/dev/null 2>&1 || sudo adduser tealadmin
id tealofficer >/dev/null 2>&1 || sudo adduser tealofficer
sudo usermod -aG teal-review tealadmin
sudo usermod -aG teal-review tealofficer
id tealadmin; id tealofficer
```

If using existing accounts, substitute their names throughout. Group membership takes effect on a new login. For optional mail delivery, create the dedicated account before adapting the mailer UID:

```bash
getent group teal-mailer >/dev/null || sudo groupadd --system teal-mailer
id teal-mailer >/dev/null 2>&1 || sudo useradd --system --gid teal-mailer --no-create-home --shell /usr/sbin/nologin teal-mailer
id teal-mailer
```

Run these commands only if enabling notifications. The mailer must not belong to teal or teal-review.

##### 2. Copy and adapt the reference files

```bash
cd ~/TEAL
umask 077
WORK=$(mktemp -d "$HOME/teal-config.XXXXXXXX")
cp -r examples/teal.d/. "$WORK/"
printf 'Working configuration: %s\n' "$WORK"
id -u tealadmin; id -u tealofficer
ls -l /boot/vmlinuz-* /boot/initrd.img-*
readlink -f /usr/bin/bash /usr/bin/vi /usr/bin/less /usr/sbin/sshd
```

Edit the working copies using the actual account IDs and installed paths:

| File | Minimum adaptation |
| --- | --- |
| roles.json | Map actual admin and security_officer UIDs, review other assignments and unknown-user handling. Keep root as system_admin. Avoid duplicate UID entries. |
| management.json | Verify role separation, initiator roles, MPA threshold and availability of the approver. Retain STOP, POLICY_UPDATE and FLUSH protection. Review the explicit guard_verify control (non-root admin/officer, no MPA) and shutdown control (non-root admin, independent non-root MPA approver). Obtain a feasible quorum and verified login contexts; do not add root to these roles. |
| policies/*.json | Use a consistent system_type. This reference is server; workstation requires GUI policy adaptation before ENFORCE. Review all program paths, UID selectors and origin_applet constraints. |
| 00-teal-core.json | Match actual shell, editor, pager and TEAL installation paths. |
| 10-platform-trust.json | Match actual kernel/initrd, PAM, SSH, sudo and systemd paths. |
| bundle.json | Keep the tested order; if mailer is not installed, remove 40-security-notification.json from the array. |
| 40-security-notification.json | If mailer is installed, set its actual UID. Otherwise omit the file from installation. |
| mailer.json | Optional: set actual SMTP host, port, sender and recipient; retain systemd credential references. |
| ai.json | Optional: leave enabled=false for the basic installation. See Appendix D for AI setup; it is not a bundle policy file. |

For example, edit `"$WORK/roles.json"` and `"$WORK/policies/10-platform-trust.json"` with your editor. See the Operational Guide for detailed decisions. Do not treat JSON syntax checks as a complete policy validation. First qualify the adapted configuration in a separate representative environment using the AUDIT and ENFORCE checks in the Operational Guide, sections 9–10. Existing installations must use the normal staged policy update, not these installation commands.

##### 3. Install the reviewed configuration (fresh installation only)

If `/etc/teal.d` already exists, stop here and use the Operational Guide's policy update procedure instead. Run the following in the same shell as the previous step, after reviewing the working copies. This installs only the policy files listed in the bundle, not README files or private credentials.

```bash
(
    set -euo pipefail
    if sudo test -e /etc/teal.d || sudo test -L /etc/teal.d; then
        printf '%s\n' 'Existing configuration: use the authorized update procedure.' >&2
        exit 1
    fi
    for f in "$WORK"/*.json "$WORK"/policies/*.json; do jq -e . "$f" >/dev/null; done
    policy_files=$(jq -er '.policy_files | if type == "array" and length > 0 and all(.[]; type == "string" and test("^[A-Za-z0-9_-]+[.]json$")) then .[] else error("invalid policy_files") end' "$WORK/bundle.json")
    while IFS= read -r n; do
        [[ "$n" =~ ^[A-Za-z0-9_-]+\.json$ ]]
        test -f "$WORK/policies/$n"
    done <<< "$policy_files"
    sudo install -d -o root -g teal -m 0750 /etc/teal.d /etc/teal.d/policies
    sudo install -o root -g teal -m 0640 "$WORK"/{bundle,roles,management}.json /etc/teal.d/
    while IFS= read -r n; do
        sudo install -o root -g teal -m 0640 "$WORK/policies/$n" /etc/teal.d/policies/
    done <<< "$policy_files"
    for d in /etc/teal.d /etc/teal.d/policies; do
        sudo setfacl --set 'u::rwx,u:tealadmin:r-x,g::r-x,g:teal-review:r-x,m::r-x,o::---,d:u::rwx,d:u:tealadmin:r-x,d:g::r-x,d:g:teal-review:r-x,d:m::r-x,d:o::---' "$d"
    done
    for f in /etc/teal.d/{bundle,roles,management}.json /etc/teal.d/policies/*.json; do
        sudo setfacl --set 'u::rw-,u:tealadmin:r--,g::r--,g:teal-review:r--,m::r--,o::---' "$f"
    done
    sudo install -d -o root -g root -m 0750 /var/log/teal /var/lib/teal/epochs /var/lib/teal/notifications
)
```

If any command fails, resolve it before starting teald. Verify `getfacl /etc/teal.d /etc/teal.d/roles.json`. Optional mailer configuration is installed separately with its narrow ACL, not with a recursive permission change. `stage-init` creates the staging tree later; do not create it manually.

##### 4. Configure PAM login-session tracking

Keep a working console and recovery session. Back up the PAM files before editing. In `/etc/pam.d/sshd` and `/etc/pam.d/login`, verify that an active `session required pam_loginuid.so` precedes the common-session include; if missing, add it with `sudoedit`. For LightDM workstation evaluation, do the same in `/etc/pam.d/lightdm` before common-session. Do not enable autologin as a substitute for a verified session.

```bash
sudo cp -a /etc/pam.d /root/pam.d-before-teal-$(date +%Y%m%d-%H%M%S)
sudo grep -nE 'pam_loginuid|common-session' /etc/pam.d/{sshd,login}
sudoedit /etc/pam.d/sshd /etc/pam.d/login
sudoedit /etc/pam.d/common-session /etc/pam.d/common-auth
```

Add exactly one active `session optional pam_teal.so` to common-session and one active `auth optional pam_teal.so` to common-auth (retain the distribution's existing PAM order and controls). The supported registration services are sshd, login and lightdm; sudo, su and systemd-user do not register or revoke login sessions. Verify the active entries before proceeding. New login sessions must be established after teald is READY.

#### Create a systemd Service for `teald`

Install the basic daemon unit from the repository (this unit does not configure optional AI credentials). These installation commands are for a fresh installation; for an existing deployment, first follow the authorized maintenance procedure in [Operational Guide section 8.1](./operational-guide-poc.md#81-planned-maintenance-and-authorized-teald-shutdown).

```bash
cd ~/TEAL
sudo systemd-analyze verify examples/systemd/teald.service
sudo install -o root -g root -m 0644 examples/systemd/teald.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl cat teald.service
sudo systemctl show teald.service \
    -p LoadState -p FragmentPath -p DropInPaths -p Restart \
    -p RestartUSec -p SuccessExitStatus -p RestartPreventExitStatus -p TimeoutStopUSec
```

The managed Supervisor is the normal daemon path from C5c5f2f. Use a matching daemon/CLI and compatible kernel/READY protocol; use the corrected C5c6 implementation (including the TX lifetime and Guard operation-mask fixes) or later qualified versions. Preserve site-specific credentials and necessary local overrides during approved maintenance. Inspect the effective unit, not just the repository template. The example uses Restart=always, RestartSec=2s, SuccessExitStatus=42, RestartPreventExitStatus=42, and TimeoutStopSec=45s (30-second Supervisor budget plus margin). C5c6 verified the configured unit in the test VM. Only MPA-authorized and complete shutdown returns 42; an explicit systemd stop remains an OS operation, not a signed TEAL shutdown. Do not configure an automatic STOP command in the unit.

For the first installation, defer enabling automatic startup until the correct kernel has booted and the startup and policy validation procedures have succeeded. This permits a controlled first start. Do not start teald on the old kernel. For an existing enabled service, assume it can start automatically at the next OS boot, and maintain the trusted maintenance network restrictions accordingly. Follow section 3 for initial startup.

#### Optional: Install Security Alert Notification Service

For a fresh installation, complete these steps **before starting teald**. If notification delivery is not required, skip this section. The verified guest has no `notifications.json`; do not create one for this procedure. For an existing installation, use the approved configuration update procedure in the Operational Guide rather than directly replacing protected configuration files.

1. Ensure the dedicated `teal-mailer` account exists and the working bundle contains `40-security-notification.json` with its actual UID. The account needs no administrative role or supplemental TEAL group.
2. Edit the working `mailer.json` (the sender and recipient in the example are placeholders). Keep credentials outside JSON. Check the installed policy and config before enabling the socket.

```bash
cd ~/TEAL/src
sudo install -o root -g root -m 0755 target/release/teal-mailer /usr/local/sbin/
# WORK is the working directory created in step 2 above.
jq -e . "$WORK/mailer.json" >/dev/null
sudo install -o root -g teal -m 0640 "$WORK/mailer.json" /etc/teal.d/mailer.json
sudo setfacl -m u:teal-mailer:--x /etc/teal.d
sudo setfacl --set 'u::rw-,u:teal-mailer:r--,u:tealadmin:r--,g::r--,g:teal-review:r--,m::r--,o::---' /etc/teal.d/mailer.json
sudo -u teal-mailer test -r /etc/teal.d/mailer.json
sudo -u teal-mailer test ! -r /etc/teal.d/roles.json
sudo getfacl /etc/teal.d /etc/teal.d/mailer.json
```

3. Create both encrypted SMTP credentials using Appendix E, steps 1–4. Install the provided socket and service units, which already include the credential directives.

```bash
cd ~/TEAL
sudo install -o root -g root -m 0644 examples/systemd/teal-mailer.service examples/systemd/teal-mailer.socket /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable teal-mailer.socket
```

The socket is activated by systemd at boot. Do not enable the mailer service itself; the listening socket starts it on demand. After booting the TEAL kernel, check `sudo systemctl status teal-mailer.socket --no-pager` before testing notifications. For delivery verification, bounded queue/recovery behavior and handling permanently undelivered notifications see Operational Guide sections 11.4–11.7. SMTP errors must not change access-control decisions; SMTP acceptance is not proof of final mailbox delivery.

#### Kernel Switch & Boot Preparation

Before starting the daemon, you must boot into the newly compiled TEAL kernel.

**1. Secure Boot Considerations**
If UEFI Secure Boot is enabled, use a qualified signing and key enrollment procedure for the actual kernel and modules (see Appendix C). Disabling Secure Boot weakens the boot trust boundary and is acceptable only for an explicitly isolated experiment, not as a production installation or recovery step.

**2. GRUB Configuration (`/etc/default/grub`)**
For an isolated TEAL-only experiment and easy fallback to the stock kernel, update your GRUB configuration. Do not disable other LSMs on a production system merely to install TEAL; the QEMU reference was tested with multiple LSMs active. *(The historical example is [examples/default/grub](../examples/default/grub); adapt it to your intended LSM set rather than copying it verbatim.)*

Modify `/etc/default/grub` to include:

```text
# Display the boot menu for easy fallback
GRUB_TIMEOUT_STYLE=menu
GRUB_TIMEOUT=5

# Isolate TEAL as the only active LSM
GRUB_CMDLINE_LINUX_DEFAULT="quiet splash lsm=teal"
```

After editing, apply the changes:

```bash
sudo update-grub
```

**3. Advanced Example Policies (Log Storm Prevention)**
For policy examples, see [policy-examples.md](./policy-examples.md) and the [reference bundle](../examples/teal.d/bundle.json). Review the exact scope of `silent_io`, inheritance and directory preloading; do not broaden authorization to reduce log volume. Qualify performance and negative authorization cases separately.

**4. Reboot the System**
For a fresh installation, reboot and select the newly compiled TEAL kernel from the GRUB menu. For an existing TEAL installation, complete the planned maintenance and authorized SHUTDOWN procedure in the Operational Guide before an intended reboot; keep the recovery console and independent network restrictions. Verify that boot assets for the selected kernel are covered by the reviewed policy, not just those of a previous release.

```bash
sudo reboot
```

### 3 Starting the Daemon

This section describes the controlled first start on a newly booted TEAL kernel. For daemon-only recovery or a planned maintenance restart, also follow the Operational Guide section 8.1. Keep the independent recovery console and maintenance network restrictions until validation is complete.

As the trusted OS operator, check the actual boot and active security modules:

```bash
uname -r
cat /sys/kernel/security/lsm
cat /proc/sys/kernel/random/boot_id
sudo systemctl status teald.service --no-pager
```

Confirm that the intended TEAL kernel is running, the LSM list includes teal, and the reference policy has been adapted to the actual kernel/initrd and executable paths. Verify the deployed daemon/CLI binary versions and effective teald.service against the qualified configuration. If the service is already running (for example after reboot with an enabled unit), do not launch a second teald.

If inactive and there is no unresolved failure, start the daemon:

```bash
sudo systemctl start teald.service
sudo systemctl status teald.service --no-pager
sudo journalctl -u teald.service -b --no-pager
```

Confirm the current invocation's DAEMON_READY ACK and DAEMON_READY confirmed, managed workers ready (C5C5F2_MANAGED_WORKERS_READY), and successful initialization. On a fresh boot, wait for the startup log storm to settle and the daemon to transition from DRAIN to AUDIT. A successful systemctl start, or a listening socket alone, is not proof of readiness.

After READY, log in again directly as the TEAL administrator and security officer. Use existing BLS keys or generate keys only for a new identity as described in the Operational Guide, then register if necessary. As an authorized administrator or officer, run:

```bash
set -o pipefail
teal-cli status --wait-settle --timeout 120
teal-cli status
teal-cli guard-verify | jq 'del(.manifest.entries)'
teal-cli list
```

The wait-settle command checks Netlink buffer usage; it is a supplementary check, not a replacement for READY, mode, Epoch, Guard and journal checks. Apply all readiness checks in Operational Guide section 8. For a fresh boot expect AUDIT, matching epochs, verified Guard and no unexplained failure. In the isolated validation environment, perform START only after the AUDIT checks in Operational Guide section 10 pass, and then conduct the ENFORCE tests there. On production, issue START only after that separate qualification and the deployment checks pass. For an AUDIT maintenance restart, confirm the same mode; for a daemon-only reconnect to an ENFORCE kernel, expect ENFORCE and verification of the previous committed Guard before the new epoch becomes operational. A Guard mismatch can prevent recovery; investigate without weakening protection. Epoch values can repeat across OS boots, so retain the boot identity with the logs.

For the C5e diagnostic build, run the following as an authorized registered management user after READY (and again after the tested mode transition):

```bash
teal-cli info-health | jq '{status, schema_version, fresh, sampling_status, sampling_reason, freshness_reasons, current_epoch, skipped_busy}'
```

The Supervisor normally samples every 10 seconds. Allow time for a baseline and a subsequent valid sample; check fresh and the actual sampling status rather than assuming command success proves audit health. INFO_STATUS is an optional schema-v1 diagnostic on READY v8; an older kernel may report unavailable without a protocol mismatch. For a deployment requiring INFO accounting, investigate unavailable/stale results before accepting that diagnostic feature. Use the Operational Guide's INFO event accounting section to interpret counters, pending work and write/synchronization results. C5e KUnit execution requires a separate KUnit-enabled test configuration; a successful normal kernel build with CONFIG_KUNIT unset does not execute those tests.

After qualifying the configuration, enable startup on boot if that is the approved service policy:

```bash
sudo systemctl enable teald.service
systemctl is-enabled teald.service
```

Enabling startup is not an MPA shutdown bypass: the unit's exit 42 behavior applies to automatic restart after the current process terminates, not activation at a later OS boot. If startup fails or validation does not pass, retain maintenance restrictions and use the recovery procedure. Do not start normal workloads merely because systemd reports active/running.

#### Optional: Build Alloy-based Policy Verifier

```bash
cd ~/TEAL/src/alloy-cli
wget https://github.com/AlloyTools/org.alloytools.alloy/releases/download/v6.2.0/org.alloytools.alloy.dist.jar -O alloy.jar

# Compile using the downloaded alloy.jar
javac -cp alloy.jar AlloyCli.java

# Create the executable wrapper JAR
jar cvfm alloy-cli.jar manifest.txt AlloyCli*.class

# Set up local library and copy files
mkdir -p $HOME/.local/lib/teal
cp alloy-cli.jar alloy.jar $HOME/.local/lib/teal/

# Persist the environment variable
if ! grep -q "TEAL_ALLOY_JAR" ~/.bashrc; then
  echo 'export TEAL_ALLOY_JAR="$HOME/.local/lib/teal/alloy-cli.jar"' >> ~/.bashrc
  source ~/.bashrc
fi
```

---

### Appendix: Advanced Configuration & Troubleshooting

#### A. Kernel Pinning (Preventing Overwrites)

To prevent the OS package manager (`apt`) from automatically overriding your default boot entry with a standard distribution kernel update, configure GRUB to remember your last kernel choice:

```text
# In /etc/default/grub
GRUB_DEFAULT=saved
GRUB_SAVEDEFAULT=true
```

*(Run `sudo update-grub` after modifying).*

#### B. Log Rotation

TEAL can generate significant audit volume in both AUDIT and ENFORCE. Establish deployment-specific capacity, retention and authorized archival before enabling automated rotation. See Operational Guide section 11.1.2. The managed audit writer keeps an open file descriptor, periodically synchronizes it and handles SIGHUP by synchronizing the old file before reopening the active path. SIGHUP is a rotation request, not a shutdown, policy update or MPA operation.

The following is an illustrative configuration for the systemd-managed reference daemon, **not a qualified production retention policy**. Adapt retention, ownership, permissions and ACLs to the verified deployment. Do not apply to an existing log tree without checking evidence preservation and TEAL authorization for logrotate, compression, rename, create and expiration/unlink. Use the authorized configuration/maintenance procedure for changes; never relax protection simply to make rotation pass.

Example `/etc/logrotate.d/teal` for the primary audit log:

```text
/var/log/teal/audit.jsonl {
    daily
    rotate 7
    compress
    delaycompress
    missingok
    notifempty
    create 0640 root root
    sharedscripts
    postrotate
        if /usr/bin/systemctl is-active --quiet teald.service; then
            /usr/bin/systemctl kill --kill-who=main --signal=HUP teald.service
        fi
    endscript
}
```

The example targets the managed service's main process, rather than signaling all processes named teald or hiding signal delivery errors. A successful signal request does not confirm successful reopen. Do not use copytruncate: it can lose concurrent evidence. The AI results file uses a separate append-and-sync path without a persistent writer; qualify its own archival/rotation procedure if AI is enabled. Do not assume audit SIGHUP covers it. Likewise, do not include notification recovery files in logrotate.

First inspect the effective timer, status and dry run:

```bash
sudo systemctl status logrotate.timer --no-pager
sudo systemctl status logrotate.service --no-pager
sudo logrotate --debug /etc/logrotate.conf
sudo journalctl -u logrotate.service -u teald.service -b --no-pager
df -h /var/log/teal /var/lib/teal
sudo ls -li /var/log/teal
```

An inactive oneshot logrotate service between runs is normal; check its timer, last execution and result. Debug checks configuration, not the actual authorization or ability to rotate. In a separate representative environment, test an actual rotation of disposable audit evidence under AUDIT and then ENFORCE under the intended timer/service context. Check preserved old records, new file identity and permissions, SIGHUP received/reopening message, absence of rotation errors and new evidence in the active file. Confirm that the old segment is not still receiving writes before compression or removal. Failed sync or reopen can leave the old writer in use. Check retention expiration, compression, disk headroom, all required OS/TEAL permissions and the service result; avoid forced global rotation in production. Do not erase or truncate evidence to recover from a failed rotation.

No automatic boot-ID field or boot-boundary rotation is implied by this example. Keep boot identity and time provenance separately when archiving; preserve all relevant segments before any authorized deletion. A rotation policy must be validated against the actual deployment, including the protection of archived files and any investigation hold.

#### C. Kernel Signing with Machine Owner Key (MOK)

This historical MOK example covers kernel image signing and enrollment, not a complete module-signing or verified-boot deployment. Qualify your distribution-specific boot chain, module signatures and trust configuration independently before use. Reuse an existing trusted signing key when appropriate; do not regenerate or expose it merely because the kernel release changed.

**Step 1: Generate and Import the MOK**

```bash
# New signing identity only, in a private directory; protect the key.
umask 077
# 1. Create the private key (MOK.priv) and PEM certificate (MOK.pem)
openssl req -new -x509 -newkey rsa:2048 -keyout MOK.priv -out MOK.pem -nodes -days 3650 -subj "/CN=TEAL Verification Key/"

# 2. Generate DER format (MOK.der) from PEM to import into mokutil
openssl x509 -in MOK.pem -outform DER -out MOK.der

# 3. Sign the actual new kernel image (using PEM); never use the running
# kernel's release by default. Replace the example with kernelrelease.
KREL=6.8.12-teal-eval1
sudo sbsign --key MOK.priv --cert MOK.pem "/boot/vmlinuz-$KREL" --output "vmlinuz-$KREL.signed"
sbverify --cert MOK.pem "vmlinuz-$KREL.signed"
# After successful verification, retain the original in a protected backup
# and install the signed image through the qualified maintenance procedure.

# 4. Schedule the key for enrollment in UEFI (using DER)
sudo mokutil --import MOK.der
```

When executing `mokutil`, you will be prompted for passwords in two distinct stages.

* **Stage 1: `[sudo] password for <user>:**`

* **What to enter:** Your standard Ubuntu (Xubuntu) **login password**.

* **Reason:** Required to execute the command with administrator (root) privileges.

* **Stage 2: `input password:` and `Confirm password:**`

* **What to enter:** A **new, temporary password** of your choosing.

* **Reason:** This one-time password is used to verify your identity on the "MOK manager" (blue screen) that appears right after rebooting, before the OS boots. You must enter it twice.

> **Crucial Warning for the MOK Password (Stage 2)**
> The UEFI screen (blue screen) after reboot frequently defaults to a "US (English) layout". If you use symbols like `@` or `_` assuming a JIS (Japanese) layout, you may be unable to type them correctly, resulting in authentication failure.
> **Recommendation:** Choose a strong, unique temporary enrollment password that can be entered reliably on the firmware keyboard layout. Do not reuse an account password or publish the enrollment password.

**Step 2: Reboot and Enroll the Key in UEFI**

Upon restarting the PC, before the OS (GRUB) boots, a blue screen titled **"Perform MOK management"** will appear.

1. Select **`Enroll MOK`**. *(Note: Do not select `Continue boot`, or the menu will disappear).*
2. Select **`View key 0`** to inspect the key details if desired, then select **`Continue`** to proceed.
3. When prompted with **`Enroll the key(s)?`**, select **`Yes`**.
4. When **`Password:`** appears, enter the **temporary password** you created in Stage 2, and press Enter.
   *(Note: As you type, the screen will remain completely blank without `*` characters, but your keystrokes are being registered).*
5. Finally, select **`Reboot`**.

#### D. Optional AI Interface and Ollama Setup

##### D.1 Common AI configuration (all providers)

AI analysis is optional and advisory. Qualify the basic installation in AUDIT before adding AI. For an existing installation, use the staged update and authorized maintenance procedure below. No AI provider or API key is needed for the basic deployment. The distributed `examples/teal.d/ai.json` is the supplied evaluation configuration, with `enabled: false`. Do not add it to `bundle.json`.

The following settings are examples from the supplied configuration, not a guarantee that a cloud model is currently available:

| Provider | Model in example | Timeout (seconds) |
| --- | --- | --- |
| ollama | qwen3:1.7b | 120 |
| groq | openai/gpt-oss-20b | 120 |
| gemini | gemini-3.8-flash | 120 |

The example selects gemini but is disabled. For the local Ollama experiment below, select `ollama` and keep the loopback endpoint `http://127.0.0.1:11434` unless a reviewed deployment requires otherwise.

Prepare a working copy of the AI configuration:

```bash
cd ~/TEAL
umask 077
AI_WORK=$(mktemp -d "$HOME/teal-ai.XXXXXXXX")
cp examples/teal.d/ai.json "$AI_WORK/ai.json"
```

The current source defines `AI_CONFIG_PATH` as `/etc/teal.d/ai.json` in `src/teald/src/ai/mod.rs`. Edit the working copy (`nano "$AI_WORK/ai.json"`) to select the provider and model; keep `enabled: false` until provider setup is complete. The Groq and Gemini adapters require `GROQ_API_KEY` and `GEMINI_API_KEY`, respectively, and reject missing or empty values. The current directory hash includes non-hidden JSON files recursively (excluding the active root staging directory), including ai.json when present. This is distinct from the Guard digest and does not mean the policy compiler validates AI settings or dynamically reloads the provider. Credentials and systemd drop-ins outside the tree are not included.

After provider setup and separate qualification, set `enabled` to true in the working copy and check its JSON syntax:

```bash
jq -e . "$AI_WORK/ai.json" >/dev/null
```

For a **fresh installation before the first daemon start**, install the reviewed configuration:

```bash
sudo install -o root -g teal -m 0640 "$AI_WORK/ai.json" /etc/teal.d/ai.json
sudo setfacl --set 'u::rw-,u:tealadmin:r--,g::r--,g:teal-review:r--,m::r--,o::---' /etc/teal.d/ai.json
```

For an **existing installation**, follow Operational Guide section 9: restrict access, use MPA STOP if in ENFORCE, stage and review the exact ai.json contents (including appropriate ACLs), and complete MPA POLICY_UPDATE. Keep the restricted AUDIT state and perform the independent MPA SHUTDOWN procedure in section 8.1; verify exit status 42 and persistence before modifying daemon service configuration or credentials. Do not use the fresh-install copy commands on the active tree.

For cloud providers, obtain a key separately and verify the selected model and permitted data processing. The evaluation daemon unit used `/etc/teal/ai-secrets.env` as an EnvironmentFile. If using that method, create a root-only file and edit it without printing secrets:

```bash
sudo install -d -o root -g root -m 0700 /etc/teal
sudo touch /etc/teal/ai-secrets.env
sudo chown root:root /etc/teal/ai-secrets.env
sudo chmod 0600 /etc/teal/ai-secrets.env
sudoedit /etc/teal/ai-secrets.env
sudo systemctl edit teald.service
```

In the environment file, set only the key for the selected provider (replace the placeholder with the actual key; never commit this file):

```ini
# Gemini example
GEMINI_API_KEY=REPLACE_WITH_YOUR_KEY
```

For Groq, use `GROQ_API_KEY=REPLACE_WITH_YOUR_KEY` instead. In the systemd drop-in add:

```ini
[Service]
EnvironmentFile=/etc/teal/ai-secrets.env
```

Do not add the drop-in for the basic or local-only installation. Never commit API keys or print them in logs. Environment variables are not a defense against root compromise. For local-only experiments no cloud API credential should be needed; confirm the adapter behavior.

After the reviewed configuration and any service changes are in place, reload the units and start the daemon **only when inactive** (after verified authorized SHUTDOWN for an existing deployment):

```bash
sudo systemctl daemon-reload
sudo systemctl start teald.service
sudo systemctl status teald.service --no-pager
```

These commands assume the accounts, groups and systemd service from the basic installation. Never use a routine OS service restart as a substitute for MPA SHUTDOWN. Retain the maintenance restrictions until the return-to-operation checks in section 8.1 pass. Verify READY and the expected AUDIT mode with `teal-cli status` from an authorized administrator session, re-establish trusted login sessions and register management keys as required. Do not assume a restart switches ENFORCE to AUDIT. AI initialization errors may prevent startup in the current implementation; test invalid configuration and recovery in isolation. See the Operational Guide AI appendix for queue settings, external-data considerations and fault tests.

##### D.2 Local Ollama provider: installation and integration tests

This guide describes how to install Ollama, download a local language model, and verify its operation for TEAL's AI-based anomaly detection experiments.

**1. System Requirements**

- Ubuntu 24.04 or another supported Linux distribution
- x86-64 processor
- RAM: 8 GB recommended for TEAL development and CPU-only inference experiments with `qwen3:1.7b`.
- Actual memory requirements depend on the model, context length, and runtime configuration.
- A dedicated GPU is optional; CPU-only inference is supported.
- Internet connection for installation and model downloads

TEAL's initial experiments use `qwen3:1.7b`, a relatively small language model suitable for testing on machines without a dedicated GPU.

**2. Install Ollama**

Download the official installation script:

```bash
curl -fsSL https://ollama.com/install.sh -o ollama-install.sh
```

Review the script if required, then execute it:

```bash
sh ollama-install.sh
```

Alternatively, install Ollama directly:

```bash
curl -fsSL https://ollama.com/install.sh | sh
```

The installation normally configures Ollama as a systemd service.

Verify the installation:

```bash
ollama --version
```

**3. Start and Verify the Ollama Service**

Start Ollama:

```bash
sudo systemctl start ollama
```

Enable automatic startup:

```bash
sudo systemctl enable ollama
```

Check the service status:

```bash
systemctl status ollama
```

Verify that the HTTP API is available:

```bash
curl http://127.0.0.1:11434/api/tags
```

A successful response contains a JSON object with a `models` array.

By default, the local Ollama API is accessible at:

```
http://127.0.0.1:11434
```

**4. Download the Language Model**

Download the model used for TEAL's initial experiments:

```bash
ollama pull qwen3:1.7b
```

Verify that the model has been downloaded:

```bash
ollama list
```

Run the model interactively:

```bash
ollama run qwen3:1.7b
```

Enter a simple question to verify that the model responds.

Type `/bye` to exit the interactive session.

**5. Test the Ollama HTTP API**

TEAL communicates with Ollama using the `/api/chat` endpoint.

Execute the following command:

```bash
curl http://127.0.0.1:11434/api/chat \
  -H "Content-Type: application/json" \
  -d '{
    "model": "qwen3:1.7b",
    "stream": false,
    "think": false,
    "format": "json",
    "messages": [
      {
        "role": "system",
        "content": "You are a Linux security analyst. Return JSON only."
      },
      {
        "role": "user",
        "content": "Analyze this event: root renamed /data/test.txt to /data/test.enc. Return a JSON object with an anomalies array."
      }
    ],
    "options": {
      "num_ctx": 4096,
      "num_predict": 256
    }
  }'
```

The API should return a JSON response containing the model's generated message in `message.content`.

The response also includes performance information, such as:

- `prompt_eval_count`: Number of input tokens
- `eval_count`: Number of generated tokens
- `prompt_eval_duration`: Input processing time
- `eval_duration`: Output generation time
- `total_duration`: Total processing time

Timing values are expressed in nanoseconds.

**Note:** This example is intended only to verify basic communication with the Ollama HTTP API.

TEAL's Ollama adapter uses JSON Schema-based structured outputs to validate anomaly reports, including severity, confidence scores, and evidence event IDs. The actual request format is defined in `teald/src/ai/adapters/ollama.rs`.

**6. Monitor Model Execution**

Display loaded models:

```bash
ollama ps
```

This command shows the model name, memory usage, processing device, and context size.

Check system memory:

```bash
free -h
```

Monitor CPU and memory usage:

```bash
top
```

For detailed Ollama service logs:

```bash
sudo journalctl -u ollama -f
```

To display recent logs:

```bash
sudo journalctl -u ollama -n 100 --no-pager
```

**7. Run TEAL's Ollama Integration Tests**

After installing Ollama and downloading `qwen3:1.7b`, navigate to the TEAL source directory:

```bash
cd ~/TEAL/src
```

Execute the basic integration test:

```bash
cargo test -p teald test_ollama_integration -- --ignored --nocapture
```

Execute the mass file-rename anomaly detection test:

```bash
cargo test -p teald test_ollama_mass_rename -- --ignored --nocapture
```

These tests verify communication between the TEAL AI analysis engine and the local Ollama server.

The tests are marked `#[ignore]` because they require a running Ollama service and a downloaded model.

**8. Notes on CPU-Only Execution**

Ollama can run without dedicated GPU hardware.

However, CPU-only inference may be relatively slow, especially when analyzing large audit-event batches.

During initial TEAL experiments on a CPU-only laptop with approximately 8 GB of RAM, `qwen3:1.7b` successfully analyzed 20 file-rename events using JSON Schema-based structured outputs.

The analysis required approximately 134 seconds, including about 87 seconds for prompt processing and 41 seconds for response generation.

These figures are preliminary measurements from a development laptop, not representative performance benchmarks. Further performance evaluation will be conducted on a dedicated test machine.

For larger experiments, a faster CPU or supported GPU is recommended.

TEAL's anomaly detection logic can be developed and tested independently of inference performance using `MockAdapter`.

##### Version Recording for Reproducible Experiments

Before running performance or accuracy benchmarks, record the installed Ollama version and model information:

```bash
ollama --version
ollama list
ollama show qwen3:1.7b
```

Record these details together with the TEAL Git commit, CPU configuration, available RAM, context length, and generation options.

For reproducible experiments, avoid upgrading Ollama or replacing the model during a benchmark series.

**9. Updating Ollama**

To update Ollama, rerun the official installation script:

```bash
curl -fsSL https://ollama.com/install.sh | sh
```

Verify the installed version:

```bash
ollama --version
```

**10. References**

- [Ollama Official Website](https://ollama.com/)
- [Ollama Linux Installation Guide](https://docs.ollama.com/linux)
- [Ollama Chat API Documentation](https://docs.ollama.com/api/chat)

---

**Note:** Ollama is used as an optional AI analysis provider in TEAL. AI-generated anomaly assessments are advisory and do not directly authorize or deny Linux system operations.

#### E. Configuring SMTP Credentials for `teal-mailer`

The optional **`teal-mailer`** service uses systemd Encrypted Credentials to obtain the SMTP login name (`smtp_user`) and password (`smtp_password`). Both credentials are stored separately from TEAL's JSON configuration. **Do not put SMTP credentials in `mailer.json` or any other JSON file.**

These steps target Ubuntu 24.04 LTS with systemd 255. Run them on the host where `teal-mailer.service` will run. They prepare credentials for the optional mailer service supplied in `examples/systemd/`.

**1. Create the encrypted credential directory**

```bash
sudo -v
sudo install -d -o root -g root -m 0700 /etc/credstore.encrypted
```

**2. Register the SMTP user name**

Enter the SMTP login name when prompted. The value is provided on standard input, rather than as a command-line argument.

```bash
IFS= read -r -p "SMTP User: " smtp_user
printf '%s' "$smtp_user" | sudo systemd-creds encrypt \
  --name=smtp_user \
  - /etc/credstore.encrypted/teal.smtp_user
unset smtp_user
```

**3. Register the SMTP password**

The `-s` option suppresses terminal echo; the password itself is not written in the shell command or history.

```bash
IFS= read -r -s -p "SMTP Password: " smtp_password
echo
printf '%s' "$smtp_password" | sudo systemd-creds encrypt \
  --name=smtp_password \
  - /etc/credstore.encrypted/teal.smtp_password
unset smtp_password
```

The `-` argument to `systemd-creds encrypt` means **read the plaintext from standard input**. `--name=` binds the encrypted data to the credential ID expected by the service; this is needed because the encrypted file names (`teal.smtp_*`) differ from the credential IDs (`smtp_*`). No separate plaintext credential files are created by these commands. The values exist temporarily in the interactive shell's memory until `unset`.

**4. Protect and verify the encrypted files**

```bash
sudo chown root:root /etc/credstore.encrypted/teal.smtp_user \
  /etc/credstore.encrypted/teal.smtp_password
sudo chmod 0600 /etc/credstore.encrypted/teal.smtp_user \
  /etc/credstore.encrypted/teal.smtp_password
sudo ls -l /etc/credstore.encrypted/teal.smtp_*
```

Check that both credentials can be decrypted, **without printing their contents**:

```bash
sudo systemd-creds decrypt --name=smtp_user \
  /etc/credstore.encrypted/teal.smtp_user - >/dev/null \
  && echo "smtp_user: OK"

sudo systemd-creds decrypt --name=smtp_password \
  /etc/credstore.encrypted/teal.smtp_password - >/dev/null \
  && echo "smtp_password: OK"
```

**5. Make the credentials available to `teal-mailer.service`**

The supplied `examples/systemd/teal-mailer.service` already contains the following directives. Do not duplicate them in a drop-in:

```ini
LoadCredentialEncrypted=smtp_user:/etc/credstore.encrypted/teal.smtp_user
LoadCredentialEncrypted=smtp_password:/etc/credstore.encrypted/teal.smtp_password
```

For a fresh installation, return to the optional notification installation section. For credential rotation in an existing installation, restart only the mailer if it is running, using the authorized maintenance procedure; leave socket activation enabled. Check the mailer journal after the next notification. Do not restart teald simply to reload SMTP credentials.

The mailer reads the decrypted credentials from:

```text
$CREDENTIALS_DIRECTORY/smtp_user
$CREDENTIALS_DIRECTORY/smtp_password
```

The credential files are provided to the service at startup. Updating an encrypted credential requires restarting `teal-mailer.service` to load the new value. **`teald.service` must not depend on `teal-mailer.service` for startup or access-control decisions.** If credential loading or SMTP authentication fails, the mailer may fail, but TEAL's access control must remain operational.

**6. TPM 2.0 and operational notes**

```bash
systemd-creds has-tpm2
```

By default, `systemd-creds encrypt` chooses the available systemd-supported encryption key mechanism (which can involve TPM 2.0 and/or a host-bound key). Encrypted credentials might not be decryptable after changing the machine, TPM, or OS installation; retain the ability to reissue SMTP credentials and re-encrypt them on the replacement host.

For environments without a usable TPM, `--with-key=host` can be specified when creating each credential if host-key-only encryption is desired. This protects the value at rest but **does not guarantee secrecy after root compromise**. The mailer should run under a dedicated, unprivileged service account, with no access to TEAL's authorization controls. Avoid printing either credential in logs, test output, or diagnostic messages.

References: [systemd Credentials](https://systemd.io/CREDENTIALS/), [systemd-creds(1)](https://www.freedesktop.org/software/systemd/man/systemd-creds.html), and [systemd.exec(5)](https://www.freedesktop.org/software/systemd/man/systemd.exec.html).

#### F. Troubleshooting

For daemon failure, suspected compromise, Guard mismatch or unsafe runtime state, follow [Operational Guide sections 14–16](./operational-guide-poc.md#14-incident-response-and-recovery) for containment, evidence preservation and recovery. The following checks supplement that procedure.

1. **Daemon initialization failure:** Check the current service invocation and kernel journal, correct kernel/LSM and compatible READY protocol, compiled policy validity, executable/configuration ownership and ACLs, and effective service settings. For example:

   ```bash
   sudo systemctl status teald.service --no-pager -l
   sudo journalctl -u teald.service -b --no-pager
   sudo journalctl -k -b --no-pager
   ```

   Invalid required policy configuration can prevent startup. A running process is not proof of READY. Do not directly edit active policy or circumvent a Guard mismatch; use the authorized update or trusted recovery procedure.

2. **Boot loops or kernel panics:** Use the trusted recovery console; preserve available journal/console evidence before reboot where feasible. Restrict network and workload access independently. If necessary, select a known-good qualified kernel through the approved boot recovery procedure. A stock kernel is a last-resort recovery option, not equivalent TEAL protection. After recovery, verify the correct kernel, LSM, Guard, mode and operational readiness before resuming normal access. Avoid unconditional hard reboot and repeated restart attempts without investigating the cause.

3. **Kernel initialization / LSM issues:** Check the actual kernel and security module list, then inspect the retained kernel log for TEAL registration, initialization or cache errors.

   ```bash
   uname -r
   cat /sys/kernel/security/lsm
   sudo journalctl -k -b --no-pager
   ```

   TEAL in the reference kernel is a built-in LSM; do not assume it can be fixed by loading or unloading a conventional module.

#### G. QEMU/KVM and libvirt guest configuration (development VM only)

On the **host**, install `swtpm`, `swtpm-tools`, and `libtpms0`. In virt-manager, shut the guest down completely, then select **Add Hardware → TPM** with **Type: Emulated**, **Model: CRB**, and **Version: 2.0**. The VM can retain its existing BIOS firmware for basic TPM API tests; converting an existing BIOS installation to UEFI is not required for these tests.

The expected libvirt definition is:

```xml
<tpm model='tpm-crb'>
  <backend type='emulator' version='2.0'/>
</tpm>
```

Verify it on the host (substitute your VM name if different):

```bash
virsh -c qemu:///system dumpxml --inactive ubuntu24.04 | grep -A 4 '<tpm'
```

Boot the rebuilt kernel in the **guest**, then verify TPM device availability and TPM 2.0 capabilities:

```bash
uname -r
ls -l /dev/tpm*             # Expect /dev/tpm0 and /dev/tpmrm0
sudo dmesg | grep -iE 'tpm|crb'
sudo apt install tpm2-tools
sudo tpm2_getcap properties-fixed
sudo tpm2_pcrread sha256:0,2,4,7
```

**Verified development result (2026-11-21):** The Linux 6.8.12 guest exposed `/dev/tpm0` and `/dev/tpmrm0`; `tpm2_getcap properties-fixed` reported TPM family `2.0` (IBM software TPM), and `tpm2_pcrread sha256:0,2,4,7` successfully returned PCR values. These are device-functionality tests, not a claim that the kernel or TEAL binaries have been authenticated.

**Security boundary and future work:** A software TPM is suitable for functional tests but does not defend against a malicious VM host. PCR values alone do not prove the booted kernel is trusted: they must be checked against an authenticated measurement chain and trusted reference values. This BIOS-based development guest does not thereby acquire UEFI Secure Boot, measured UKI, kernel lockdown, or IMA appraisal. Establishing verified/measured boot and safely binding its result to TEAL's one-time Trusted Process admission remains separate implementation work. Do not treat successful `tpm2_pcrread` as authorization to seal the Trusted listener registry or enable network access.
