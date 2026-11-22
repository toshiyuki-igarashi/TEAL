# TEAL — TPM 2.0, Measured Boot and PCR-Bound Sealing

**Experimental Validation Report**  
**Date:** 22 November 2026  
**Revision:** 1.1  
**Status:** Completed baseline experiments and supplemental storage measurement test; TEAL integration pending

## 1. Executive summary

This report documents the TPM 2.0 experiments performed on 21–22 November 2026 in preparation for integrating trusted boot and trusted-process initialization into TEAL.

The experiments established that:

- A QEMU/KVM guest running the custom Linux 6.8.12 kernel can access an emulated TPM 2.0 after enabling the required kernel drivers.
- The original legacy BIOS environment did not record GRUB kernel and initramfs measurements in PCRs 8 and 9.
- A separate UEFI guest using OVMF and Ubuntu's standard kernel recorded GRUB commands, kernel command-line parameters, the kernel image and initramfs.
- The event-log replay values matched the selected PCR values read directly from the TPM. The measured kernel and initramfs digests matched their on-disk SHA-256 hashes.
- An unchanged reboot reproduced the selected PCR values, file hashes and decoded event log.
- Adding a temporary kernel argument (`tealtest`) changed PCRs 8 and 9 without changing the kernel or initramfs files. Removing the argument restored the baseline PCR values.
- A TPM-sealed test object could be unsealed under the baseline PCR policy, but not without policy authorization or after the command-line modification. Normal boot restored access to the same object.

- Expanding the virtual disk and GPT partition changed the replayed PCR 5 value at the next boot; PCRs 8 and 9 were unchanged. Runtime partition expansion did not change the live PCR 5 value.

These results validate the experimental measurement and PCR-bound authorization mechanisms. They do **not** establish a production trust chain, resistance to a compromised hypervisor, or protection against a root attacker executing after an approved boot.

## 2. Objectives and scope

The purpose is to evaluate whether TPM-backed boot measurements can support TEAL's future trusted initialization mechanism, including the initial recognition and subsequent protection of trusted processes such as the SSH listener and its authorized PAM notification senders.

The tests distinguish three concepts:

1. **Measured Boot:** recording boot-component and configuration measurements in TPM PCRs.
2. **PCR-bound authorization:** allowing a TPM object to be used only when its authorization policy is satisfied.
3. **Verified Boot and runtime integrity:** enforcing trusted software execution and protecting processes after boot. These remain separate work items.

No TEAL source-code changes were required for the UEFI experiments. All UEFI measurement and sealing tests used the Ubuntu standard kernel. The earlier TPM driver test used the custom kernel in the legacy BIOS guest.

## 3. Experimental environment

| Component | Original guest | New UEFI guest |
|---|---|---|
| libvirt domain | `ubuntu24.04` | `teal-uefi-test` |
| Guest hostname | `cfsz5` | `teal-uefi-test` |
| Hypervisor | QEMU/KVM, libvirt | QEMU/KVM, libvirt |
| Machine type | Q35 | Q35 |
| Guest OS | Ubuntu 24.04 LTS | Ubuntu Server 24.04 LTS |
| Kernel | Custom Linux 6.8.12 | `6.8.0-151-generic` |
| Firmware | SeaBIOS (legacy BIOS) | OVMF, `OVMF_CODE_4M.fd` |
| Secure Boot | Not supported in legacy boot | Not supported by selected firmware configuration |
| TPM model | Emulated TPM 2.0, CRB | Emulated TPM 2.0, CRB |
| PCR bank used | SHA-256 | SHA-256 |

Host: `cf-sz5`, Ubuntu 24.04, with `swtpm`, `swtpm-tools` and OVMF installed. The earlier setup recorded swtpm 0.7.3 and OVMF package version 2024.02-2ubuntu0.10. The original guest used tpm2-tools 5.6 (`5.6-1build4`); the exact installed package revision in the new guest was not separately captured in the supplied command output.

TPM properties reported in the UEFI guest:

| Property | Observed value |
|---|---|
| Family | 2.0 (`0x322E3000`) |
| Revision | 1.64 (`0xA4`) |
| Manufacturer | IBM (`0x49424D00`) |
| Vendor string | SW TPM |
| PCR count | 24 (`0x18`) |
| Firmware version fields | `0x20191023`, `0x163636` |

The TPM is software-emulated. The host, hypervisor, firmware and virtual TPM state are outside the guest-level trust boundary and must be trusted for these experiments.

## 4. Test A — TPM provisioning and custom-kernel support

### A.1 Host configuration

On the host, install the TPM emulator and UEFI firmware packages if required:

```bash
sudo apt install swtpm swtpm-tools ovmf
```

In virt-manager, shut down the guest and add a TPM device with backend **Emulated**, model **CRB**, version **2.0**. The corresponding libvirt XML is:

```xml
<tpm model='tpm-crb'>
  <backend type='emulator' version='2.0'/>
</tpm>
```

### A.2 Custom Linux 6.8.12 configuration

Initially, the custom kernel did not expose TPM devices because `CONFIG_TCG_TPM` was disabled. Enable the following configuration in the external kernel build directory:

```text
CONFIG_ACPI=y
CONFIG_HW_RANDOM=y
CONFIG_TCG_TPM=y
CONFIG_HW_RANDOM_TPM=y
CONFIG_TCG_TIS_CORE=y
CONFIG_TCG_TIS=y
CONFIG_TCG_CRB=y
```

`TCG_TIS_CORE` is selected by `TCG_TIS`. CRB requires ACPI. The TIS/FIFO driver was enabled as an additional interface; it is not required merely to use the CRB device. Enable `SECURITYFS` for access to the firmware measurement log.

Example configuration and build commands, executed from the Linux 6.8.12 source directory using the existing TEAL build environment:

```bash
make LLVM=-17 O=../kernel_build_v6.8 menuconfig
make LLVM=-17 O=../kernel_build_v6.8 olddefconfig
grep -E '^CONFIG_(TCG_TPM|TCG_CRB|TCG_TIS|TCG_TIS_CORE|HW_RANDOM_TPM|ACPI|HW_RANDOM)=' ../kernel_build_v6.8/.config
LIBCLANG_PATH=/usr/lib/llvm-17/lib make LLVM=-17 O=../kernel_build_v6.8 -j$(nproc)
sudo make LLVM=-17 O=../kernel_build_v6.8 modules_install
sudo make LLVM=-17 O=../kernel_build_v6.8 install
```

Install and boot the rebuilt kernel in the intended guest using the existing TEAL kernel deployment procedure; do not accidentally replace the host kernel when building for a guest. The installation commands above must be run against the intended target filesystem/environment.

### A.3 Guest verification

```bash
uname -r
ls -l /dev/tpm*
sudo dmesg | grep -iE 'tpm|crb'
sudo apt install tpm2-tools mokutil
sudo tpm2_getcap properties-fixed
sudo tpm2_pcrread sha256:0,2,4,7,8,9,11
```

Observed in the original guest:

```text
6.8.12
crw-rw---- 1 tss root 10, 224 ... /dev/tpm0
crw-rw---- 1 tss tss 254, 65536 ... /dev/tpmrm0
```

The kernel detected an ACPI TPM2 table. The TPM reported family 2.0. **Result: PASS.**

### A.4 Legacy BIOS limitation

The original guest reported nonzero PCRs 0, 2, 4 and 7, but PCRs 8, 9 and 11 were zero. `mokutil` reported that EFI variables were unsupported. Its firmware event log contained 18 events, ending with MBR and MBR-partition measurements (events 16–17); no GRUB kernel or initramfs measurement was observed. The guest used `grub-pc`, and no `tpm.mod` was found in the inspected GRUB directories.

This established a limitation of the original boot configuration, not a failure of TPM communication. A separate UEFI VM was selected instead of converting the existing TEAL guest in place.

## 5. Test B — UEFI guest and initial PCR measurements

### B.1 Guest creation

Create `teal-uefi-test` in virt-manager using an Ubuntu Server 24.04 LTS installation ISO. Select Q35 and customize the hardware before installation:

- Select `/usr/share/OVMF/OVMF_CODE_4M.fd` (non-Secure-Boot firmware for the baseline experiment).
- Add an emulated TPM 2.0 CRB device as in A.1.
- Use the standard Ubuntu Server kernel rather than the HWE installation option.
- Install OpenSSH Server; no imported SSH key or optional Featured Server Snaps are needed for this test.
- Eject the installation ISO before booting the installed system.

The original VM is retained independently. Network access during installation is for convenience; this is not the future isolated TEAL bootstrap procedure.

### B.2 Verification commands

```bash
uname -r
test -d /sys/firmware/efi && echo 'UEFI boot'
ls -l /dev/tpm*
sudo apt update
sudo apt install tpm2-tools mokutil
mokutil --sb-state
sudo tpm2_getcap properties-fixed
sudo tpm2_pcrread sha256:0,2,4,7,8,9,11
```

Observed kernel: `6.8.0-151-generic`. UEFI boot and both TPM device nodes were confirmed. Secure Boot status:

```text
This system doesn't support Secure Boot
```

This is consistent with the firmware selected for the experiment. The complete baseline PCR values are listed in Appendix A. PCRs 8 and 9 were nonzero, unlike the original BIOS guest; PCR 11 remained zero. **Result: PASS.**

## 6. Test C — Measurement-log inspection and digest verification

### C.1 Capture the decoded firmware event log

```bash
sudo tpm2_eventlog \
    /sys/kernel/security/tpm0/binary_bios_measurements \
    > /tmp/tpm_eventlog.yaml
```

### C.2 Extract PCR 8 and 9 events

```bash
awk '
/^- EventNum:/ { show=0; event=$0 }
/PCRIndex: (8|9)$/ { show=1; print event }
show { print }
' /tmp/tpm_eventlog.yaml
```

The log contained events numbered 0–117. Selected events:

| Event | PCR | Type | Measurement |
|---:|---:|---|---|
| 35, 36 | 9 | EV_IPL | `(hd0,gpt1)/EFI/ubuntu/grub.cfg` |
| 44 | 9 | EV_IPL | `(hd0,gpt2)/grub/grub.cfg` |
| 46, 49 | 9 | EV_IPL | `(hd0,gpt2)/grub/grubenv` |
| 80, 81 | 8 | EV_IPL | GRUB menu and submenu definitions |
| 109 | 8 | EV_IPL | `grub_cmd: linux ...` |
| 110 | 9 | EV_IPL | `/vmlinuz-6.8.0-151-generic` |
| 111 | 8 | EV_IPL | `kernel_cmdline: ...` |
| 112 | 8 | EV_IPL | `grub_cmd: initrd ...` |
| 113 | 9 | EV_IPL | `/initrd.img-6.8.0-151-generic` |
| 114 | 9 | EV_EVENT_TAG | `LOADED_IMAGE::LoadOptions` |
| 115 | 9 | EV_EVENT_TAG | `Linux initrd` |
| 116, 117 | 5 | EV_EFI_ACTION | Exit Boot Services invocation and success |

Event 114 and 115 descriptions are decoded from the event tag payloads. PCR 9 thus includes both GRUB file measurements and EFI-related measurements in this environment.

### C.3 Compare event-log replay with live PCRs

```bash
tail -60 /tmp/tpm_eventlog.yaml
sudo tpm2_pcrread sha256:0,2,4,7,8,9,11
```

The replayed SHA-256 PCRs 0, 2, 4, 7, 8 and 9 exactly matched their live TPM values (case-insensitive hexadecimal comparison). PCR 11 was zero in the live read and did not appear in the replay summary. This establishes consistency for the compared values, not independent authentication of the event log or boot software.

### C.4 Compare measured digests with actual files

```bash
sudo sha256sum \
    /boot/vmlinuz-$(uname -r) \
    /boot/initrd.img-$(uname -r)
cat /proc/cmdline
```

Observed kernel image SHA-256, identical to event 110:

```text
fc6f2a37b8dafff46ac1ff66361503b1f6eeab0e2df680447299235b7d6453be
```

Observed initramfs SHA-256, identical to event 113 (also event 115):

```text
faed3c1951c24ab948cce0984316ecfcecd7be96fb93fedfdb2898605bb03a0d
```

Event 111 recorded:

```text
kernel_cmdline: /vmlinuz-6.8.0-151-generic root=/dev/mapper/ubuntu--vg-ubuntu--lv ro
```

The running kernel reported:

```text
BOOT_IMAGE=/vmlinuz-6.8.0-151-generic root=/dev/mapper/ubuntu--vg-ubuntu--lv ro
```

The command lines are semantically consistent; they are not identical serialized strings. **Result: PASS for C.1–C.4.**

## 7. Test D — Reboot reproducibility

### D.1 Save baseline artifacts

The following shell helper captures the same three files used in the original experiment. Run it in the guest; define it again after reboot if using a new shell, or execute the commands individually.

```bash
mkdir -p ~/tpm-test
capture_boot() {
    sudo tpm2_pcrread sha256:0,2,4,7,8,9,11 \
        > "$HOME/tpm-test/pcr-$1.txt"
    sudo tpm2_eventlog /sys/kernel/security/tpm0/binary_bios_measurements \
        > "$HOME/tpm-test/eventlog-$1.yaml"
    sudo sha256sum /boot/vmlinuz-$(uname -r) /boot/initrd.img-$(uname -r) \
        > "$HOME/tpm-test/hash-$1.txt"
}
capture_boot before
```

### D.2 Reboot without changing software or boot configuration

```bash
sudo reboot
```

### D.3 Capture and compare after reboot

After login, define the helper again and execute:

```bash
capture_boot after
cd ~/tpm-test
diff -u pcr-before.txt pcr-after.txt
diff -u hash-before.txt hash-after.txt
diff -u eventlog-before.yaml eventlog-after.yaml | head -120
```

All three comparisons produced no output. The selected PCRs, both file hashes and decoded event log were identical. **Result: PASS.** This demonstrates reproducibility for the observed reboot, not a guarantee across firmware updates, boot-menu paths, changes in `grubenv`, or all cold boots.

## 8. Test E — Detect a temporary kernel command-line modification

### E.1 Modify the boot entry for one boot only

Reboot, display the GRUB menu with Esc, select Ubuntu and press `e`. Append the bare argument `tealtest` to the existing `linux` line:

```text
linux /vmlinuz-6.8.0-151-generic root=/dev/mapper/ubuntu--vg-ubuntu--lv ro tealtest
```

Boot using Ctrl+X or F10. No changes to `/etc/default/grub`, `grub.cfg`, the kernel image or initramfs are necessary. A bare argument was used to avoid keyboard-layout issues in GRUB; it is an experimental marker with no intended TEAL semantics.

### E.2 Capture the modified state

```bash
cat /proc/cmdline
# Define capture_boot again if needed (see D.1).
capture_boot modified
cd ~/tpm-test
diff -u pcr-before.txt pcr-modified.txt
diff -u hash-before.txt hash-modified.txt
diff -u eventlog-before.yaml eventlog-modified.yaml | head -200
```

Observed command line:

```text
BOOT_IMAGE=/vmlinuz-6.8.0-151-generic root=/dev/mapper/ubuntu--vg-ubuntu--lv ro tealtest
```

### E.3 Results

| Item | Observed change |
|---|---|
| PCR 0, 2, 4, 7 | None |
| PCR 8 | Changed |
| PCR 9 | Changed |
| PCR 11 | Remained zero |
| Kernel and initramfs SHA-256 | Both unchanged |
| Event 109 (PCR 8) | GRUB linux command changed |
| Event 111 (PCR 8) | Kernel command-line measurement changed |
| Event 114 (PCR 9) | EFI LoadOptions digest changed |

The exact PCR and event-digest values are in Appendix A and B. The replay summary in the modified event log also reflected the new PCR 8 and 9 values.

### E.4 Restore normal boot

```bash
sudo reboot
```

After login:

```bash
sudo tpm2_pcrread sha256:0,2,4,7,8,9,11 \
    > ~/tpm-test/pcr-restored.txt
diff -u ~/tpm-test/pcr-before.txt ~/tpm-test/pcr-restored.txt
```

No difference was reported. **Result: PASS.** The measured boot state changed when the command line changed and returned to its baseline when the temporary argument was removed.

## 9. Test F — TPM PCR-bound Sealing and Unsealing

### F.1 Prepare an experimental workspace

Perform this test only after restoring the baseline boot state in E.4. Use disposable test data, not a production secret. The original experiment used an empty owner hierarchy authorization and the default primary-key template; these are laboratory conditions, not a production provisioning recommendation.

```bash
mkdir -p ~/tpm-test/sealing
chmod 700 ~/tpm-test/sealing
cd ~/tpm-test/sealing
```

### F.2 Create a storage primary object

```bash
sudo tpm2_createprimary \
    -C o -g sha256 -G rsa \
    -c primary.ctx
```

The primary object is derived from the TPM's owner hierarchy seed and public template. The same TPM, unchanged seed and identical template are required to recreate the compatible parent after reboot.

### F.3 Create a policy bound to the baseline PCRs

```bash
sudo tpm2_pcrread \
    -o pcr-normal.bin \
    sha256:0,2,4,7,8,9

sudo tpm2_createpolicy \
    --policy-pcr \
    -l sha256:0,2,4,7,8,9 \
    -f pcr-normal.bin \
    -L pcr.policy
```

The selected PCR values are the observed baseline, not independently approved production reference measurements. PCR 11 is not included because it was zero and was not used for the tested boot path.

### F.4 Create and load a sealed object

```bash
printf 'TEAL_BOOT_VERIFIED' | sudo tpm2_create \
    -C primary.ctx \
    -g sha256 \
    -L pcr.policy \
    -a 'fixedtpm|fixedparent' \
    -i- \
    -u seal.pub \
    -r seal.priv

sudo tpm2_load \
    -C primary.ctx \
    -u seal.pub \
    -r seal.priv \
    -c seal.ctx
```

The TPM object is created with the PCR policy as its `authPolicy`. The `userwithauth` attribute is deliberately omitted, so ordinary password authorization is not an alternative to the specified policy. The fixed attributes bind the object to the TPM and its parent under the normal object-authorization model.

`seal.pub` and `seal.priv` are the public and protected private object blobs; the private blob is not the unsealed plaintext. `primary.ctx` and `seal.ctx` are transient context artifacts and are recreated after reboot. Keep the original policy and object blobs unchanged for all subsequent tests.

### F.5 Unseal under the baseline PCR policy

```bash
sudo tpm2_unseal \
    -c seal.ctx \
    -p pcr:sha256:0,2,4,7,8,9
echo
```

Observed output:

```text
TEAL_BOOT_VERIFIED
```

**Result: PASS (access allowed).**

### F.6 Attempt to unseal without policy authorization

```bash
sudo tpm2_unseal -c seal.ctx
```

Observed error excerpt:

```text
ERROR: Esys_Unseal(0x12F) - tpm:error(2.0): authValue or authPolicy is not available for selected entity
ERROR: Unable to run tpm2_unseal
```

**Result: PASS (access denied as intended).** Root access to the TPM device did not bypass the object's authorization requirement. However, root can satisfy the PCR policy when the machine is in its accepted measured state.

### F.7 Unseal after an unchanged reboot

Reboot normally, log in and check that the PCR values match the baseline:

```bash
sudo tpm2_pcrread sha256:0,2,4,7,8,9,11 \
    > ~/tpm-test/pcr-sealing-reboot.txt
diff -u ~/tpm-test/pcr-before.txt ~/tpm-test/pcr-sealing-reboot.txt
```

Recreate the primary and load the original sealed object:

```bash
cd ~/tpm-test/sealing
sudo tpm2_createprimary -C o -g sha256 -G rsa -c primary.ctx
sudo tpm2_load -C primary.ctx -u seal.pub -r seal.priv -c seal.ctx
sudo tpm2_unseal -c seal.ctx -p pcr:sha256:0,2,4,7,8,9
echo
```

Observed output:

```text
TEAL_BOOT_VERIFIED
```

**Result: PASS.** The sealed object created before reboot remained usable. The reported F.7 transcript contains the Unseal output; the full primary creation and PCR comparison transcript was not separately supplied for this step.

### F.8 Attempt to unseal after a modified boot

Repeat the temporary GRUB modification in E.1, adding `tealtest`. After login, verify the command line and PCRs, recreate the parent, and load the original object as in F.7. Do not regenerate `pcr.policy`, `seal.pub` or `seal.priv`.

```bash
cat /proc/cmdline
sudo tpm2_pcrread sha256:0,2,4,7,8,9
cd ~/tpm-test/sealing
sudo tpm2_createprimary -C o -g sha256 -G rsa -c primary.ctx
sudo tpm2_load -C primary.ctx -u seal.pub -r seal.priv -c seal.ctx
sudo tpm2_unseal -c seal.ctx -p pcr:sha256:0,2,4,7,8,9
echo $?
```

Observed output excerpt:

```text
ERROR: Esys_Unseal(0x99D) - tpm:session(1):a policy check failed
ERROR: Unable to run tpm2_unseal
1
```

**Result: PASS (access denied as intended).** The TPM returned a policy-check failure during Unseal, rather than returning the sealed data. This is evidence of enforcement of the object's authorization policy by the TPM implementation. The command exit status was 1.

### F.9 Restore normal boot and unseal again

Reboot without the temporary parameter. Repeat the PCR comparison, primary creation, object loading and Unseal commands in F.7, using the same sealed object.

Observed output:

```text
TEAL_BOOT_VERIFIED
```

**Result: PASS.** Restoring the accepted boot state restored access without resealing the data.

### F.10 Sealing test summary

| Test | Condition | Expected | Observed | Verdict |
|---|---|---|---|---|
| F.1–F.4 | Provisioning under baseline | Object created and loaded | Subsequent Unseal succeeded | PASS |
| F.5 | Baseline PCR policy | Allow | `TEAL_BOOT_VERIFIED` | PASS |
| F.6 | No policy authorization | Deny | `0x12F` | PASS |
| F.7 | Normal reboot, same object | Allow | `TEAL_BOOT_VERIFIED` | PASS |
| F.8 | Modified boot, same object | Deny | `0x99D`, exit 1 | PASS |
| F.9 | Normal boot restored | Allow | `TEAL_BOOT_VERIFIED` | PASS |

The test sequence demonstrates reversible authorization tied to a measured boot state. It does not implement an irreversible tamper latch, and the fact that the plaintext is a known fixed string makes this a functional test, not a test of secret entropy or confidentiality against all adversaries.

## 9A. Test G — GPT partition-table measurement after virtual disk expansion

**Date:** 22 November 2026  
**Environment:** `teal-uefi-test`, Ubuntu 24.04.5 LTS, Linux `6.8.0-151-generic`, OVMF and emulated TPM 2.0.

### G.1 Objective

Determine whether a legitimate storage configuration change is reflected in the measured boot state, distinguish changes made during runtime from measurements taken at the next boot, and assess the implications for the PCR selection used in Test F. The experiment arose during preparation of the TEAL build environment.

### G.2 Expand the virtual disk and LVM filesystem

After shutting down the guest and confirming that it was stopped, the host-side qcow2 image was expanded from 25 GiB to 60 GiB. Back up the guest disk, NVRAM and virtual TPM state before reproducing this procedure.

On the host (`cf-sz5`):

```bash
virsh -c qemu:///system domstate teal-uefi-test
sudo qemu-img info /var/lib/libvirt/images/ubuntu24.04-2.qcow2
sudo qemu-img resize /var/lib/libvirt/images/ubuntu24.04-2.qcow2 60G
virsh -c qemu:///system start teal-uefi-test
```

In the guest, inspect the proposed partition change before applying it. The following commands reproduce the observed expansion:

```bash
lsblk
sudo growpart -N /dev/vda 3
sudo growpart /dev/vda 3
sudo pvresize /dev/vda3
sudo pvs
sudo vgs
sudo lvextend -r -l +100%FREE /dev/ubuntu-vg/ubuntu-lv
lsblk
sudo lvs
df -h / /boot /boot/efi
```

The GPT disk identifier and partition UUIDs were preserved. The starting sector of `/dev/vda3` remained 6397952; only its extent was increased. Partitions `/dev/vda1` (EFI) and `/dev/vda2` (`/boot`) were unchanged.

| Item | Before | After |
|---|---:|---:|
| Virtual disk | 25 GiB | 60 GiB |
| Partition 3 size (512-byte sectors) | 46028800 | 119431135 |
| Partition 3 final sector | 52426751 | 125829086 |
| LVM PV size | <21.95 GiB | <56.95 GiB |
| LVM LV size | 10.97 GiB | <56.95 GiB |
| Root ext4 capacity (`df -h`) | 11G | 56G |
| Root available space (`df -h`) | 5.4G | 49G |
| Root utilization | 48% | 10% |

The online ext4 resize succeeded, and the expanded filesystem remained available after reboot.

### G.3 Measure PCRs immediately after the online partition expansion

```bash
sudo tpm2_pcrread sha256:0,2,4,7,8,9,11 \
    > ~/tpm-test/pcr-after-resize.txt
diff -u ~/tpm-test/pcr-before.txt ~/tpm-test/pcr-after-resize.txt
sudo tpm2_pcrread sha256:5
sudo tpm2_eventlog /sys/kernel/security/tpm0/binary_bios_measurements \
    > ~/tpm-test/eventlog-after-resize.yaml
```

The comparison produced no output. All seven selected PCRs matched the original baseline. A direct read of PCR 5 also returned the previous baseline value:

```text
a1e74784f7fe3348bb598fcc9dc4421db9cbe4f3167ad850e28746007ab7a4d7
```

This is consistent with boot-time measurement: changing the GPT during runtime did not automatically extend PCR 5 in this configuration.

### G.4 Reboot and compare the measurement log

```bash
sudo reboot
```

After login:

```bash
df -h /
lsblk
sudo tpm2_pcrread sha256:0,2,4,5,7,8,9,11 \
    > ~/tpm-test/pcr-after-resize-reboot.txt
sudo tpm2_eventlog /sys/kernel/security/tpm0/binary_bios_measurements \
    > ~/tpm-test/eventlog-after-resize-reboot.yaml
diff -u ~/tpm-test/eventlog-before.yaml \
    ~/tpm-test/eventlog-after-resize-reboot.yaml | head -120
```

The decoded event-log comparison identified a change in the GPT measurement (event 28, immediately preceding event 29). The event payload begins with the GPT signature `EFI PART`; its reported size remained 484 bytes. The changed payload reflects the larger disk and partition extent.

```text
GPT event SHA-256 digest
Before: 5480edada8c4302baf0c6e5dcbc2b828baec56991d5005f21b031874f315808a
After:  41d3957e9fa76fb5f8fa91bd9b1a15337ea9a36df6b6b75269d704561693bc71

Replayed SHA-256 PCR 5
Before: a1e74784f7fe3348bb598fcc9dc4421db9cbe4f3167ad850e28746007ab7a4d7
After:  d90b37e4687d4e6c0386f23f113ece3fb9e74dc1f583abe683ab05d6da54c532
```

| Item | Immediately after online expansion | After reboot |
|---|---|---|
| PCR 5 | Unchanged (direct read) | Changed (event-log replay) |
| PCRs 0, 2, 4, 7, 8, 9 | Unchanged (direct read) | Unchanged in the reported replay comparison |
| PCR 11 | Zero (direct read) | Not separately reported |
| Expanded root filesystem | Available | Available |

The post-reboot live PCR read was saved to a file, but its contents were not included in the supplied transcript. Therefore, the post-reboot PCR 5 value above is specifically attributed to event-log replay; a direct live-to-replay comparison remains to be recorded.

### G.5 Interpretation and implications for TEAL

**Result: PASS for GPT change detection through the event-log replay and for successful storage expansion.** This experiment shows that a legitimate partition-table change can alter PCR 5 at the next boot without changing the replayed PCRs 8 and 9. It does not establish continuous runtime monitoring of GPT changes or detection of arbitrary disk-content modifications.

The original sealing policy in Test F selects PCRs 0, 2, 4, 7, 8 and 9, excluding PCR 5. Consequently, the observed PCR 5 change alone should not invalidate that policy. A post-expansion Unseal experiment has not yet been reported; successful Unseal must not be recorded as an observed result until it is tested.

If TEAL requires authorization of disk-layout changes, PCR 5 may be included in a separately approved policy. This would also require authorized policy updates or recovery procedures after legitimate storage maintenance. Conversely, excluding PCR 5 permits the policy to remain independent of this measurement, but does not provide a guarantee of disk-layout integrity. PCR selection should follow the deployment threat model rather than simply maximizing the number of PCRs selected.

### G.6 Recommended follow-up (not yet performed)

Compare the saved live PCR values with the replay summary and repeat Unseal using the original `seal.pub`, `seal.priv` and `pcr.policy` from Test F, recreating the transient contexts as described in F.7 if needed. Do not regenerate the original policy for this check.

## 10. Consolidated findings

| Stage | Experiment | Status |
|---:|---|---|
| 1 | Emulated TPM 2.0 and Linux driver support | PASS |
| 2 | UEFI VM construction | PASS |
| 3 | PCR 8 and 9 measurements | PASS |
| 4 | Event-log replay and file digest comparisons | PASS |
| 5 | Reboot reproducibility | PASS |
| 6 | Kernel command-line modification and recovery | PASS |
| 7 | PCR-bound Sealing and Unsealing | PASS |
| 8 | TEAL Linux 6.8.12 integration in the UEFI VM | Pending |
| 9 | Secure Boot and kernel signature enforcement | Pending |
| 10 | Userspace integrity measurement and enforcement | Pending |
| 11 | TEAL trusted-process initialization and protection | Pending |

The first seven planned stages are complete. Supplemental Test G (GPT partition expansion and PCR 5 measurement) also passed within its stated scope; post-expansion Unseal and direct PCR 5 replay comparison remain pending. Results are empirical observations for this configuration and should not be generalized to untested firmware, bootloaders, physical TPMs, or other kernel versions without verification.

## 11. Implications for the TEAL architecture

### 11.1 Proposed initialization sequence

The following is a design direction, not a description of an implemented or validated TEAL feature:

```text
Trusted firmware / verified boot chain
                 |
                 v
UEFI + GRUB + kernel boot measurements
                 |
                 v
TPM PCR policy evaluation / authenticated boot evidence
                 |
                 v
Integrity verification of required userspace components
                 |
                 v
TEAL kernel-controlled trusted-process recognition
                 |
                 v
Seal the one-time recognition path
                 |
                 v
Enable network connectivity and normal operation
```

In particular, PCR 8 can expose changes to GRUB commands and kernel arguments; PCR 9 can expose changes to measured files and EFI load options. The observed measurements provide a basis for detecting boot-time changes that could affect TEAL, including changes to the kernel image, initramfs and LSM-related boot parameters. The actual effect of TEAL-specific arguments has not yet been tested on the custom UEFI kernel.

### 11.2 Security boundaries and limitations

- **Measured Boot is not Secure Boot.** The UEFI VM used non-Secure-Boot firmware. Recording a measurement is distinct from verifying a signature or refusing execution. A compromised measurement component may undermine what its subsequent measurements represent.
- **PCR agreement is not process identity.** A successful Unseal establishes that the relevant TPM policy was satisfied at authorization time. It does not establish that the requesting process is legitimate, that TEAL is currently active, or that the system has never been compromised.
- **Post-boot root compromise is not addressed by PCR-only sealing.** A root attacker on a normally measured system may invoke the same PCR policy and retrieve the plaintext. A fixed success string, an unrestricted Unseal result, or an untrusted userspace report must not be accepted as proof of trusted-process identity. TEAL must separately protect the recognition channel, the use of any TPM-derived secret, and process state.
- **Userspace integrity is not yet established.** The tested PCRs do not by themselves verify `teald`, `sshd`, PAM libraries, service units, dynamic loader dependencies or TEAL configuration. Future integrity measurement and enforcement must cover the necessary dependency chain, not merely the main executable.
- **A virtual TPM is not a hardware-isolated trust anchor against the host.** A sufficiently privileged host or hypervisor may access or manipulate guest execution and virtual TPM state. Host-level snapshot or rollback can invalidate security assumptions. Production hardware TPM behavior and deployment controls require separate evaluation.
- **Local verification has a trust boundary.** The experiments used local PCR reads and event logs. Remote attestation with a provisioned attestation key, a fresh verifier nonce, authenticated reference measurements and an independent verifier has not been tested.
- **Updates and recovery require authorization.** Legitimate changes to firmware, GRUB, boot configuration, kernel or initramfs may change the policy-bound PCRs. A production design needs an authorized reference-state update mechanism, recovery procedure and protection against unauthorized rollback. PolicyAuthorize or multiple explicitly approved PCR policies are possible future design options, not validated solutions in this report.
- **Availability is separate from integrity.** An attacker who can prevent boot or damage the TPM state may cause denial of service. Recreating the object after clearing the TPM or changing its hierarchy seed cannot be assumed to recover access to old sealed data.

### 11.3 Relation to trusted-process initialization

TEAL's intended root-compromise threat model requires that trusted processes cannot be substituted or newly registered at will by an untrusted root process. A candidate design is to recognize the legitimate SSH listener in a protected initialization phase, propagate the appropriate sender role only to authorized children, and close the initial recognition path before exposing network services.

TPM-backed boot evidence may be one input to this decision, but it cannot replace kernel-controlled process identity, lifecycle tracking and protection from interference. Network isolation during initialization reduces exposure but does not remove pre-existing disk persistence. The integrity of the bootstrap environment and its dependencies must therefore be established separately. Recovery after listener termination or restart also requires a trustworthy, explicitly defined path.

## 12. Next steps

1. Preserve the experimental artifacts and an offline, consistent backup of the VM disk, UEFI NVRAM, virtual TPM state and libvirt configuration. Keep the baseline Ubuntu kernel bootable as a recovery option. Protect backups from unauthorized modification and access; do not use snapshot restoration as a substitute for production anti-rollback controls.
2. Install the custom TEAL Linux 6.8.12 kernel in the UEFI test guest. Confirm `CONFIG_EFI`, TPM/CRB and securityfs support. Evaluate the necessary kernel configuration for lockdown, module signatures, integrity and IMA without activating untested enforcement policies prematurely.
3. Establish a new baseline for the custom kernel and repeat the measurement, reproducibility and sealing tests. The previous policy is expected to reject a different measured kernel; do not overwrite the original baseline artifacts.
4. Test Secure Boot with a supported OVMF configuration and appropriate key enrollment. Verify signature enforcement and specifically test rejection of unauthorized boot components. Assess the integrity of boot arguments and initramfs independently rather than assuming kernel signatures cover them.
5. Evaluate IMA measurement/appraisal or another appropriate integrity-enforcement mechanism for required userspace files and their dependencies. Define policy update and recovery procedures.
6. Design and implement TEAL's protected bootstrap authorization, trusted-process recognition, recognition-path sealing and network activation. Validate the failure paths and the behavior under post-boot root compromise.
7. Extend reproducibility testing to repeated warm and cold boots, legitimate updates, changed boot menu paths and controlled negative tests. Evaluate physical TPMs and independent attestation if required by the deployment threat model.

## Appendix A — Exact SHA-256 PCR values

Values below are transcribed from the UEFI guest's live PCR reads. Hexadecimal case is normalized. The baseline, unchanged reboot and restored boot matched for all seven selected PCRs. The modified state differed only in PCRs 8 and 9 among those selected.

```text
PCR  Baseline / unchanged reboot / restored boot
0    ade289075dcb02db8e285ba52dcf108cc6bfeb5544d194937056e20c473914ab
2    0cf5df18d43e3831b0ef74fcfa2ed4c96c77b305b40f3a4d4d9c2b1d37067af9
4    5b65d2d390d40a5dffb29675a90939615b25aaf164a8b493743242e6f5e84389
7    127c18eba2300e30767fafe71f4e5975776f665d22c7ca9017c7c24846b96fa1
8    95383700158d208957945c7e84e6d334b19418bc070fe3fb52f15dbe9dfbdd5d
9    fc065b6a354c95e7fadb7cd73b9461b6c82b35e6d5ccd73a6c1849b250d34e0f
11   0000000000000000000000000000000000000000000000000000000000000000

PCR  Modified boot (tealtest)
8    f6b7d9a27165b0c734810488ad539a4b1acd954da1066f1cbf0771e29e5e2883
9    9b5fee94186db9b60e2daafb6230cd0df7b5de1d14184948584eab4f24244440
```

The baseline event-log replay additionally reported the following SHA-256 PCR values, not separately compared against a live read during Test C:

```text
1    c3da7c211408131acf096b95067ca8940a4be96c192eab94497302c869a7b37c
3    3d458cfe55cc03ea1f443f1562beec8df51c75e14a9fcf9a7234a13f198e7969
5    a1e74784f7fe3348bb598fcc9dc4421db9cbe4f3167ad850e28746007ab7a4d7
6    3d458cfe55cc03ea1f443f1562beec8df51c75e14a9fcf9a7234a13f198e7969
14   306f9d8b94f17d93dc6e7cf8f5c79d652eb4c6c4d13de2dddc24af416e13ecaf
```

## Appendix B — Event digest differences in Test E

```text
Event 109 — PCR 8 — GRUB linux command
Before: d71a2ada7f524b18e703820e459c054d02a313ac1b85f8ce04c1ae70ceb262d5
After:  8076d98468b2e20e73e74c439eb97fbabb651573d0d3ebe313e407d5c88551b2
Reported event size: 85 -> 94 bytes

Event 111 — PCR 8 — kernel_cmdline
Before: 641bf12972612a6fa7aa1279263731eb67d30355a6ffd908a0784df0c0036d4b
After:  196f21b05af98a9df7fdac58a3b4d5143ae34f482472dc07e1dd62e594e0db0e
Reported event size: 85 -> 94 bytes

Event 114 — PCR 9 — EFI LoadOptions
Before: 599ffadc7c3d7f155ee6b0ef526400dfe49eb77236e6c4187e2a452025c90884
After:  00e1a1063695eb95b413542a4e6037f537de439c0dcdd1443b1402b1155960a8
Reported event size: 34 bytes (unchanged tag payload)
```

The Event 114 tag describes the measured data; its displayed tag payload need not contain the command-line string itself. The underlying digest changed even though the tag description and length remained unchanged.

## Appendix C — Experimental artifacts and evidence provenance

Preserve the following files from the guest:

```text
~/tpm-test/
  pcr-before.txt
  pcr-after.txt
  pcr-modified.txt
  pcr-restored.txt
  pcr-after-resize.txt
  pcr-after-resize-reboot.txt
  pcr-sealing-reboot.txt      # if captured during F.7
  eventlog-before.yaml
  eventlog-after.yaml
  eventlog-modified.yaml
  eventlog-after-resize.yaml
  eventlog-after-resize-reboot.yaml
  hash-before.txt
  hash-after.txt
  hash-modified.txt
  sealing/
    pcr-normal.bin
    pcr.policy
    seal.pub
    seal.priv
    primary.ctx              # transient; recreate after reboot
    seal.ctx                 # transient; recreate after reboot
```

For future evidence capture, retain the raw binary firmware event log, full command transcripts (including return codes), package versions, domain XML, kernel configuration and boot timestamps, in addition to the decoded logs. The experimental baseline and sealed blobs should be archived before modifications. Do not expose real production secrets or sensitive TPM provisioning material in a report.

Primary evidence used for this report: the operator's kernel configuration and TPM device transcript of 21 November 2026; the UEFI guest TPM property and PCR output of 22 November 2026; the supplied decoded event-log and file-hash transcript (`20261122-045213`); and the operator's reboot, command-line modification and Unseal transcripts of 22 November 2026. Supplemental Test G uses the operator's disk expansion, LVM resize and post-reboot event-log comparison transcripts of 22 November 2026. Commands in this report reproduce the recorded procedure, with a reusable capture helper introduced for readability. Where supporting output was not separately captured, the report distinguishes that limitation from the observed outcomes. The architecture and future tests are proposed work rather than experimental results.

---

**End of report.**
