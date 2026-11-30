# VMware ESXi controlled-pilot profile

This is a deployment profile to qualify on the operator's ESXi environment.
QEMU/OVMF results are not VMware qualification. Record the actual ESXi release,
virtual hardware version, firmware, CPU model and virtual devices when running
this gate.

## VM configuration

Create an x86-64 Linux VM with BIOS or UEFI firmware. Use a CPU exposing SSE4.2
for the separately packaged Debian Suricata profile. Secure Boot is not enabled
by this release's unsigned firmware boot chain.

Use one blank intended installation disk, at least 512 MiB. Do not attach
cloned or multiple `AEGIS_BOOT` volumes during firmware qualification; the
current GRUB contract locates that filesystem by label. A 2 GiB thin disk is
a convenient pilot allocation for state, retained logs and candidate bundles;
this is an allocation recommendation, not a measured minimum for production
traffic. Configure a tested virtual SCSI controller or SATA/NVMe controller and
record it in the report. The engineering image includes virtio, VMware PVSCSI, common LSI,
AHCI and NVMe drivers; the source profile also selects them explicitly. Presence
of a driver is not proof of that controller's qualification.

Attach NIC0 to the intended upstream/WAN port group and NIC1 to a separate LAN
port group. With one NIC, attach it to LAN. Firmware/PCI order is used for first
discovery; verify the MAC-to-role mapping shown in Interfaces. VMXNET3 and Intel
e1000/e1000e drivers are included and explicitly loaded by the engineering init
path. Select one NIC type for a qualification run and record it.

Start with two vCPUs and 1 GiB RAM for a functional pilot; record actual memory,
inspection rules and traffic rate before deriving capacity requirements. Model
weights and inference services remain external to the firewall VM.

Boot the ISO. Do not answer installation prompts: none should appear. The local
console should reach an authenticated VGA login. Connect to the assigned LAN
DHCP address on HTTPS8443, or 192.168.0.1:8443 if no DHCP lease was obtained, and
sign in with admin/aegis on fresh state. After installation, detach the ISO and
cold-boot the disk.

## Required operator evidence

1. Record exact ISO SHA256 and VM/host configuration.
2. Confirm unattended installation, default console login, LAN web access and
   rejection of web access from WAN.
3. Verify both NIC MACs/roles; repeat with a single LAN NIC.
4. Verify LAN DHCP and no-server fallback, WAN DHCP, and delayed DHCP recovery.
5. Change the administrator password and an interface label; cold-boot without
   the ISO and prove the changed password and configuration persist.
6. Exercise an unconfirmed network change and prove rollback restores access.
7. Stage an authorized signed update; prove candidate boot, health confirmation,
   and preservation of settings. In a disposable VM, reset an unconfirmed trial
   to prove fallback. Preserve a separate tested backup first.
8. Measure forwarding, packet loss, latency, controller and sensor memory with
   the intended rules and traffic. Keep AI latency separate from packet latency.
9. Document every unexercised test as such. No ESXi success is claimed merely
   because a VM definition was created or drivers were included.

No host networking, ESXi inventory, production disk or external appliance is
modified by the repository's local QEMU validation scripts.
