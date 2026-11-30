# AEGIS 0.5.0 validation

## Resumed frozen-input qualification — completed

The previously interrupted gates were resumed against the exact frozen inputs, with no controller, kernel, source or image changes admitted into those runs:

| Gate | Passing checks | Report |
| --- | ---: | --- |
| Source-image native workflows | 61 | [source native](validation/m05-resumed-source-native/services-topology-results.json) |
| Engineering BIOS installation, disk persistence and legacy preservation | 100 | [engineering BIOS](validation/m05-resumed-engineering-bios/installer-bios-results.json) |
| Source UEFI installation and disk persistence | 86 | [source UEFI](validation/m05-resumed-source-uefi/installer-uefi-results.json) |

Frozen engineering ISO SHA-256: `7ad9d8ffe63b32b09d1348966ed2dbe623b652abe10bdb2b20b47642d6f37be7`.

Frozen source ISO SHA-256: `157a17e5f966edabe6ad4e33d7b4028b4528c475e79fc88c9bb7c8dbda1d19b3`.

Frozen controller SHA-256: `b144e1e09fb2ce1f4e01235634ed7f406277bea9e0900d599e3c53f5f1280c3e`.

These three gate results supersede the interrupted status recorded below. They establish those workflows for the frozen 0.5 inputs only; new 0.6 components and images have separate evidence. The earlier checkpoint observations are retained for traceability.

---

This release is sequence 500 and state compatibility generation 3. This record separates source and controller tests, exact boot-image checks, running-kernel observations, packet fixtures, and installation tests. It is an engineering release record; it does not establish production readiness, full RouterOS parity, flawless defense, or a qualified autonomous model.

## Frozen release identity

The optimized Linux x86-64 controller is **6,459,072 bytes**, version `aegis 0.5.0`, SHA-256 `b144e1e09fb2ce1f4e01235634ed7f406277bea9e0900d599e3c53f5f1280c3e`. It was built with Rust 1.100.0, the locked dependency graph, release LTO, one code generation unit, `opt-level=s`, stripped symbols, and abort-on-panic. The third-party registry graph contains the same 202 packages as 0.4.

| Image | Bytes | SHA-256 |
| --- | ---: | --- |
| Engineering x86-64 | 79,405,056 | `7ad9d8ffe63b32b09d1348966ed2dbe623b652abe10bdb2b20b47642d6f37be7` |
| Source-base x86-64 | 84,803,584 | `157a17e5f966edabe6ad4e33d7b4028b4528c475e79fc88c9bb7c8dbda1d19b3` |

The engineering ISO grows by 217,088 bytes over its recorded 0.4 base; the source-base ISO grows by 65,536 bytes. These are complete boot-media sizes, not RAM requirements, installed-state sizes, or throughput measurements. Model weights remain external. Final archive and accompanying-artifact digests belong to `SHA256SUMS.txt`; hashes establish byte integrity, not publisher signatures.

## Host and controller checks

The complete Rust suite reports **392 passed, zero failed, and four explicitly ignored tests**, across 23 completed suites. The four ignored tests require Unix-domain sockets, which this executor rejects. New coverage includes route validation, exact route ownership and reconciliation, restore-bank independence, VLAN membership/admission validation, DNS modes and record compilation, domain migration, DHCP options, and backup-generation compatibility. [m05-host-validation.json](validation/m05-host-validation.json) binds the source inputs, controller, and retained individual reports.

The exact optimized release controller passes **106 existing console checks, 53 network-console checks, and 24 new core-console checks**—183 total—with no reported JavaScript errors. The tests exercise actual embedded HTML/JavaScript against a private lab controller, including route and bridge forms, DNS/DHCP edits, revision guards, escaping, and unavailable live observations. They do not apply host network configuration.

The separate verified-TLS HTTP regression passes **57 checks** over actual HTTP/1.1 and negotiated HTTP/2, including valid same-origin administration and rejection of foreign or malformed origins. This retains the earlier cross-origin correction without opening cross-origin access. See [http-origin.json](validation/m05-host/http-origin.json).

Rust formatting passes. Shell syntax passes for 37 scripts. The new image-boundary suite passes 10 focused tests. The bounded NPK inspector passes three rejection/bounds tests and reproduces the supplied package's inventory byte for byte. Eight generated DNS configurations also pass native dnsmasq syntax checking; the packet suites separately determine whether their records and options work on the wire.

**Rendered-browser qualification remains unavailable.** The executor rejects the required Unix-domain socket before Chromium can render the application. No pixel, viewport, focus, native-dialog, browser-CSP execution, or visual clipping pass is claimed. The DOM reports explicitly record their shims and injected response fixtures. The mobile/sidebar changes retained from 0.4 have source/DOM coverage; their visual acceptance still requires a permitted browser environment.

## Native appliance gates

Qualification uses the exact images above, one virtual CPU, single-threaded QEMU TCG, and 768 MiB RAM. Tests use disposable guest disks and isolated guest namespaces; they do not change the host firewall, routes, interfaces, or disks. Startup has no serial device and no setup keypresses. Later authenticated VGA input is diagnostic work, not an installation requirement.

The diagnostic CD is read-only and separate from the unchanged product ISO. Its helpers generate bounded fixture traffic and read observations. Product API transactions, exact generated artifacts, manually constructed packet fixtures, and cold-boot persistence are reported separately rather than treating any one of them as proof of the others.

**Final qualification was interrupted.** The engineering service/topology gate completed successfully. The source gate recorded 32 workflow passes before the execution stopped; it has no final outcome. The two final installer jobs had not started. Earlier incomplete installer attempts remain historical failures, not substitutes for these missing gates. The [checkpoint receipt](validation/history/m05-interrupted-qualification/checkpoint.json) preserves the original reports without rewriting their outcomes.

| Final gate | Recorded outcome |
| --- | --- |
| Engineering native services/topology | **PASS:** 60 workflow checks; separate fixtures report 70 legacy service, 69 core network, 52 core service and 32 inspection assertions. Inputs unchanged. |
| Source native services/topology | **INCOMPLETE:** 32 workflow passes recorded before interruption; no completed packet-suite result. |
| Engineering BIOS installation, including legacy media | **NOT RUN** in the final driver. The earlier 32-pass attempt stopped at a missing host inspection tool. |
| Source UEFI installation | **NOT RUN** in the final driver. |

The workflow checks summarize operations whose nested fixture assertions are reported separately; these counts are not added into a single total. The engineering result covers its exact ISO and does not establish the source image or installation gates.

<!-- NATIVE_RESULT_MATRIX -->

The service/topology gate retains the earlier 70-assertion native regression for DNS, DHCP, cache behavior, firewall protocols/ports, redirect, and VLAN packet matching. Its 0.5 extension checks actual product route application/removal while preserving an independent route using the same reserved protocol; dedicated and LAN-only DNS process/listener boundaries; and filtered-bridge kernel readback plus rollback. The access-port packet fixture imports the exact product-generated bridge admission rules unchanged and binds their digest to both customer-tag and provider-tag rejection, with a successful untagged control and packet counters. That distinction matters: the surrounding diagnostic topology is built explicitly inside the child namespace.

The additional service fixture compiles actual typed AEGIS configurations and checks local A records over UDP and TCP, plus AAAA/CNAME/PTR/SRV/TXT records over UDP, scoped forwarding/rebinding controls, all four DNS client/server combinations, shared DHCP names, and the encoded DHCP ACK bytes for options 15, 42 and 121. The route fixture checks IPv4/IPv6 reachability, metric choice, discard-route behavior, and permitted/denied VLAN paths. A failure marker or unmet pristine-namespace precondition fails the gate.

The inspection fixture uses the shipped controller's compiled rules, kernel and Suricata in a pristine child network namespace. Its 32 assertions cover an ordinary HTTP control, an allowed IDS marker with EVE signature 1000001, a blocked IPS marker with signature 1000002, NFQUEUE bypass without a listener, fail-closed behavior before and after sensor shutdown, and recovery after removing the queue rule. These are harmless fixed IPv4/HTTP cases. They do not qualify production sensor identity/supervision, IPv6 inspection, broad threat detection, encrypted payload inspection, or sustained throughput. The result explicitly records `product_sensor_supervision_exercised: false`.

Installation qualification verifies that saved bridge PVID/tagged membership, IPv4/IPv6 routes, DNS client intent, typed TXT records, and administrator credentials survive disk-only boot and matching-media reuse. Occupied disks and ambiguous targets must remain unchanged. These cases do not establish general power-failure resilience or all storage/controller combinations.

## Findings corrected before the final artifact freeze

The final controller closes two issues found during independent review. Privileged maintenance/network entry points now require root and the exact bounded regular appliance marker contents, rejecting empty, malformed, oversized or symlink markers. Route preflight rejects known IPv4 subnet-broadcast and reserved `0/8` next hops, including explicit `onlink`; it preserves `/31` and `/32` host semantics. Observed DHCP-prefix changes defer a newly broadcast next hop and withdraw only its exact owned route. Seven additional Rust regressions cover these guards and transaction/ownership behavior. The final controller and image digests above include these corrections.

The offline update packer now supports generation 3 with source sequence at least 500, while preserving explicit historical generation bands and rejecting cross-generation transitions. Eleven focused CLI tests use temporary keys and nonbootable fixture payloads; no trusted update bundle was produced. The source-release packer also rejects symlinked input/source roots and output nested inside selected source trees, and handles an ISO already at its output path. Nine focused packaging tests cover those demonstrated boundaries. See [update-packer evidence](validation/m05-update-packer-audit.json) and [packaging evidence](validation/m05-packaging-boundaries.json).

The first engineering native attempt used the earlier candidate controller and stopped after 33 core-service assertions. Its fixture reported a successful DNS-process stop, then the next listener failed with “Address already in use.” The [original failed report and logs](validation/history/m05-candidate1-core-service-stop-failure/services-topology-results.json) remain preserved. Applet-level reproduction established that the engineering BusyBox's old grep invocation did not match later NUL-separated process arguments; the fixture incorrectly removed the PID file without stopping that process. The correction explicitly converts argument separators, validates exact executable/config/PID identity and process start time, waits within a bound, and fails on unknown ownership or unsuccessful cleanup. Eleven nonnetwork regressions pass under each of the host, engineering and source shell environments. [The correction record](validation/history/m05-candidate1-core-service-stop-failure/correction.json) requires a native rerun; it does not retroactively pass the original attempt. Current final-image results are recorded separately above.

The added inspection fixture also received independent review and 26 host-safe boundary assertions before execution. It requires the real shipped sensor, explicit observation success, known ping/HTTP negative-result codes, owned-process cleanup and an empty initial namespace. Its [host receipt](validation/m05-inspection-host-boundary.json) records that stage as not natively executed; only the separate final guest result establishes packet compatibility.

The first inspection run against the final controller stopped after 17 inspection assertions, before starting Suricata, because it could not establish the diagnostic HTTP server's process identity. Its earlier network and service suites passed, but that incomplete run does not qualify IDS/IPS. The [failed report and logs](validation/history/m05-inspection-launch-failure/services-topology-results.json) are preserved. Host reproduction under each image's exact BusyBox shell showed that backgrounding the `ip()` shell function can make `$!` identify a wrapper shell. The corrected fixture launches `/usr/sbin/ip` directly and retains the exact executable, full-argument-digest and process-start-time cleanup checks. Six launch-path cases passed across the two shells, including real diagnostic HTTP server start, one loopback request and owned-process stop. The [correction record](validation/m05-inspection-launch-correction.json) distinguishes this host diagnosis from the failed guest's missing process-identity data; it does not replace the required native rerun.

An initial BIOS installer run against the final engineering image completed 32 checks before host-side filesystem inspection encountered a missing `e2fsck` executable. The initial installation and saved core configuration checks passed, but disk-only boot and the full preservation matrix were incomplete. The [failed installer report](validation/history/m05-installer-missing-host-fsck/installer-bios-results.json) remains separate from the final result. The scoped validation environment now contains signature-index-verified `e2fsck` and `debugfs` 1.47.2 tools; a [complete host preflight](validation/m05-installer-tool-preflight.json) checked their runtime dependencies, all directly referenced firmware/tool paths, BIOS/UEFI firmware and OCR. The [tool-recovery receipt](validation/history/m05-installer-missing-host-fsck/tool-recovery-correction.json) binds the original failure and corrected environment. This correction changes validation tools, not the controller or either ISO.

## Kernel, image construction, and notices

Both images extend the exact recorded 0.4 bases. The [engineering audit](validation/m05-engineering-image-audit.json) and [source-base audit](validation/m05-source-image-audit.json) record every permitted initramfs addition/replacement/deletion and verify that unrelated archive records remain byte-identical. The input ISO and controller digests are mandatory builder guards. Unexpected paths, symlinks, input versions, module identities, and unapproved payload changes are rejected.

The engineering image retains its pinned Debian `6.12.117+deb13-amd64` kernel. It adds the bridge utility from iproute2 6.15.0-1 and `nft_meta_bridge.ko` from the exact matching kernel package; existing bridge/netfilter dependencies are checked against that same package before module indexes are rebuilt. Engineering changes 10 existing initramfs records, adds three, and removes none. At ISO-payload level, only the initramfs and boot checksum file change.

The source-base image rebuilds upstream Linux **6.12.117-aegis05**, enabling bridge VLAN filtering, bridge-family nftables support, and bridge metadata. The kernel is 14,885,888 bytes, SHA-256 `28b54c6a7546b0674d1988d141cd05fc59566844bc35492e5bf505d72739b314`. All eight selected loadable modules are rebuilt with that same configuration/compiler and distinct ABI; the previous module tree is removed completely. **118 independently required kernel controls pass, with zero requested-fragment differences.** See [kernel provenance](validation/m05-source-kernel-build-provenance.json), [configuration qualification](validation/m05-source-kernel-config-qualification.json), and [compiler verification](validation/m05-kernel-host-toolchain-package-verification.json).

The kernel-build provenance retains its original build-stage `runtime_qualified: false` value. Running-kernel and packet results belong to the separately recorded final guest qualification; the build receipt is not rewritten to imply that those tests had already occurred when the kernel was built.

The original Buildroot GCC 15.3.0 / binutils 2.45.1 toolchain was unavailable. This kernel rebuild instead uses Debian GCC 14.2.0-19 and binutils 2.44-3; the relevant compiler, assembler, linker, and Make bytes match packages from a signature-verified Debian index. Compiler-feature differences, including unavailable `CONFIG_CC_HAS_COUNTED_BY`, are recorded. Passing the 118 selected kernel controls does not establish identical compiler hardening. No upstream Linux source patch was applied. The retained Buildroot 2026.08.2 userland and bootloaders are not freshly rebuilt, and this delivery does not claim a fresh complete Buildroot build.

Source-base initramfs changes six existing records, adds 33, and removes 33; the additions/removals replace the complete module ABI tree. At ISO-payload level, the kernel, initramfs, and boot checksum file change. The source resolver configuration becomes an explicit regular file containing `nameserver 127.0.0.1`. The former absent symlink target was a configuration gap; the preserved 0.4 native resolver observation succeeded, so this correction must not be presented as proof that all older source-image DNS was broken.

Both final image constructions were repeated with the same frozen inputs and tools in separate output/extraction directories. **Both ISOs and both initramfs archives are byte-identical**, with four complete byte comparisons in [m05-image-repeatability.json](validation/m05-image-repeatability.json). This establishes repeated incremental image construction; it does not establish independent reproducibility of the kernel compilation or every upstream component from source.

The notices bundle preserves historical material and adds current dependency/build provenance, licenses and source pointers. The separate source-kernel evidence bundle preserves the kernel, selected modules, configuration, build recipe/log and compiler evidence. Neither bundle is represented as a complete corresponding-source distribution. No vendor NPK, extracted vendor executable, runtime secret, or raw guest packet capture belongs to the source release.

## Compatibility and operating boundaries

Release 0.5 uses state compatibility generation 3 because its saved objects are not readable by older strict controllers. Earlier generation-1/2 updaters reject this in-place transition. Current A/B updates require a compatible generation-3 source; no trusted cross-generation update bundle is supplied. Export an encrypted backup, preserve the old disk, install 0.5 on a separate eligible blank disk, and import through the current typed validators. Generation-1/2 backups remain eligible for validation; current exports declare generation 3. The route ownership journal is operational state under `/run`, outside exchanged configuration banks, and is never imported from a backup.

Fresh defaults remain `admin` / `aegis`, automatic LAN HTTPS, local VGA login followed by a shell, NIC0 WAN/NIC1 LAN, and one-NIC LAN. LAN requests DHCP before the `192.168.0.1/24` fallback. Installation targets exactly one eligible entirely blank disk without a setup wizard. Existing or ambiguous disks are preserved. Attaching newer optical media is not an implicit installed-slot update.

Static routes use the main table and are bounded to 64 entries. Bridge VLAN support is software switching with explicit CPU-port membership; it does not add hardware offload or transparent inspection of every switched frame. DNSSEC prerequisites remain unavailable in these profiles and are reported honestly. DHCP relay, IPv6 RA/DHCPv6/prefix delegation, trusted time service, QoS, VPN/tunnel control, dynamic routing, VRFs, HA/state synchronization, and the other listed roadmap items are not supplied by protocol-match controls. [CORE-NETWORK-0.5.md](CORE-NETWORK-0.5.md) defines the exact configuration contracts.

No new real LLM was qualified. Fresh installations remain in Observe mode. Model inference stays outside the forwarding path; the retained AI controls use typed proposals, evidence requirements, scoped/expiring actions, feedback, and explicit authority limits. No model-weight training, arbitrary generated-patch deployment, hard real-time inference, or guarantee against repeated mistakes is claimed.

Physical hardware, VMware/ESXi, sustained throughput/latency, long-duration load, rendered-browser operation, broad power-loss/full-disk interruption, trusted time, production key custody, and independent security review remain outstanding. Historical 0.4 and earlier results retain their original identities and are not counted as new 0.5 passes.
