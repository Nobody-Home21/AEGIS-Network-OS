# AEGIS M26 · Installation, Geo capacity and AI task routing

AEGIS 0.6.1, factory sequence 601. This source includes the M25 HF1 fixture corrections. Rebuild the controller and defense ISO to use M26. The historical executable and archived results in the source tree predate this work.

## Installation

Boot the ISO and select **Install AEGIS**. The local VGA console shows eligible device names and sizes. On a used disk, choose the target and enter its exact erase phrase, such as `ERASE sdb`. The installer verifies the ISO payload and rechecks the device identity, size, mounts, holders and swap before replacing its partition table. After writing the table, it waits for the new partition geometry before formatting and installing BIOS and UEFI boot support. Repartitioning destroys access to the old filesystems. It is not a secure erase of all sectors.

Press Enter, enter a mismatched phrase, or let either 90-second prompt expire to continue live with RAM settings. The explicit install path suppresses discovery of old AEGIS state for the rest of that live session. A single disk that passes the full-device zero scan retains automatic installation. Supported local targets have 512-byte logical sectors and capacities from 4 GiB to just under 2 TiB. A second attached disk bearing AEGIS boot or state labels requires disconnection to avoid ambiguous installed boot. Ordinary live boots and existing installations keep their compatibility and recovery paths.

## Geo blocking

The Web upload and controller accept up to **10,000,000 valid data rows per CSV**. An optional recognized header and blank lines are excluded from the count. Files retain their 1 GiB size ceiling. Sorting and overlap validation still run before publication. The importer shares country codes across rows, and the compiler merges ordered intervals while emitting a set. This removes two intermediate range collections from the compiler. Fragmented inputs can still exceed the separate 192 MiB compiled-policy limit. Range storage, sorting and kernel set activation still need memory.

Upload under Geo blocking, choose the address family when needed, then select countries and policy scopes. Importing a file leaves the active policy in place until an operator applies the policy. The legacy encrypted backup format rejects an active Geo CSV exceeding 128 MiB. Retain the original CSV and its SHA-256 when using a larger dataset.

## Model configuration and routing

In **AI providers**, select **Add provider**, choose a model preset, review its endpoint, and save. Use the provider card to supply its credential when required. Local Ollama requires a reachable service with the selected model installed. The UI obtains its catalog from the authenticated controller. The endpoint and model ID remain editable for private deployments. Provider access, service availability and structured-output support depend on the specific deployment.

| Service | Presets |
| --- | --- |
| xAI | Grok 4.7 |
| Anthropic | Claude Sonnet, Opus and Haiku 5.5 |
| OpenAI | GPT-5.6 Sol, Terra and Luna |
| Google | Gemini 3.8 Flash and 3.5 Flash-Lite |
| Mistral | Large Latest and Small Latest |
| Local Ollama | Qwen3 8B, Llama 3.2 3B, Gemma 3 4B and Llama 3.1 8B |

Choose **Assign task** on a configured provider. For example, use Grok for network detections, Claude for malware verdicts and a local Ollama model for host behavior. The appliance accepts eight configured connections; each specialist task has one owner. A single General provider can cover all three categories. With specialists configured, the first General provider in configuration order handles categories without an owner. Without a General provider those categories receive no remote analysis. Manual-only providers require an explicit analysis request. A manual analysis sends the operator-selected provider the current eligible evidence context across categories.

Automatic routing selects qualifying native records before ranking, then sends each owner its policy context, selected evidence and relevant historical context. Provider jobs execute sequentially. They share the existing ceiling of 60 inference requests per hour. Separate task histories prevent one specialist from suppressing another's first eligible request. Reassignment, frozen autonomy or a changed credential can invalidate an in-flight result. A provider failure does not authorize forwarding its evidence to another endpoint. Other eligible tasks can proceed. The deterministic broker still checks proposed actions before enforcing them. M26 implements evidence-based task assignment; model voting, dynamic performance-based provider selection and cross-provider failover are future work.

## Build and validation

Place the release ZIP beside `Build-AEGIS-M26.sh`. Run as an ordinary user on x86-64 Ubuntu 24.04, including WSL2, or Debian 12/13. Keep the build directory on the Linux filesystem.

```bash
bash Build-AEGIS-M26.sh
```

The default run installs apt prerequisites, selects or installs the specified Rust toolchain, verifies and reconstructs the source, runs host and Rust tests, runs the release-mode 10,000,000/10,000,001-row boundary test, builds and smoke-tests the controller, then builds and inspects the defense ISO. Inputs for toolchain installation, Cargo and Buildroot need network access on a first build. Use `--controller-only` for the tested controller path without the ISO or `--host-check` for source, host and Web checks only. The default ISO path is `~/aegis-m26-build/buildroot-defense/build/images/aegis-x86_64.iso`.

Host checks exercised 21 Python release tests, the C behavioral model and quorum selector, 26 service-flow UI checks, the autonomous-response UI, and the preset selection handler for all 15 models. Another 148 appliance-related host regression tests passed. Installer tests used a pseudo-terminal, simulated disk metadata, and a partition command recorder. They exercised consent, decline, timeout, multiple disks, old AEGIS state, changed identity, bad media, and busy disks. No physical disk was partitioned. The tests establish the write boundary up to the first partition request.

The available environment lacked Rust/Cargo, QEMU, a compiled M26 image and live provider credentials. Rust compilation and tests, real ten-million-row performance, firmware boot, installed persistence and paid-provider inference remain unverified. Image-specific TLS and SquashFS ownership probes require their matching image and toolchain fixtures. A passing ISO checksum and boot catalog on the build host are separate from a successful VM boot.

## M27 · Bug fixing, performance and recovery

| Priority | Work | Acceptance evidence |
| --- | --- | --- |
| 1 · Installer and recovery | Boot the exact M26 image under BIOS and UEFI with blank, GPT, MBR and prior AEGIS disks. Include a second, untouched disk and interruption during each write stage. | Record image and disk hashes; prove a declined installation leaves all disk bytes unchanged; reboot a confirmed installation twice from disk with persistent settings; prove the unrelated disk stays unchanged. |
| 2 · Geo scale | Run IPv4 and IPv6 tests on ordered, shuffled and fragmented inputs at 1M, 5M and 10M rows while serving management traffic. Include one-row overflow and a ruleset exceeding the output limit. | Publish peak RSS, elapsed time, nft validation/activation time, and p50/p95/p99 API latency against HF1 on identical hardware. Verify old policy survival on every failed import or activation. |
| 3 · Provider reliability | Replay concurrent network, malware and flow incidents with slow responses, rate limits, malformed JSON, credential rotation, process restart and task reassignment. Run one authenticated structured-output case per selected production endpoint. | Record per-task latency, completed and skipped work, budget use and duplicate decisions. Verify zero deliveries to unassigned endpoints and zero activations from stale authority. |
| 4 · Release decision | Fix reproduced defects, add a regression for each, and rebuild the final candidate from clean inputs. | Tie all results to the same ISO and controller hashes. Close data-loss, policy-bypass and management-loss defects before promoting that image. |
