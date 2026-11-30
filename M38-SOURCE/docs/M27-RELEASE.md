# AEGIS M27 · 0.6.2 · factory sequence 602

## Release status

M27 is a source candidate. The host C, Python and JavaScript checks ran. The build host used to prepare this package lacked Rust, QEMU and the new appliance image. The release controller, full-size crypto round trip, live kernel ruleset, firmware boots, physical power loss and authenticated commercial endpoints have no pass result from this build. A historical binary in the source tree predates M27. Use the controller and ISO produced by the builder.

## Geo blocking and recovery

| Bound | M27 |
| --- | ---: |
| Data rows per IPv4 or IPv6 CSV | 10,000,000 |
| Raw file per family, import and legacy encrypted backup | 1,024 MiB |
| Generated Geo nft policy across selected families | 1,024 MiB |
| Combined decoded data in one legacy archive | 2,152 MiB |
| Encrypted archive and backup transfer ticket | 4,312 MiB |
| Ordinary upload and firmware ticket | 1,024 MiB |

A selected IPv4 file and a selected IPv6 file can each occupy 1,024 MiB in the same backup. The larger ticket accommodates legacy JSON hex encoding and metadata. The AES-256-GCM/PBKDF2 format and passphrase rules remain compatible with earlier files. Older controllers keep their own size limits. Large v1 restores still require several GiB of RAM plus room for the restored files and the previous configuration. Use a desktop browser with a native save picker to stream the encrypted file to disk. Other browsers assemble the download in memory.

The controller validates one CSV at a time outside the administrative lock. Publication repeats the authorization checks, reopens the completed upload and verifies the digest while copying new data. The operator still chooses when to activate a dataset. Receipt writes stream to a temporary file before atomic publication. Larger rulesets receive a longer bounded nft validation/apply deadline. Kernel capacity and activation latency depend on the appliance.

## AI providers

Open **AI providers → Add provider**. Choose a preset, enter the deployment-specific model or bot ID, review its endpoint, choose a task and save. Add its credential through the provider card. Use **Detection qualification** with synthetic labeled cases before assigning production evidence. A provider returning a rate limit or a temporary service error records a distinct failure. Aegis does not send the failed request to an unassigned model.

| Configuration | Coverage in M27 |
| --- | --- |
| Native model APIs | Anthropic Messages for Claude, Google generateContent for Gemini, local Ollama |
| Chat Completions | OpenAI, xAI Grok, Mistral, Groq, DeepSeek, Cohere, Microsoft Foundry, Amazon Bedrock's compatible endpoint, OpenRouter, Hugging Face Inference Providers, NVIDIA, Together AI, Fireworks AI, Cerebras |
| Private deployments | vLLM, llama.cpp, LM Studio and a custom compatible endpoint |
| Published agent | Microsoft Copilot Studio through Direct Line 3.0 |

The UI offers 33 entries across 21 named services or runtimes and one custom connection. Entries include editable deployment templates. Availability depends on the account, region, protocol, model and output support. Aegis can assign up to eight configured providers to its existing routing roles. The catalog size and simultaneous provider count are separate limits. Gateways may perform their own downstream routing. Pin a specific backend at the gateway when the destination matters.

**Copilot Studio** requires a published agent on Direct Line, its channel secret, the correct regional endpoint and the bot ID appearing in its activities. Configure the agent for a single text reply with the Aegis proposal JSON and a correlated replyToId. Disable external actions and connectors on that agent. Aegis opens a conversation, uses its scoped token to send and poll, ignores greetings and unrelated activities, and checks the returned proposal against local policy. Missing correlation, interactive responses and expired deadlines produce no proposal. Microsoft 365 Copilot Chat, Security Copilot, consumer Copilot and GitHub Copilot have separate service contracts or authentication requirements. This release adds a connector for Studio. A Microsoft 365 or GitHub subscription alone does not configure it.

[Microsoft Direct Line authentication](https://learn.microsoft.com/en-us/azure/bot-service/rest-api/bot-framework-rest-direct-line-3-0-authentication) · [Receive activities](https://learn.microsoft.com/en-us/azure/bot-service/rest-api/bot-framework-rest-direct-line-3-0-receive-activities) · [GitHub Copilot SDK](https://github.com/github/copilot-sdk) · [Hugging Face inference providers](https://huggingface.co/docs/inference-providers/)

## Build and run the acceptance checks

Put the original ZIP and its companion script in the same directory. On x86-64 Ubuntu 24.04 or Debian 12/13, run the script as an ordinary user. On WSL2, choose a Linux filesystem for the build directory. The default build installs dependencies with apt, installs the pinned Rust toolchain if needed, validates source hashes and modes, runs the controller tests and full Geo matrix, builds the defense ISO and executes both firmware matrices.

```bash
bash Build-AEGIS-M27.sh --jobs 4
```

| Command | Scope |
| --- | --- |
| `bash Build-AEGIS-M27.sh --host-check` | Reconstruct and verify source. Run portable model, installer, UI, transfer and catalog checks. |
| `bash Build-AEGIS-M27.sh --controller-only` | Also compile and test Rust, run the exact 1 GiB policy boundary, exact 1 GiB selected-CSV backup/restore, 10M-row acceptance/overflow, API smoke and six small Geo workloads. |
| `bash Build-AEGIS-M27.sh --controller-only --full-geo-matrix` | Run the full 18-case benchmark using the newly built controller. |
| `bash Build-AEGIS-M27.sh` | Also build the appliance, compare its payloads to the ISO and run the firmware checks on disposable VM disks. |

The default work directory is `~/aegis-m27-build`. Find the host controller in `controller-target/release/aegis`, the defense ISO in `buildroot-defense/build/images/aegis-x86_64.iso`, build logs in `logs/` and measured results in `qualification/`. The builder requires network access for initial dependencies. Place temporary files on a roomy Linux filesystem if /tmp is RAM-backed. A 4 GiB VM test disk is a fixture for installer behavior. It is too small for the largest dual-family restore.

## Validation record and release gates

| Area | Result during preparation |
| --- | --- |
| Appliance host regressions | 148 cases passed across 17 suites, including installer credentials, networking and update lifecycle. |
| Host milestone checks | 21 Python cases passed, including local consent and wrong-disk cases. C quorum checks passed 20,480 exhaustive comparisons plus tail and invalid-input cases. All 26 service-flow UI cases passed. |
| Expanded model catalog | The rendered selector and submitted form fields were exercised for all 33 entries. |
| Browser backup transfers | Passed the 4,312 MiB ticket boundary, rejection at one byte over, separate firmware ceiling, chunk writes, failed-offset abort and ticket cleanup using mock chunks. |
| Benchmark harness | Six authenticated loopback smoke runs completed with the historical controller at 2,500 rows. These runs verified the harness. They do not measure M27 performance. |
| Native qualification | Included in the builder. New Rust, full-scale benchmark, kernel and VM results are outstanding. |

The Geo matrix covers 1M, 5M and 10M rows for each family with ordered, shuffled and fragmented ranges. It records elapsed import and lab policy stage time, controller peak RSS, input and controller hashes, and management request p50/p95/p99 with sample counts. Kernel activation needs separate target-appliance measurement. Compare release and baseline on the same hardware before claiming a speedup.

The installer matrix selects Install in the real GRUB menu. It exercises a blank disk, GPT, MBR and an existing AEGIS installation, both consent outcomes, two disk-only boots, persistent credentials and whole-disk hashes on decline. Five additional direct-kernel diagnostic boots attach the same optical media and observe partitioning, filesystem creation, payload copy, bootloader and commit announcements over serial. Each kills the VM at an observed boundary and checks that declining on the next boot preserves the interrupted disk and the other disk. Those tests do not simulate storage-controller cache loss or every machine instruction within a write. The explicit Install boot uses RAM unless installation completes.

Remain on the last qualified image until the new controller and ISO have passed on the intended appliance. Outstanding evidence includes the native results above, HF1 comparative timings, live nft activation/rollback under pressure and a credentialed qualification run for each selected production endpoint. Source checks and synthetic transcripts do not establish model accuracy or a production availability target.
