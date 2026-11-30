use aegis::{
    policy,
    runtime::{self, Runtime, Snapshot},
    storage, telemetry,
};
use anyhow::{bail, Result};
use clap::{Parser, Subcommand};
use std::{io::Read, net::SocketAddr, path::PathBuf};

#[derive(Parser)]
#[command(
    name = "aegis",
    version,
    about = "AEGIS Network OS appliance controller"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}
#[derive(Subcommand)]
enum Commands {
    /// Hierarchical, RouterOS-style administrative CLI through the native controller.
    Cli {
        #[arg(long, default_value = "/var/lib/aegis/controller")]
        state_dir: PathBuf,
        #[arg(long, default_value = "/run/aegis-control/control.sock")]
        socket: PathBuf,
        /// Execute exactly one AEGIS command without entering interactive mode.
        #[arg(long)]
        execute: Option<String>,
    },
    /// Manage write-only provider credentials through the protected actuator.
    ProviderCredentials {
        #[arg(long, default_value = "/var/lib/aegis/controller")]
        state_dir: PathBuf,
        #[arg(long, default_value = "/run/aegis-control/control.sock")]
        socket: PathBuf,
        #[command(subcommand)]
        operation: ProviderCredentialCommand,
    },
    /// Stop only journal-owned extension resources before a topology change.
    #[command(hide = true)]
    ExtensionsStop {
        #[arg(long, default_value = "/var/lib/aegis/controller")]
        state_dir: PathBuf,
    },
    /// Owned HA state transition hook used by keepalived.
    #[command(hide = true)]
    AdvancedHaTransition {
        #[arg(long)]
        config: PathBuf,
        #[arg(long,value_parser=["master","backup","fault"])]
        state: String,
    },
    /// Import a country CSV into private AEGIS storage without activating it.
    GeoImport {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        file: PathBuf,
        #[arg(long, value_parser=["ipv4","ipv6"])]
        family: Option<String>,
    },
    /// Isolated no-evidence model discovery and connection validation worker.
    #[command(hide = true)]
    ProbeWorker,
    /// Local ICAP full-object inspection worker, launched by the UTM supervisor.
    #[command(hide = true)]
    UtmIcap {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        data_dir: PathBuf,
        #[arg(long)]
        run_dir: PathBuf,
    },
    /// Evaluate labeled cases and supplied responses without touching live state.
    QualificationReplay {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        corpus: PathBuf,
        #[arg(long)]
        observations: PathBuf,
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Export the synthetic qualification corpus adapted to a policy.
    QualificationCorpus {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        output: Option<PathBuf>,
    },
    #[command(hide = true)]
    SensorRun {
        #[arg(long)]
        queue: u16,
    },
    #[command(hide = true)]
    SensorInspect {
        #[arg(long)]
        pid: u32,
        #[arg(long)]
        queue: u16,
    },
    #[command(hide = true)]
    InferWorker,
    /// Verify the initialized control endpoint belongs to the expected child.
    #[command(hide = true)]
    ActuatorReady {
        #[arg(long, default_value = "/run/aegis-control/control.sock")]
        socket: PathBuf,
        #[arg(long)]
        expected_pid: u32,
    },
    /// Privileged local control service. It never opens an HTTP listener.
    Actuator {
        #[arg(long, default_value = "/var/lib/aegis/controller")]
        state_dir: PathBuf,
        #[arg(long, default_value = "/run/aegis-control/control.sock")]
        socket: PathBuf,
        #[arg(long, default_value_t = aegis::control::WEB_UID)]
        web_uid: u32,
        #[arg(long)]
        apply: bool,
        #[arg(long, default_value = "/usr/sbin/nft")]
        nft_binary: PathBuf,
        #[arg(long)]
        eve_file: Option<PathBuf>,
    },
    /// Unprivileged network-facing frontend for the local actuator.
    Web {
        #[arg(long, default_value = "/run/aegis-control/control.sock")]
        socket: PathBuf,
        #[arg(long, default_value = "127.0.0.1:8088")]
        listen: SocketAddr,
        #[arg(long, requires = "tls_key")]
        tls_cert: Option<PathBuf>,
        #[arg(long, requires = "tls_cert")]
        tls_key: Option<PathBuf>,
        #[arg(long, default_value_t = aegis::control::WEB_UID)]
        uid: u32,
        #[arg(long, default_value_t = aegis::control::WEB_GID)]
        gid: u32,
        #[arg(long, default_value_t = 0)]
        actuator_uid: u32,
    },
    /// Initialize private state and a unique administrator token.
    Init {
        /// Use autonomous defense when creating a new policy.
        #[arg(long)]
        autonomous: bool,
        #[arg(long, default_value = ".state")]
        state_dir: PathBuf,
    },
    /// Validate a declarative configuration, without changing networking.
    Check {
        #[arg(long)]
        config: PathBuf,
    },
    /// Compile only AEGIS-owned nftables tables.
    Compile {
        #[arg(long, conflicts_with = "state_dir")]
        config: Option<PathBuf>,
        #[arg(long, conflicts_with = "config")]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Render DNS/DHCP service configuration.
    CompileDnsmasq {
        #[arg(long, conflicts_with = "state_dir")]
        config: Option<PathBuf>,
        #[arg(long, conflicts_with = "config")]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Render the independent DHCPv6/router-advertisement configuration.
    CompileDhcpv6 {
        #[arg(long, conflicts_with = "state_dir")]
        config: Option<PathBuf>,
        #[arg(long, conflicts_with = "config")]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Render the optional router-local DNS resolver configuration.
    CompileSystemDns {
        #[arg(long, conflicts_with = "state_dir")]
        config: Option<PathBuf>,
        #[arg(long, conflicts_with = "config")]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Run management and bounded autonomous response. Default is a safe lab.
    Serve {
        #[arg(long, default_value = ".state")]
        state_dir: PathBuf,
        #[arg(long, default_value = "127.0.0.1:8088")]
        listen: SocketAddr,
        #[arg(long, requires = "tls_key")]
        tls_cert: Option<PathBuf>,
        #[arg(long, requires = "tls_cert")]
        tls_key: Option<PathBuf>,
        #[arg(long)]
        apply: bool,
        #[arg(long, default_value = "/usr/sbin/nft")]
        nft_binary: PathBuf,
        #[arg(long)]
        eve_file: Option<PathBuf>,
    },
    /// Expire temporary actions and unconfirmed policy changes.
    Expire {
        #[arg(long, default_value = ".state")]
        state_dir: PathBuf,
        #[arg(long)]
        apply: bool,
        #[arg(long, default_value = "/usr/sbin/nft")]
        nft_binary: PathBuf,
    },
    /// Import Suricata EVE data as operator observations, preserving timestamps.
    IngestEve {
        #[arg(long, default_value = ".state")]
        state_dir: PathBuf,
        #[arg(long)]
        file: PathBuf,
    },
    /// Display state and implemented capability status.
    Status {
        #[arg(long, default_value = ".state")]
        state_dir: PathBuf,
    },
    /// Export the current authoritative policy from state.
    Export {
        #[arg(long, default_value = ".state")]
        state_dir: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    /// Save a validated policy while the service is stopped. Apply on next boot.
    Configure {
        #[arg(long, default_value = ".state")]
        state_dir: PathBuf,
        #[arg(long)]
        config: PathBuf,
    },
    /// Emit service records for all interfaces in the effective policy.
    NetworkPlan {
        #[arg(long, default_value = ".state")]
        state_dir: PathBuf,
    },
    /// Emit automatic MAC-bound device/address records for appliance startup.
    NetworkPrepare {
        #[arg(long, default_value = ".state")]
        state_dir: PathBuf,
    },
    /// Check whether live media may safely reuse an installed configuration.
    InstallationCompatibility,
    /// Inspect an offline controller configuration without starting services or writing state.
    InspectSavedConfig {
        #[arg(long)]
        state_dir: PathBuf,
    },
    /// Apply validated virtual-link topology during controlled appliance startup.
    NetworkLinks {
        #[arg(long, default_value = ".state")]
        state_dir: PathBuf,
        #[arg(long, value_parser = ["detach", "apply"])]
        phase: String,
    },
    /// Reconcile owned static routes after interface addressing is complete.
    NetworkRoutes {
        #[arg(long, default_value = ".state")]
        state_dir: PathBuf,
    },
    /// Activate owned per-WAN routes and health selection under boot firewall.
    SdwanRoutes {
        #[arg(long, default_value = "/var/lib/aegis/controller")]
        state_dir: PathBuf,
    },
    /// Fail closed when WAN health is stale or all WANs are unqualified.
    #[command(hide = true)]
    SdwanHaReady {
        #[arg(long, default_value = "/var/lib/aegis/controller")]
        state_dir: PathBuf,
    },
    /// Reconcile observed addresses into the effective firewall/service policy.
    NetworkEffective {
        #[arg(long, default_value = ".state")]
        state_dir: PathBuf,
    },
    /// Print the independent network monitor's pending action.
    NetworkPending {
        #[arg(long, default_value = ".state")]
        state_dir: PathBuf,
    },
    /// Restore an unconfirmed network change while the service is stopped.
    NetworkRollback {
        #[arg(long, default_value = ".state")]
        state_dir: PathBuf,
    },
    /// Reconcile interrupted ruleset activation before starting the sensor.
    DetectionRecover {
        #[arg(long, default_value = "/var/lib/aegis/controller")]
        state_dir: PathBuf,
        #[arg(long)]
        apply: bool,
    },
    /// Validate installed rules in the dedicated unprivileged validator.
    SensorCheck {
        #[arg(long, default_value = "/var/lib/aegis/controller")]
        state_dir: PathBuf,
    },
    /// Recover an interrupted encrypted configuration restore before startup.
    RestoreRecover {
        #[arg(long, default_value = "/var/lib/aegis/controller")]
        state_dir: PathBuf,
    },
    /// Commit a staged configuration only while all controller writers are stopped.
    RestoreCommit {
        #[arg(long, default_value = "/var/lib/aegis/controller")]
        state_dir: PathBuf,
        #[arg(long)]
        id: String,
    },
    /// Revert an unconfirmed configuration while controller writers are stopped.
    RestoreRollback {
        #[arg(long, default_value = "/var/lib/aegis/controller")]
        state_dir: PathBuf,
        #[arg(long)]
        id: String,
    },
    #[command(hide = true)]
    LifecycleTick,
    #[command(hide = true)]
    LifecycleRun,
}

#[derive(Subcommand)]
enum ProviderCredentialCommand {
    /// Show reference/source metadata; no credential values are returned.
    Status,
    /// Provision or rotate a configured reference, reading the value from stdin.
    Store {
        #[arg(long)]
        reference: String,
        #[arg(long, required = true)]
        stdin: bool,
    },
    /// Remove the value and persistently suppress inherited-environment fallback.
    Remove {
        #[arg(long)]
        reference: String,
    },
}

async fn provider_credentials_cli(
    state_dir: PathBuf,
    socket: PathBuf,
    operation: ProviderCredentialCommand,
) -> Result<()> {
    use aegis::control::{Client, ControlRequest, Operation, PROTOCOL_VERSION};
    let (reference, value) = match &operation {
        ProviderCredentialCommand::Status => (None, None),
        ProviderCredentialCommand::Remove { reference } => (Some(reference.as_str()), None),
        ProviderCredentialCommand::Store { reference, stdin } => {
            if !*stdin {
                bail!(
                    "credential storage requires --stdin; values are never accepted in arguments"
                );
            }
            let mut bytes = Vec::new();
            std::io::stdin()
                .lock()
                .take((aegis::provider_credentials::MAX_VALUE_BYTES + 3) as u64)
                .read_to_end(&mut bytes)?;
            if bytes.last() == Some(&b'\n') {
                bytes.pop();
                if bytes.last() == Some(&b'\r') {
                    bytes.pop();
                }
            }
            let value = String::from_utf8(bytes)
                .map_err(|_| anyhow::anyhow!("credential stdin is invalid"))?;
            aegis::provider_credentials::validate_value(&value)?;
            (Some(reference.as_str()), Some(value))
        }
    };
    if let Some(reference) = reference {
        aegis::ai::validate_credential_reference(reference).map_err(anyhow::Error::msg)?;
    }
    let client = Client {
        socket,
        expected_uid: 0,
    };
    let token = runtime::read_token(&state_dir)?;
    let status = client
        .request(ControlRequest {
            version: PROTOCOL_VERSION,
            credential: token.clone(),
            client_ip: "127.0.0.1".parse()?,
            operation: Operation::ProviderCredentials,
            body: serde_json::json!({}),
        })
        .await?;
    if status.status != 200 {
        bail!("provider credential status request was rejected");
    }
    if matches!(&operation, ProviderCredentialCommand::Status) {
        println!("{}", status.body);
        return Ok(());
    }
    let generation = status.body["generation"]
        .as_u64()
        .ok_or_else(|| anyhow::anyhow!("credential status omitted generation"))?;
    let revision = status.body["credential_revision"]
        .as_u64()
        .ok_or_else(|| anyhow::anyhow!("credential status omitted revision"))?;
    let mut body = serde_json::json!({"reference":reference,"expected_generation":generation,"expected_credential_revision":revision});
    let operation = if let Some(value) = value {
        body["value"] = value.into();
        Operation::SetProviderCredential
    } else {
        Operation::RemoveProviderCredential
    };
    let response = client
        .request(ControlRequest {
            version: PROTOCOL_VERSION,
            credential: token,
            client_ip: "127.0.0.1".parse()?,
            operation,
            body,
        })
        .await?;
    if response.status != 200 {
        // The value and response body are deliberately absent from error text.
        bail!(
            "provider credential operation was rejected; refresh its reference/revision and retry"
        );
    }
    println!("{}", response.body);
    Ok(())
}
fn load(config: Option<PathBuf>, dir: Option<PathBuf>) -> Result<Snapshot> {
    match (config, dir) {
        (Some(path), None) => {
            let p: policy::Policy =
                serde_json::from_slice(&storage::read_bounded(&path, 1024 * 1024)?)?;
            p.validate().map_err(anyhow::Error::msg)?;
            Ok(Snapshot::new(p))
        }
        (None, Some(path)) => {
            let s: Snapshot = serde_json::from_slice(&storage::read_bounded(
                &path.join("state.json"),
                storage::MAX_STATE,
            )?)?;
            s.policy.validate().map_err(anyhow::Error::msg)?;
            Ok(s)
        }
        _ => bail!("supply exactly one of --config or --state-dir"),
    }
}
fn output(path: Option<PathBuf>, text: &str) -> Result<()> {
    if let Some(p) = path {
        if let Some(parent) = p.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        storage::atomic_bytes(&p, text.as_bytes())?;
    } else {
        print!("{text}");
    }
    Ok(())
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    // Sensor hardening and fixed exec must happen before any runtime threads.
    if let Commands::SensorRun { queue } = &cli.command {
        return aegis::sensor::run(*queue);
    }
    if let Commands::SensorInspect { pid, queue } = &cli.command {
        println!(
            "{}",
            serde_json::to_string(&aegis::sensor::inspect(*pid, *queue)?)?
        );
        return Ok(());
    }
    // Linux no_new_privs is a thread property. Drop the frontend before Tokio
    // starts any threads, so every TLS/request/worker thread inherits it.
    if let Commands::Web { uid, gid, .. } = &cli.command {
        aegis::frontend::drop_privileges(*uid, *gid)?;
    }
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?
        .block_on(run(cli))
}

async fn run(cli: Cli) -> Result<()> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    match cli.command {
        Commands::Cli { state_dir, socket, execute } => {
            aegis::router_cli::run(state_dir, socket, execute).await?;
        }
        Commands::ProviderCredentials {
            state_dir,
            socket,
            operation,
        } => {
            provider_credentials_cli(state_dir, socket, operation).await?;
        }
        Commands::ExtensionsStop { state_dir } => {
            aegis::extensions::stop_owned(&state_dir)?;
        }
        Commands::AdvancedHaTransition { config, state } => {
            aegis::advanced::ha_transition(&config, &state)?;
        }

        Commands::GeoImport {
            state_dir,
            file,
            family,
        } => {
            let rt = Runtime::open(&state_dir, false, PathBuf::from("/usr/sbin/nft"))?;
            // The CLI also streams large Geo sources; never allocate the CSV.
            let mut data = std::fs::File::open(&file)?;
            let file_metadata = std::fs::symlink_metadata(&file)?;
            anyhow::ensure!(file_metadata.is_file() && !file_metadata.file_type().is_symlink()
                && file_metadata.len() <= aegis::geo::MAX_UPLOAD_BYTES as u64,
                "Geo source must be a regular file at most 1 GiB");
            let family = family.map(|f| {
                if f == "ipv6" {
                    aegis::geo::GeoFamily::Ipv6
                } else {
                    aegis::geo::GeoFamily::Ipv4
                }
            });
            let result = rt.administrative("geo_import_requested", || {
                aegis::geo::import_csv_reader(&state_dir, &mut data, family)
            })?;
            println!("{}", serde_json::to_string_pretty(&result)?);
        }
        Commands::UtmIcap {
            config,
            data_dir,
            run_dir,
        } => {
            let c: aegis::utm::UtmConfig =
                serde_json::from_slice(&aegis::utm::read_regular(&config, 256 * 1024)?)?;
            aegis::utm::validate(&c)?;
            aegis::content_scan::serve_icap(
                c,
                aegis::utm::UtmPaths {
                    data: data_dir,
                    run: run_dir,
                },
            )
            .await?;
        }

        Commands::SensorRun { .. } | Commands::SensorInspect { .. } => {
            bail!("sensor command must run before the asynchronous runtime");
        }
        Commands::QualificationCorpus {
            config,
            output: path,
        } => {
            let p = load(Some(config), None)?.policy;
            let corpus = aegis::qualification::built_in_corpus(&p, runtime::now())
                .map_err(anyhow::Error::msg)?;
            output(path, &(serde_json::to_string_pretty(&corpus)? + "\n"))?;
        }
        Commands::QualificationReplay {
            config,
            corpus,
            observations,
            output: path,
        } => {
            let p = load(Some(config), None)?.policy;
            let corpus =
                aegis::qualification::parse_corpus(&storage::read_bounded(&corpus, 256 * 1024)?)
                    .map_err(anyhow::Error::msg)?;
            let observations: Vec<aegis::qualification::CaseObservation> =
                serde_json::from_slice(&storage::read_bounded(&observations, 256 * 1024)?)?;
            let report = aegis::qualification::evaluate(&corpus, &p, None, &observations)
                .map_err(anyhow::Error::msg)?;
            output(path, &(serde_json::to_string_pretty(&report)? + "\n"))?;
        }
        Commands::InferWorker => {
            aegis::worker::run_worker().await?;
        }
        Commands::ProbeWorker => {
            aegis::worker::run_probe_worker().await?;
        }
        Commands::ActuatorReady {
            socket,
            expected_pid,
        } => {
            aegis::control::actuator_ready(&socket, expected_pid).await?;
        }
        Commands::Actuator {
            state_dir,
            socket,
            web_uid,
            apply,
            nft_binary,
            eve_file,
        } => {
            let rt = Runtime::open(&state_dir, apply, nft_binary)?;
            aegis::control::serve(rt, socket, web_uid, eve_file).await?;
        }
        Commands::Web {
            socket,
            listen,
            tls_cert,
            tls_key,
            uid,
            gid,
            actuator_uid,
        } => {
            aegis::frontend::serve(
                aegis::control::Client {
                    socket,
                    expected_uid: actuator_uid,
                },
                listen,
                tls_cert.zip(tls_key),
                uid,
                gid,
            )
            .await?;
        }
        Commands::Init { state_dir, autonomous } => {
            runtime::initialize_with_mode(&state_dir, autonomous)?;
            println!(
                "Initialized {}. Administrator token: {}",
                state_dir.display(),
                state_dir.join("token").display()
            );
        }
        Commands::Check { config } => {
            let s = load(Some(config), None)?;
            policy::compile_nft(&s.policy, &[], runtime::now()).map_err(anyhow::Error::msg)?;
            policy::compile_dnsmasq(&s.policy).map_err(anyhow::Error::msg)?;
            policy::compile_dhcpv6(&s.policy).map_err(anyhow::Error::msg)?;
            policy::compile_system_dns(&s.policy).map_err(anyhow::Error::msg)?;
            println!("PASS: typed policy, firewall and DNS/DHCP validation");
        }
        Commands::Compile {
            config,
            state_dir,
            output: dest,
        } => {
            let directory = state_dir.clone();
            let s = load(config, state_dir)?;
            if s.policy.geo.enabled && directory.is_none() {
                bail!("Geo compilation requires --state-dir containing the uploaded database");
            }
            output(
                dest,
                &aegis::extensions::compile_nft(
                    directory.as_deref().unwrap_or(std::path::Path::new(".")),
                    &s.policy,
                    &s.active_actions,
                    runtime::now(),
                )?,
            )?;
        }
        Commands::CompileDnsmasq {
            config,
            state_dir,
            output: dest,
        } => {
            let s = load(config, state_dir)?;
            output(
                dest,
                &policy::compile_dnsmasq(&s.policy).map_err(anyhow::Error::msg)?,
            )?;
        }
        Commands::CompileDhcpv6 {
            config,
            state_dir,
            output: dest,
        } => {
            let s = load(config, state_dir)?;
            output(
                dest,
                &policy::compile_dhcpv6(&s.policy).map_err(anyhow::Error::msg)?,
            )?;
        }
        Commands::CompileSystemDns {
            config,
            state_dir,
            output: dest,
        } => {
            let s = load(config, state_dir)?;
            output(
                dest,
                &policy::compile_system_dns(&s.policy).map_err(anyhow::Error::msg)?,
            )?;
        }
        Commands::Serve {
            state_dir,
            listen,
            tls_cert,
            tls_key,
            apply,
            nft_binary,
            eve_file,
        } => {
            if apply {
                bail!("Live management requires the separate actuator and web services; use the appliance supervisor. 'serve' is for isolated lab mode.");
            }
            if !listen.ip().is_loopback() && tls_cert.is_none() {
                bail!("HTTPS is required for non-loopback management");
            }
            let rt = Runtime::open(&state_dir, apply, nft_binary)?;
            aegis::server::serve(rt, listen, tls_cert.zip(tls_key), eve_file).await?;
        }
        Commands::Expire {
            state_dir,
            apply,
            nft_binary,
        } => {
            let rt = Runtime::open(&state_dir, apply, nft_binary)?;
            rt.tick(runtime::now())?;
            println!("Expiration and recovery completed");
        }
        Commands::IngestEve { state_dir, file } => {
            let rt = Runtime::open(&state_dir, false, "/usr/sbin/nft".into())?;
            let mut events = telemetry::ingest_file(&file)?;
            for event in &mut events {
                // Offline imports are analysis input, not a live sensor. This
                // label must survive if the state is subsequently opened live.
                event.source = "operator_import".into();
            }
            let mut count = 0;
            for batch in events.chunks(64) {
                let v = rt.ingest(batch.to_vec())?;
                count += v["accepted"].as_u64().unwrap_or(0);
            }
            println!("Imported {count} source-timestamped operator observations");
        }
        Commands::Status { state_dir } => {
            let s = load(None, Some(state_dir))?;
            println!(
                "{}",
                serde_json::to_string_pretty(
                    &serde_json::json!({"version":aegis::VERSION,"generation":s.generation,"policy_revision":s.policy.revision,"autonomy_mode":s.policy.ai.mode,"frozen":s.frozen,"active_actions":s.active_actions,"providers":s.providers.iter().map(|p|&p.id).collect::<Vec<_>>(),"pending_policy":s.pending_policy})
                )?
            );
        }
        Commands::Export {
            state_dir,
            output: dest,
        } => {
            let s = load(None, Some(state_dir))?;
            output(Some(dest), &serde_json::to_string_pretty(&s.policy)?)?;
        }
        Commands::Configure { state_dir, config } => {
            let policy = load(Some(config), None)?.policy;
            let rt = Runtime::open(&state_dir, false, "/usr/sbin/nft".into())?;
            let revision = rt.snapshot()?.policy.revision;
            let staged = rt.replace_policy(policy, revision)?;
            let id = staged["commit_id"]
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("missing commit identity"))?;
            rt.confirm(id)?;
            println!("Saved policy revision {}. Boot-managed services change on the next controlled appliance restart; host networking was not modified.",rt.snapshot()?.policy.revision);
        }
        Commands::NetworkPlan { state_dir } => {
            let s = load(None, Some(state_dir))?;
            print!("{}", runtime::network_plan(&s.policy)?);
        }
        Commands::NetworkPrepare { state_dir } => {
            print!("{}", aegis::network::prepare(&state_dir)?);
        }
        Commands::InspectSavedConfig { state_dir } => {
            aegis::backup::inspect_saved_config(&state_dir)?;
            println!("Readable AEGIS controller configuration");
        }
        Commands::InstallationCompatibility => {
            let value = aegis::appliance_status::boot_compatibility();
            println!("{}", serde_json::to_string(&value)?);
            if value["state_reuse_allowed"].as_bool() != Some(true) {
                std::process::exit(3);
            }
        }
        Commands::NetworkLinks { state_dir, phase } => {
            if phase == "detach" {
                aegis::network::detach_links(&state_dir)?;
            } else {
                aegis::network::apply_links(&state_dir)?;
            }
        }
        Commands::NetworkEffective { state_dir } => {
            print!("{}", aegis::network::effective(&state_dir)?);
        }
        Commands::NetworkRoutes { state_dir } => {
            aegis::network::apply_routes(&state_dir)?;
        }
        Commands::SdwanRoutes { state_dir } => {
            println!("{}",aegis::sdwan_routes::bootstrap(&state_dir)?);
        }
        Commands::SdwanHaReady { state_dir } => {
            if !aegis::sdwan_routes::ha_ready(&state_dir)? {
                anyhow::bail!("SD-WAN HA unavailable: no fresh, qualified WAN");
            }
        }
        Commands::NetworkPending { state_dir } => {
            println!("{}", aegis::network::pending_action(&state_dir)?);
        }
        Commands::NetworkRollback { state_dir } => {
            aegis::network::rollback(&state_dir)?;
        }
        Commands::DetectionRecover { state_dir, apply } => {
            println!(
                "{}",
                aegis::detection::DetectionStore::new(&state_dir, apply).recover()?
            );
        }
        Commands::SensorCheck { state_dir } => {
            aegis::maintenance::require_appliance()?;
            println!(
                "{}",
                serde_json::to_string(
                    &aegis::detection::DetectionStore::new(&state_dir, true)
                        .validate_active_rules()?
                )?
            );
        }
        Commands::RestoreRecover { state_dir } => {
            println!(
                "{}",
                aegis::backup::recover_interrupted_restore(&state_dir)?
            );
        }
        Commands::RestoreCommit { state_dir, id } => {
            println!(
                "{}",
                serde_json::to_string(&aegis::backup::commit_restore(&state_dir, &id)?)?
            );
        }
        Commands::RestoreRollback { state_dir, id } => {
            println!(
                "{}",
                serde_json::to_string(&aegis::backup::rollback_restore(&state_dir, &id)?)?
            );
        }
        Commands::LifecycleTick => {
            println!("{}", aegis::maintenance::tick().await?);
        }
        Commands::LifecycleRun => {
            println!("{}", aegis::maintenance::run_queued().await?);
        }
    }
    Ok(())
}
