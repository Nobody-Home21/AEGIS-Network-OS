# Sensor authority and offline replay

AEGIS 0.3 adds a fixed sensor launcher and an independent runtime inspector.
This narrows process authority and makes missing restrictions observable. It
does **not** remove the network-administration capability needed by the current
NFQUEUE architecture.

## Fixed launch

The root supervisor invokes `aegis sensor-run --queue <number>` before a threaded
runtime is constructed. The command accepts no executable path, configuration
path, rule path, shell expression, or caller-supplied environment. It executes
the protected `/usr/bin/suricata` using the fixed appliance configuration and
the root-owned copy of the selected rules.

Before execution it clears supplementary groups, ambient capabilities, inherited
descriptors above standard input/output/error, and the environment. It sets
`NoNewPrivs` and restricts startup capabilities to `SETUID`, `SETGID`, `SETPCAP`,
`NET_ADMIN`, and `SYS_NICE`. The first three support the engine's identity and
capability drop. No filesystem-override, mount, raw-socket, module, or ptrace
capability is included in this startup set.

| Resource | Enforced bound |
| --- | ---: |
| Address space | 1 GiB |
| Individual output file | 8 MiB |
| Open file descriptors | 256 |
| Stack | 8 MiB |
| Core dumps | Disabled |
| Startup process/thread allowance | 128 |
| Process/thread creation after normal engine initialization | Zero |

The final limit is applied by Suricata's `security.limit-noproc` setting after
its normal worker threads initialize. Lua rules and restricted Lua functions
are explicitly disabled. Native rule validation remains a separate process.
These limits are ceilings, not RAM requirements or capacity recommendations.
An oversized ruleset can fail under the declared budgets.

## Independent runtime inspection

The root supervisor obtains a fresh observation from `aegis sensor-inspect`.
It checks every observed thread, with bounded `/proc` reads and a stable process
start identity. The required runtime state is:

- UID and GID 65530 in all credential slots, without supplementary groups.
- `NoNewPrivs=1` on every thread.
- Effective/permitted capabilities limited to `NET_ADMIN` and `SYS_NICE`.
- Zero inheritable, ambient, and bounding capability sets.
- No stopped or zombie thread.
- The expected executable and appliance network namespace.
- Enforced resource limits, including zero post-start process creation.
- The actual NFQUEUE peer port ID mapped to a `NETLINK_NETFILTER` socket inode
  held by that sensor process. A queue merely existing does not establish
  ownership, and its netlink port ID is not assumed to equal the process PID.

The supervisor allows up to 30 seconds for initial engine startup. After a
verified running state, a failed inspection withdraws the healthy status and
restarts the sensor. It does not modify firewall policy or change the selected
NFQUEUE bypass/fail-closed behavior. Process/thread counts are observed rather
than required to match an assumed fixed number.

The status includes separate queue depth, kernel-queue drop, and userspace-delivery
drop observations. Aggregate EVE statistics are emitted every ten seconds with
totals and zero counters retained, per-thread duplication disabled, and cumulative
rather than delta values. Partial counters do not establish a global packet-loss
percentage or prove that every alert reached the controller.

The native diagnostic fixture also waits for the operational sensor's actual
aggregate EVE statistics to appear in the authenticated status API. It matches
the reported sample hash to the on-disk EVE record, compares uptime and all
supported counters, and checks that unavailable counters remain `null`. Source
and receipt ages must be within the 35-second freshness threshold. After an
intentional `SIGSTOP` and supervisor restart, it requires a newer actual sample
and an increased source epoch. These checks read generated observations; they
do not feed fabricated health data into the appliance. Exact-image validation
reports distinguish completed native runs from the fixture's implemented gates.

## Limits of the boundary

NFQUEUE uses `CAP_NET_ADMIN` to exchange packets and verdicts with the kernel.
A compromised sensor still holding that capability can attack network state in
its network namespace. Moving only the process into another network namespace
would move it away from the appliance's queue; stronger isolation requires a
separate packet-verdict broker or a deliberately redesigned forwarding topology.

Classic seccomp cannot inspect pointer-backed netlink message payloads, so a
simple syscall filter cannot safely distinguish queue verdict messages from
arbitrary nftables changes sent through the same netlink protocol. The current
source kernel also has `CONFIG_SECURITY_LANDLOCK` disabled. This release does
not silently claim Landlock enforcement or full sensor containment.

Root compromise, kernel compromise, hardware failure, worst-case load, arbitrary
power loss, and semantic errors in a signature remain outside these checks.

## Replay evidence

`scripts/replay-detection.py` runs an actual Suricata executable against the
14-case corpus in `tests/detection-replay-fixtures`. It performs no live capture,
packet transmission, interface change, or firewall mutation. The corpus includes
five benign/near-match controls and nine harmless marker cases, including TCP
segmentation/reordering, HTTP normalization, case handling, and dual matches.

Each case must have the exact expected signature set, successful bounded engine
execution, and final aggregate packet accounting equal to the input PCAP. The
report identifies the executable, harness, corpus, rules, configuration and PCAP
hashes. Confusion counts describe only these synthetic cases. They do not measure
real attack detection, operational false positives, inline verdict accuracy,
forwarding throughput, or model judgment.

## Primary references

- [Netfilter queue privileges and verdict API](https://netfilter.org/projects/libnetfilter_queue/doxygen/html/)
- [Suricata 8.0.7 configuration hardening](https://docs.suricata.io/en/suricata-8.0.7/configuration/suricata-yaml.html#configuration-hardening)
- [Suricata 8.0.7 privilege-drop implementation](https://github.com/OISF/suricata/blob/suricata-8.0.7/src/util-privs.c)
- [Suricata 8.0.7 post-initialization limits](https://github.com/OISF/suricata/blob/suricata-8.0.7/src/suricata.c)
- [Linux seccomp filter argument limits](https://docs.kernel.org/userspace-api/seccomp_filter.html)
- [Linux 6.12 Landlock interfaces and limits](https://docs.kernel.org/6.12/userspace-api/landlock.html)

The release validation report records which image/engine combinations actually
ran the native checks; implementation alone is not a qualification result.
