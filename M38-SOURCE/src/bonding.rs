//! M32: typed Linux bonding creation. The network manager owns link lifecycle.
//! Never use this module to run commands independently of NetworkConfig's
//! guarded prepare/detach/apply/confirm/rollback transaction.
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};

fn miimon_default() -> u16 { 100 }
fn hash_default() -> String { "layer2+3".into() }
fn lacp_default() -> String { "slow".into() }

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BondConfig {
    /// balance-rr, active-backup, balance-xor, broadcast, 802.3ad, balance-tlb, balance-alb
    pub mode: String,
    #[serde(default = "miimon_default")]
    pub miimon_ms: u16,
    #[serde(default = "hash_default")]
    pub xmit_hash_policy: String,
    #[serde(default = "lacp_default")]
    pub lacp_rate: String,
    #[serde(default)]
    pub updelay_ms: u16,
    #[serde(default)]
    pub downdelay_ms: u16,
}

impl BondConfig {
    pub fn validate(&self, members: usize) -> Result<()> {
        if !matches!(self.mode.as_str(),
            "balance-rr" | "active-backup" | "balance-xor" | "broadcast" |
            "802.3ad" | "balance-tlb" | "balance-alb") {
            bail!("unsupported Linux bonding mode");
        }
        if members < 2 || members > 8 {
            bail!("bond requires 2-8 physical member ports");
        }
        if !(50..=2000).contains(&self.miimon_ms)
            || self.updelay_ms > 10000 || self.downdelay_ms > 10000
            || self.updelay_ms % self.miimon_ms != 0
            || self.downdelay_ms % self.miimon_ms != 0 {
            bail!("bond link-monitor and delay settings are invalid");
        }
        if !matches!(self.lacp_rate.as_str(), "slow" | "fast") {
            bail!("invalid LACP rate");
        }
        if !matches!(self.xmit_hash_policy.as_str(),
            "layer2" | "layer2+3" | "layer3+4" | "encap2+3" | "encap3+4") {
            bail!("unsupported bonding hash policy");
        }
        if self.mode != "802.3ad" && self.lacp_rate != "slow" {
            bail!("LACP rate is applicable only to 802.3ad mode");
        }
        if !matches!(self.mode.as_str(), "balance-xor" | "802.3ad")
            && self.xmit_hash_policy != "layer2+3" {
            bail!("hash policy is only applicable to XOR and LACP modes");
        }
        Ok(())
    }

    /// Append `ip link add ... type bond` options, never a command or shell.
    pub fn link_options(&self) -> Vec<String> {
        let mut opts = vec!["mode".into(), self.mode.clone(),
            "miimon".into(), self.miimon_ms.to_string(),
            "updelay".into(), self.updelay_ms.to_string(),
            "downdelay".into(), self.downdelay_ms.to_string()];
        if matches!(self.mode.as_str(), "balance-xor" | "802.3ad") {
            opts.extend(["xmit_hash_policy".into(), self.xmit_hash_policy.clone()]);
        }
        if self.mode == "802.3ad" {
            opts.extend(["lacp_rate".into(), self.lacp_rate.clone()]);
        }
        opts
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn bond(mode: &str) -> BondConfig {
        BondConfig {mode:mode.into(),miimon_ms:100,xmit_hash_policy:"layer2+3".into(),
            lacp_rate:"slow".into(),updelay_ms:200,downdelay_ms:300}
    }
    #[test]
    fn seven_kernel_modes_have_typed_commands() {
        for mode in ["802.3ad","balance-rr","active-backup","balance-xor",
                     "balance-tlb","balance-alb","broadcast"] {
            let b=bond(mode);
            assert!(b.validate(2).is_ok(), "{mode}");
            assert!(b.link_options().windows(2).any(|v| v[0] == "mode" && v[1] == mode));
        }
    }
    #[test]
    fn rejects_invalid_mode_monitor_hash_and_members() {
        let mut b=bond("802.3ad");
        assert!(b.validate(1).is_err());
        assert!(b.validate(9).is_err());
        b.miimon_ms=0; assert!(b.validate(2).is_err());
        b=bond("balance-rr"); b.xmit_hash_policy="layer3+4".into(); assert!(b.validate(2).is_err());
        b=bond("802.3ad"); b.lacp_rate="instant".into(); assert!(b.validate(2).is_err());
    }
}
