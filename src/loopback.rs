use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, fmt, str::FromStr};

pub const MAX_PORTS: usize = 16;

/// Per-image access to 127.0.0.0/8. Stored and transmitted in its text form.
/// The strict default is omitted from saved policies, which keeps them readable
/// by 0.2.1 until a user opts in.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum Loopback {
    #[default]
    Strict,
    Compatible,
    Ports(BTreeSet<u16>),
}

impl Loopback {
    pub fn is_strict(&self) -> bool {
        *self == Self::Strict
    }

    /// None permits every loopback port and must never be used for Strict.
    pub(crate) fn scopes(&self) -> Vec<Option<u16>> {
        match self {
            Self::Strict => Vec::new(),
            Self::Compatible => vec![None],
            Self::Ports(ports) => ports.iter().copied().map(Some).collect(),
        }
    }
}

impl fmt::Display for Loopback {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Strict => f.write_str("strict"),
            Self::Compatible => f.write_str("compatible"),
            Self::Ports(ports) => {
                for (i, port) in ports.iter().enumerate() {
                    write!(f, "{}{port}", if i == 0 { "" } else { "," })?;
                }
                Ok(())
            }
        }
    }
}

impl FromStr for Loopback {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> Result<Self> {
        match s {
            "strict" => return Ok(Self::Strict),
            "compatible" => return Ok(Self::Compatible),
            "" => bail!("请至少填写一个本机端口"),
            _ => {}
        }
        let mut ports = BTreeSet::new();
        for item in s.split(',') {
            // u16::from_str also accepts a leading plus sign.
            ensure!(
                !item.is_empty() && item.bytes().all(|b| b.is_ascii_digit()),
                "端口格式无效，请填写 1 到 65535 之间的数字，用逗号分隔"
            );
            let port: u16 = item.parse().context("端口需在 1 到 65535 之间")?;
            ensure!(port != 0, "端口需在 1 到 65535 之间");
            ports.insert(port);
        }
        ensure!(
            ports.len() <= MAX_PORTS,
            "每个程序最多登记 {MAX_PORTS} 个本机端口"
        );
        Ok(Self::Ports(ports))
    }
}

impl TryFrom<String> for Loopback {
    type Error = anyhow::Error;
    fn try_from(s: String) -> Result<Self> {
        s.parse()
    }
}

impl From<Loopback> for String {
    fn from(value: Loopback) -> Self {
        value.to_string()
    }
}

#[test]
fn only_explicit_modes_and_valid_ports_are_accepted() {
    for (text, scopes) in [
        ("strict", vec![]),
        ("compatible", vec![None]),
        ("8080", vec![Some(8080)]),
        ("443,8080,65535", vec![Some(443), Some(8080), Some(65535)]),
    ] {
        let mode: Loopback = text.parse().unwrap();
        assert_eq!(mode.to_string(), text);
        assert_eq!(mode.scopes(), scopes);
    }
    assert_eq!(
        "9000,80,9000".parse::<Loopback>().unwrap().to_string(),
        "80,9000"
    );
    let many = |n: u16| (1..=n).map(|p| p.to_string()).collect::<Vec<_>>().join(",");
    assert!(many(MAX_PORTS as u16).parse::<Loopback>().is_ok());
    for bad in [
        "",
        "0",
        "65536",
        "-1",
        "+80",
        "80,",
        "80, 81",
        "80-90",
        "Compatible",
        "127.0.0.1:80",
        &many(MAX_PORTS as u16 + 1),
    ] {
        assert!(bad.parse::<Loopback>().is_err(), "{bad}");
    }
}
