mod tap;
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    ffi::c_void,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    ptr, slice,
    sync::OnceLock,
};
use windows::{
    Win32::{
        Foundation::HANDLE,
        NetworkManagement::{IpHelper::*, Ndis::*},
        Networking::WinSock::*,
    },
    core::GUID,
};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    pub guid: String,
    pub description: String,
    pub kind: u32,
}

impl Identity {
    pub fn matches_guid(&self, guid: &str) -> bool {
        let raw = guid
            .strip_prefix('{')
            .and_then(|s| s.strip_suffix('}'))
            .unwrap_or(guid);
        self.guid.eq_ignore_ascii_case(raw)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Adapter {
    pub identity: Identity,
    pub alias: String,
    pub luid: u64,
    pub up: bool,
    pub ipv4: bool,
    pub addresses: Vec<Ipv4Addr>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Grant {
    pub luid: u64,
    pub source: Option<Ipv4Addr>,
}

fn text(w: &[u16]) -> String {
    String::from_utf16_lossy(&w[..w.iter().position(|x| *x == 0).unwrap_or(w.len())])
}

fn address(addr: SOCKADDR_INET) -> Option<IpAddr> {
    // The family tag chooses the active member. IPv4 memory is already network ordered.
    unsafe {
        match addr.si_family {
            AF_INET => Some(Ipv4Addr::from(addr.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes()).into()),
            AF_INET6 => Some(Ipv6Addr::from(addr.Ipv6.sin6_addr.u.Byte).into()),
            _ => None,
        }
    }
}

fn usable(a: IpAddr) -> bool {
    !a.is_loopback()
        && !a.is_unspecified()
        && !a.is_multicast()
        && match a {
            IpAddr::V4(v) => !v.is_link_local() && !v.is_broadcast(),
            IpAddr::V6(v) => !v.is_unicast_link_local(),
        }
}

const TUN: u32 = 53;
const ETHERNET: u32 = 6;

fn candidate(kind: u32, flags: u8, guid: &str, taps: &[String]) -> bool {
    // Exclude hardware and filter interfaces even if their names look like a tunnel.
    flags & 3 == 0
        && (kind == TUN
            || (kind == ETHERNET
                && taps
                    .iter()
                    .filter(|id| id.eq_ignore_ascii_case(guid))
                    .count()
                    == 1))
}

// V1 TAP support is deliberately limited to full-tunnel routing. A connected
// subnet or one half of a split default route is insufficient.
fn routed(kind: u32, mut prefixes: impl Iterator<Item = (IpAddr, u8)>) -> bool {
    if kind == TUN {
        return prefixes.any(|(ip, _)| ip.is_unspecified() || usable(ip));
    }
    let mut halves = [false; 2];
    for (ip, len) in prefixes {
        match (ip, len) {
            (_, 0) if ip.is_unspecified() => return true,
            (_, 1) if ip.is_unspecified() => halves[0] = true,
            (IpAddr::V4(v), 1) if u32::from(v) == 1 << 31 => halves[1] = true,
            (IpAddr::V6(v), 1) if u128::from(v) == 1 << 127 => halves[1] = true,
            _ => {}
        }
    }
    halves == [true, true]
}

struct Table(*const c_void);
impl Drop for Table {
    fn drop(&mut self) {
        unsafe { FreeMibTable(self.0) }
    }
}

// Get*Table allocates a variable-length Table[NumEntries] and owns no nested buffers.
macro_rules! rows {
    ($call:ident, $row:ty $(, $arg:expr)?) => {{
        let mut p = ptr::null_mut();
        unsafe {
            $call($($arg,)? &mut p).ok()?;
            ensure!(!p.is_null(), "null IP Helper table");
            let _table = Table(p.cast());
            let n = (*p).NumEntries as usize;
            let start: *const [$row; 1] = ptr::addr_of!((*p).Table);
            slice::from_raw_parts(start.cast::<$row>(), n).to_vec()
        }
    }};
}

fn sources(luid: u64, addrs: &[MIB_UNICASTIPADDRESS_ROW]) -> Vec<Ipv4Addr> {
    addrs
        .iter()
        .filter_map(|a| {
            if unsafe { a.InterfaceLuid.Value } != luid
                || a.DadState != IpDadStatePreferred
                || a.SkipAsSource
                || a.ValidLifetime == 0
            {
                return None;
            }
            match address(a.Address)? {
                IpAddr::V4(v) if usable(v.into()) => Some(v),
                _ => None,
            }
        })
        .collect()
}

fn ready(
    af: ADDRESS_FAMILY,
    luid: u64,
    kind: u32,
    ips: &[MIB_IPINTERFACE_ROW],
    addrs: &[Ipv4Addr],
    routes: &[MIB_IPFORWARD_ROW2],
) -> bool {
    let weak = ips.iter().any(|i| i.Family == af && i.WeakHostSend);
    let connected = ips
        .iter()
        .any(|i| i.Family == af && i.Connected && unsafe { i.InterfaceLuid.Value == luid });

    let prefixes = routes.iter().filter_map(|r| {
        let prefix = r.DestinationPrefix.Prefix;
        let matches = unsafe { r.InterfaceLuid.Value == luid && prefix.si_family == af };
        // A connected subnet can outlive the routes installed by the tunnel.
        if !matches
            || r.Loopback
            || r.Protocol == MIB_IPPROTO_LOCAL
            || (r.ValidLifetime == 0 && !r.Immortal)
        {
            return None;
        }
        Some((address(prefix)?, r.DestinationPrefix.PrefixLength))
    });
    connected && !weak && !addrs.is_empty() && routed(kind, prefixes)
}

pub fn adapters() -> Result<Vec<Adapter>> {
    let interfaces = rows!(GetIfTable2, MIB_IF_ROW2);
    let ips = rows!(GetIpInterfaceTable, MIB_IPINTERFACE_ROW, AF_INET);
    let addrs = rows!(GetUnicastIpAddressTable, MIB_UNICASTIPADDRESS_ROW, AF_INET);
    let routes = rows!(GetIpForwardTable2, MIB_IPFORWARD_ROW2, AF_INET);
    let taps = tap::present();
    let mut list = Vec::new();
    for row in interfaces {
        let luid = unsafe { row.InterfaceLuid.Value };
        let guid = format!("{:?}", row.InterfaceGuid);
        if !candidate(
            row.Type,
            row.InterfaceAndOperStatusFlags._bitfield,
            &guid,
            &taps,
        ) || !ips.iter().any(|i| unsafe { i.InterfaceLuid.Value == luid })
            || row.InterfaceGuid == GUID::zeroed()
            || luid == 0
        {
            continue;
        }
        let identity = Identity {
            guid,
            description: text(&row.Description),
            kind: row.Type,
        };
        let up = row.OperStatus == IfOperStatusUp && row.AdminStatus == NET_IF_ADMIN_STATUS_UP;
        let addresses = sources(luid, &addrs);
        let ipv4 = up && ready(AF_INET, luid, row.Type, &ips, &addresses, &routes);
        list.push(Adapter {
            addresses,
            identity,
            alias: text(&row.Alias),
            luid,
            up,
            ipv4,
        });
    }
    Ok(list)
}

pub fn verify(id: &Identity, adapters: &[Adapter], source: Option<Ipv4Addr>) -> Result<Grant> {
    let mut matching = adapters.iter().filter(|a| a.identity.guid == id.guid);
    let a = matching
        .next()
        .ok_or_else(|| anyhow::anyhow!("未找到选定接口"))?;
    ensure!(
        matching.next().is_none()
            && a.identity == *id
            && !id.description.is_empty()
            && matches!(id.kind, TUN | ETHERNET)
            && a.luid != 0,
        "接口身份不匹配或有歧义"
    );
    ensure!(
        a.up && a.ipv4 && !a.addresses.is_empty(),
        "IPv4 未就绪或强主机发送条件不满足"
    );
    if let Some(ip) = source {
        ensure!(a.addresses.contains(&ip), "选定网卡已没有固定地址 {ip}");
    }
    Ok(Grant {
        luid: a.luid,
        source,
    })
}

/// Look up the system-selected route without constraining the lookup to the tunnel.
/// This is a diagnostic snapshot. Authorization still requires both WFP fields.
pub fn probe_route(guid: &str, dest: IpAddr) -> Result<(u32, IpAddr)> {
    use anyhow::Context;
    ensure!(dest.is_ipv4(), "V1 仅授权 IPv4");
    let list = adapters()?;
    let adapter = list
        .iter()
        .find(|a| a.identity.matches_guid(guid))
        .context("未找到指定网络接口")?;
    let grant = verify(&adapter.identity, &list, None)?;
    let target = SOCKADDR_INET::from(std::net::SocketAddr::new(dest, 0));
    let mut route = MIB_IPFORWARD_ROW2::default();
    let mut source = SOCKADDR_INET::default();
    unsafe {
        GetBestRoute2(None, 0, None, &target, 0, &mut route, &mut source).ok()?;
        ensure!(
            route.InterfaceLuid.Value == grant.luid,
            "系统首选路由未走指定网卡"
        );
    }
    let source = address(source).context("缺少可用源地址")?;
    ensure!(
        matches!(source, IpAddr::V4(ip) if adapter.addresses.contains(&ip)),
        "路由源地址不在该网卡的可用地址中"
    );
    Ok((route.InterfaceIndex, source))
}

// One event sink per process. Static lifetime prevents late callbacks accessing freed memory.
static SIGNAL: OnceLock<Box<dyn Fn() + Sync + Send>> = OnceLock::new();
macro_rules! callback {
    ($fn:ident,$ty:ty) => {
        unsafe extern "system" fn $fn(
            _ctx: *const c_void,
            _row: *const $ty,
            _kind: MIB_NOTIFICATION_TYPE,
        ) {
            if let Some(cb) = SIGNAL.get() {
                cb();
            }
        }
    };
}
callback!(interface, MIB_IPINTERFACE_ROW);
callback!(route, MIB_IPFORWARD_ROW2);
callback!(unicast, MIB_UNICASTIPADDRESS_ROW);
pub struct Watch(Vec<HANDLE>);
impl Watch {
    pub fn start(cb: impl Fn() + Sync + Send + 'static) -> Result<Self> {
        ensure!(
            SIGNAL.set(Box::new(cb)).is_ok(),
            "monitor already registered"
        );
        let mut watch = Self(Vec::new());
        let mut h = HANDLE::default();
        unsafe {
            NotifyIpInterfaceChange(AF_INET, Some(interface), None, false, &mut h).ok()?;
            watch.0.push(h);
            NotifyRouteChange2(AF_INET, Some(route), ptr::null(), false, &mut h).ok()?;
            watch.0.push(h);
            NotifyUnicastIpAddressChange(AF_INET, Some(unicast), None, false, &mut h).ok()?;
            watch.0.push(h);
        }
        Ok(watch)
    }
}
impl Drop for Watch {
    fn drop(&mut self) {
        for h in self.0.drain(..) {
            let _ = unsafe { CancelMibChangeNotify2(h) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ethernet_must_be_one_known_nonhardware_tap() {
        let taps = ["ABC".into()];
        assert!(candidate(ETHERNET, 0, "abc", &taps));
        assert!(!candidate(ETHERNET, 0, "other", &taps));
        assert!(!candidate(ETHERNET, 0, "abc", &[]));
        assert!(!candidate(
            ETHERNET,
            0,
            "abc",
            &["ABC".into(), "abc".into()]
        ));
        for flags in [1, 2, 3] {
            assert!(!candidate(ETHERNET, flags, "ABC", &taps));
        }
        assert!(!candidate(71, 0, "ABC", &taps));
        assert!(candidate(TUN, 0, "other", &[]));
    }
    #[test]
    fn tap_requires_full_routes() {
        let route = |ip: &str, len| (ip.parse::<IpAddr>().unwrap(), len);
        for (low, high) in [("0.0.0.0", "128.0.0.0"), ("::", "8000::")] {
            let a = route(low, 1);
            let b = route(high, 1);
            assert!(routed(ETHERNET, [route(low, 0)].into_iter()));
            assert!(routed(ETHERNET, [b, a].into_iter()));
            assert!(!routed(ETHERNET, [a, a].into_iter()));
            assert!(!routed(ETHERNET, [b, route(low, 2)].into_iter()));
        }
        let subnet = route("10.0.0.0", 24);
        assert!(!routed(ETHERNET, [subnet].into_iter()));
        assert!(routed(TUN, [subnet].into_iter()));
    }
    #[test]
    fn route_and_source_must_match_one_strong_host_family() {
        let luid = NET_LUID_LH { Value: 42 };
        let ip = MIB_IPINTERFACE_ROW {
            Family: AF_INET,
            InterfaceLuid: luid,
            Connected: true,
            ..Default::default()
        };
        let mut source = MIB_UNICASTIPADDRESS_ROW {
            InterfaceLuid: luid,
            ValidLifetime: 120,
            DadState: IpDadStatePreferred,
            ..Default::default()
        };
        source.Address.Ipv4 = SOCKADDR_IN {
            sin_family: AF_INET,
            sin_addr: IN_ADDR {
                S_un: IN_ADDR_0 {
                    S_addr: u32::from_ne_bytes([10, 7, 0, 1]),
                },
            },
            ..Default::default()
        };
        let mut route = MIB_IPFORWARD_ROW2 {
            InterfaceLuid: luid,
            ValidLifetime: 30,
            Protocol: MIB_IPPROTO_NETMGMT,
            ..Default::default()
        };
        route.DestinationPrefix.Prefix.si_family = AF_INET;
        let addresses = sources(42, &[source]);
        assert_eq!(addresses, [Ipv4Addr::new(10, 7, 0, 1)]);
        assert!(sources(43, &[source]).is_empty());
        assert!(ready(AF_INET, 42, TUN, &[ip], &addresses, &[route]));
        assert!(!ready(AF_INET6, 42, TUN, &[ip], &addresses, &[route]));
        assert!(!ready(AF_INET, 42, TUN, &[ip], &addresses, &[]));
        let weak = MIB_IPINTERFACE_ROW {
            WeakHostSend: true,
            InterfaceLuid: NET_LUID_LH { Value: 43 },
            ..ip
        };
        assert!(!ready(AF_INET, 42, TUN, &[ip, weak], &addresses, &[route]));
        let mut local = route;
        local.Protocol = MIB_IPPROTO_LOCAL;
        local.DestinationPrefix.PrefixLength = 24;
        local.DestinationPrefix.Prefix =
            SOCKADDR_INET::from("10.7.0.0:0".parse::<std::net::SocketAddr>().unwrap());
        assert!(!ready(AF_INET, 42, TUN, &[ip], &addresses, &[local]));
        route.ValidLifetime = 0;
        assert!(!ready(AF_INET, 42, TUN, &[ip], &addresses, &[local, route]));
        route.ValidLifetime = 30;
        assert!(ready(AF_INET, 42, TUN, &[ip], &addresses, &[local, route]));
        route.InterfaceLuid.Value = 43;
        assert!(!ready(AF_INET, 42, TUN, &[ip], &addresses, &[route]));
    }
    #[test]
    fn identity_and_readiness() {
        let id = Identity {
            guid: "guid".into(),
            description: "tun".into(),
            kind: 53,
        };
        let mut a = Adapter {
            identity: id.clone(),
            alias: "new alias".into(),
            up: true,
            luid: 55,
            ipv4: true,
            addresses: vec![Ipv4Addr::new(10, 0, 0, 2)],
        };
        assert!(id.matches_guid("{GUID}"));
        assert!(!id.matches_guid("{guid"));
        let verify = |id: &Identity, list: &[Adapter]| super::verify(id, list, None);
        let fixed = Some(a.addresses[0]);
        assert_eq!(
            super::verify(&id, &[a.clone()], fixed).unwrap().source,
            fixed
        );
        a.addresses[0] = Ipv4Addr::new(10, 0, 0, 3);
        assert!(super::verify(&id, &[a.clone()], fixed).is_err());
        assert_eq!(verify(&id, &[a.clone()]).unwrap().source, None);
        assert_eq!(verify(&id, &[a.clone()]).unwrap().luid, 55);
        assert!(verify(&id, &[]).is_err());
        assert!(verify(&id, &[a.clone(), a.clone()]).is_err());
        a.up = false;
        assert!(verify(&id, &[a.clone()]).is_err());
        a.up = true;
        a.ipv4 = false;
        assert!(verify(&id, &[a.clone()]).is_err());
        a.ipv4 = true;
        a.luid = 77;
        assert_eq!(verify(&id, &[a.clone()]).unwrap().luid, 77);
        a.identity.description = "different".into();
        assert!(verify(&id, &[a.clone()]).is_err());
        a.identity.description = "tun".into();
        a.identity.guid = "other".into();
        assert!(verify(&id, &[a]).is_err());
    }
    #[test]
    fn exclude_non_routable() {
        for ip in [
            "::",
            "::1",
            "fe80::1",
            "ff00::",
            "169.254.1.2",
            "127.0.0.1",
            "224.0.0.1",
        ] {
            assert!(!usable(ip.parse().unwrap()));
        }
        for ip in ["10.0.0.3", "fd00::2"] {
            assert!(usable(ip.parse().unwrap()));
        }
    }
    #[test]
    fn ip_helper_smoke() {
        let _watch = Watch::start(|| {}).unwrap();
        let _ = adapters().unwrap();
    }
}
