//! All BFE pointers are confined to this module and the owning worker thread.
use crate::{loopback::Loopback, network::Grant};
use anyhow::{Result, bail, ensure};
use std::{
    collections::{HashMap, HashSet},
    ptr, slice,
};
use windows::{
    Win32::{
        Foundation::*, NetworkManagement::WindowsFilteringPlatform::*,
        System::Rpc::RPC_C_AUTHN_WINNT,
    },
    core::{GUID, HSTRING, PCWSTR, PWSTR},
};

/// What a filter applies to. Both compare the App ID, the path of the image.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub enum Subject {
    Path(Vec<u8>),
    /// Every image below one folder, present now or created by a later update.
    Tree(Vec<u8>),
}
impl Subject {
    /// The same decision as the filter makes for this App ID.
    pub(crate) fn covers(&self, id: &[u8]) -> bool {
        match self {
            Self::Path(path) => path == id,
            Self::Tree(tree) => id.starts_with(tree),
        }
    }
}

/// App IDs compare bytewise, so all IDs that start with `tree` lie between it
/// and the same bytes followed by 0xFF. The padding is longer than a file name
/// can be, so not even one made of U+FFFF sorts after it. FWP_MATCH_PREFIX is
/// no alternative. Despite its name it compares the end of the value.
fn tree_end(tree: &[u8]) -> Vec<u8> {
    let mut end = tree.to_vec();
    end.extend([0xff; 512]);
    end
}

const PROVIDER: GUID = GUID::from_u128(0x4036f7ef_f59d_4493_a342_933418d39b7f);
const SUB: GUID = GUID::from_u128(0x9be95133_c05a_42df_9550_bfe4ccab4d8e);
const OWNER: &[u8] = b"TunnelLatch/WFP/v1";
const LAYERS: [GUID; 4] = [
    FWPM_LAYER_ALE_AUTH_CONNECT_V4,
    FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
];
const FIELDS: [(GUID, FWP_DATA_TYPE); 4] = [
    (FWPM_CONDITION_ALE_APP_ID, FWP_BYTE_BLOB_TYPE),
    (FWPM_CONDITION_IP_LOCAL_INTERFACE, FWP_UINT64),
    (FWPM_CONDITION_IP_NEXTHOP_INTERFACE, FWP_UINT64),
    (FWPM_CONDITION_IP_LOCAL_ADDRESS, FWP_UINT32),
];
// Checked only when an app uses loopback, so an unexpected system cannot
// lose its tunnel authorization over an optional feature.
const LOOPBACK: [(GUID, &[(GUID, FWP_DATA_TYPE)]); 2] = [
    (
        FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        &[
            (FWPM_CONDITION_FLAGS, FWP_UINT32),
            (FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_UINT32),
            (FWPM_CONDITION_IP_REMOTE_PORT, FWP_UINT16),
        ],
    ),
    (
        FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
        &[
            (FWPM_CONDITION_FLAGS, FWP_UINT32),
            (FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_UINT32),
            (FWPM_CONDITION_IP_LOCAL_ADDRESS, FWP_UINT32),
            (FWPM_CONDITION_IP_LOCAL_PORT, FWP_UINT16),
        ],
    ),
];

fn check(rc: u32, op: &str) -> Result<()> {
    ensure!(rc == 0, "{op} failed (0x{rc:08X})");
    Ok(())
}

// BOOTTIME and PERSISTENT must be separate filters. Neither can be a grant.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Rule {
    Boot,
    Persistent,
    Permit(Grant),
    /// 127.0.0.0/8 only. None covers every port.
    Loopback(Option<u16>),
}

/// Live filter IDs issued by this process, with the layer of each.
pub(crate) type Permits = HashMap<u64, GUID>;

impl Rule {
    fn deny(action: FWP_ACTION_TYPE, flags: FWPM_FILTER_FLAGS) -> Option<Self> {
        if action != FWP_ACTION_BLOCK {
            return None;
        }
        // BFE may index either kind. Never mask DISABLED.
        match FWPM_FILTER_FLAGS(flags.0 & !FWPM_FILTER_FLAG_INDEXED.0) {
            FWPM_FILTER_FLAG_BOOTTIME => Some(Self::Boot),
            FWPM_FILTER_FLAG_PERSISTENT => Some(Self::Persistent),
            _ => None,
        }
    }
}

struct Deny {
    id: u64,
    /// None never equals a wanted rule, so the next edit replaces it. The
    /// owner was checked, a rule of another version must not block cleanup.
    app: Option<Subject>,
    layer: GUID,
    kind: Rule,
}

type Scope<'a> = (&'a Subject, GUID, Rule);

fn required(apps: &[Subject]) -> HashSet<Scope<'_>> {
    let mut wanted = HashSet::new();
    for app in apps {
        for layer in LAYERS {
            wanted.insert((app, layer, Rule::Persistent));
            wanted.insert((app, layer, Rule::Boot));
        }
    }
    wanted
}

impl Deny {
    fn scope(&self) -> Option<Scope<'_>> {
        Some((self.app.as_ref()?, self.layer, self.kind))
    }
}

// Only for pointers returned by the FWPM allocation APIs, including enum batches.
struct Owned<T>(*mut T);
impl<T> Drop for Owned<T> {
    fn drop(&mut self) {
        unsafe {
            FwpmFreeMemory0(ptr::from_mut(&mut self.0).cast());
        }
    }
}
fn owned<T>(p: *mut T) -> Result<Owned<T>> {
    ensure!(!p.is_null(), "BFE returned a null object");
    Ok(Owned(p))
}

/// The kernel compares App IDs in lowercase, folded with its own table.
/// FwpmGetAppIdFromFileName0 only folds ASCII letters, so without this a rule
/// for `Ö.exe` never matches.
fn down(unit: u16) -> u16 {
    windows::core::link!("ntdll.dll" "system" fn RtlDowncaseUnicodeChar(source: u16) -> u16);
    unsafe { RtlDowncaseUnicodeChar(unit) }
}
pub(crate) fn fold(id: impl IntoIterator<Item = u16>) -> Vec<u8> {
    id.into_iter().flat_map(|c| down(c).to_le_bytes()).collect()
}
/// `fold` for text. Two paths are the same to a filter exactly if these are
/// equal. `str::to_lowercase` differs, it knows `İ`, `ẞ` and the final `Σ`.
pub fn lower(path: &str) -> String {
    if path.is_ascii() {
        return path.to_ascii_lowercase();
    }
    let units: Vec<_> = path.encode_utf16().map(down).collect();
    String::from_utf16_lossy(&units)
}

pub fn app_id(path: &str) -> Result<Vec<u8>> {
    ensure!(!path.contains('\0'), "invalid NUL in path");
    let mut raw = ptr::null_mut();
    unsafe {
        check(
            FwpmGetAppIdFromFileName0(&HSTRING::from(path), &mut raw),
            "FwpmGetAppIdFromFileName0",
        )?;
        let id = owned(raw)?;
        let b = &*id.0;
        ensure!(b.size > 0 && !b.data.is_null(), "empty app ID");
        let bytes = slice::from_raw_parts(b.data, b.size as usize);
        ensure!(bytes.len().is_multiple_of(2), "invalid app ID");
        let (units, _) = bytes.as_chunks::<2>();
        Ok(fold(units.iter().copied().map(u16::from_le_bytes)))
    }
}

fn marker() -> FWP_BYTE_BLOB {
    FWP_BYTE_BLOB {
        size: OWNER.len() as _,
        data: OWNER.as_ptr().cast_mut(),
    }
}
// SAFETY: b is backed by a live BFE object or the static OWNER.
unsafe fn marked(b: &FWP_BYTE_BLOB) -> bool {
    b.size as usize == OWNER.len()
        && !b.data.is_null()
        && unsafe { slice::from_raw_parts(b.data, OWNER.len()) == OWNER }
}

struct Engine(HANDLE);
impl Drop for Engine {
    fn drop(&mut self) {
        let rc = unsafe { FwpmEngineClose0(self.0) };
        if rc != 0 {
            // Never continue with an authorization session whose teardown is uncertain.
            tracing::error!(rc, "FwpmEngineClose0 failed, terminating worker process");
            std::process::abort();
        }
    }
}

struct Tx(HANDLE);
impl Drop for Tx {
    fn drop(&mut self) {
        unsafe {
            FwpmTransactionAbort0(self.0);
        }
    }
}

impl Engine {
    fn open(dynamic: bool) -> Result<Self> {
        let session = FWPM_SESSION0 {
            flags: if dynamic {
                FWPM_SESSION_FLAG_DYNAMIC
            } else {
                0
            },
            txnWaitTimeoutInMSec: 3000,
            ..Default::default()
        };
        let mut h = HANDLE::default();
        unsafe {
            check(
                FwpmEngineOpen0(
                    PCWSTR::null(),
                    RPC_C_AUTHN_WINNT,
                    None,
                    Some(&session),
                    &mut h,
                ),
                "FwpmEngineOpen0",
            )?
        };
        Ok(Self(h))
    }

    fn transaction<T>(&self, flags: u32, f: impl FnOnce() -> Result<T>) -> Result<T> {
        unsafe {
            check(
                FwpmTransactionBegin0(self.0, flags),
                "FwpmTransactionBegin0",
            )?
        };
        let tx = Tx(self.0);
        let result = f()?;
        unsafe { check(FwpmTransactionCommit0(self.0), "FwpmTransactionCommit0")? };
        std::mem::forget(tx);
        Ok(result)
    }

    fn capabilities(&self) -> Result<()> {
        for key in &LAYERS {
            let n = if *key == FWPM_LAYER_ALE_AUTH_CONNECT_V4 {
                FIELDS.len()
            } else {
                1
            };
            self.fields(key, &FIELDS[..n])?;
        }
        Ok(())
    }

    fn fields(&self, key: &GUID, wanted: &[(GUID, FWP_DATA_TYPE)]) -> Result<()> {
        unsafe {
            let mut p = ptr::null_mut();
            check(
                FwpmLayerGetByKey0(self.0, key, &mut p),
                "FwpmLayerGetByKey0",
            )?;
            let obj = owned(p)?;
            let layer = &*obj.0;
            ensure!(layer.numFields > 0 && !layer.field.is_null(), "empty layer");
            let fields = slice::from_raw_parts(layer.field, layer.numFields as _);
            for (k, ty) in wanted {
                ensure!(
                    fields
                        .iter()
                        .any(|f| f.fieldKey.as_ref() == Some(k) && f.dataType == *ty),
                    "missing WFP condition {k:?} on {key:?}"
                );
            }
        }
        Ok(())
    }

    fn objects(&self, create: bool) -> Result<(bool, bool)> {
        let mut name: Vec<u16> = "TunnelLatch\0".encode_utf16().collect();
        let display = FWPM_DISPLAY_DATA0 {
            name: PWSTR(name.as_mut_ptr()),
            ..Default::default()
        };
        unsafe {
            let mut p = ptr::null_mut();
            let rc = FwpmProviderGetByKey0(self.0, &PROVIDER, &mut p);
            let provider = rc != FWP_E_PROVIDER_NOT_FOUND.0 as u32;
            if provider {
                check(rc, "FwpmProviderGetByKey0")?;
                let obj = owned(p)?;
                let p = &*obj.0;
                ensure!(
                    marked(&p.providerData)
                        && p.flags == FWPM_PROVIDER_FLAG_PERSISTENT
                        && (p.serviceName.is_null() || *p.serviceName.0 == 0),
                    "unexpected WFP provider"
                );
            } else if create {
                let data = FWPM_PROVIDER0 {
                    providerKey: PROVIDER,
                    displayData: display,
                    flags: FWPM_PROVIDER_FLAG_PERSISTENT,
                    providerData: marker(),
                    ..Default::default()
                };
                check(FwpmProviderAdd0(self.0, &data, None), "FwpmProviderAdd0")?;
            }
            let mut s = ptr::null_mut();
            let rc = FwpmSubLayerGetByKey0(self.0, &SUB, &mut s);
            let sub = rc != FWP_E_SUBLAYER_NOT_FOUND.0 as u32;
            if sub {
                check(rc, "FwpmSubLayerGetByKey0")?;
                let obj = owned(s)?;
                let s = &*obj.0;
                ensure!(
                    provider
                        && marked(&s.providerData)
                        && s.providerKey.as_ref() == Some(&PROVIDER)
                        && s.flags == FWPM_SUBLAYER_FLAG_PERSISTENT
                        && s.weight == 0xf000,
                    "unexpected WFP sublayer"
                );
            } else if create {
                let mut key = PROVIDER;
                let data = FWPM_SUBLAYER0 {
                    subLayerKey: SUB,
                    displayData: display,
                    weight: 0xf000,
                    providerKey: &mut key,
                    flags: FWPM_SUBLAYER_FLAG_PERSISTENT,
                    providerData: marker(),
                };
                check(FwpmSubLayerAdd0(self.0, &data, None), "FwpmSubLayerAdd0")?;
            }
            Ok((provider, sub))
        }
    }

    fn inventory(&self) -> Result<Vec<Deny>> {
        self.inventory_with(Permits::new())
    }

    fn inventory_with(&self, mut permits: Permits) -> Result<Vec<Deny>> {
        struct Enum(HANDLE, HANDLE);
        impl Drop for Enum {
            fn drop(&mut self) {
                unsafe {
                    FwpmFilterDestroyEnumHandle0(self.0, self.1);
                }
            }
        }
        let mut ids = Vec::new();
        for layer in LAYERS {
            let mut provider = PROVIDER;
            let template = FWPM_FILTER_ENUM_TEMPLATE0 {
                providerKey: &mut provider,
                layerKey: layer,
                enumType: FWP_FILTER_ENUM_OVERLAPPING,
                flags: FWP_FILTER_ENUM_FLAG_INCLUDE_DISABLED
                    | FWP_FILTER_ENUM_FLAG_INCLUDE_BOOTTIME,
                actionMask: u32::MAX,
                ..Default::default()
            };
            unsafe {
                let mut h = HANDLE::default();
                check(
                    FwpmFilterCreateEnumHandle0(self.0, Some(&template), &mut h),
                    "FwpmFilterCreateEnumHandle0",
                )?;
                let list = Enum(self.0, h);
                loop {
                    let mut entries = ptr::null_mut();
                    let mut n = 0;
                    check(
                        FwpmFilterEnum0(self.0, list.1, 128, &mut entries, &mut n),
                        "FwpmFilterEnum0",
                    )?;
                    if entries.is_null() && n == 0 {
                        break;
                    }
                    let batch = owned(entries)?;
                    for item in slice::from_raw_parts(batch.0, n as usize) {
                        let f = &**item;
                        ensure!(
                            f.providerKey.as_ref() == Some(&PROVIDER)
                                && f.subLayerKey == SUB
                                && f.layerKey == layer
                                && marked(&f.providerData),
                            "foreign WFP filter, refusing modification"
                        );
                        // Only accept runtime IDs issued by our live dynamic sessions.
                        if let Some(issued) = permits.remove(&f.filterId) {
                            ensure!(
                                layer == issued
                                    && f.action.r#type == FWP_ACTION_PERMIT
                                    && f.flags.0 & !FWPM_FILTER_FLAG_INDEXED.0 == 0,
                                "动态许可已失效"
                            );
                            continue;
                        }
                        let kind = Rule::deny(f.action.r#type, f.flags).ok_or_else(|| anyhow::anyhow!(
                            "unexpected rule or live authorization (id={}, flags={:#x}, action={:#x})",
                            f.filterId, f.flags.0, f.action.r#type.0
                        ))?;
                        let app = match f.filterCondition.as_ref() {
                            Some(cond) if f.numFilterConditions == 1 => read_subject(cond)?,
                            _ => None,
                        };
                        ids.push(Deny {
                            id: f.filterId,
                            kind,
                            layer,
                            app,
                        });
                    }
                    if n < 128 {
                        break;
                    }
                }
            }
        }
        ensure!(permits.is_empty(), "动态许可缺失");
        Ok(ids)
    }

    fn verify_rules(&self, apps: &[Subject], permits: Permits) -> Result<()> {
        ensure!(self.objects(false)? == (true, true), "缺少基础策略对象");
        check_denies(apps, &self.inventory_with(permits)?)
    }

    fn add(&self, app: &Subject, layer: GUID, kind: Rule) -> Result<u64> {
        filter(app, layer, kind, |rule| unsafe {
            let mut id = 0;
            check(
                FwpmFilterAdd0(self.0, rule, None, Some(&mut id)),
                "FwpmFilterAdd0",
            )?;
            Ok(id)
        })
    }
}

fn check_denies(apps: &[Subject], rules: &[Deny]) -> Result<()> {
    let mut missing = required(apps);
    ensure!(
        rules
            .iter()
            .all(|r| r.scope().is_some_and(|s| missing.remove(&s)))
            && missing.is_empty(),
        "拒绝策略回读不完整，取消授权"
    );
    Ok(())
}

// SAFETY: b is null or backed by a live BFE object that outlives the slice.
unsafe fn blob<'a>(b: *const FWP_BYTE_BLOB) -> Result<&'a [u8]> {
    let b = unsafe { b.as_ref() }.ok_or_else(|| anyhow::anyhow!("missing identity"))?;
    ensure!(
        !b.data.is_null() && (1..=65536 + 512).contains(&b.size),
        "invalid identity"
    );
    Ok(unsafe { slice::from_raw_parts(b.data, b.size as usize) })
}

// SAFETY: only for conditions returned by BFE, with the backing allocation alive.
// None for a condition that this version never creates.
unsafe fn read_subject(cond: &FWPM_FILTER_CONDITION0) -> Result<Option<Subject>> {
    let value = &cond.conditionValue;
    if cond.fieldKey != FWPM_CONDITION_ALE_APP_ID {
        return Ok(None);
    }
    unsafe {
        match (cond.matchType, value.r#type) {
            (FWP_MATCH_EQUAL, FWP_BYTE_BLOB_TYPE) => Ok(Some(Subject::Path(
                blob(value.Anonymous.byteBlob)?.to_vec(),
            ))),
            (FWP_MATCH_RANGE, FWP_RANGE_TYPE) => {
                let range = value
                    .Anonymous
                    .rangeValue
                    .as_ref()
                    .ok_or_else(|| anyhow::anyhow!("missing range"))?;
                if [range.valueLow.r#type, range.valueHigh.r#type] != [FWP_BYTE_BLOB_TYPE; 2] {
                    return Ok(None);
                }
                let tree = blob(range.valueLow.Anonymous.byteBlob)?.to_vec();
                let end = blob(range.valueHigh.Anonymous.byteBlob)?;
                Ok((tree_end(&tree) == end).then_some(Subject::Tree(tree)))
            }
            _ => Ok(None),
        }
    }
}

// BFE copies the buffers before FwpmFilterAdd0 returns. Never return the raw filter.
fn filter<T>(
    app: &Subject,
    layer: GUID,
    kind: Rule,
    submit: impl FnOnce(&FWPM_FILTER0) -> Result<T>,
) -> Result<T> {
    ensure!(LAYERS.contains(&layer), "invalid app or layer");
    let connect = layer == FWPM_LAYER_ALE_AUTH_CONNECT_V4;
    let (flags, label) = match kind {
        Rule::Persistent => (FWPM_FILTER_FLAG_PERSISTENT, "TunnelLatch deny\0"),
        Rule::Boot => (FWPM_FILTER_FLAG_BOOTTIME, "TunnelLatch boot deny\0"),
        Rule::Permit(grant) => {
            ensure!(grant.luid != 0 && connect, "invalid grant");
            (FWPM_FILTER_FLAGS::default(), "TunnelLatch IPv4\0")
        }
        Rule::Loopback(port) => {
            ensure!(
                port != Some(0) && (connect || layer == FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4),
                "invalid loopback grant"
            );
            (FWPM_FILTER_FLAGS::default(), "TunnelLatch loopback\0")
        }
    };
    let (Subject::Path(id) | Subject::Tree(id)) = app;
    ensure!(!id.is_empty(), "empty subject");
    let end = tree_end(id);
    let mut high = FWP_BYTE_BLOB {
        size: end.len().try_into()?,
        data: end.as_ptr().cast_mut(),
    };
    let mut blob = FWP_BYTE_BLOB {
        size: id.len().try_into()?,
        data: id.as_ptr().cast_mut(),
    };
    let bound = |b: &mut FWP_BYTE_BLOB| FWP_VALUE0 {
        r#type: FWP_BYTE_BLOB_TYPE,
        Anonymous: FWP_VALUE0_0 { byteBlob: b },
    };
    let mut range = FWP_RANGE0 {
        valueLow: bound(&mut blob),
        valueHigh: bound(&mut high),
    };
    let mut luid = match kind {
        Rule::Permit(grant) => grant.luid,
        _ => 0,
    };
    let mut localhost = FWP_V4_ADDR_AND_MASK {
        addr: 0x7f00_0000,
        mask: 0xff00_0000,
    };
    // WFP combines conditions on different fields with AND, and conditions on
    // the same field with OR. Never repeat a field within one filter.
    let mut conditions = Vec::with_capacity(5);
    let mut require = |field, ty, value| {
        conditions.push(FWPM_FILTER_CONDITION0 {
            fieldKey: field,
            matchType: if field == FWPM_CONDITION_FLAGS {
                FWP_MATCH_FLAGS_ALL_SET
            } else if ty == FWP_RANGE_TYPE {
                FWP_MATCH_RANGE
            } else {
                FWP_MATCH_EQUAL
            },
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: ty,
                Anonymous: value,
            },
        })
    };
    match app {
        Subject::Path(_) => require(
            FWPM_CONDITION_ALE_APP_ID,
            FWP_BYTE_BLOB_TYPE,
            FWP_CONDITION_VALUE0_0 {
                byteBlob: &mut blob,
            },
        ),
        Subject::Tree(_) => require(
            FWPM_CONDITION_ALE_APP_ID,
            FWP_RANGE_TYPE,
            FWP_CONDITION_VALUE0_0 {
                rangeValue: &mut range,
            },
        ),
    }
    match kind {
        Rule::Persistent | Rule::Boot => {}
        Rule::Permit(grant) => {
            for field in [
                FWPM_CONDITION_IP_LOCAL_INTERFACE,
                FWPM_CONDITION_IP_NEXTHOP_INTERFACE,
            ] {
                require(
                    field,
                    FWP_UINT64,
                    FWP_CONDITION_VALUE0_0 { uint64: &mut luid },
                );
            }
            if let Some(ip) = grant.source {
                require(
                    FWPM_CONDITION_IP_LOCAL_ADDRESS,
                    FWP_UINT32,
                    FWP_CONDITION_VALUE0_0 { uint32: ip.into() },
                );
            }
        }
        Rule::Loopback(port) => {
            // The flag alone also covers this host's LAN addresses. The address
            // alone would trust a route that sends 127/8 elsewhere.
            require(
                FWPM_CONDITION_FLAGS,
                FWP_UINT32,
                FWP_CONDITION_VALUE0_0 {
                    uint32: FWP_CONDITION_FLAG_IS_LOOPBACK,
                },
            );
            let mut addresses = vec![FWPM_CONDITION_IP_REMOTE_ADDRESS];
            if !connect {
                addresses.push(FWPM_CONDITION_IP_LOCAL_ADDRESS);
            }
            for field in addresses {
                require(
                    field,
                    FWP_V4_ADDR_MASK,
                    FWP_CONDITION_VALUE0_0 {
                        v4AddrMask: &mut localhost,
                    },
                );
            }
            // The registered port is always the listening side.
            if let Some(port) = port {
                require(
                    if connect {
                        FWPM_CONDITION_IP_REMOTE_PORT
                    } else {
                        FWPM_CONDITION_IP_LOCAL_PORT
                    },
                    FWP_UINT16,
                    FWP_CONDITION_VALUE0_0 { uint16: port },
                );
            }
        }
    }
    let allow = matches!(kind, Rule::Permit(_) | Rule::Loopback(_));
    let mut key = PROVIDER;
    let mut name: Vec<u16> = label.encode_utf16().collect();
    let rule = FWPM_FILTER0 {
        displayData: FWPM_DISPLAY_DATA0 {
            name: PWSTR(name.as_mut_ptr()),
            ..Default::default()
        },
        flags,
        providerKey: &mut key,
        providerData: marker(),
        layerKey: layer,
        subLayerKey: SUB,
        weight: FWP_VALUE0 {
            r#type: FWP_UINT8,
            Anonymous: FWP_VALUE0_0 {
                uint8: if allow { 14 } else { 1 },
            },
        },
        numFilterConditions: conditions.len() as u32,
        filterCondition: conditions.as_mut_ptr(),
        action: FWPM_ACTION0 {
            r#type: if allow {
                FWP_ACTION_PERMIT
            } else {
                FWP_ACTION_BLOCK
            },
            ..Default::default()
        },
        ..Default::default()
    };
    submit(&rule)
}

pub fn inspect() -> Result<()> {
    Engine::open(false)?.capabilities()
}

pub fn require_clean() -> Result<()> {
    ensure!(
        Engine::open(false)?.objects(false)? == (false, false),
        "已有 TunnelLatch 持久对象，请先核对安装状态并恢复或清理旧规则"
    );
    Ok(())
}

pub fn audit_denies() -> Result<(usize, usize)> {
    let engine = Engine::open(false)?;
    match engine.objects(false)? {
        (true, true) => {
            let rules = engine.inventory()?;
            let boot = rules.iter().filter(|r| r.kind == Rule::Boot).count();
            Ok((rules.len() - boot, boot))
        }
        (false, false) => Ok((0, 0)),
        _ => bail!("incomplete WFP objects"),
    }
}

pub fn cleanup() -> Result<()> {
    replace_base(&[])
}

pub fn replace_base(apps: &[Subject]) -> Result<()> {
    replace_base_keeping(apps, Permits::new())
}

/// Only the listed live permits are tolerated. Anything else aborts the edit.
pub(crate) fn replace_base_keeping(apps: &[Subject], permits: Permits) -> Result<()> {
    let e = Engine::open(false)?;
    e.transaction(0, || {
        let (provider, sub) = e.objects(!apps.is_empty())?;
        let rules = if provider {
            e.inventory_with(permits)?
        } else {
            ensure!(permits.is_empty(), "动态许可缺失");
            vec![]
        };
        let mut missing = required(apps);
        for rule in &rules {
            if !rule.scope().is_some_and(|s| missing.remove(&s)) {
                unsafe {
                    check(FwpmFilterDeleteById0(e.0, rule.id), "FwpmFilterDeleteById0")?;
                }
            }
        }
        for (app, layer, kind) in missing {
            e.add(app, layer, kind)?;
        }
        if apps.is_empty() && provider {
            if sub {
                unsafe {
                    check(
                        FwpmSubLayerDeleteByKey0(e.0, &SUB),
                        "FwpmSubLayerDeleteByKey0",
                    )?;
                }
            }
            unsafe {
                check(
                    FwpmProviderDeleteByKey0(e.0, &PROVIDER),
                    "FwpmProviderDeleteByKey0",
                )?;
            }
        }
        Ok(())
    })
}

/// Dropping the session removes all grants together, independent of the base session.
pub struct Lease {
    session: Engine,
    permits: Permits,
}
impl Lease {
    pub(crate) fn permits(&self) -> &Permits {
        &self.permits
    }
    /// `others` are the permits of every other live lease.
    pub(crate) fn audit(&self, apps: &[Subject], others: &Permits) -> Result<()> {
        self.session.transaction(FWPM_TXN_READ_ONLY, || {
            let mut permits = self.permits.clone();
            permits.extend(others);
            self.session.verify_rules(apps, permits)
        })
    }
}
pub(crate) fn authorize(
    apps: &[Subject],
    waiting: &[usize],
    grant: Grant,
    others: &Permits,
    current: impl Fn() -> bool,
) -> Result<Lease> {
    ensure!(waiting.len() < apps.len(), "empty authorization");
    let e = Engine::open(true)?;
    e.capabilities()?;
    let permits = e.transaction(0, || {
        e.verify_rules(apps, others.clone())?;
        let mut permits = Permits::new();
        for (index, app) in apps.iter().enumerate() {
            if waiting.contains(&index) {
                continue;
            }
            let id = e.add(app, FWPM_LAYER_ALE_AUTH_CONNECT_V4, Rule::Permit(grant))?;
            permits.insert(id, FWPM_LAYER_ALE_AUTH_CONNECT_V4);
        }
        if !current() {
            bail!("network changed during WFP transaction");
        }
        Ok(permits)
    })?;
    Ok(Lease {
        session: e,
        permits,
    })
}

/// A separate session, so interface changes never touch loopback permits.
pub(crate) fn authorize_loopback(
    apps: &[Subject],
    scopes: &[(usize, Loopback)],
    others: &Permits,
) -> Result<Lease> {
    let e = Engine::open(true)?;
    for (layer, wanted) in &LOOPBACK {
        e.fields(layer, wanted)?;
    }
    let permits = e.transaction(0, || {
        e.verify_rules(apps, others.clone())?;
        let mut permits = Permits::new();
        for (index, mode) in scopes {
            let app = apps
                .get(*index)
                .ok_or_else(|| anyhow::anyhow!("invalid loopback app"))?;
            for port in mode.scopes() {
                for (layer, _) in LOOPBACK {
                    permits.insert(e.add(app, layer, Rule::Loopback(port))?, layer);
                }
            }
        }
        ensure!(!permits.is_empty(), "empty loopback authorization");
        Ok(permits)
    })?;
    Ok(Lease {
        session: e,
        permits,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn tree_reads_back_and_covers_exactly_what_starts_with_it() -> Result<()> {
        let text = |s: &str| {
            s.encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect::<Vec<_>>()
        };
        let tree = text(r"\device\harddiskvolume3\apps\editor\");
        let end = tree_end(&tree);
        for (path, inside) in [
            (r"1.0\a.exe", true),
            ("更新 ü\\\u{ff5e}\u{10fffd}.exe", true),
            (&"\u{ffff}".repeat(255), true),
        ]
        .map(|(rest, inside)| {
            (
                format!(r"\device\harddiskvolume3\apps\editor\{rest}"),
                inside,
            )
        })
        .into_iter()
        .chain(
            [
                r"\device\harddiskvolume3\apps\editor.exe",
                r"\device\harddiskvolume3\apps\editor2\a.exe",
                r"\device\harddiskvolume3\apps\edit\a.exe",
                r"\device\harddiskvolume30\apps\editor\a.exe",
            ]
            .map(|path| (path.to_owned(), false)),
        ) {
            let id = text(&format!("{path}\0"));
            assert_eq!(tree <= id && id <= end, inside, "{path}");
        }
        let app = Subject::Tree(tree);
        let grant = Grant {
            luid: 123,
            source: Some("192.0.2.1".parse()?),
        };
        for (kind, layer, count) in [
            (Rule::Boot, LAYERS[3], 1),
            (Rule::Persistent, LAYERS[1], 1),
            (Rule::Permit(grant), LAYERS[0], 4),
            (Rule::Loopback(Some(8080)), LAYERS[2], 5),
        ] {
            filter(&app, layer, kind, |rule| unsafe {
                let cond = &*rule.filterCondition;
                assert_eq!(rule.numFilterConditions, count);
                assert_eq!(read_subject(cond)?.as_ref(), Some(&app));
                // A rule of another version is ours, but never a match.
                let mut other = *cond;
                other.matchType = FWP_MATCH_PREFIX;
                assert_eq!(read_subject(&other)?, None);
                other = *cond;
                other.fieldKey = FWPM_CONDITION_ALE_USER_ID;
                assert_eq!(read_subject(&other)?, None);
                Ok(())
            })?;
        }
        Ok(())
    }
    #[test]
    fn equal_filter_counts_cannot_hide_incomplete_protection() {
        let apps = vec![Subject::Path(vec![1, 2]), Subject::Path(vec![3, 4])];
        let mut rules: Vec<Deny> = required(&apps)
            .into_iter()
            .map(|(app, layer, kind)| Deny {
                id: 0,
                app: Some(app.clone()),
                layer,
                kind,
            })
            .collect();
        assert_eq!(rules.len(), 16);
        check_denies(&apps, &rules).unwrap();
        let mut last = rules.pop().unwrap();
        assert!(check_denies(&apps, &rules).is_err());
        last.app = rules[0].app.clone();
        last.kind = rules[0].kind;
        last.layer = rules[0].layer;
        rules.push(last);
        assert!(check_denies(&apps, &rules).is_err());
        rules.last_mut().unwrap().app = None;
        assert!(check_denies(&apps, &rules).is_err());
    }
    #[test]
    fn indexed_deny_readback() {
        for (base, kind) in [
            (FWPM_FILTER_FLAG_PERSISTENT, Rule::Persistent),
            (FWPM_FILTER_FLAG_BOOTTIME, Rule::Boot),
        ] {
            for flags in [base, base | FWPM_FILTER_FLAG_INDEXED] {
                assert_eq!(Rule::deny(FWP_ACTION_BLOCK, flags), Some(kind));
                assert_eq!(Rule::deny(FWP_ACTION_PERMIT, flags), None);
                assert_eq!(
                    Rule::deny(FWP_ACTION_BLOCK, flags | FWPM_FILTER_FLAG_DISABLED),
                    None
                );
            }
        }
        assert_eq!(
            Rule::deny(
                FWP_ACTION_BLOCK,
                FWPM_FILTER_FLAG_PERSISTENT | FWPM_FILTER_FLAG_BOOTTIME
            ),
            None
        );
        assert_eq!(Rule::deny(FWP_ACTION_BLOCK, FWPM_FILTER_FLAG_INDEXED), None);
    }
    #[test]
    #[ignore = "elevated isolated Windows host only, requires TL_TEST_DENY_ONLY=1"]
    fn isolated_bfe_deny_rollback() -> Result<()> {
        ensure!(
            std::env::var("TL_TEST_DENY_ONLY")? == "1",
            "test not enabled"
        );
        exercise_bfe(None)
    }

    #[test]
    #[ignore = "elevated disposable Windows VM only, requires TL_TEST_TUN_GUID"]
    fn isolated_bfe_lifecycle() -> Result<()> {
        use crate::network::{adapters, verify};
        let guid = std::env::var("TL_TEST_TUN_GUID")?;
        let list = adapters()?;
        let adapter = list
            .iter()
            .find(|a| a.identity.matches_guid(&guid))
            .ok_or_else(|| anyhow::anyhow!("test TUN/TAP not found"))?;
        exercise_bfe(Some(verify(
            &adapter.identity,
            &list,
            adapter.addresses.first().copied(),
        )?))
    }

    fn exercise_bfe(grant: Option<crate::network::Grant>) -> Result<()> {
        inspect()?;
        require_clean()?;
        ensure!(
            crate::pipe::service_status()?.is_none(),
            "run before installing service"
        );
        let exe = std::env::current_exe()?;
        let ids = vec![Subject::Path(app_id(exe.to_str().unwrap())?)];
        replace_base(&ids)?;
        struct Cleanup;
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = cleanup();
            }
        }
        let guard = Cleanup;
        assert_eq!(audit_denies()?, (4, 4));
        let e = Engine::open(false)?;
        let original: HashSet<_> = e.inventory()?.iter().map(|f| f.id).collect();
        let failed: Result<()> = e.transaction(0, || {
            let id = e.inventory()?[0].id;
            unsafe {
                check(FwpmFilterDeleteById0(e.0, id), "transaction test")?;
            }
            bail!("injected rollback")
        });
        assert_eq!(failed.unwrap_err().to_string(), "injected rollback");
        assert_eq!(audit_denies()?, (4, 4));
        // Loopback needs no adapter and must survive a repair of the denies.
        let none = Permits::new();
        for (mode, count) in [("compatible", 2), ("8080,9000", 4)] {
            let scopes = [(0, mode.parse()?)];
            let local = authorize_loopback(&ids, &scopes, &none)?;
            assert_eq!(local.permits().len(), count);
            assert!(audit_denies().is_err(), "unlisted permits were accepted");
            local.audit(&ids, &none)?;
            assert!(replace_base(&ids).is_err());
            replace_base_keeping(&ids, local.permits().clone())?;
            local.audit(&ids, &none)?;
            if let Some(grant) = grant {
                assert!(authorize(&ids, &[], grant, &none, || true).is_err());
                let tunnel = authorize(&ids, &[], grant, local.permits(), || true)?;
                tunnel.audit(&ids, local.permits())?;
                assert!(local.audit(&ids, &none).is_err());
                drop(tunnel);
                local.audit(&ids, &none)?;
            }
            let id = *local.permits.keys().next().unwrap();
            unsafe {
                check(
                    FwpmFilterDeleteById0(local.session.0, id),
                    "remove loopback filter",
                )?;
            }
            assert!(local.audit(&ids, &none).is_err());
            drop(local);
            assert_eq!(audit_denies()?, (4, 4));
        }
        assert!(authorize_loopback(&ids, &[], &none).is_err());
        assert!(authorize_loopback(&ids, &[(1, Loopback::Compatible)], &none).is_err());
        assert_eq!(audit_denies()?, (4, 4));
        if let Some(grant) = grant {
            let boot = e
                .inventory()?
                .into_iter()
                .find(|r| r.kind == Rule::Boot)
                .unwrap();
            unsafe {
                check(FwpmFilterDeleteById0(e.0, boot.id), "remove one boot rule")?;
            }
            assert_eq!(audit_denies()?, (4, 3));
            assert!(authorize(&ids, &[], grant, &Permits::new(), || true).is_err());
            replace_base(&ids)?;
            assert_eq!(
                e.inventory()?
                    .iter()
                    .filter(|r| original.contains(&r.id))
                    .count(),
                7
            );
            let lease = authorize(&ids, &[], grant, &Permits::new(), || true)?;
            assert!(audit_denies().is_err(), "dynamic authorization missing");
            lease.audit(&ids, &Permits::new())?;
            let permit = *lease.permits.keys().next().unwrap();
            unsafe {
                check(
                    FwpmFilterDeleteById0(lease.session.0, permit),
                    "remove dynamic filter",
                )?;
            }
            assert!(
                lease.audit(&ids, &Permits::new()).is_err(),
                "stale lease was accepted"
            );
            drop(lease);
        }
        replace_base(&ids)?;
        assert_eq!(audit_denies()?, (4, 4));
        drop(guard);
        require_clean()
    }

    #[test]
    fn strict_wfp_conditions() {
        let any = Grant {
            luid: 765,
            source: None,
        };
        let fixed = Grant {
            source: Some("192.0.2.9".parse().unwrap()),
            ..any
        };
        for layer in &LAYERS {
            for kind in [
                Rule::Persistent,
                Rule::Boot,
                Rule::Permit(any),
                Rule::Permit(fixed),
            ] {
                let result = filter(&Subject::Path(vec![1, 2]), *layer, kind, |rule| unsafe {
                    assert_eq!(rule.subLayerKey, SUB);
                    assert_eq!(rule.providerKey.as_ref(), Some(&PROVIDER));
                    let c =
                        slice::from_raw_parts(rule.filterCondition, rule.numFilterConditions as _);
                    assert_eq!(c[0].fieldKey, FWPM_CONDITION_ALE_APP_ID);
                    assert_eq!((*c[0].conditionValue.Anonymous.byteBlob).size, 2);
                    assert!(c.iter().all(|v| v.matchType == FWP_MATCH_EQUAL));
                    if let Rule::Permit(grant) = kind {
                        assert_eq!(rule.flags.0, 0);
                        assert_eq!(rule.action.r#type, FWP_ACTION_PERMIT);
                        assert_eq!(rule.weight.Anonymous.uint8, 14);
                        if grant.source.is_some() {
                            assert_eq!(c.len(), 4);
                            assert_eq!(c[3].fieldKey, FWPM_CONDITION_IP_LOCAL_ADDRESS);
                            assert_eq!(c[3].conditionValue.r#type, FWP_UINT32);
                            assert_eq!(c[3].conditionValue.Anonymous.uint32, 0xc0000209);
                        } else {
                            assert_eq!(c.len(), 3);
                        }
                        assert_eq!(c[1].fieldKey, FWPM_CONDITION_IP_LOCAL_INTERFACE);
                        assert_eq!(c[2].fieldKey, FWPM_CONDITION_IP_NEXTHOP_INTERFACE);
                        for cond in &c[1..3] {
                            assert_eq!(*cond.conditionValue.Anonymous.uint64, grant.luid);
                        }
                    } else {
                        assert_eq!(rule.action.r#type, FWP_ACTION_BLOCK);
                        assert_eq!(Rule::deny(rule.action.r#type, rule.flags), Some(kind));
                        assert_eq!(rule.weight.Anonymous.uint8, 1);
                        assert_eq!(c.len(), 1);
                    }
                    Ok(())
                });
                assert_eq!(
                    result.is_ok(),
                    !matches!(kind, Rule::Permit(_)) || *layer == FWPM_LAYER_ALE_AUTH_CONNECT_V4
                );
            }
        }
        assert!(
            filter(
                &Subject::Path(vec![1]),
                LAYERS[0],
                Rule::Permit(Grant { luid: 0, ..any }),
                |_| Ok(())
            )
            .is_err()
        );
        assert!(
            filter(&Subject::Path(vec![]), LAYERS[0], Rule::Persistent, |_| Ok(
                ()
            ))
            .is_err()
        );
    }
    #[test]
    fn loopback_permits_require_the_real_loopback_range() {
        for layer in LAYERS {
            for port in [None, Some(8080), Some(0)] {
                let connect = layer == FWPM_LAYER_ALE_AUTH_CONNECT_V4;
                let result = filter(
                    &Subject::Path(vec![1, 2]),
                    layer,
                    Rule::Loopback(port),
                    |rule| unsafe {
                        assert_eq!(rule.action.r#type, FWP_ACTION_PERMIT);
                        assert_eq!(rule.flags.0, 0);
                        assert_eq!(rule.weight.Anonymous.uint8, 14);
                        let c = slice::from_raw_parts(
                            rule.filterCondition,
                            rule.numFilterConditions as _,
                        );
                        let keys: HashSet<_> = c.iter().map(|v| v.fieldKey).collect();
                        assert_eq!(keys.len(), c.len(), "repeated fields are ORed by WFP");
                        let mut expected = vec![
                            FWPM_CONDITION_ALE_APP_ID,
                            FWPM_CONDITION_FLAGS,
                            FWPM_CONDITION_IP_REMOTE_ADDRESS,
                        ];
                        if !connect {
                            expected.push(FWPM_CONDITION_IP_LOCAL_ADDRESS);
                        }
                        if port.is_some() {
                            expected.push(if connect {
                                FWPM_CONDITION_IP_REMOTE_PORT
                            } else {
                                FWPM_CONDITION_IP_LOCAL_PORT
                            });
                        }
                        assert_eq!(c.iter().map(|v| v.fieldKey).collect::<Vec<_>>(), expected);
                        for v in c {
                            let value = &v.conditionValue;
                            if v.fieldKey == FWPM_CONDITION_FLAGS {
                                assert_eq!(v.matchType, FWP_MATCH_FLAGS_ALL_SET);
                                assert_eq!(value.r#type, FWP_UINT32);
                                assert_eq!(value.Anonymous.uint32, FWP_CONDITION_FLAG_IS_LOOPBACK);
                                continue;
                            }
                            assert_eq!(v.matchType, FWP_MATCH_EQUAL);
                            if value.r#type == FWP_V4_ADDR_MASK {
                                let range = &*value.Anonymous.v4AddrMask;
                                assert_eq!((range.addr, range.mask), (0x7f000000, 0xff000000));
                            } else if value.r#type == FWP_UINT16 {
                                assert_eq!(Some(value.Anonymous.uint16), port);
                            } else {
                                assert_eq!(value.r#type, FWP_BYTE_BLOB_TYPE);
                            }
                        }
                        Ok(())
                    },
                );
                assert_eq!(
                    result.is_ok(),
                    port != Some(0) && (connect || layer == FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4)
                );
            }
        }
    }
    #[test]
    fn app_id_from_real_binary() {
        let p = std::env::current_exe().unwrap();
        let id = app_id(p.to_str().unwrap()).unwrap();
        assert!(id.len() > 4);
        assert_eq!(id, app_id(&p.to_str().unwrap().to_uppercase()).unwrap());
        assert_eq!(
            fold("AÖЖＡ中文ß".encode_utf16()),
            fold("aöжａ中文ß".encode_utf16())
        );
    }

    #[test]
    #[ignore = "child process of isolated_tree_blocks_real_connections"]
    fn connector() {
        use std::net::{TcpStream, UdpSocket};
        let target = std::env::var("TL_CONNECT").unwrap();
        if std::env::var_os("TL_WAIT").is_some() {
            std::io::stdin().read_line(&mut String::new()).unwrap();
        }
        let (kind, addr) = target.split_once(' ').unwrap();
        let addr: std::net::SocketAddr = addr.parse().unwrap();
        let wait = std::time::Duration::from_secs(3);
        let result = if kind == "tcp" {
            TcpStream::connect_timeout(&addr, wait).map(drop)
        } else {
            // Sending succeeds even if WFP drops the datagram, so ask a DNS
            // server for the root name servers and wait for its answer.
            let query = b"TL\x01\0\0\x01\0\0\0\0\0\0\0\0\x02\0\x01";
            UdpSocket::bind("0.0.0.0:0").and_then(|s| {
                s.set_read_timeout(Some(wait))?;
                s.send_to(query, addr)?;
                s.recv_from(&mut [0; 2048]).map(drop)
            })
        };
        // Blocked by WFP is not the same as an unreachable server.
        std::process::exit(match result.map_err(|e| e.raw_os_error()) {
            Ok(()) => 40,
            Err(Some(10013)) => 41,
            Err(_) if kind == "udp" => 41,
            Err(_) => 42,
        });
    }

    /// Real sockets of real processes, over the network and over loopback.
    #[test]
    #[ignore = "elevated disposable Windows host only, requires TL_TEST_TARGET and TL_TEST_LUID"]
    fn isolated_tree_blocks_real_connections() -> Result<()> {
        use std::{fs, net::TcpListener, path::Path, process::Command};
        let target = std::env::var("TL_TEST_TARGET")?;
        let luid = std::env::var("TL_TEST_LUID")?.parse()?;
        require_clean()?;
        ensure!(
            crate::pipe::service_status()?.is_none(),
            "run before installing service"
        );
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = cleanup();
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let root = fs::canonicalize(std::env::temp_dir())?;
        let root = Path::new(root.to_str().unwrap().trim_start_matches(r"\\?\"))
            .join(format!("tl-tree-{}", std::process::id()));
        fs::create_dir(&root)?;
        let guard = Cleanup(root.clone());
        let image = |path: &str| {
            let file = root.join(path);
            fs::create_dir_all(file.parent().unwrap()).unwrap();
            // Another spelling can be the same file, still in use after a run.
            if !file.exists() {
                fs::copy(std::env::current_exe().unwrap(), &file).unwrap();
            }
            file.to_str().unwrap().to_owned()
        };
        let old = image(r"Ünï 更新\app-1.0\Long Näme Tool.exe");
        let outside = [
            image(r"Ünï 更新.exe"),
            image(r"Ünï 更新2\app-1.0\tool.exe"),
            image(r"Ünï\tool.exe"),
        ];
        let local = TcpListener::bind("127.0.0.1:0")?;
        let port = local.local_addr()?.port();
        let local = format!("tcp 127.0.0.1:{port}");
        let v6 = TcpListener::bind("[::1]:0")?;
        let v6 = format!("tcp {}", v6.local_addr()?);
        let tcp = format!("tcp {target}");
        let udp = format!("udp {}:53", target.split(':').next().unwrap());
        let run = |path: &str, to: &str| {
            Command::new(path)
                .args(["--ignored", "--exact", "wfp::tests::connector"])
                .env("TL_CONNECT", to)
                .output()
                .unwrap_or_else(|e| panic!("{path}: {e}"))
                .status
                .code()
                .unwrap()
        };
        let expect = |path: &str, results: [i32; 4], step: &str| {
            let found = [&tcp, &udp, &local, &v6].map(|to| run(path, to));
            assert_eq!(found, results, "{step}  {path}");
        };
        const OPEN: [i32; 4] = [40; 4];
        const DENY: [i32; 4] = [41; 4];
        expect(&old, OPEN, "baseline");

        let scope = old
            .strip_suffix(r"app-1.0\Long Näme Tool.exe")
            .unwrap()
            .to_owned();
        let tree = crate::scope::tree(&app_id(&old)?, &old, &scope)?;
        assert_eq!(crate::scope::current(&scope)?, tree);
        let ids = [Subject::Tree(tree)];
        replace_base(&ids)?;
        assert_eq!(audit_denies()?, (4, 4));
        expect(&old, DENY, "deny");
        for path in &outside {
            expect(path, OPEN, "neighbour");
        }
        // The update arrives after the rule. Its very first connection counts.
        let new = image(r"Ünï 更新\app-2.0\bin\TÖÖL.exe");
        let renamed = image(r"Ünï 更新\Other Näme.exe");
        for path in [&new, &renamed] {
            expect(path, DENY, "update");
        }
        // Other spellings of the same file.
        let link = root.join("link");
        let made = Command::new("cmd")
            .args(["/d", "/c", "mklink", "/J"])
            .arg(&link)
            .arg(scope.trim_end_matches('\\'))
            .output()?;
        ensure!(made.status.success(), "junction failed");
        for path in [
            old.to_uppercase(),
            old.to_lowercase(),
            format!(r"{}\app-1.0\Long Näme Tool.exe", link.display()),
        ] {
            expect(&path, DENY, "spelling");
        }

        let none = Permits::new();
        let wrong = Grant {
            luid: 1,
            source: None,
        };
        let grant = Grant { luid, source: None };
        let lease = authorize(&ids, &[], wrong, &none, || true)?;
        expect(&new, DENY, "other adapter");
        drop(lease);
        assert!(authorize(&ids, &[0], grant, &none, || true).is_err());
        let lease = authorize(&ids, &[], grant, &none, || true)?;
        lease.audit(&ids, &none)?;
        for path in [&old, &new] {
            expect(path, [40, 40, 41, 41], "permit");
        }
        drop(lease);
        expect(&new, DENY, "revoked");
        let scopes = [(0, port.to_string().parse()?)];
        let lease = authorize_loopback(&ids, &scopes, &none)?;
        expect(&new, [41, 41, 40, 41], "loopback");
        drop(lease);

        // The filter knows a running process by the name it started with, and
        // so must the wait for old instances. Updaters rename running files.
        for (from, to) in [
            (r"Ünï 更新\app-3.0\in.exe", "out.exe"),
            ("free.exe", r"Ünï 更新\app-3.0\free.exe"),
        ] {
            let from = image(from);
            let started = app_id(&from)?;
            let mut child = Command::new(&from)
                .args(["--ignored", "--exact", "wfp::tests::connector"])
                .env("TL_CONNECT", &local)
                .env("TL_WAIT", "1")
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::null())
                .spawn()?;
            std::thread::sleep(std::time::Duration::from_secs(1));
            fs::rename(&from, root.join(to))?;
            let handle = HANDLE(std::os::windows::io::AsRawHandle::as_raw_handle(&child));
            let origin = crate::process::origin(handle);
            assert_eq!(
                crate::process::origin_of(child.id(), &lower(crate::process::name(&from))),
                origin
            );
            std::io::Write::write_all(&mut child.stdin.take().unwrap(), b"\n")?;
            let code = child.wait()?.code();
            println!("renamed to {to} while running: {code:?}");
            assert_eq!(origin, Some(started));
            let denied = ids[0].covers(&origin.unwrap());
            assert_eq!(code, Some(if denied { 41 } else { 40 }), "{to}");
        }
        // Without access to them, only parts of the kernel have no known name.
        let unknown: Vec<_> = crate::process::snapshot()?
            .into_iter()
            .filter(|(pid, _, exe)| *pid > 4 && crate::process::origin_of(*pid, exe).is_none())
            .collect();
        println!("processes without an image name: {unknown:?}");
        for (_, parent, exe) in unknown {
            assert!(crate::process::kernel_process(parent, &exe), "{exe}");
        }
        // Names that Rust and Windows fold differently. For every spelling the
        // service has to come to the same result as the kernel.
        for (i, name) in [
            "ΟΔΟΣ",
            "İstanbul",
            "STRAẞE",
            "\u{212a}elvin",
            "ȺȾ",
            "Ꭰ",
            "ǅ",
            "Ⅷ",
            "Ａ",
        ]
        .into_iter()
        .enumerate()
        {
            let exe = image(&format!(r"{i}\{name}\1.0\tool.exe"));
            let scope = exe.strip_suffix(r"1.0\tool.exe").unwrap();
            let rule = Subject::Tree(crate::scope::tree(&app_id(&exe)?, &exe, scope)?);
            replace_base(std::slice::from_ref(&rule))?;
            let mut names = vec![name.to_owned(), name.to_lowercase(), name.to_uppercase()];
            names.push(lower(name));
            for other in names {
                let exe = image(&format!(r"{i}\{other}\1.0\tool.exe"));
                // Another spelling can still open the folder that exists.
                let real = fs::canonicalize(&exe)?;
                let real = real.to_str().unwrap().trim_start_matches(r"\\?\");
                let inside = crate::scope::contains(scope, real);
                assert_eq!(rule.covers(&app_id(real)?), inside, "{name} {other}");
                let code = run(&exe, &local);
                println!("{name} {other}: covered {inside}, result {code}");
                assert_eq!(code, if inside { 41 } else { 40 }, "{name} {other}");
            }
        }

        // An exact rule is not enough, which is why a folder can be chosen.
        replace_base(&[Subject::Path(app_id(&old)?)])?;
        expect(&old, DENY, "exact");
        expect(&new, OPEN, "exact rule after an update");
        drop(guard);
        require_clean()
    }
}
