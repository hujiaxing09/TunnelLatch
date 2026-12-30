use anyhow::Result;
use std::{
    collections::{BTreeMap, HashMap},
    path::Path,
};
use windows::{
    Win32::{
        Foundation::*,
        System::{
            Diagnostics::ToolHelp::*, Registry::*, SystemInformation::GetSystemTimeAsFileTime,
            Threading::*,
        },
    },
    core::PWSTR,
};

pub fn name(path: &str) -> &str {
    path.rsplit('\\').next().unwrap_or(path)
}

#[derive(Clone, Debug, PartialEq)]
pub struct Process {
    pub pid: u32,
    pub parent: u32,
    pub path: String,
    pub created: u64,
    pub protected: bool,
}

pub struct Handle(pub HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

fn ticks(time: FILETIME) -> u64 {
    (time.dwHighDateTime as u64) << 32 | time.dwLowDateTime as u64
}

pub(crate) fn now() -> u64 {
    ticks(unsafe { GetSystemTimeAsFileTime() })
}

/// True once per Windows session. A volatile key disappears on restart and is
/// removed together with the service. Mark the session only after the caller
/// has saved its state.
pub(crate) struct BootSession(windows::core::HSTRING);
impl BootSession {
    pub fn service() -> Self {
        Self::at(r"SYSTEM\CurrentControlSet\Services\TunnelLatch\BootSession")
    }
    fn at(path: &str) -> Self {
        Self(path.into())
    }
    pub fn is_new(&self) -> bool {
        let mut key = HKEY::default();
        let rc =
            unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, &self.0, None, KEY_QUERY_VALUE, &mut key) };
        if rc.is_ok() {
            let _ = unsafe { RegCloseKey(key) };
        }
        // Any other error keeps the stored times and stays blocked.
        rc == ERROR_FILE_NOT_FOUND
    }
    pub fn mark(&self) -> Result<()> {
        let mut key = HKEY::default();
        unsafe {
            RegCreateKeyExW(
                HKEY_LOCAL_MACHINE,
                &self.0,
                None,
                None,
                REG_OPTION_VOLATILE,
                KEY_QUERY_VALUE,
                None,
                &mut key,
                None,
            )
            .ok()?;
            RegCloseKey(key).ok()?;
        }
        Ok(())
    }
}

pub fn identity(handle: HANDLE) -> Result<(String, u64)> {
    let mut buf = vec![0u16; 32768];
    let mut n = buf.len() as u32;
    let mut times = [FILETIME::default(); 4];
    unsafe {
        QueryFullProcessImageNameW(handle, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut n)?;
        GetProcessTimes(
            handle,
            &mut times[0],
            &mut times[1],
            &mut times[2],
            &mut times[3],
        )?;
    }
    Ok((String::from_utf16(&buf[..n as usize])?, ticks(times[0])))
}

pub fn snapshot() -> Result<Vec<(u32, u32, String)>> {
    let snap = Handle(unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)? });
    let mut entry = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    let mut entries = Vec::new();
    unsafe { Process32FirstW(snap.0, &mut entry)? };
    loop {
        let n = entry
            .szExeFile
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(entry.szExeFile.len());
        let exe = String::from_utf16_lossy(&entry.szExeFile[..n]).to_lowercase();
        entries.push((entry.th32ProcessID, entry.th32ParentProcessID, exe));
        if let Err(e) = unsafe { Process32NextW(snap.0, &mut entry) } {
            if e.code() != ERROR_NO_MORE_FILES.to_hresult() {
                return Err(e.into());
            }
            break;
        }
    }
    Ok(entries)
}

// A package can have any number of differently named EXEs. Check the token
// once per process for all selected families, never for installing new denies.
fn older_packages(entries: &[(u32, u32, String)]) -> Result<HashMap<String, u64>> {
    let mut oldest = HashMap::<String, u64>::new();
    for &(pid, _, _) in entries {
        if pid == 0 || pid == 4 {
            continue;
        }
        let handle = match unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) } {
            Ok(h) => Handle(h),
            Err(e) if e.code() == ERROR_INVALID_PARAMETER.to_hresult() => continue,
            Err(e) => anyhow::bail!("无法确认进程 {pid} 的包身份，暂不授权。{e}"),
        };
        if let Some(family) = crate::package::process_family(handle.0)? {
            let (_, created) = identity(handle.0)?;
            let time = oldest.entry(family.to_ascii_lowercase()).or_insert(created);
            *time = (*time).min(created);
        }
    }
    Ok(oldest)
}

// A pre-existing socket cannot be made safe retroactively. Withhold the
// entire image's permit until every instance predating its deny has exited.
pub(crate) fn waiting(apps: &[crate::policy::App]) -> Result<Vec<usize>> {
    let entries = snapshot()?;
    let mut pending = Vec::new();
    let mut packages = None;
    for (i, app) in apps.iter().enumerate() {
        let Some(since) = app.blocked_at else {
            continue;
        };
        if let Some(pfn) = app.family() {
            if since != 0 {
                let times = packages.get_or_insert_with(|| older_packages(&entries));
                let blocked = match times {
                    Ok(map) => map
                        .get(&pfn.to_ascii_lowercase())
                        .is_some_and(|time| *time <= since),
                    Err(e) => {
                        tracing::warn!(error=%e, "无法排除旧实例，整包保持阻断");
                        true
                    }
                };
                if blocked {
                    pending.push(i);
                }
            }
            continue;
        }
        let key = app.path.to_lowercase();
        for (pid, _, exe) in &entries {
            if name(&key) != exe {
                continue;
            }
            let image = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, *pid) }
                .ok()
                .and_then(|h| identity(Handle(h).0).ok());
            // An unreadable same-name candidate must not unlock this path.
            if image.is_none_or(|(path, created)| created <= since && path.to_lowercase() == key) {
                pending.push(i);
                break;
            }
        }
    }
    Ok(pending)
}

// Match directory boundaries, not just EXE names. Keep third-party Store apps
// and browsers such as Edge while skipping Windows' packaged UI and hosts.
pub fn windows_root() -> String {
    std::env::var("SystemRoot")
        .unwrap_or_else(|_| r"C:\Windows".into())
        .to_lowercase()
}

pub fn system_app(path: &str, windows: &str) -> bool {
    let path = path.to_lowercase();
    if Path::new(&path).starts_with(windows) {
        return true;
    }
    if let Some((_, package)) = path.split_once(r"\windowsapps\") {
        let id = package.split('_').next().unwrap_or_default();
        if id.starts_with("microsoft.windows")
            || id.starts_with("microsoftwindows.")
            || matches!(
                id,
                "microsoft.yourphone"
                    | "microsoft.gethelp"
                    | "microsoft.getstarted"
                    | "microsoft.paint"
                    | "microsoft.screensketch"
                    | "microsoft.sechealthui"
                    | "microsoft.gamingapp"
                    | "microsoft.xboxgamingoverlay"
                    | "microsoft.zunemusic"
                    | "microsoft.zunevideo"
                    | "microsoft.bingweather"
                    | "microsoft.bingnews"
            )
        {
            return true;
        }
    }
    [
        r"\program files\",
        r"\program files (x86)\",
        r"\programdata\microsoft\",
    ]
    .iter()
    .filter_map(|root| path.split_once(root))
    .any(|(_, rest)| {
        [
            r"windows defender\",
            r"windows defender advanced threat protection\",
            r"windows security\",
            r"windows nt\",
            r"windows media player\",
            r"windows mail\",
            r"internet explorer\",
            r"common files\microsoft shared\ink\",
            r"microsoft\edgewebview\",
        ]
        .iter()
        .any(|prefix| rest.starts_with(prefix))
    })
}

#[derive(Debug, Default)]
pub struct Listing {
    pub rows: Vec<Process>,
    /// Lowercase EXE names that match a listed path but could not be opened.
    /// Such an application must not be reported as stopped.
    pub unreadable: Vec<String>,
}

pub fn list(paths: &[String]) -> Result<Listing> {
    if paths.is_empty() {
        return Ok(Listing::default());
    }
    let entries = snapshot()?;
    let mut unreadable = std::collections::BTreeSet::new();
    // Match full paths first. Follow only children whose parent predates them.
    let mut found = HashMap::<u32, Process>::new();
    let targets: Vec<_> = paths.iter().map(|s| s.to_lowercase()).collect();
    loop {
        let before = found.len();
        for (pid, parent, exe) in &entries {
            if found.contains_key(pid) {
                continue;
            }
            let candidate = before == 0 && targets.iter().any(|p| name(p) == exe);
            if !candidate && !found.contains_key(parent) {
                continue;
            }
            let image = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, *pid) }
                .map_err(anyhow::Error::from)
                .and_then(|h| identity(Handle(h).0));
            let (path, created) = match image {
                Ok(image) => image,
                Err(e) => {
                    if candidate && !exited(&e) {
                        unreadable.insert(exe.clone());
                    }
                    continue;
                }
            };
            let protected = targets.contains(&path.to_lowercase());
            if protected || found.get(parent).is_some_and(|p| p.created <= created) {
                found.insert(
                    *pid,
                    Process {
                        pid: *pid,
                        parent: *parent,
                        path,
                        created,
                        protected,
                    },
                );
            }
        }
        if before == found.len() {
            break;
        }
    }
    Ok(Listing {
        rows: found.into_values().collect(),
        unreadable: unreadable.into_iter().collect(),
    })
}

// A PID that vanished after the snapshot is no longer running. Any other
// failure leaves the state unknown.
fn exited(e: &anyhow::Error) -> bool {
    e.downcast_ref::<windows::core::Error>()
        .is_some_and(|e| e.code() == ERROR_INVALID_PARAMETER.to_hresult())
}

#[test]
fn only_a_vanished_pid_counts_as_exited() {
    let error = |code: WIN32_ERROR| windows::core::Error::from(code).into();
    assert!(exited(&error(ERROR_INVALID_PARAMETER)));
    assert!(!exited(&error(ERROR_ACCESS_DENIED)));
    assert!(!exited(&anyhow::anyhow!("invalid name")));
}

#[derive(Debug, Clone, PartialEq)]
pub struct ProcessGroup {
    pub root: String,
    pub main: Process,
    pub others: Vec<Process>,
}

impl ProcessGroup {
    pub fn unlisted(&self) -> usize {
        self.others.iter().filter(|p| !p.protected).count()
    }

    pub fn unlisted_paths(&self) -> Vec<&str> {
        let mut seen = std::collections::HashSet::new();
        self.others
            .iter()
            .filter(|p| !p.protected && seen.insert(p.path.to_lowercase()))
            .map(|p| p.path.as_str())
            .collect()
    }
}

/// Shared helpers appear under their actual running application. Fall back
/// to the saved group for standalone launches or after a parent exits.
pub fn monitor(processes: Vec<Process>, families: &Families) -> Vec<ProcessGroup> {
    let mut owners = HashMap::new();
    for (root, members) in families {
        for member in members {
            owners.insert(member.to_lowercase(), root.to_lowercase());
        }
    }
    let mut by_pid = HashMap::new();
    for p in &processes {
        by_pid.insert(p.pid, p);
    }
    let mut groups = std::collections::BTreeMap::<String, Vec<&Process>>::new();
    for p in &processes {
        let mut owner = p;
        let mut group = None;
        // Bound the walk even for a malformed snapshot with equal creation times.
        for _ in 0..processes.len() {
            if owner.protected {
                let key = owner.path.to_lowercase();
                if let Some(saved) = owners.get(&key) {
                    group.get_or_insert_with(|| saved.clone());
                } else {
                    group = Some(key);
                    break;
                }
            }
            let Some(parent) = by_pid
                .get(&owner.parent)
                .filter(|a| a.created <= owner.created)
            else {
                break;
            };
            owner = parent;
        }
        if let Some(key) = group {
            groups.entry(key).or_default().push(p);
        }
    }
    groups
        .into_iter()
        .map(|(key, mut rows)| {
            // Prefer a root instance. Creation time and PID break ties between
            // independent launches or surviving instances whose parents exited.
            rows.sort_by_cached_key(|p| {
                let image = p.path.to_lowercase();
                let same_parent = p.protected
                    && by_pid
                        .get(&p.parent)
                        .is_some_and(|a| a.created <= p.created && a.path.to_lowercase() == image);
                (!p.protected, image != key, same_parent, p.created, p.pid)
            });
            let mut rows = rows.into_iter().cloned();
            ProcessGroup {
                root: key,
                main: rows.next().unwrap(),
                others: rows.collect(),
            }
        })
        .collect()
}

pub type Families = BTreeMap<String, Vec<String>>;

#[test]
fn boot_session_is_new_until_marked() {
    let path = format!(r"SOFTWARE\TunnelLatchTest{}", std::process::id());
    let session = BootSession::at(&path);
    assert!(session.is_new());
    // Writing below HKLM needs elevation, which a development run may lack.
    if session.mark().is_ok() {
        assert!(!session.is_new());
        unsafe { RegDeleteKeyW(HKEY_LOCAL_MACHINE, &windows::core::HSTRING::from(path)) }
            .ok()
            .unwrap();
        assert!(session.is_new());
    }
}
