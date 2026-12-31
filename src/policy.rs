use crate::{
    folders,
    loopback::Loopback,
    network::{self, Identity},
    pipe,
    process::Families,
    scope,
    wfp::{self, Subject, lower},
};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    net::Ipv4Addr,
    os::windows::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};
use windows::{Win32::Storage::FileSystem::*, core::HSTRING};

#[derive(Clone, Serialize, Deserialize, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct App {
    pub path: String,
    // Retain the exact BFE identity even if an update temporarily removes the executable.
    id: Vec<u8>,
    // FILETIME sampled after the first deny commit, never before it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocked_at: Option<u64>,
    /// Leading part of `path`. The rule then covers every image that starts
    /// with it, including versions that a later update creates.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(default, skip_serializing_if = "Loopback::is_strict")]
    pub loopback: Loopback,
}
fn local(path: &str) -> Result<()> {
    let s = path.as_bytes();
    ensure!(
        s.len() > 3
            && s[0].is_ascii_alphabetic()
            && &s[1..3] == b":\\"
            && !path[3..].contains([':', '/', '\0', '\r', '\n'])
            && path.to_ascii_lowercase().ends_with(".exe"),
        "需要本机固定磁盘上的 EXE 绝对路径"
    );
    ensure!(
        unsafe { GetDriveTypeW(&HSTRING::from(&path[..3])) } == 3,
        "仅支持本机固定磁盘"
    );
    Ok(())
}

impl App {
    pub fn id(&self) -> &[u8] {
        &self.id
    }
    pub(crate) fn subject(&self) -> Subject {
        match &self.scope {
            // validate() accepted this pair. The exact image is never a grant
            // for more than the user chose, should that ever be missed.
            Some(scope) => scope::tree(&self.id, &self.path, scope)
                .map_or_else(|_| Subject::Path(self.id.clone()), Subject::Tree),
            None => Subject::Path(self.id.clone()),
        }
    }
    /// `path` needs no rule of its own.
    pub(crate) fn covers(&self, path: &str) -> bool {
        self.scope
            .as_deref()
            .is_some_and(|s| scope::contains(s, path))
            || lower(&self.path) == lower(path)
    }
    /// Problem with the covered folder, and the bytes it has now if they differ.
    fn check_scope(&self, scope: &str) -> Result<(), (String, Option<Subject>)> {
        let name = scope::label(scope);
        match scope::current(scope) {
            Ok(now) if Subject::Tree(now.clone()) == self.subject() => Ok(()),
            Ok(now) => Err((
                format!("{name} 所在磁盘的标识已变，已请求拒绝新旧位置，请移除后重新添加"),
                Some(Subject::Tree(now)),
            )),
            Err(e) => Err((format!("{name} 无法核对，仅保留阻断。{e:#}"), None)),
        }
    }

    pub fn resolve(path: &str) -> Result<Self> {
        local(path)?;
        let full = fs::canonicalize(path).with_context(|| format!("无法读取 {path}"))?;
        ensure!(full.is_file(), "需要文件路径");
        let resolved = full.to_str().context("文件名不是有效的 Unicode")?;
        let path = resolved.strip_prefix(r"\\?\").unwrap_or(resolved);
        local(path)?;
        let id = wfp::app_id(path)?;
        Ok(Self {
            path: path.to_owned(),
            id,
            blocked_at: None,
            scope: None,
            loopback: Loopback::Strict,
        })
    }
}

#[derive(Clone, Serialize, Deserialize, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub version: u32,
    pub enabled: bool,
    pub source: Option<Ipv4Addr>,
    pub interface: Option<Identity>,
    pub apps: Vec<App>,
    #[serde(default, skip_serializing_if = "Families::is_empty")]
    pub families: Families,
}

/// The interface and the service are installed together. A snapshot of another
/// version lacks a field and is refused as a whole.
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq)]
pub struct Snapshot {
    pub families: Families,
    pub enabled: bool,
    pub granted: bool,
    pub reason: String,
    pub source: Option<Ipv4Addr>,
    pub paths: Vec<String>,
    /// Indices into paths. These EXEs have denies but no permit.
    pub waiting: Vec<usize>,
    /// Indices into paths. Withheld until the image is found or re-added.
    pub unconfirmed: Vec<usize>,
    pub identity_issue: String,
    /// Who holds up `waiting`, and what to do about it.
    pub waiting_note: String,
    /// One entry per path, empty for an exact path.
    pub scopes: Vec<String>,
    /// One mode per entry in paths.
    pub loopback: Vec<Loopback>,
    /// Loopback permits are committed. Unrelated to the selected interface.
    pub loopback_granted: bool,
    pub loopback_issue: String,
    pub interface: Option<Identity>,
}

pub const MAX_APPS: usize = 128;

/// Shared by the service and GUI. Win32 paths cannot contain '|'.
pub struct AddRequest<'a> {
    pub parent: Option<&'a str>,
    pub paths: Vec<&'a str>,
}

impl<'a> AddRequest<'a> {
    pub fn parse(command: &'a str) -> Result<Self> {
        ensure!(
            command.len() <= pipe::MAX_BATCH,
            "选择的路径过长，请分批添加"
        );
        let (op, args) = command.split_once(' ').context("缺少程序路径")?;
        let mut entries = args.split('|');
        let parent = (op == "add-children").then(|| entries.next().unwrap_or_default());
        let paths: Vec<_> = entries.collect();
        ensure!(
            match op {
                "add" => paths.len() == 1,
                "add-many" => paths.len() >= 2,
                "add-children" => !paths.is_empty(),
                _ => false,
            },
            "应用数量无效"
        );
        for path in parent.into_iter().chain(paths.iter().copied()) {
            ensure!(
                !path.is_empty() && !path.contains(['\0', '\n', '\r']),
                "程序路径无效"
            );
            // Each added path must still be removable with one ordinary command.
            ensure!(
                path.len() + "remove-path ".len() <= pipe::MAX_COMMAND,
                "程序路径过长  {path}"
            );
        }
        Ok(Self { parent, paths })
    }
}

impl Snapshot {
    pub fn members(&self, root: &str) -> Option<&Vec<String>> {
        self.families.get(root)
    }
    pub fn roots(&self) -> impl Iterator<Item = &String> {
        self.paths
            .iter()
            .filter(|p| !self.families.values().any(|v| v.contains(p)))
    }
    pub fn scope_at(&self, index: usize) -> Option<&str> {
        let scope = self.scopes.get(index)?;
        (!scope.is_empty()).then_some(scope)
    }
    pub fn scope_of(&self, path: &str) -> Option<&str> {
        self.scope_at(self.paths.iter().position(|p| p == path)?)
    }
    /// The rule that applies to an image, by its own path or by its folder.
    fn rule(&self, path: &str) -> Option<usize> {
        let key = lower(path);
        (0..self.paths.len()).find(|&i| {
            lower(&self.paths[i]) == key
                || self.scope_at(i).is_some_and(|s| scope::contains(s, &key))
        })
    }
    /// Lowercase scope and rule path of every rule that follows updates.
    pub fn trees(&self) -> Vec<(String, String)> {
        self.paths
            .iter()
            .enumerate()
            .filter_map(|(i, p)| Some((lower(self.scope_at(i)?), lower(p))))
            .collect()
    }
    pub fn contains(&self, path: &str) -> bool {
        self.rule(path).is_some()
    }
    pub fn waiting_for(&self, path: &str) -> bool {
        !self.waiting.is_empty() && self.rule(path).is_some_and(|i| self.waiting.contains(&i))
    }
    pub fn is_unconfirmed(&self, path: &str) -> bool {
        !self.unconfirmed.is_empty()
            && self
                .rule(path)
                .is_some_and(|i| self.unconfirmed.contains(&i))
    }
    pub fn loopback_of(&self, path: &str) -> Option<&Loopback> {
        let i = self.paths.iter().position(|p| p == path)?;
        self.loopback.get(i)
    }
    pub fn group_waiting(&self, path: &str) -> bool {
        self.waiting_for(path)
            || self
                .members(path)
                .is_some_and(|v| v.iter().any(|p| self.waiting_for(p)))
    }
    pub fn check_add(&self, request: &mut AddRequest<'_>) -> Result<()> {
        if let Some(parent) = request.parent {
            ensure!(
                self.roots().any(|root| root == parent),
                "主程序已移除或分组已变更，请刷新后重试"
            );
        }
        let mut seen: std::collections::HashSet<_> = self.paths.iter().map(|p| lower(p)).collect();
        request
            .paths
            .retain(|path| !self.contains(path) && seen.insert(lower(path)));
        if request.paths.is_empty() {
            return Ok(());
        }
        ensure!(
            self.paths.len() + request.paths.len() <= MAX_APPS,
            "保护列表最多容纳 {MAX_APPS} 个程序，当前已有 {} 个",
            self.paths.len()
        );
        // Keep the complete list readable over the pipe, including after
        // multiple batches. Reserve space for status and interface metadata.
        let size = self
            .paths
            .iter()
            .chain(&self.scopes)
            .map(|p| p.len())
            .sum::<usize>()
            + request.paths.iter().map(|p| p.len()).sum::<usize>();
        ensure!(
            size <= pipe::MAX_BATCH,
            "保护列表中的路径总长度超过 48 KiB，请减少选择"
        );
        Ok(())
    }
}

#[derive(Default)]
pub struct Base {
    /// Saved identities in app order, then any newly resolved ones.
    pub ids: Vec<Subject>,
    pub issue: Option<String>,
    /// Apps without a permit: an unconfirmed image and its whole group.
    /// Unrelated applications keep their authorization.
    pub unconfirmed: Vec<usize>,
}

impl Config {
    pub fn snapshot(&self, granted: bool, reason: &str) -> Snapshot {
        Snapshot {
            families: self.families.clone(),
            enabled: self.enabled,
            granted,
            reason: reason.into(),
            source: self.source,
            paths: self.apps.iter().map(|a| a.path.clone()).collect(),
            waiting: Vec::new(),
            unconfirmed: Vec::new(),
            identity_issue: String::new(),
            waiting_note: String::new(),
            scopes: self
                .apps
                .iter()
                .map(|a| a.scope.clone().unwrap_or_default())
                .collect(),
            loopback: self.apps.iter().map(|a| a.loopback.clone()).collect(),
            loopback_granted: false,
            loopback_issue: String::new(),
            interface: self.interface.clone(),
        }
    }
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.source.is_none() || self.interface.is_some(),
            "固定地址需要选择网卡"
        );
        ensure!(
            self.version == 1 && self.apps.len() <= MAX_APPS,
            "配置版本或应用数量无效"
        );
        if self.enabled {
            ensure!(
                !self.apps.is_empty() && self.interface.is_some(),
                "请先添加应用并选择网络接口"
            );
        }
        for (i, app) in self.apps.iter().enumerate() {
            ensure!(
                app.id.len() >= 4
                    && app.id.len() <= 65536
                    && app.id.ends_with(&[0, 0])
                    && app.id.len() % 2 == 0
                    && !self.apps[..i].iter().any(|other| other.id == app.id),
                "无效或重复的 App ID"
            );
            if let Some(scope) = &app.scope {
                scope::check(scope, &app.path)?;
                scope::tree(&app.id, &app.path, scope)?;
                // Two rules for one image could grant what one of them withholds.
                for (j, other) in self.apps.iter().enumerate() {
                    ensure!(
                        i == j || !scope::contains(scope, &other.path),
                        "{} 与 {} 的保护范围重叠",
                        other.path,
                        scope::label(scope)
                    );
                }
            }
        }
        let mut assigned = std::collections::HashSet::new();
        for (root, members) in &self.families {
            for path in std::iter::once(root).chain(members) {
                ensure!(
                    assigned.insert(path) && self.apps.iter().any(|a| a.path == *path),
                    "应用分组无效"
                );
            }
        }
        Ok(())
    }

    fn check_size(&self) -> Result<()> {
        ensure!(
            toml::to_string(&self.snapshot(false, ""))?.len() <= pipe::MAX_BATCH + 4096,
            "保护列表过长，请减少选择"
        );
        Ok(())
    }
    /// Loopback edits must not interrupt connections over the tunnel.
    pub(crate) fn differs_only_in_loopback(&self, other: &Self) -> bool {
        let mut copy = other.clone();
        copy.apps.iter_mut().zip(&self.apps).for_each(|(new, old)| {
            new.loopback.clone_from(&old.loopback);
        });
        self != other && *self == copy
    }
    /// One subject per app, in the same order.
    pub(crate) fn ids(&self) -> Vec<Subject> {
        self.apps.iter().map(App::subject).collect()
    }
    pub fn base(&self) -> Base {
        let mut base = Base::default();
        if !self.enabled {
            return base;
        }
        base.ids = self.ids();
        for (index, app) in self.apps.iter().enumerate() {
            if let Some(scope) = &app.scope {
                // An update may remove the registered image, the folder counts.
                if let Err((problem, now)) = app.check_scope(scope) {
                    base.ids.extend(now);
                    base.issue.get_or_insert(problem);
                    base.unconfirmed.push(index);
                }
                continue;
            }
            // Cover both device paths after a volume remap, but never follow a
            // redirected path into another program or grant an unconfirmed ID.
            let problem = match App::resolve(&app.path) {
                Ok(now) if now.path == app.path && now.id == app.id => continue,
                Ok(now) if now.path == app.path => {
                    let now = Subject::Path(now.id);
                    if !base.ids.contains(&now) {
                        base.ids.push(now);
                    }
                    format!(
                        "{} 的 App ID 已变，已请求拒绝新旧身份，请重新添加",
                        app.path
                    )
                }
                Ok(_) => format!("{} 路径已重定向，新目标不在保护范围", app.path),
                Err(e) => format!(
                    "{} 已不在原位置，换路径后的版本未受保护。请改为保护整个安装目录，或重新添加。{e:#}",
                    app.path
                ),
            };
            base.issue.get_or_insert(problem);
            base.unconfirmed.push(index);
        }
        // An updated helper often moves to a new, unprotected path. Block its
        // application until the user has reviewed the group.
        for (root, members) in &self.families {
            let group = |i: &usize| {
                let path = &self.apps[*i].path;
                path == root || members.contains(path)
            };
            if base.unconfirmed.iter().any(group) {
                base.unconfirmed.extend((0..self.apps.len()).filter(group));
            }
        }
        base.unconfirmed.sort_unstable();
        base.unconfirmed.dedup();
        base
    }
    pub fn edit(&self, command: &str) -> Result<Self> {
        self.edit_with(command, folders::shared)
    }
    fn edit_with(&self, command: &str, folders: fn() -> folders::Shared) -> Result<Self> {
        let mut new = self.clone();
        let (op, arg) = command.split_once(' ').unwrap_or((command, ""));
        match (op, arg) {
            ("enable", "") => new.enabled = true,
            ("disable", "") => new.enabled = false,
            ("add" | "add-many" | "add-children", _) => {
                let mut request = AddRequest::parse(command)?;
                self.snapshot(false, "").check_add(&mut request)?;
                for path in request.paths {
                    let app = App::resolve(path).with_context(|| format!("无法添加 {path}"))?;
                    if new
                        .apps
                        .iter()
                        .any(|a| a.id == app.id || a.covers(&app.path))
                    {
                        continue;
                    }
                    if let Some(parent) = request.parent {
                        ensure!(
                            lower(&app.path) == lower(path),
                            "子程序路径已重定向，请核对后重试  {path}"
                        );
                        new.families
                            .entry(parent.to_owned())
                            .or_default()
                            .push(app.path.clone());
                    }
                    new.apps.push(app);
                }
                new.check_size()?;
            }
            ("cover", arg) => {
                let (scope, path) = arg.split_once('|').context("缺少程序路径")?;
                new = self.follow(scope, path, folders)?;
                new.check_size()?;
            }
            ("remove" | "remove-path" | "remove-family", arg) => {
                // A confirmation dialog may have stayed open while another
                // client changed the group. Only remove the exact set shown.
                let arg = if op == "remove-family" {
                    let mut paths = arg.split('|');
                    let root = paths.next().unwrap_or_default();
                    ensure!(
                        self.families
                            .get(root)
                            .is_some_and(|members| members.iter().map(String::as_str).eq(paths)),
                        "应用分组已变更，请刷新后重新确认"
                    );
                    root
                } else {
                    arg
                };
                let index = if op != "remove" {
                    new.apps
                        .iter()
                        .position(|a| a.path == arg)
                        .context("列表已更新，请刷新后重试")?
                        + 1
                } else {
                    arg.parse::<usize>()?
                };
                ensure!((1..=new.apps.len()).contains(&index), "应用编号越界");
                let removed = new.apps.remove(index - 1);
                if let Some(members) = new.families.remove(&removed.path) {
                    if op == "remove-family" {
                        new.apps.retain(|app| !members.contains(&app.path));
                    }
                } else {
                    new.families.retain(|_, members| {
                        members.retain(|path| path != &removed.path);
                        !members.is_empty()
                    });
                }
                if new.apps.is_empty() {
                    new.enabled = false;
                }
            }
            ("loopback", arg) => {
                let (mode, paths) = arg.split_once(' ').context("缺少程序路径")?;
                let mode: Loopback = mode.parse()?;
                for path in paths.split('|') {
                    new.apps
                        .iter_mut()
                        .find(|a| a.path == path)
                        .context("列表已更新，请刷新后重试")?
                        .loopback
                        .clone_from(&mode);
                }
                new.check_size()?;
            }
            ("select", arg) => {
                let (guid, mode) = arg.split_once(' ').unwrap_or((arg, "auto"));
                let a = network::adapters()?
                    .into_iter()
                    .find(|a| a.identity.matches_guid(guid))
                    .context("未找到匹配的独立 TUN 或 TAP 接口")?;
                new.source = if mode == "auto" {
                    None
                } else {
                    let ip = mode.parse().context("请选择本机 IPv4 地址")?;
                    ensure!(
                        a.addresses.contains(&ip),
                        "此地址已不在所选网卡上，请刷新后重试"
                    );
                    Some(ip)
                };
                new.interface = Some(a.identity);
            }
            _ => bail!("无效命令"),
        }
        if !new.enabled {
            for app in &mut new.apps {
                app.blocked_at = None;
            }
        }
        new.validate()?;
        Ok(new)
    }
    /// Widen the rule of one main program to its install folder, adding the
    /// program first if necessary. Rules below that folder merge into it. An
    /// empty scope returns to the exact path.
    fn follow(&self, scope: &str, path: &str, folders: fn() -> folders::Shared) -> Result<Self> {
        let mut new = self.clone();
        let find = |c: &Self| c.apps.iter().position(|a| lower(&a.path) == lower(path));
        if find(&new).is_none() {
            ensure!(!scope.is_empty(), "列表已更新，请刷新后重试");
            new = self.edit(&format!("add {path}"))?;
        }
        let index = find(&new).context("程序已由其他目录规则保护，或路径已重定向")?;
        let mut app = new.apps[index].clone();
        // A process can report its path in another case than the disk has.
        let path = app.path.clone();
        let scope = scope::split(scope, &path).map_or(scope, |(known, _)| known);
        if app.scope.as_deref() == Some(scope) {
            return Ok(new);
        }
        ensure!(
            !new.families.values().any(|m| m.contains(&app.path)),
            "此程序是其他应用的子程序，请先从该应用中移除"
        );
        if scope.is_empty() {
            // Back to the exact path. Fewer images, so nothing new to wait for.
            app.scope = None;
            new.apps[index] = app;
            return Ok(new);
        }
        scope::check_new(scope, &app.path, folders)?;
        let old = app.scope.replace(scope.to_owned());
        // Other images in the folder may be running without any rule so far.
        app.blocked_at = None;
        app.check_scope(scope)
            .map_err(|(e, _)| anyhow::anyhow!(e))?;
        let inside = |path: &str| scope::contains(scope, path);
        // Loopback was granted for the images the rule had. More images need a
        // new decision, only a smaller part of the same folder keeps it.
        if !old.is_some_and(|old| scope::contains(&old, scope)) {
            app.loopback = Loopback::Strict;
        }
        let mut outside = Vec::new();
        new.families.retain(|root, members| {
            members.retain(|m| !inside(m));
            if inside(root) {
                outside.append(members);
            }
            !members.is_empty()
        });
        if !outside.is_empty() {
            new.families.insert(app.path.clone(), outside);
        }
        new.apps.retain(|a| a.path == app.path || !inside(&a.path));
        let index = find(&new).context("程序已移除")?;
        new.apps[index] = app;
        Ok(new)
    }
    pub fn summary(&self) -> String {
        let mut s = format!("enabled = {}\n", self.enabled);
        if let Some(i) = &self.interface {
            s.push_str(&format!("interface = {} ({})\n", i.guid, i.description));
            if let Some(ip) = self.source {
                s.push_str(&format!("source = {ip}\n"));
            }
        }
        for (idx, a) in self.apps.iter().enumerate() {
            s.push_str(&format!("{}  {}", idx + 1, a.path));
            if let Some(scope) = &a.scope {
                s.push_str(&format!("  scope={}", scope::label(scope)));
            }
            if !a.loopback.is_strict() {
                s.push_str(&format!("  loopback={}", a.loopback));
            }
            s.push('\n');
        }
        s
    }
}

pub fn directory() -> Result<PathBuf> {
    Ok(std::env::current_exe()?
        .parent()
        .context("no executable directory")?
        .to_owned())
}
pub fn lock(dir: &Path) -> Result<File> {
    OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .share_mode(0)
        .open(dir.join("worker.lock"))
        .context("无法独占安装目录，请检查权限和服务状态")
}
pub fn load(dir: &Path) -> Result<Config> {
    let file = dir.join("policy.toml");
    ensure!(file.metadata()?.len() <= 8 * 1024 * 1024, "配置文件过大");
    let c: Config = toml::from_str(&fs::read_to_string(file)?)?;
    c.validate()?;
    Ok(c)
}
/// Creation times and `blocked_at` cannot be compared across a restart if the
/// clock was wrong on either side. After a restart no process can predate the
/// persistent denies, so there is nothing left to wait for.
pub(crate) fn settle_after_boot(dir: &Path, config: &mut Config) -> Result<()> {
    let mut changed = false;
    for app in &mut config.apps {
        if app.blocked_at.is_some_and(|t| t != 0) {
            app.blocked_at = Some(0);
            changed = true;
        }
    }
    if changed {
        save(dir, config)?;
    }
    Ok(())
}
fn save(dir: &Path, config: &Config) -> Result<()> {
    let stage = dir.join("policy.tmp");
    let dest = dir.join("policy.toml");
    let data = toml::to_string(config)?;
    ensure!(data.len() <= 8 * 1024 * 1024, "配置文件过大");
    let mut f = File::create(&stage)?;
    f.write_all(data.as_bytes())?;
    f.sync_all()?;
    drop(f);
    unsafe {
        MoveFileExW(
            &HSTRING::from(stage.as_path()),
            &HSTRING::from(dest.as_path()),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )?;
    }
    Ok(())
}

// The caller has already revoked all permits. A failure here is fatal to this
// worker. A new worker reconciles the last atomically published configuration.
fn transition(
    before: &[Subject],
    after: &[Subject],
    mut set: impl FnMut(&[Subject]) -> Result<()>,
    publish: impl FnOnce() -> Result<()>,
) -> Result<()> {
    let mut union = before.to_vec();
    for id in after {
        if !union.contains(id) {
            union.push(id.clone());
        }
    }
    if union != before {
        set(&union)?;
    }
    publish()?;
    if union != after {
        set(after)?;
    }
    Ok(())
}
pub(crate) fn commit(dir: &Path, before: &[Subject], new: &mut Config, base: &Base) -> Result<()> {
    transition(before, &base.ids, wfp::replace_base, || {
        if new.enabled {
            let now = crate::process::now();
            for app in &mut new.apps {
                app.blocked_at.get_or_insert(now);
            }
        }
        save(dir, new)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::process::Instances;
    use std::cell::RefCell;
    fn fixture(n: u8) -> Config {
        Config {
            families: Families::new(),
            version: 1,
            enabled: true,
            source: None,
            interface: Some(Identity {
                guid: "g".into(),
                description: "t".into(),
                kind: 53,
            }),
            apps: vec![App {
                path: format!(r"C:\{n}.exe"),
                id: vec![n, 0, 0, 0],
                blocked_at: None,
                scope: None,
                loopback: Loopback::Strict,
            }],
        }
    }
    #[test]
    fn snapshot_only_lists_selected_paths() {
        let state = fixture(1).snapshot(true, "test");
        let text = toml::to_string(&state).unwrap();
        assert_eq!(toml::from_str::<Snapshot>(&text).unwrap(), state);
        // The service of another version does not report everything.
        let old: Vec<_> = text.lines().filter(|l| !l.starts_with("scopes")).collect();
        assert!(toml::from_str::<Snapshot>(&old.join("\n")).is_err());
        assert!(state.contains(r"C:\1.exe") && !state.contains(r"C:\helper.exe"));
    }
    #[test]
    fn loopback_is_strict_by_default_and_set_per_image() {
        let mut c = fixture(1);
        c.apps.extend(fixture(2).apps);
        c.families
            .insert(r"C:\1.exe".into(), vec![r"C:\2.exe".into()]);
        // A 0.2.1 policy has no loopback key. Strict must not add one either.
        let old = toml::to_string(&c).unwrap();
        assert!(!old.contains("loopback"));
        assert_eq!(toml::from_str::<Config>(&old).unwrap(), c);

        let one = c.edit(r"loopback compatible C:\1.exe").unwrap();
        assert_eq!(one.apps[0].loopback, Loopback::Compatible);
        assert!(one.apps[1].loopback.is_strict());
        assert!(c.differs_only_in_loopback(&one) && !c.differs_only_in_loopback(&c));
        assert!(!c.differs_only_in_loopback(&one.edit("disable").unwrap()));

        let both = one.edit(r"loopback 9000,8080 C:\1.exe|C:\2.exe").unwrap();
        let restored: Config = toml::from_str(&toml::to_string(&both).unwrap()).unwrap();
        assert_eq!(restored, both);
        assert!(both.summary().contains(r"C:\2.exe  loopback=8080,9000"));
        let state: Snapshot =
            toml::from_str(&toml::to_string(&both.snapshot(true, "")).unwrap()).unwrap();
        assert_eq!(
            state.loopback_of(r"C:\2.exe").unwrap().to_string(),
            "8080,9000"
        );
        assert_eq!(both.edit(r"loopback strict C:\1.exe|C:\2.exe").unwrap(), c);

        for bad in [
            "loopback compatible",
            r"loopback open C:\1.exe",
            r"loopback 0 C:\1.exe",
            r"loopback 80 C:\1.exe|C:\3.exe",
            r"loopback 80 C:\1.exe|",
        ] {
            assert!(c.edit(bad).is_err(), "{bad}");
        }
        assert!(
            toml::from_str::<Config>(&old.replacen("[[apps]]", "[[apps]]\nloopback='any'", 1))
                .is_err()
        );
        // The service list stays readable by the GUI even with every port in use.
        let mut full = fixture(1);
        full.apps = (0..MAX_APPS)
            .map(|n| App {
                path: format!(r"C:\{}\{n}.exe", "a".repeat(370)),
                id: vec![n as u8, 1, 0, 0],
                blocked_at: None,
                scope: None,
                loopback: Loopback::Strict,
            })
            .collect();
        full.validate().unwrap();
        full.check_size().unwrap();
        let ports = (60000..60016)
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join(",");
        let paths = full
            .apps
            .iter()
            .map(|a| a.path.as_str())
            .collect::<Vec<_>>()
            .join("|");
        assert!(full.edit(&format!("loopback {ports} {paths}")).is_err());
    }
    #[test]
    fn unknown_commands_are_refused() {
        let mut config = fixture(1);
        config.apps[0].path = r"C:\Apps\Editor\editor.exe".into();
        for op in ["follow", "covers"] {
            let command = format!("{op} {}", config.apps[0].path);
            assert_eq!(config.edit(&command).unwrap_err().to_string(), "无效命令");
        }
    }
    #[test]
    fn crash_at_each_commit_boundary() {
        for fail in 0..=3 {
            let (old, new) = (vec![Subject::Path(vec![1])], vec![Subject::Path(vec![2])]);
            let active = RefCell::new(old.clone());
            let desired = RefCell::new(old.clone());
            let mut stage = 0;
            let res = transition(
                &old,
                &new,
                |ids| {
                    stage += 1;
                    ensure!(
                        !((stage == 1 && fail == 0) || (stage == 2 && fail == 2)),
                        "injected transaction failure"
                    );
                    assert!(desired.borrow().iter().all(|id| ids.contains(id)));
                    active.replace(ids.to_vec());
                    Ok(())
                },
                || {
                    ensure!(fail != 1, "injected write failure");
                    assert!(new.iter().all(|id| active.borrow().contains(id)));
                    desired.replace(new.clone());
                    Ok(())
                },
            );
            assert_eq!(res.is_ok(), fail == 3);
            assert!(
                desired
                    .borrow()
                    .iter()
                    .all(|id| active.borrow().contains(id))
            );
            if fail == 3 {
                assert_eq!(*active.borrow(), new);
            }
        }
    }
    #[test]
    fn missing_config_does_not_disable() {
        let dir = std::env::temp_dir().join(format!("tl-config-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        assert!(load(&dir).is_err());
        let handle = lock(&dir).unwrap();
        assert!(lock(&dir).is_err());
        drop(handle);
        let c = fixture(5);
        save(&dir, &c).unwrap();
        assert_eq!(load(&dir).unwrap(), c);
        let disabled = c.edit("disable").unwrap();
        save(&dir, &disabled).unwrap();
        assert!(load(&dir).unwrap().base().ids.is_empty());
        fs::write(dir.join("policy.toml"), "enabled = false").unwrap();
        assert!(load(&dir).is_err());
        fs::remove_file(dir.join("policy.toml")).unwrap();
        fs::remove_file(dir.join("worker.lock")).unwrap();
        fs::remove_dir(dir).unwrap();
    }
    #[test]
    fn reject_malformed_or_ambiguous_commands() {
        let c = fixture(2);
        for request in [
            "remove 0",
            "remove 2",
            "disable now",
            "enable extra",
            "add ../x.exe",
            r"add \\host\share\x.exe",
            r"add C:\x.exe:h.exe",
            "add C:\\a.exe\n",
        ] {
            assert!(c.edit(request).is_err());
        }
        let mut bad = c.clone();
        bad.apps.push(c.apps[0].clone());
        assert!(bad.validate().is_err());
        let empty = c.edit("remove 1").unwrap();
        assert!(!empty.enabled);
        assert!(empty.edit("enable").is_err());
    }
    #[test]
    fn batch_limits_and_invalid_separators() {
        let paths = (0..100)
            .map(|i| format!(r"C:\Apps\工具\{}\{i}.exe", "字".repeat(30)))
            .collect::<Vec<_>>();
        let cmd = format!("add-many {}", paths.join("|"));
        assert!(cmd.len() > pipe::MAX_COMMAND);
        let req = AddRequest::parse(&cmd).unwrap();
        assert_eq!(req.paths.len(), 100);
        assert!(AddRequest::parse(&cmd.repeat(6)).is_err());
        for cmd in [
            "add-many a|",
            "add-children |b",
            "add-children a|b||c",
            "add-children a",
        ] {
            assert!(AddRequest::parse(cmd).is_err());
        }
    }

    #[test]
    fn batch_validates_the_entire_selection_before_returning_a_config() {
        let config = fixture(1);
        let exe = std::env::current_exe().unwrap();
        let path = exe.to_str().unwrap().trim_start_matches(r"\\?\");
        let other = format!(r"{}\explorer.exe", std::env::var("SystemRoot").unwrap());
        let added = config.edit(&format!("add-many {path}|{other}")).unwrap();
        assert_eq!(added.apps.len(), 3);
        let grouped = config
            .edit(&format!(r"add-children C:\1.exe|{path}|{other}"))
            .unwrap();
        assert_eq!(grouped.apps, added.apps);
        assert_eq!(grouped.families[r"C:\1.exe"].len(), 2);
        assert!(
            config
                .edit(&format!(r"add-children C:\1.exe|{path}|missing"))
                .is_err()
        );
        assert!(config.edit(&format!("add-many {path}|missing")).is_err());
        assert_eq!(
            config.edit(&format!("add-many {path}|{path}")).unwrap(),
            config.edit(&format!("add {path}")).unwrap()
        );
        assert_eq!(added.edit(&format!("add {path}")).unwrap(), added);
        assert!(config.edit(&format!("add {path}|{other}")).is_err());
        assert!(
            config
                .edit(&format!(r"add-children C:\removed.exe|{path}"))
                .is_err()
        );
        assert_eq!(config, fixture(1));
    }

    #[test]
    fn shared_children_are_deduplicated_before_capacity_and_persist_with_the_first_owner() {
        let mut config = fixture(1);
        config
            .apps
            .extend((2..=126).map(|n| fixture(n).apps.remove(0)));
        let dir = std::env::var("SystemRoot").unwrap();
        let a = format!(r"{dir}\explorer.exe");
        let b = format!(r"{dir}\System32\cmd.exe");
        let first = config.edit(&format!(r"add-children C:\1.exe|{a}")).unwrap();
        let both = first
            .edit(&format!(
                r"add-children C:\2.exe|{}|{b}|{b}",
                a.to_uppercase()
            ))
            .unwrap();
        let restored: Config = toml::from_str(&toml::to_string(&both).unwrap()).unwrap();
        restored.validate().unwrap();
        assert_eq!(restored.apps.len(), MAX_APPS);
        assert_eq!(restored.families[r"C:\1.exe"], first.families[r"C:\1.exe"]);
        assert_eq!(restored.families[r"C:\2.exe"].len(), 1);
        assert_eq!(
            restored
                .edit(&format!(r"add-children C:\2.exe|{a}|{b}"))
                .unwrap(),
            restored
        );
    }

    #[test]
    fn manual_external_child_persists_and_has_its_own_wfp_identity() {
        let exe = std::env::current_exe().unwrap();
        let root = App::resolve(exe.to_str().unwrap().trim_start_matches(r"\\?\")).unwrap();
        let helper = App::resolve(&format!(
            r"{}\explorer.exe",
            std::env::var("SystemRoot").unwrap()
        ))
        .unwrap();
        let mut config = fixture(1);
        config.apps = vec![root.clone()];
        let cmd = format!("add-children {}|{}", root.path, helper.path);
        let grouped = config.edit(&cmd).unwrap();
        let restored: Config = toml::from_str(&toml::to_string(&grouped).unwrap()).unwrap();
        restored.validate().unwrap();
        let state = restored.snapshot(true, "");
        assert_eq!(state.roots().collect::<Vec<_>>(), [&root.path]);
        assert_eq!(
            state.members(&root.path).unwrap(),
            std::slice::from_ref(&helper.path)
        );
        assert!(state.contains(&helper.path));
        let base = restored.base();
        assert!(base.issue.is_none());
        assert_eq!(base.ids, [Subject::Path(root.id), Subject::Path(helper.id)]);
        assert_eq!(restored.edit(&cmd).unwrap(), restored);
        assert!(
            restored
                .edit(&format!("add-children {}|missing", helper.path))
                .unwrap_err()
                .to_string()
                .contains("主程序")
        );
        assert_eq!(
            restored
                .edit(&format!("remove-path {}", helper.path))
                .unwrap(),
            config
        );
        let single = restored.edit("remove 1").unwrap();
        assert!(single.enabled && single.families.is_empty() && single.apps[0].path == helper.path);
        assert!(
            restored
                .edit(&format!("remove-family {}|wrong", root.path))
                .is_err()
        );
        let empty = restored
            .edit(&format!("remove-family {}|{}", root.path, helper.path))
            .unwrap();
        assert!(!empty.enabled && empty.apps.is_empty() && empty.families.is_empty());
    }

    #[test]
    fn activation_waits_for_preexisting_images_across_service_restarts() -> Result<()> {
        let current = std::env::current_exe()?;
        let path = current.to_str().unwrap().trim_start_matches(r"\\?\");
        let mut config = fixture(1);
        let mut running = App::resolve(path)?;
        running.blocked_at = Some(crate::process::now());
        config.apps.push(running);
        config.families.insert(
            config.apps[0].path.clone(),
            vec![config.apps[1].path.clone()],
        );
        let loaded: Config = toml::from_str(&toml::to_string(&config)?)?;
        let mut state = loaded.snapshot(true, "");
        let found = crate::process::waiting(&loaded.apps, &mut Default::default())?;
        assert!(found.note.contains(&std::process::id().to_string()));
        state.waiting = found.apps;
        assert_eq!(state.waiting, [1]);
        assert!(state.group_waiting(&loaded.apps[0].path));
        assert!(!state.waiting_for(&loaded.apps[0].path));
        assert!(state.waiting_for(path));
        assert_eq!(loaded.edit(&format!("add {path}"))?, loaded);
        assert!(
            loaded
                .edit("disable")?
                .apps
                .iter()
                .all(|a| a.blocked_at.is_none())
        );
        config.apps[1].blocked_at = Some(1);
        assert!(
            crate::process::waiting(&config.apps, &mut Default::default())?
                .apps
                .is_empty()
        );
        assert_eq!(config.base().ids, config.ids());
        Ok(())
    }
    #[test]
    fn mixed_batch_counts_only_new_paths_at_capacity() {
        let mut c = fixture(1);
        c.apps.extend((2..=127).map(|n| fixture(n).apps.remove(0)));
        let path = std::env::current_exe().unwrap();
        let app = path.to_str().unwrap().trim_start_matches(r"\\?\");
        let cmd = format!(r"add-many c:\1.EXE|{app}|{}", app.to_uppercase());
        let full = c.edit(&cmd).unwrap();
        assert_eq!(full.apps.len(), MAX_APPS);
        assert_eq!(full.edit(&cmd).unwrap(), full);
    }
    #[test]
    fn real_exe_config_round_trip() {
        let path = std::env::current_exe().unwrap();
        let app = App::resolve(path.to_str().unwrap().trim_start_matches(r"\\?\")).unwrap();
        let mut config = fixture(1);
        config.apps = vec![app];
        config.validate().unwrap();
        let copy: Config = toml::from_str(&toml::to_string(&config).unwrap()).unwrap();
        assert_eq!(config, copy);
        assert!(config.base().issue.is_none());
    }

    #[test]
    fn stale_app_id_blocks_both_identities_without_granting() {
        let exe = std::env::current_exe().unwrap();
        let app = App::resolve(exe.to_str().unwrap().trim_start_matches(r"\\?\")).unwrap();
        let mut config = fixture(1);
        let saved = config.apps[0].id.clone();
        config.apps[0].path = app.path;
        let base = config.base();
        assert_eq!(base.ids, [Subject::Path(saved), Subject::Path(app.id)]);
        assert!(base.issue.is_some());
        let off = config.edit("disable").unwrap().base();
        assert!(off.ids.is_empty() && off.issue.is_none());
    }

    #[test]
    fn fixed_source_round_trip_and_safe_path_removal() {
        let mut c = fixture(2);
        let old = toml::to_string(&c).unwrap();
        assert_eq!(toml::from_str::<Config>(&old).unwrap().source, None);
        c.source = Some(Ipv4Addr::new(10, 0, 0, 8));
        assert_eq!(
            toml::from_str::<Config>(&toml::to_string(&c).unwrap()).unwrap(),
            c
        );
        let s = c.snapshot(true, "测试");
        assert_eq!(
            toml::from_str::<Snapshot>(&toml::to_string(&s).unwrap()).unwrap(),
            s
        );
        assert!(c.edit(r"remove-path C:\1.exe").is_err());
        let removed = c.edit(r"remove-path C:\2.exe").unwrap();
        assert!(!removed.enabled && removed.apps.is_empty());
    }
    #[test]
    fn a_missing_image_only_withholds_its_own_group() {
        let exe = std::env::current_exe().unwrap();
        let app = App::resolve(exe.to_str().unwrap().trim_start_matches(r"\\?\")).unwrap();
        let mut c = fixture(1);
        c.apps.insert(0, app); // 0 exists, 1 is missing
        assert_eq!(c.base().unconfirmed, [1]);
        assert_eq!(c.base().ids, c.ids(), "every deny must stay");
        c.apps.push(fixture(2).apps.remove(0));
        c.families
            .insert(c.apps[1].path.clone(), vec![c.apps[2].path.clone()]);
        assert_eq!(c.base().unconfirmed, [1, 2]);
        // A missing helper also withholds its existing main program.
        c.families = [(c.apps[0].path.clone(), vec![c.apps[2].path.clone()])].into();
        assert_eq!(c.base().unconfirmed, [0, 1, 2]);
    }
    #[test]
    fn a_wrong_clock_before_a_restart_does_not_block_new_instances() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("tl-clock-{}", std::process::id()));
        fs::create_dir(&dir)?;
        let exe = std::env::current_exe()?;
        let mut c = fixture(1);
        c.apps = vec![App::resolve(
            exe.to_str().unwrap().trim_start_matches(r"\\?\"),
        )?];
        c.apps[0].blocked_at = Some(crate::process::now() * 2);
        assert_eq!(
            crate::process::waiting(&c.apps, &mut Default::default())?.apps,
            [0]
        );
        settle_after_boot(&dir, &mut c)?;
        assert!(
            crate::process::waiting(&c.apps, &mut Default::default())?
                .apps
                .is_empty()
        );
        // Also after a later service restart, and after the next edit.
        assert_eq!(load(&dir)?, c);
        c.apps[0].blocked_at.get_or_insert(crate::process::now());
        assert_eq!(c.apps[0].blocked_at, Some(0));
        Ok(fs::remove_dir_all(dir)?)
    }
    #[test]
    fn removing_one_missing_app_keeps_the_other_blocked() {
        let mut c = fixture(1);
        c.apps.extend(fixture(2).apps);
        c.apps[1].path = r"C:\missing-tl-test-dir-531ec9\absent.exe".into();
        let base = c.edit("remove 1").unwrap().base();
        assert_eq!(base.ids, [c.apps[1].subject()]);
        assert!(base.issue.is_some());
    }

    impl Config {
        /// `edit` on a computer whose shared folders are all known. The rules
        /// for folders must not depend on who runs these tests.
        fn change(&self, command: &str) -> Result<Self> {
            self.edit_with(command, || (vec![r"C:\Users\li\Downloads\".into()], Ok(())))
        }
    }

    struct Folder(PathBuf);
    impl Folder {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("tl-{name}-{}", std::process::id()));
            fs::create_dir(&dir).unwrap();
            Self(dir)
        }
        fn image(&self, path: &str) -> App {
            let file = self.0.join(path);
            fs::create_dir_all(file.parent().unwrap()).unwrap();
            fs::copy(std::env::current_exe().unwrap(), &file).unwrap();
            App::resolve(file.to_str().unwrap()).unwrap()
        }
    }
    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn a_followed_folder_survives_an_update_that_removes_the_image() -> Result<()> {
        let dir = Folder::new("follow");
        let app = dir.image(r"编辑器\app-1.0\Editor.exe");
        let scopes = scope::choices(&app.path);
        let folder = &scopes[0];
        assert!(folder.ends_with(r"\编辑器\"), "{scopes:?}");
        let mut c = fixture(1);
        c.apps.clear();
        c.enabled = false;
        let c = c.change(&format!("cover {folder}|{}", app.path))?;
        assert_eq!(c.apps[0].scope.as_ref(), Some(folder));
        let mut c = c.change("enable")?;
        c.apps[0].blocked_at = Some(7);
        let copy: Config = toml::from_str(&toml::to_string(&c)?)?;
        copy.validate()?;
        assert_eq!(copy, c);
        let exact = c.change(&format!("cover |{}", app.path))?;
        assert_eq!(
            (&exact.apps[0].scope, exact.apps[0].blocked_at),
            (&None, Some(7))
        );
        assert_eq!(exact.base().ids, [Subject::Path(app.id.clone())]);
        assert!(c.change(r"cover |C:\missing.exe").is_err());
        // Submitting it again must not restart the wait for old instances.
        assert_eq!(c.change(&format!("cover {folder}|{}", app.path))?, c);

        let next = dir.image(r"编辑器\app-2.0\Editor.exe");
        fs::remove_dir_all(dir.0.join(r"编辑器\app-1.0"))?;
        let base = c.base();
        assert!(base.issue.is_none() && base.unconfirmed.is_empty());
        let [Subject::Tree(tree)] = base.ids.as_slice() else {
            panic!("{:?}", base.ids);
        };
        assert!(next.id.starts_with(tree));
        let other = dir.image("编辑器2.exe");
        assert!(!other.id.starts_with(tree));
        // The new version is covered already and never becomes a second rule.
        assert_eq!(c.change(&format!("add {}", next.path))?, c);
        let state = c.snapshot(true, "");
        assert!(state.contains(&next.path) && !state.contains(&other.path));
        assert_eq!(state.scope_of(&app.path), Some(folder.as_str()));
        assert_eq!(state.roots().count(), 1);

        fs::remove_dir_all(dir.0.join("编辑器"))?;
        let base = c.base();
        assert_eq!(base.ids, c.ids(), "every deny must stay");
        assert_eq!(base.unconfirmed, [0]);
        assert!(base.issue.is_some());
        Ok(())
    }

    /// Only about our own child. Without administrator rights there can be
    /// processes on this computer that nobody can tell apart.
    /// The text for the user only names a few of the processes.
    fn holds(config: &Config, pid: u32) -> Result<bool> {
        held(config, &mut Default::default(), pid)
    }

    fn held(config: &Config, known: &mut Instances, pid: u32) -> Result<bool> {
        Ok(crate::process::holding(&config.apps, known)?.contains_key(&pid))
    }

    /// Ends with the test, also if that fails.
    struct Running(std::process::Child);
    impl Running {
        fn start(path: &str) -> std::io::Result<Self> {
            std::process::Command::new(path)
                .args(["--ignored", "--exact", "policy::tests::sleeper"])
                .spawn()
                .map(Self)
        }
        fn id(&self) -> u32 {
            self.0.id()
        }
    }
    impl Drop for Running {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    #[test]
    fn a_folder_is_only_widened_with_all_shared_folders_known() -> Result<()> {
        let dir = Folder::new("known");
        let app = dir.image(r"Load\Tool\tool.exe");
        let folder = app.path.strip_suffix(r"Tool\tool.exe").unwrap().to_owned();
        let c = fixture(1);
        let command = format!("cover {folder}|{}", app.path);
        assert_eq!(c.change(&command)?.apps.len(), 2);
        for folders in [
            || (vec![], Err(anyhow::anyhow!("access denied"))),
            // The temporary folder of whoever runs this test was moved here.
            || {
                let dir = std::env::temp_dir().join(format!("tl-known-{}", std::process::id()));
                let dir = fs::canonicalize(dir).unwrap().join("Load");
                let dir = dir.to_str().unwrap().trim_start_matches(r"\\?\");
                (vec![format!("{dir}\\")], Ok(()))
            },
        ] as [fn() -> folders::Shared; 2]
        {
            let error = format!("{:#}", c.edit_with(&command, folders).unwrap_err());
            assert!(
                error.contains("access denied") || error.contains("包含共用文件夹"),
                "{error}"
            );
            // Nothing else needs that list.
            c.edit_with(&format!("add {}", app.path), folders)?;
        }
        Ok(())
    }

    /// The same edit as the service makes it, on this computer as it is.
    #[test]
    #[ignore = "needs administrator rights to read the folders of every user"]
    fn elevated_folder_rule_with_the_real_shared_folders() -> Result<()> {
        folders::shared().1?;
        let dir = Folder::new("elevated");
        let app = dir.image(r"Tool\1.0\tool.exe");
        let folder = app.path.strip_suffix(r"1.0\tool.exe").unwrap();
        let c = fixture(1).edit(&format!("cover {folder}|{}", app.path))?;
        assert_eq!(c.apps[1].scope.as_deref(), Some(folder));
        Ok(())
    }

    #[test]
    fn following_merges_rules_and_never_extends_loopback() -> Result<()> {
        let dir = Folder::new("merge");
        let main = dir.image(r"App\1.0\main.exe");
        let helper = dir.image(r"App\1.0\helper.exe");
        let second = dir.image(r"App\tool.exe");
        let outside = dir.image(r"Shared\runtime.exe");
        let folder = main.path.strip_suffix(r"1.0\main.exe").unwrap().to_owned();
        let mut c = fixture(1);
        c.apps.clear();
        c.enabled = false;
        let c = c
            .change(&format!("add-many {}|{}", main.path, second.path))?
            .change(&format!("add-children {}|{}", main.path, helper.path))?
            .change(&format!("add-children {}|{}", second.path, outside.path))?
            .change(&format!("loopback compatible {}", main.path))?;
        let command = format!("cover {folder}|{}", main.path);
        let merged = c.change(&command)?;
        assert_eq!(merged.apps.len(), 2);
        assert!(merged.apps.iter().all(|a| a.loopback.is_strict()));
        // The shared helper outside keeps its own rule and a group.
        assert_eq!(
            merged.families,
            [(main.path.clone(), vec![outside.path.clone()])].into()
        );
        let upper = format!(
            "cover {}|{}",
            folder.to_uppercase(),
            main.path.to_uppercase()
        );
        assert_eq!(c.change(&upper)?, merged);
        // Even equal modes were not given to the other programs in the folder.
        let paths = [&main, &second, &helper].map(|a| a.path.as_str()).join("|");
        let same = c
            .change(&format!("loopback 8080 {paths}"))?
            .change(&command)?;
        assert!(same.apps[0].loopback.is_strict());
        let alone = c.change(&format!("remove-path {}", second.path))?;
        assert!(!alone.apps[0].loopback.is_strict());
        assert!(alone.change(&command)?.apps[0].loopback.is_strict());
        // Confirmed for the folder, a smaller part or the exact path keeps it.
        let granted = merged.change(&format!("loopback 8080 {}", main.path))?;
        let part = granted.change(&format!(r"cover {folder}1.0\|{}", main.path))?;
        assert_eq!(part.apps[0].loopback.to_string(), "8080");
        let exact = part.change(&format!("cover |{}", main.path))?;
        assert_eq!(exact.apps[0].loopback.to_string(), "8080");
        assert!(part.change(&command)?.apps[0].loopback.is_strict());

        // No rule may start inside another one, whatever the order.
        let mut bad = merged.clone();
        bad.apps.push(helper.clone());
        assert!(bad.validate().is_err());
        let up = dir.0.join(r"App\1.0");
        assert!(!up.as_os_str().is_empty());
        for wrong in [
            format!(r"cover {folder}1.0\|{}", outside.path),
            format!("cover {folder}|{}", helper.path),
            format!(r"cover C:\|{}", main.path),
            format!("cover {folder}"),
        ] {
            assert!(merged.change(&wrong).is_err(), "{wrong}");
        }
        // A child belongs to its main program, which has to be widened instead.
        assert!(
            c.change(&format!(r"cover {folder}1.0\|{}", helper.path))
                .is_err()
        );
        assert!(
            merged
                .change(&format!("remove-path {}", main.path))?
                .apps
                .len()
                == 1
        );
        Ok(())
    }

    #[test]
    fn a_tampered_or_redirected_folder_is_never_granted() -> Result<()> {
        let dir = Folder::new("redirect");
        let app = dir.image(r"App\main.exe");
        let folder = app.path.strip_suffix("main.exe").unwrap().to_owned();
        let mut c = fixture(1);
        c.apps = vec![app.clone()];
        let c = c.change(&format!("cover {folder}|{}", app.path))?;
        let mut bad = c.clone();
        bad.apps[0].id[8] ^= 1;
        assert!(bad.validate().is_ok(), "only the device part differs");
        let base = bad.base();
        assert_eq!(base.unconfirmed, [0]);
        // Both the saved and the present location are denied.
        assert_eq!(base.ids, [bad.apps[0].subject(), c.apps[0].subject()]);
        let end = bad.apps[0].id.len() - 40;
        bad.apps[0].id[end] ^= 1;
        assert!(bad.validate().is_err());
        Ok(())
    }

    #[test]
    fn a_running_image_below_the_folder_holds_up_the_permit() -> Result<()> {
        let dir = Folder::new("wait");
        let main = dir.image(r"App\main.exe");
        let helper = dir.image(r"App\other\helper.exe");
        let folder = main.path.strip_suffix("main.exe").unwrap().to_owned();
        let mut c = fixture(1);
        c.apps = vec![main.clone()];
        let mut c = c.change(&format!("cover {folder}|{}", main.path))?;
        let mut child = std::process::Command::new(&helper.path)
            .args(["--ignored", "--exact", "policy::tests::sleeper"])
            .spawn()?;
        let result = (|| -> Result<()> {
            // An unprotected program that runs before the rule has to exit,
            // whatever its name is. A later one starts under the rule.
            c.apps[0].blocked_at = Some(crate::process::now() + 10_000_000);
            let found = crate::process::waiting(&c.apps, &mut Default::default())?;
            assert_eq!(found.apps, [0]);
            assert!(
                found
                    .note
                    .contains(&format!("helper.exe (PID {})", child.id()))
            );
            c.apps[0].blocked_at = Some(1);
            assert!(!holds(&c, child.id())?);
            let state = c.snapshot(true, "");
            let trees = state.trees();
            let rows = crate::process::list(&state.paths, &trees)?.rows;
            let row = rows.iter().find(|p| p.pid == child.id()).unwrap();
            assert!(row.protected);
            let groups = crate::process::monitor(rows, &Families::new(), &trees);
            assert_eq!(groups[0].root, lower(&main.path));
            Ok(())
        })();
        child.kill()?;
        child.wait()?;
        c.apps[0].blocked_at = Some(crate::process::now());
        assert!(!holds(&c, child.id())?);
        result
    }

    /// A program that takes the name of a process that is let through.
    #[test]
    fn a_borrowed_name_does_not_end_the_wait() -> Result<()> {
        let dir = Folder::new("borrowed");
        let main = dir.image(r"App\main.exe");
        let folder = main.path.strip_suffix("main.exe").unwrap().to_owned();
        let mut c = fixture(1);
        c.apps = vec![main.clone()];
        let mut c = c.change(&format!("cover {folder}|{}", main.path))?;
        c.apps[0].blocked_at = Some(crate::process::now() + 100_000_000);
        for name in ["vmmemWSL", "Registry", "Secure System"] {
            let path = format!("{folder}{name}");
            fs::copy(&main.path, &path)?;
            let mut child = std::process::Command::new(&path)
                .args(["--ignored", "--exact", "policy::tests::sleeper"])
                .spawn()?;
            let found = crate::process::waiting(&c.apps, &mut Default::default());
            child.kill()?;
            child.wait()?;
            let pid = format!("{} (PID {})", name.to_lowercase(), child.id());
            let found = found?;
            assert!(
                found.apps == [0] && found.note.contains(&pid),
                "{pid}  {}",
                found.note
            );
            assert!(!holds(&c, child.id())?);
        }
        Ok(())
    }

    /// Shortcuts and scripts can still start a program by its 8.3 names.
    #[test]
    fn an_old_instance_counts_if_it_was_started_by_a_short_path() -> Result<()> {
        let dir = Folder::new("short");
        let main = dir.image(r"Long Folder Name\Long Program Name.exe");
        let other = dir.image(r"Long Folder Other\Long Program Name.exe");
        let folder = main.path.strip_suffix("Long Program Name.exe").unwrap();
        let mut exact = fixture(1);
        exact.apps = vec![main.clone()];
        let mut tree = exact.change(&format!("cover {folder}|{}", main.path))?;
        for c in [&mut exact, &mut tree] {
            c.apps[0].blocked_at = Some(crate::process::now() + 100_000_000);
        }
        let alias = |path: &str| {
            let mut buf = [0u16; 1024];
            let n = unsafe { GetShortPathNameW(&HSTRING::from(path), Some(&mut buf)) };
            String::from_utf16_lossy(&buf[..n as usize])
        };
        let (path, neighbour) = (alias(&main.path), alias(&other.path));
        if !path.to_uppercase().ends_with(r"~1\LONGPR~1.EXE") {
            // A disk can be set up without such names. CI has to have them.
            assert!(std::env::var_os("CI").is_none(), "no short names: {path}");
            return Ok(());
        }
        let start = |path: &str| {
            std::process::Command::new(path)
                .args(["--ignored", "--exact", "policy::tests::sleeper"])
                .spawn()
        };
        // A file that is as new as its process could have been put there later.
        std::thread::sleep(std::time::Duration::from_millis(100));
        let mut child = start(&path)?;
        let mut other = start(&neighbour)?;
        let result = (|| -> Result<()> {
            for c in [&exact, &tree] {
                assert!(holds(c, child.id())?, "{path}  {}", c.summary());
                assert!(!holds(c, other.id())?, "{neighbour}  {}", c.summary());
                // The process monitor shows it below the application.
                let state = c.snapshot(true, "");
                let trees = state.trees();
                let rows = crate::process::list(&state.paths, &trees)?.rows;
                assert!(rows.iter().all(|p| p.pid != other.id()), "{rows:?}");
                let groups = crate::process::monitor(rows, &Families::new(), &trees);
                let shown = groups.iter().find(|g| g.main.pid == child.id());
                let shown = shown.with_context(|| format!("not shown: {groups:?}"))?;
                assert_eq!(shown.root, lower(&main.path));
                assert!(shown.main.protected && shown.main.path == main.path);
            }
            fs::rename(&main.path, dir.0.join("trash.tmp"))?;
            for c in [&exact, &tree] {
                assert!(holds(c, child.id())?, "moved away  {}", c.summary());
            }
            Ok(())
        })();
        for process in [&mut child, &mut other] {
            process.kill()?;
            process.wait()?;
        }
        result?;
        assert!(!holds(&exact, child.id())? && !holds(&tree, child.id())?);
        Ok(())
    }

    fn emulated() -> bool {
        use windows::Win32::System::{SystemInformation::*, Threading::*};
        let (mut process, mut machine) = Default::default();
        unsafe { IsWow64Process2(GetCurrentProcess(), &mut process, Some(&mut machine)) }.is_ok()
            && machine == IMAGE_FILE_MACHINE_ARM64
    }

    /// Like a copy that keeps every time of the original.
    fn backdate(path: &Path) -> std::io::Result<()> {
        use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
        use windows::Win32::{Foundation::HANDLE, Storage::FileSystem::*};
        let old = crate::process::now() as i64 - 36_000_000_000;
        let info = FILE_BASIC_INFO {
            CreationTime: old,
            LastAccessTime: old,
            LastWriteTime: old,
            ChangeTime: old,
            FileAttributes: 0,
        };
        let file = fs::OpenOptions::new()
            .access_mode(FILE_WRITE_ATTRIBUTES.0)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0)
            .open(path)?;
        let handle = HANDLE(file.as_raw_handle());
        let size = size_of_val(&info) as u32;
        unsafe { SetFileInformationByHandle(handle, FileBasicInfo, (&raw const info).cast(), size) }
            .map_err(Into::into)
    }

    fn alias(path: &Path) -> String {
        let mut buf = [0u16; 1024];
        let n = unsafe { GetShortPathNameW(&HSTRING::from(path), Some(&mut buf)) };
        String::from_utf16_lossy(&buf[..n as usize])
    }

    /// Windows gives the 8.3 name of a program to another file as soon as the
    /// first one is renamed or moved. The old process still runs under it.
    #[test]
    fn an_old_instance_counts_after_its_short_name_was_given_away() -> Result<()> {
        const FOLDER: &str = "Long Folder Name";
        const MAIN: &str = r"Long Folder Name\Long Program Name.exe";
        const ZETA: &str = r"Long Folder Name\Long Program Zeta.exe";
        const FAR: &str = r"Long Folder Zeta\Long Program Zeta.exe";
        fn put(root: &Path, path: &str) -> std::io::Result<()> {
            let file = root.join(path);
            fs::create_dir_all(file.parent().unwrap())?;
            fs::copy(std::env::current_exe()?, file).map(drop)
        }
        fn move_to(root: &Path, from: &str, to: &str) -> std::io::Result<()> {
            fs::create_dir_all(root.join(to).parent().unwrap())?;
            // Windows can keep a new program open for a moment to examine it.
            for _ in 0..50 {
                match fs::rename(root.join(from), root.join(to)) {
                    Err(e) if e.raw_os_error() == Some(5) => {}
                    done => return done,
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            fs::rename(root.join(from), root.join(to))
        }
        struct Step {
            name: &'static str,
            /// The program that has the 8.3 path afterwards.
            owner: Option<&'static str>,
            /// The whole folder is moved.
            folder: bool,
            change: fn(&Path) -> std::io::Result<()>,
        }
        let step = |name, owner, change| Step {
            name,
            owner,
            folder: owner == Some(FAR),
            change,
        };
        let steps = [
            step("not replaced", None, |_| Ok(())),
            step("replaced, same 8.3 name", None, |root| {
                move_to(root, MAIN, r"Long Folder Name\Long Program Name.old")?;
                put(root, MAIN)
            }),
            step("moved and renamed", Some(ZETA), |root| {
                move_to(root, MAIN, r"Backup\retired.exe")?;
                put(root, ZETA)?;
                put(root, MAIN)
            }),
            step("renamed with the same 8.3 name", Some(ZETA), |root| {
                move_to(root, MAIN, ZETA)?;
                put(root, MAIN)
            }),
            step("folder renamed", Some(FAR), |root| {
                move_to(root, FOLDER, "Gone")?;
                put(root, FAR)?;
                put(root, MAIN)
            }),
            step("moved with its 8.3 name, old file", Some(ZETA), |root| {
                move_to(root, MAIN, r"Backup\Long Program Name.exe")?;
                assert!(
                    alias(&root.join(r"Backup\Long Program Name.exe")).ends_with("LONGPR~1.EXE")
                );
                put(root, ZETA)?;
                backdate(&root.join(ZETA))?;
                put(root, MAIN)
            }),
            step("the same in an old folder", Some(ZETA), |root| {
                move_to(root, MAIN, r"Backup\Long Program Name.exe")?;
                put(root, ZETA)?;
                backdate(&root.join(ZETA))?;
                put(root, MAIN)?;
                backdate(&root.join(FOLDER))
            }),
            step("folder renamed, old folder", Some(FAR), |root| {
                move_to(root, FOLDER, "Gone")?;
                put(root, FAR)?;
                backdate(&root.join(FAR))?;
                backdate(root.join(FAR).parent().unwrap())?;
                put(root, MAIN)
            }),
        ];
        let pause = || std::thread::sleep(std::time::Duration::from_millis(100));
        for (number, step) in steps.into_iter().enumerate() {
            let Step {
                name,
                owner,
                folder: exchanged,
                change,
            } = step;
            let dir = Folder::new(&format!("reuse{number}"));
            let main = dir.image(&format!(r"Upper\App\{MAIN}"));
            let twin = dir.image(r"Upper\App\Long Folder Name\Long Program Twin.exe");
            dir.image(r"Upper\App\Long Folder Other\Long Program Name.exe");
            // Moving a file here does not change the folder above both.
            fs::create_dir(dir.0.join(r"Upper\App\Backup"))?;
            if !alias(Path::new(&main.path)).ends_with(r"\LONGFO~1\LONGPR~1.EXE") {
                // A disk can be set up without such names. CI has to have them.
                assert!(std::env::var_os("CI").is_none(), "no short names");
                return Ok(());
            }
            assert!(alias(Path::new(&twin.path)).ends_with(r"\LONGFO~1\LONGPR~2.EXE"));
            let folder = main.path.strip_suffix("Long Program Name.exe").unwrap();
            let root = Path::new(&main.path).ancestors().nth(2).unwrap();
            // Only these names are short. Others are not the matter here.
            let short = |path: &str| root.join(path).to_str().unwrap().to_owned();
            let path = short(r"LONGFO~1\LONGPR~1.EXE");
            let mut exact = fixture(1);
            exact.apps = vec![main.clone()];
            let mut tree = exact.change(&format!("cover {folder}|{}", main.path))?;
            for c in [&mut exact, &mut tree] {
                c.apps[0].blocked_at = Some(crate::process::now() + 600_000_000);
            }
            pause();
            let old = Running::start(&path)?;
            let twin = Running::start(&short(r"LONGFO~1\LONGPR~2.EXE"))?;
            let other = Running::start(&short(r"LONGFO~2\LONGPR~1.EXE"))?;
            // One service has seen the process before the files changed. The
            // other one gets its rule, or starts, only afterwards.
            let mut seen = Instances::default();
            for c in [&exact, &tree] {
                assert!(held(c, &mut seen, old.id())?, "{name}: before");
            }
            pause();
            match change(root) {
                // An x64 program that Windows for ARM runs keeps its folder, so
                // nobody can take over the name of that.
                Err(e) if exchanged && e.raw_os_error() == Some(5) && emulated() => continue,
                done => done.with_context(|| format!("{name}: change"))?,
            }
            // Other programs are busy in the folders above, as they are in
            // those for temporary files.
            for above in [dir.0.join("Upper"), dir.0.clone()] {
                fs::write(above.join("busy.tmp"), "")?;
            }
            let changed = crate::process::now();
            pause();
            let mut later = None;
            if let Some(owner) = owner {
                assert_eq!(
                    alias(&root.join(owner)).rsplit('\\').next(),
                    Some("LONGPR~1.EXE")
                );
                assert!(fs::canonicalize(&path)?.ends_with(owner), "{name}");
                // This one certainly is the other program.
                later = Some(Running::start(&path)?);
            }
            for round in 0..3 {
                let mut fresh = Instances::default();
                for (service, known) in [("seen", &mut seen), ("fresh", &mut fresh)] {
                    let mut check = |c: &Config, process: &Running| held(c, known, process.id());
                    let step = format!("{name}, {service}, round {round}");
                    assert!(check(&exact, &old)?, "{step}: exact path");
                    assert!(check(&tree, &old)?, "{step}: folder");
                    for c in [&exact, &tree] {
                        assert!(!check(c, &other)?, "{step}: other folder");
                    }
                    // Without the folder, nothing tells a program that was in it
                    // from the wanted one any more. It has to wait.
                    let lost = exchanged && service == "fresh";
                    assert_eq!(check(&exact, &twin)?, lost, "{step}: same folder");
                    assert!(check(&tree, &twin)?, "{step}: folder, twin");
                    if let Some(later) = &later {
                        assert!(!check(&exact, later)?, "{step}: new owner");
                    }
                }
            }
            // The monitor shows a process as what it is, or as unknown.
            let shown = |path: &str| {
                let found = crate::process::list(&[path.to_owned()], &[])?;
                let protected = |process: &Running| {
                    let mut rows = found.rows.iter();
                    rows.any(|p| p.pid == process.id() && p.protected && p.path == path)
                };
                anyhow::Ok((
                    protected(&old),
                    later.as_ref().is_some_and(protected),
                    found.unreadable,
                ))
            };
            let (as_old, as_new, unknown) = shown(&main.path)?;
            if number == 0 {
                assert!(as_old && unknown.is_empty(), "{name}: {unknown:?}");
            } else {
                assert!(!as_old && !as_new, "{name}: main program");
                assert_eq!(unknown, ["long program name.exe"], "{name}");
            }
            if let Some(owner) = owner {
                let (as_old, as_new, unknown) = shown(root.join(owner).to_str().unwrap())?;
                assert!(!as_old && as_new, "{name}: new owner");
                assert_eq!(unknown, ["long program zeta.exe"], "{name}");
            }
            // The other programs keep running and hold nothing up.
            drop(old);
            let held_up = crate::process::holding(&exact.apps, &mut seen)?;
            assert!(held_up.is_empty(), "{name}: {held_up:?}");
            if exchanged {
                drop(twin);
            }
            let held_up = crate::process::holding(&exact.apps, &mut Instances::default())?;
            assert!(held_up.is_empty(), "{name}: {held_up:?}");
            // An instance that started under the rule is not an old one.
            exact.apps[0].blocked_at = Some(changed);
            let new = Running::start(&main.path)?;
            assert!(!held(&exact, &mut seen, new.id())?, "{name}: new instance");
        }
        Ok(())
    }

    #[test]
    fn the_text_is_cut_short_but_no_process_is_missed() -> Result<()> {
        let dir = Folder::new("many");
        let main = dir.image(r"App\main.exe");
        let folder = main.path.strip_suffix("main.exe").unwrap();
        let mut c = fixture(1);
        c.apps = vec![main.clone()];
        let mut c = c.change(&format!("cover {folder}|{}", main.path))?;
        c.apps[0].blocked_at = Some(crate::process::now() + 600_000_000);
        let started: std::io::Result<Vec<_>> = (0..8).map(|_| Running::start(&main.path)).collect();
        let started = started?;
        let held = crate::process::holding(&c.apps, &mut Default::default())?;
        assert!(started.iter().all(|p| held.contains_key(&p.id())));
        let found = crate::process::waiting(&c.apps, &mut Default::default())?;
        assert_eq!(found.apps, [0]);
        let named = found.note.matches("(PID ").count();
        assert!(
            named == 6 && found.note.contains(" 等 8 个进程"),
            "{}",
            found.note
        );
        Ok(())
    }

    /// An updater can rename the program that is running, move it away and put
    /// new files in its place. None of that ends its old connections.
    #[test]
    fn an_old_instance_counts_after_its_file_was_renamed_or_replaced() -> Result<()> {
        let dir = Folder::new("renamed");
        let main = dir.image(r"App\main.exe");
        let old = dir.image(r"App\1.0\engine.exe");
        let folder = main.path.strip_suffix("main.exe").unwrap().to_owned();
        let mut c = fixture(1);
        c.apps = vec![main.clone()];
        let mut tree = c.change(&format!("cover {folder}|{}", main.path))?;
        c.apps = vec![old.clone()];
        let mut child = std::process::Command::new(&old.path)
            .args(["--ignored", "--exact", "policy::tests::sleeper"])
            .spawn()?;
        let pid = format!("engine.exe (PID {})", child.id());
        let handle = windows::Win32::Foundation::HANDLE(
            std::os::windows::io::AsRawHandle::as_raw_handle(&child),
        );
        for c in [&mut tree, &mut c] {
            c.apps[0].blocked_at = Some(crate::process::now() + 10_000_000);
        }
        let result = (|| -> Result<()> {
            assert_eq!(crate::process::origin(handle).unwrap(), old.id);
            let holds = |step: &str| -> Result<()> {
                for c in [&tree, &c] {
                    let found = crate::process::waiting(&c.apps, &mut Default::default())?;
                    assert_eq!(found.apps, [0], "{step}  {}", c.summary());
                    assert!(found.note.contains(&pid), "{step}  {}", found.note);
                }
                assert_eq!(crate::process::origin(handle).unwrap(), old.id);
                Ok(())
            };
            holds("running")?;
            let renamed = dir.0.join(r"App\1.0\engine.old");
            fs::rename(&old.path, &renamed)?;
            holds("renamed")?;
            // Another program takes the name, then the old file leaves the folder.
            fs::copy(std::env::current_exe()?, &old.path)?;
            holds("replaced")?;
            fs::rename(&renamed, dir.0.join("trash.tmp"))?;
            holds("moved away")?;
            fs::remove_file(&old.path)?;
            holds("no file with this name")
        })();
        child.kill()?;
        child.wait()?;
        assert!(!holds(&tree, child.id())?);
        assert!(
            crate::process::waiting(&c.apps, &mut Default::default())?
                .apps
                .is_empty()
        );
        result
    }

    #[test]
    #[ignore = "child process of a_running_image_below_the_folder_holds_up_the_permit"]
    fn sleeper() {
        std::thread::sleep(std::time::Duration::from_secs(60));
    }
}
