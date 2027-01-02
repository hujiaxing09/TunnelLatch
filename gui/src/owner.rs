//! Tells which listed application a shown process belongs to, and by what. The
//! same facts decide whether it can be ended: the full path of its file, the
//! rules, and which running process started it. A file name proves nothing.
use crate::{
    process::{Process, ProcessGroup, name},
    tasks::{core, key},
};
use std::collections::HashMap;
use tunnellatch::{policy::Snapshot, scope, wfp::lower};

#[derive(Clone, Debug, PartialEq)]
pub enum Tie {
    /// It is the registered main program.
    Main,
    /// Its path was added as a program of the application.
    Member,
    /// It is in the folder that the rule covers.
    Folder(String),
    /// A process that belongs to the application started it, by itself or
    /// through others that still run.
    Started {
        name: String,
        pid: u32,
        direct: bool,
    },
}

#[derive(Clone, Debug, PartialEq)]
pub struct Owner {
    /// Path of the main program.
    pub app: String,
    pub tie: Tie,
}

impl Owner {
    /// Short enough to stand behind the name of the process.
    pub fn tag(owner: Option<&Self>) -> String {
        match owner {
            None => "归属未知".into(),
            Some(owner) if owner.tie == Tie::Main => "主程序".into(),
            Some(owner) => format!("所属 {}", name(&owner.app)),
        }
    }

    pub fn reason(&self) -> String {
        match &self.tie {
            Tie::Main => "路径与已登记的主程序相同".into(),
            Tie::Member => "路径已登记为它的子程序".into(),
            Tie::Folder(scope) => format!("位于它的保护范围  {}", scope::label(scope)),
            Tie::Started {
                name,
                pid,
                direct: true,
            } => format!("由它的进程 {name}（PID {pid}）启动"),
            Tie::Started { name, pid, .. } => {
                format!("启动关系可追溯到它的进程 {name}（PID {pid}）")
            }
        }
    }
}

/// By PID and creation time. Whoever is missing has no known owner.
pub type Owners = HashMap<(u32, u64), Owner>;

pub fn read(groups: &[ProcessGroup], policy: &Snapshot, windows: &str) -> Owners {
    let rows: HashMap<_, _> = groups
        .iter()
        .flat_map(|g| std::iter::once(&g.main).chain(&g.others))
        .map(|p| (p.pid, p))
        .collect();
    let rules = Rules::new(policy);
    rows.values()
        .filter_map(|p| Some((key(p), find(p, &rows, &rules, windows)?)))
        .collect()
}

/// Goes from the process to those that started it. A program that several
/// applications use belongs to the one that started it. Only if none did, the
/// one it was added for counts. Windows itself starts programs for everybody,
/// so a chain ends there.
fn find(p: &Process, rows: &HashMap<u32, &Process>, rules: &Rules, windows: &str) -> Option<Owner> {
    let mut at = p;
    let mut first = None;
    for depth in 0..=rows.len() {
        if core(&at.path, windows) {
            break;
        }
        if at.protected
            && let Some((app, tie, last)) = rules.of(&at.path)
        {
            let tie = match depth {
                0 => tie,
                _ => Tie::Started {
                    name: name(&at.path).to_owned(),
                    pid: at.pid,
                    direct: depth == 1,
                },
            };
            let owner = Owner { app, tie };
            if last {
                return Some(owner);
            }
            first.get_or_insert(owner);
        }
        let parent = rows.get(&at.parent).filter(|a| a.created <= at.created);
        let Some(parent) = parent else { break };
        at = parent;
    }
    first
}

/// The protected paths in lowercase, as they are compared for every process.
struct Rules<'a> {
    paths: HashMap<String, &'a String>,
    /// Folder, the same in lowercase, and the path of its rule.
    scopes: Vec<(&'a str, String, &'a String)>,
    /// Main programs of those that were added as a part of an application.
    roots: HashMap<String, &'a String>,
}

impl<'a> Rules<'a> {
    fn new(policy: &'a Snapshot) -> Self {
        let scope = |(i, path)| {
            let scope = policy.scope_at(i)?;
            Some((scope, lower(scope), path))
        };
        let members = policy.families.iter();
        Self {
            paths: policy.paths.iter().map(|p| (lower(p), p)).collect(),
            scopes: policy.paths.iter().enumerate().filter_map(scope).collect(),
            roots: members
                .flat_map(|(root, list)| list.iter().map(move |path| (lower(path), root)))
                .collect(),
        }
    }

    /// The application that a path was registered for. The last value tells that
    /// it is an application of its own instead of a part of another one.
    fn of(&self, path: &str) -> Option<(String, Tie, bool)> {
        let wanted = lower(path);
        let (rule, scope) = match self.paths.get(&wanted) {
            Some(rule) => (*rule, None),
            None => {
                let mut scopes = self.scopes.iter();
                let (scope, _, rule) = scopes.find(|(_, folder, _)| wanted.starts_with(folder))?;
                (*rule, Some(*scope))
            }
        };
        let root = self.roots.get(&lower(rule)).copied();
        let tie = match (scope, root) {
            (Some(scope), _) => Tie::Folder(scope.to_owned()),
            (None, Some(_)) => Tie::Member,
            (None, None) => Tie::Main,
        };
        Some((root.unwrap_or(rule).clone(), tie, root.is_none()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::process::monitor;

    const WINDOWS: &str = r"c:\windows";

    fn row(pid: u32, parent: u32, path: &str, protected: bool) -> Process {
        Process {
            pid,
            parent,
            path: path.into(),
            created: pid.into(),
            protected,
        }
    }

    fn started(name: &str, pid: u32, direct: bool) -> Tie {
        Tie::Started {
            name: name.into(),
            pid,
            direct,
        }
    }

    #[test]
    fn every_process_is_tied_to_an_application_by_facts() {
        let code = r"C:\Apps\Code\1.0\Code.exe";
        let codex = r"D:\Apps\Codex.exe";
        let node = r"C:\Node\node.exe";
        let scope = r"C:\Apps\Code\";
        let policy = Snapshot {
            paths: vec![code.into(), codex.into(), node.into()],
            scopes: vec![scope.into(), String::new(), String::new()],
            families: [(code.into(), vec![node.into()])].into(),
            ..Default::default()
        };
        let list = [
            row(10, 1, &code.to_uppercase(), true),
            row(20, 1, codex, true),
            // The shared program belongs to whoever started it.
            row(30, 20, node, true),
            row(40, 10, node, true),
            // Nobody in the list did, so the application it was added for counts.
            row(50, 999, node, true),
            // A service has no parent in the list either, its folder decides.
            row(60, 4, r"C:\Apps\Code\2.0\Agent.exe", true),
            row(70, 30, r"D:\Tools\git.exe", false),
            row(80, 70, r"D:\Tools\ssh.exe", false),
            // Explorer opens programs for the user, not for the application.
            row(90, 20, r"C:\Windows\explorer.exe", false),
            row(100, 90, r"D:\Other\editor.exe", false),
            row(110, 90, node, true),
        ];
        let groups = monitor(list.to_vec(), &policy.families, &policy.trees());
        let owners = read(&groups, &policy, WINDOWS);
        let owner = |pid: u32| {
            let found = owners.get(&(pid, pid.into()))?;
            Some((found.app.as_str(), found.tie.clone()))
        };
        for (pid, wanted) in [
            (10, Some((code, Tie::Main))),
            (20, Some((codex, Tie::Main))),
            (30, Some((codex, started("Codex.exe", 20, true)))),
            (40, Some((code, started("CODE.EXE", 10, true)))),
            (50, Some((code, Tie::Member))),
            (60, Some((code, Tie::Folder(scope.into())))),
            (70, Some((codex, started("Codex.exe", 20, false)))),
            (80, Some((codex, started("Codex.exe", 20, false)))),
            (90, None),
            (100, None),
            (110, Some((code, Tie::Member))),
        ] {
            assert_eq!(owner(pid), wanted, "{pid}");
        }
        // The same file name elsewhere means nothing.
        let rules = Rules::new(&policy);
        let twin = [row(10, 1, code, true), row(11, 1, r"E:\Code.exe", false)];
        let all: HashMap<_, _> = twin.iter().map(|p| (p.pid, p)).collect();
        assert_eq!(find(&twin[1], &all, &rules, WINDOWS), None);
        // The parent came later, so its PID was used again.
        let late = [row(10, 1, code, true), row(5, 10, r"E:\a.exe", false)];
        let all: HashMap<_, _> = late.iter().map(|p| (p.pid, p)).collect();
        assert_eq!(find(&late[1], &all, &rules, WINDOWS), None);
    }

    #[test]
    fn the_tag_is_short_and_the_reason_complete() {
        assert_eq!(Owner::tag(None), "归属未知");
        for (tie, tag, reason) in [
            (Tie::Main, "主程序", "登记的主程序相同"),
            (Tie::Member, "所属 main.exe", "子程序"),
            (Tie::Folder(r"C:\App\".into()), "所属 main.exe", r"C:\App\*"),
            (
                started("a.exe", 7, true),
                "所属 main.exe",
                "a.exe（PID 7）启动",
            ),
            (started("a.exe", 7, false), "所属 main.exe", "追溯到"),
        ] {
            let owner = Owner {
                app: r"C:\App\main.exe".into(),
                tie,
            };
            assert_eq!(Owner::tag(Some(&owner)), tag);
            assert!(owner.reason().contains(reason), "{}", owner.reason());
        }
    }
}
