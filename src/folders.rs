//! Where the shared folders of this computer and of its users really are.
//! Anyone can move `Downloads` or `Desktop` to a place whose name says nothing.
//!
//! The service has no user of its own, so SHGetKnownFolderPath would need a
//! token of every user. This reads the settings behind it instead, for all
//! users that are signed in. Other users only have their usual folders.
use crate::wfp::lower;
use anyhow::{Context, Result, anyhow};
use std::{collections::HashMap, io::ErrorKind, path::Path};
use windows::{Win32::Storage::FileSystem::GetDriveTypeW, core::HSTRING};
use winreg::{
    HKEY, RegKey,
    enums::{HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_READ},
};

const PROFILES: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";
const SHELL: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders";
const MACHINE: &str = r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment";

/// Their usual places. One of them can be a link to another disk.
const USUAL: [&str; 14] = [
    "",
    "Desktop",
    "Documents",
    "Downloads",
    "Pictures",
    "Videos",
    "Music",
    "OneDrive",
    "AppData",
    r"AppData\Local",
    r"AppData\LocalLow",
    r"AppData\Roaming",
    r"AppData\Local\Programs",
    r"AppData\Local\Temp",
];
/// Folders in the environment of a user or of the computer.
const VARIABLES: [&str; 5] = [
    "temp",
    "tmp",
    "onedrive",
    "onedriveconsumer",
    "onedrivecommercial",
];

type Values = HashMap<String, String>;

/// Text values below lowercase names. None if there is no such key.
fn values(root: HKEY, path: &str) -> Result<Option<Values>> {
    let key = match RegKey::predef(root).open_subkey_with_flags(path, KEY_READ) {
        Ok(key) => key,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("无法读取注册表 {path}")),
    };
    let mut found = Values::new();
    for item in key.enum_values() {
        let (name, value) = item.with_context(|| format!("无法读取注册表 {path}"))?;
        // Not every value here is a text.
        if let Ok(text) = winreg::types::FromRegValue::from_reg_value(&value) {
            found.insert(lower(&name), text);
        }
    }
    Ok(Some(found))
}

/// Replace `%NAME%`. None if a name is unknown, never with a guess.
fn expand(text: &str, variable: impl Fn(&str) -> Option<String>) -> Option<String> {
    let mut parts = text.split('%');
    let mut out = parts.next()?.to_owned();
    while let Some(name) = parts.next() {
        let rest = parts.next()?;
        out.push_str(&variable(&lower(name))?);
        out.push_str(rest);
    }
    Some(out)
}

/// The same for every user. The rest of our environment is that of SYSTEM.
fn common(name: &str) -> Option<String> {
    matches!(
        name,
        "systemroot"
            | "systemdrive"
            | "windir"
            | "programdata"
            | "allusersprofile"
            | "public"
            | "programfiles"
            | "programfiles(x86)"
            | "programw6432"
    )
    .then(|| std::env::var(name).ok())?
}

/// The folders, and the first location that is not in the list because it
/// could not be resolved. The search goes on, a client offers what is known.
#[derive(Default)]
struct Found(Vec<String>, Option<anyhow::Error>);
impl Found {
    fn add(&mut self, path: &str) {
        let bytes = path.as_bytes();
        // A rule can only cover a fixed local disk. Asking for anything else
        // could wait for a network.
        if bytes.len() < 3
            || !bytes[0].is_ascii_alphabetic()
            || bytes[1] != b':'
            || !matches!(bytes[2], b'\\' | b'/')
            || unsafe { GetDriveTypeW(&HSTRING::from(format!("{}\\", &path[..2]))) } != 3
        {
            return;
        }
        let mut push = |path: &str| {
            let path = format!("{}\\", path.replace('/', "\\").trim_end_matches('\\'));
            if !self.0.iter().any(|p| lower(p) == lower(&path)) {
                self.0.push(path);
            }
        };
        push(path);
        // Rules use the real location, also behind a link or a short name.
        if let Ok(real) = std::fs::canonicalize(Path::new(path))
            && let Some(real) = real.to_str().and_then(|p| p.strip_prefix(r"\\?\"))
            && real.as_bytes().get(1) == Some(&b':')
        {
            push(real);
        }
    }
    fn resolve(&mut self, text: &str, variable: impl Fn(&str) -> Option<String>) -> Option<String> {
        let path = expand(text, variable);
        if path.is_none() {
            self.1
                .get_or_insert_with(|| anyhow!("无法解析文件夹位置 {text}"));
        }
        path
    }
    fn expand(&mut self, text: &str, variable: impl Fn(&str) -> Option<String>) {
        if let Some(path) = self.resolve(text, variable) {
            self.add(&path);
        }
    }
}

/// Shared folders with a final separator, and what could not be read. The
/// service must not widen a rule without the complete list.
pub(crate) type Shared = (Vec<String>, Result<()>);

/// Complete only with administrator rights. Other users' settings are closed
/// to an ordinary process.
pub(crate) fn shared() -> Shared {
    let mut found = Found::default();
    let result = collect(&mut found);
    (found.0, result.and(found.1.map_or(Ok(()), Err)))
}

fn collect(found: &mut Found) -> Result<()> {
    let machine = HKEY_LOCAL_MACHINE;
    for text in values(machine, PROFILES)?
        .context("缺少用户配置文件列表")?
        .values()
    {
        found.expand(text, common);
    }
    // A location for all users can still be a different one for each of them.
    let (shared, each): (Vec<_>, Vec<_>) = values(machine, SHELL)?
        .unwrap_or_default()
        .into_values()
        .partition(|text| expand(text, common).is_some());
    for text in shared {
        found.expand(&text, common);
    }
    let environment = values(machine, MACHINE)?.unwrap_or_default();
    for name in VARIABLES {
        if let Some(text) = environment.get(name) {
            found.expand(text, common);
        }
    }

    let mut profiles = HashMap::new();
    let list = RegKey::predef(machine).open_subkey_with_flags(PROFILES, KEY_READ)?;
    for sid in list.enum_keys() {
        let sid = sid?;
        let values = values(machine, &format!(r"{PROFILES}\{sid}"))?.unwrap_or_default();
        let Some(profile) = values
            .get("profileimagepath")
            .and_then(|p| found.resolve(p, common))
        else {
            continue;
        };
        for folder in USUAL {
            found.add(&format!(r"{profile}\{folder}"));
        }
        for text in &each {
            found.expand(text, |name| match name {
                "userprofile" => Some(profile.clone()),
                _ => common(name),
            });
        }
        profiles.insert(sid, profile);
    }

    let mut result = Ok(());
    for sid in RegKey::predef(HKEY_USERS).enum_keys() {
        let sid = sid?;
        // `.DEFAULT` is another name of the SYSTEM user.
        if lower(&sid).ends_with("_classes") || sid.eq_ignore_ascii_case(".DEFAULT") {
            continue;
        }
        // One unreadable user must not hide the folders of the others.
        if let Err(e) = user(found, &sid, profiles.get(&sid)) {
            result = Err(e);
        }
    }
    result
}

fn user(found: &mut Found, sid: &str, profile: Option<&String>) -> Result<()> {
    let read = |path: &str| -> Result<Values> {
        Ok(values(HKEY_USERS, &format!(r"{sid}\{path}"))?.unwrap_or_default())
    };
    let folders = read(SHELL)?;
    let session = read("Volatile Environment")?;
    let environment = read("Environment")?;
    let known = |name: &str| {
        (name == "userprofile")
            .then(|| profile.cloned())
            .flatten()
            .or_else(|| session.get(name).cloned())
            .or_else(|| common(name))
    };
    for text in folders.values() {
        found.expand(text, known);
    }
    for name in VARIABLES {
        if let Some(text) = environment.get(name) {
            found.expand(text, known);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::{System::Com::CoTaskMemFree, UI::Shell::*};

    #[test]
    fn finds_every_folder_that_windows_reports_for_this_user() {
        let (list, result) = shared();
        // Other users' settings need elevation.
        if let Err(e) = result {
            println!("{e:#}");
        }
        for id in [
            FOLDERID_Profile,
            FOLDERID_Desktop,
            FOLDERID_Documents,
            FOLDERID_Downloads,
            FOLDERID_Pictures,
            FOLDERID_Videos,
            FOLDERID_Music,
            FOLDERID_LocalAppData,
            FOLDERID_RoamingAppData,
            FOLDERID_Public,
            FOLDERID_PublicDesktop,
            FOLDERID_ProgramData,
            FOLDERID_UserProfiles,
        ] {
            let path = unsafe {
                let raw = SHGetKnownFolderPath(&id, KF_FLAG_DONT_VERIFY, None).unwrap();
                let path = raw.to_string().unwrap();
                CoTaskMemFree(Some(raw.0.cast()));
                path
            };
            let path = lower(&format!("{path}\\"));
            assert!(list.iter().any(|p| lower(p) == path), "{path} {list:#?}");
        }
    }

    #[test]
    fn expands_only_names_it_knows() {
        let variable = |name: &str| (name == "userprofile").then(|| r"D:\li".to_owned());
        for (text, path) in [
            (r"%USERPROFILE%\Downloads", Some(r"D:\li\Downloads")),
            (r"E:\Load", Some(r"E:\Load")),
            (r"%APPDATA%\x", None),
            (r"E:\100%", None),
        ] {
            assert_eq!(expand(text, variable).as_deref(), path);
        }
        // Never the environment of the service in place of a user's.
        assert_eq!(common("appdata"), None);
        let mut found = Found::default();
        for path in ["", "x", r"\\host\share", "C:", "é:\\x", r"relative\x"] {
            found.add(path);
        }
        assert!(found.0.is_empty() && found.1.is_none(), "{:?}", found.0);
        // A location that is missing from the list is reported, not only logged.
        found.expand(r"%MYDATA%\Downloads", variable);
        found.expand(r"%OTHER%\Desktop", variable);
        assert!(found.0.is_empty());
        assert!(found.1.unwrap().to_string().contains("%MYDATA%"));
    }
}
