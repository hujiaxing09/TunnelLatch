use crate::{
    names::{self, Names},
    wfp::{Subject, fold, lower},
};
use anyhow::Result;
use std::{
    collections::{BTreeMap, HashMap},
    path::Path,
};
use windows::{
    Wdk::System::Threading::{NtQueryInformationProcess, ProcessBasicInformation},
    Win32::{
        Foundation::*,
        System::{
            Diagnostics::ToolHelp::*, Registry::*,
            SystemInformation::GetSystemTimePreciseAsFileTime, Threading::*,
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

/// Process creation times are precise on some versions of Windows. The ordinary
/// clock can be a tick behind them, so a process from before a rule would seem
/// to be younger.
pub(crate) fn now() -> u64 {
    ticks(unsafe { GetSystemTimePreciseAsFileTime() })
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

/// Current path and creation time. A process that was started by its 8.3 names
/// gets the long ones, so it compares with the rules, but only as far as they
/// certainly are its own.
pub fn identity(handle: HANDLE) -> Result<(String, u64)> {
    let path = path(handle)?;
    let created = created(handle)?;
    Ok((long_path(handle, path, created), created))
}

fn long_path(handle: HANDLE, path: String, created: u64) -> String {
    let pid = unsafe { GetProcessId(handle) };
    // A mapped drive looks like a local one, but keeps the time of a server.
    if !path.contains('~') || origin(handle).is_none_or(|id| text(&id).starts_with(r"\device\mup\"))
    {
        return path;
    }
    names::long_path(&path, pid, created)
}

/// The path a process was started from. A running file cannot leave its volume,
/// so that is on the drive of the current path.
fn start_path(handle: HANDLE, current: &str, created: u64) -> Option<String> {
    let native = String::from_utf16(&native_name(handle)?).ok()?;
    let rest = native.strip_prefix(r"\Device\")?.split_once('\\')?.1;
    let drive = current.split_once('\\')?.0;
    let path = format!("{drive}\\{rest}");
    Some(long_path(handle, path, created))
}

pub(crate) fn created(handle: HANDLE) -> Result<u64> {
    let mut times = [FILETIME::default(); 4];
    unsafe {
        GetProcessTimes(
            handle,
            &mut times[0],
            &mut times[1],
            &mut times[2],
            &mut times[3],
        )?;
    }
    Ok(ticks(times[0]))
}

/// Windows follows a file that is renamed or moved, but not its folders.
fn path(handle: HANDLE) -> Result<String> {
    let mut buf = vec![0u16; 32768];
    let mut n = buf.len() as u32;
    let path = PWSTR(buf.as_mut_ptr());
    unsafe { QueryFullProcessImageNameW(handle, PROCESS_NAME_WIN32, path, &mut n)? };
    Ok(String::from_utf16(&buf[..n as usize])?)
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
        let exe = lower(&String::from_utf16_lossy(&entry.szExeFile[..n]));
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

enum Image {
    Gone,
    /// A part of Windows that was never started from a file.
    NoFile,
    Unreadable,
    Known {
        path: String,
        origin: Vec<u8>,
        created: u64,
    },
}

fn image(pid: u32) -> Image {
    let handle = match unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) } {
        Ok(h) => Handle(h),
        Err(e) if e.code() == ERROR_INVALID_PARAMETER.to_hresult() => return Image::Gone,
        Err(_) => return Image::Unreadable,
    };
    if let Ok((path, created)) = identity(handle.0)
        && let Some(origin) = origin(handle.0)
    {
        return Image::Known {
            path,
            origin,
            created,
        };
    }
    // An open handle elsewhere keeps the object, not its sockets.
    let mut code = 0;
    match unsafe { GetExitCodeProcess(handle.0, &mut code) } {
        Ok(()) if code != STILL_ACTIVE.0 as u32 => Image::Gone,
        _ if native_name(handle.0).is_some_and(|name| no_file(&name, has_peb(handle.0, pid))) => {
            Image::NoFile
        }
        _ => Image::Unreadable,
    }
}

/// The name the kernel recorded when it created the process.
fn native_name(handle: HANDLE) -> Option<Vec<u16>> {
    let mut buf = vec![0u16; 32768];
    let mut n = buf.len() as u32;
    let name = PWSTR(buf.as_mut_ptr());
    unsafe { QueryFullProcessImageNameW(handle, PROCESS_NAME_NATIVE, name, &mut n) }.ok()?;
    buf.truncate(n as usize);
    Some(buf)
}

/// The App ID a process started with. An updater can rename or replace the
/// file of a running program, which changes the path of `identity`, not this.
pub(crate) fn origin(handle: HANDLE) -> Option<Vec<u8>> {
    device_id(&native_name(handle)?)
}

/// Whether the process has the environment block of a Windows program. None if
/// the answer is not exactly as documented.
fn has_peb(handle: HANDLE, pid: u32) -> Option<bool> {
    let mut info = PROCESS_BASIC_INFORMATION::default();
    let size = size_of_val(&info) as u32;
    let mut used = 0;
    let status = unsafe {
        NtQueryInformationProcess(
            handle,
            ProcessBasicInformation,
            (&raw mut info).cast(),
            size,
            &mut used,
        )
    };
    (status == STATUS_SUCCESS && used == size && info.UniqueProcessId == pid as usize)
        .then(|| !info.PebBaseAddress.is_null())
}

/// The kernel creates some processes without a program, such as `vmmemWSL` for
/// the memory of a virtual machine. It gives them a plain name where programs
/// have the path of their file, and no environment block. What the name says
/// is irrelevant, anyone can call a file `vmmemWSL`. Neither fact is enough
/// alone: Linux programs in WSL 1 have no such block, but they have a file.
fn no_file(name: &[u16], has_peb: Option<bool>) -> bool {
    let path = ['\\', '/', ':', '\0'].map(|c| c as u16);
    has_peb == Some(false) && !name.is_empty() && !name.iter().any(|c| path.contains(c))
}

/// The App ID for an image name such as `\Device\HarddiskVolume3\a.exe`. None
/// for anything else, which must not be taken for the name of another program.
fn device_id(name: &[u16]) -> Option<Vec<u8>> {
    let text = String::from_utf16(name).ok()?;
    let mut parts = text.strip_prefix(r"\Device\")?.split('\\');
    let whole = parts.clone().count() >= 2 && parts.all(|part| !part.is_empty());
    (whole && !text.contains(['\0', '/'])).then(|| fold(name.iter().copied().chain([0])))
}

/// `origin` of a process that cannot be opened. Windows does not document this
/// call and can change it, so every answer that is not exactly as expected
/// counts as none. `exe` is the documented name of the same process.
pub(crate) fn origin_of(pid: u32, exe: &str) -> Option<Vec<u8>> {
    #[repr(C)]
    struct ProcessIdInformation {
        pid: usize,
        name: UNICODE_STRING,
    }
    windows::core::link!("ntdll.dll" "system" fn NtQuerySystemInformation(class: i32, info: *mut core::ffi::c_void, size: u32, used: *mut u32) -> NTSTATUS);
    const SYSTEM_PROCESS_ID_INFORMATION: i32 = 88;
    let mut buf = vec![0u16; 32767];
    let start = PWSTR(buf.as_mut_ptr());
    let size = (buf.len() * 2) as u16;
    let mut info = ProcessIdInformation {
        pid: pid as usize,
        name: UNICODE_STRING {
            Length: 0,
            MaximumLength: size,
            Buffer: start,
        },
    };
    let status = unsafe {
        NtQuerySystemInformation(
            SYSTEM_PROCESS_ID_INFORMATION,
            (&raw mut info).cast(),
            size_of_val(&info) as u32,
            std::ptr::null_mut(),
        )
    };
    let bytes = info.name.Length;
    if status != STATUS_SUCCESS
        || info.pid != pid as usize
        || info.name.Buffer != start
        || bytes > size
        || !bytes.is_multiple_of(2)
    {
        return None;
    }
    let units = buf.get(..bytes as usize / 2)?;
    let id = device_id(units)?;
    (name(&lower(&String::from_utf16(units).ok()?)) == exe).then_some(id)
}

/// Parts of the kernel that are listed as processes and have no image file.
/// Only the kernel itself can start a process as a child of PID 4.
fn kernel_process(parent: u32, exe: &str) -> bool {
    parent == 4
        && matches!(
            exe,
            "registry" | "secure system" | "memory compression" | "memcompression"
        )
}

#[test]
fn only_a_complete_image_name_tells_a_process_apart() {
    let id = |text: &str| device_id(&text.encode_utf16().collect::<Vec<_>>());
    let name = r"\Device\HarddiskVolume3\Apps\Ö.exe";
    let mut units: Vec<_> = name.encode_utf16().collect();
    assert_eq!(id(name), Some(fold(units.iter().copied().chain([0]))));
    for bad in [
        "",
        "a.exe",
        r"C:\Apps\a.exe",
        r"\??\C:\Apps\a.exe",
        r"\Device\",
        r"\Device\HarddiskVolume3",
        r"\Device\HarddiskVolume3\",
        r"\Device\\a.exe",
        r"\Device\HarddiskVolume3\Apps\",
        "\\Device\\HarddiskVolume3\\a.exe\0",
        "\\Device\\HarddiskVolume3\\a\0b.exe",
    ] {
        assert_eq!(id(bad), None, "{bad:?}");
    }
    units[10] = 0xd800;
    assert_eq!(device_id(&units), None);

    assert!(kernel_process(4, "registry"));
    // The same name started by a program is an ordinary process.
    assert!(!kernel_process(1200, "registry") && !kernel_process(4, "smss.exe"));
}

#[test]
fn only_a_process_without_file_and_environment_is_no_program() {
    let check = |name: &str, peb| no_file(&name.encode_utf16().collect::<Vec<_>>(), peb);
    // As read from Windows Server 2025 with WSL 1 and WSL 2.
    assert!(check("vmmemWSL", Some(false)) && check("Registry", Some(false)));
    assert!(!check(
        r"\Device\HarddiskVolume3\tlwsl1\rootfs\init",
        Some(false)
    ));
    for name in ["vmmemWSL", "vmmem", "Registry", "Secure System"] {
        assert!(!check(name, Some(true)) && !check(name, None), "{name}");
        let file = format!(r"\Device\HarddiskVolume3\Apps\{name}");
        assert!(!check(&file, Some(false)) && !check(&file, Some(true)));
    }
    for unclear in ["", r"C:\a", "a/b", "a:b", "vmmemWSL\0"] {
        assert!(!check(unclear, Some(false)), "{unclear:?}");
    }
    let own = unsafe { GetCurrentProcess() };
    assert_eq!(has_peb(own, std::process::id()), Some(true));
    assert_eq!(has_peb(own, 4), None, "an answer about another process");
    assert!(matches!(image(std::process::id()), Image::Known { .. }));
}

/// Every process of this computer has to be told apart. With TL_TEST_VM=1 a
/// virtual machine has to be running, so the case cannot be missed.
#[test]
#[ignore = "needs administrator rights to open every process"]
fn elevated_no_process_of_this_computer_is_unknown() -> Result<()> {
    let mut machines = Vec::new();
    for (pid, parent, exe) in snapshot()?.into_iter().filter(|(pid, ..)| *pid > 4) {
        match image(pid) {
            Image::NoFile => {
                println!("no file: {exe} (PID {pid}), parent {parent}");
                assert!(origin_of(pid, &exe).is_none());
                if parent != 4 {
                    machines.push(exe);
                }
            }
            Image::Unreadable => {
                let known = origin_of(pid, &exe).is_some();
                println!("not readable: {exe} (PID {pid}), parent {parent}, known {known}");
                assert!(known || kernel_process(parent, &exe), "{exe} is unknown");
            }
            Image::Gone | Image::Known { .. } => {}
        }
    }
    if std::env::var_os("TL_TEST_VM").is_some() {
        assert!(
            machines.iter().any(|exe| exe.starts_with("vmmem")),
            "no virtual machine is running"
        );
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Relation {
    Covered,
    Other,
    Unknown,
}

/// Only such a name can be the 8.3 alias of a longer one.
fn short(name: &str) -> bool {
    let (base, extension) = name.rsplit_once('.').unwrap_or((name, ""));
    (1..=8).contains(&base.chars().count())
        && extension.chars().count() <= 3
        && !base.contains(['.', ' '])
}

fn text(id: &[u8]) -> String {
    let (units, _) = id.as_chunks::<2>();
    let units: Vec<_> = units.iter().copied().map(u16::from_le_bytes).collect();
    String::from_utf16_lossy(&units)
        .trim_end_matches('\0')
        .to_owned()
}

/// What is known about the 8.3 names a process was started with.
struct Start {
    created: Option<u64>,
    image: Vec<u8>,
    /// `\Device\HarddiskVolume3\`
    root: String,
    parts: Vec<Part>,
}

struct Part {
    name: String,
    /// Every long name it has stood for while the process was running.
    long: Vec<String>,
    /// The last of them is the one from the start.
    certain: bool,
}

impl Start {
    fn new(created: Option<u64>, image: &[u8]) -> Self {
        let text = text(image);
        // `\Device\HarddiskVolume3` has no alias.
        let at = text.match_indices('\\').nth(2).map_or(0, |(i, _)| i + 1);
        let (root, rest) = text.split_at(at);
        Self {
            created,
            image: image.to_vec(),
            root: root.to_owned(),
            parts: rest
                .split('\\')
                .map(|name| Part {
                    name: name.to_owned(),
                    long: Vec::new(),
                    certain: false,
                })
                .collect(),
        }
    }

    /// What is certain once stays so, whatever happens to the files later.
    /// `image` tells whether a path leads to the file of the process.
    fn learn(&mut self, names: &Names, image: impl Fn(&str) -> names::Image) {
        if self
            .parts
            .iter()
            .all(|p| p.certain || !p.name.contains('~'))
        {
            return;
        }
        let parts: Vec<_> = self.parts.iter().map(|p| p.name.as_str()).collect();
        let root = format!(r"\\?\GLOBALROOT{}", self.root);
        let found = names.resolve(&root, &parts, self.created, image);
        for (part, found) in self.parts.iter_mut().zip(found) {
            if let Some((name, certain)) = found.filter(|_| !part.certain) {
                part.add(&name);
                part.certain = certain;
            }
        }
    }
}

impl Part {
    fn add(&mut self, name: &str) {
        let name = lower(name);
        self.long.retain(|known| *known != name);
        self.long.push(name);
    }
}

/// Whether the rule applies to a process. The filters always compare long
/// names, but a process keeps the 8.3 names it was started with. `sure` is
/// false if it may be another process that got the same PID.
fn relation(rule: &Subject, start: &mut Start, sure: bool, names: &mut Names) -> Relation {
    if rule.covers(&start.image) {
        return Relation::Covered;
    }
    let (wanted, tree) = match rule {
        Subject::Path(id) => (text(id), false),
        Subject::Tree(id) => (text(id), true),
    };
    let Some(wanted) = wanted.strip_prefix(&start.root) else {
        return Relation::Other;
    };
    let wanted: Vec<_> = wanted.split('\\').collect();
    if start.parts.len() < wanted.len() || !tree && start.parts.len() != wanted.len() {
        return Relation::Other;
    }
    let mut doubt = false;
    for (i, name) in wanted.iter().enumerate() {
        let open = tree && i + 1 == wanted.len();
        let fits = |part: &str| part == *name || open && part.starts_with(name);
        if fits(&start.parts[i].name) {
            continue;
        }
        let alias = start.parts[i].name.contains('~');
        // An alias without `~` can only have been set by hand.
        if !alias && short(&start.parts[i].name) {
            let path: Vec<_> = start.parts[..=i].iter().map(|p| p.name.as_str()).collect();
            let root = format!(r"\\?\GLOBALROOT{}", start.root);
            if let Some(found) = names.get(&root, &path) {
                start.parts[i].add(&found.name);
            }
        }
        let part = &start.parts[i];
        let certain = sure && part.certain;
        if part.long.iter().any(|name| fits(name)) {
            doubt |= alias && !certain;
        } else if !certain && names::alias_of(&part.name, name, open) {
            // It may have been the wanted name before it changed hands.
            doubt = true;
        } else {
            return Relation::Other;
        }
    }
    if doubt {
        Relation::Unknown
    } else {
        Relation::Covered
    }
}

#[test]
fn short_names_are_compared_as_the_long_names_they_stand_for() {
    use Relation::*;
    let id = |path: &str| fold(path.encode_utf16());
    // The second value tells whether the name can have changed hands.
    let find = |root: &str, parts: &[&str]| {
        assert_eq!(root, r"\\?\GLOBALROOT\device\harddiskvolume3\");
        let (name, folder) = match parts.join("\\").as_str() {
            r"progra~1" => ("Program Files", 0),
            r"progra~1\long editor" => ("Long Editor", 0),
            r"progra~1\longed~1" => ("Long Editor", 0),
            r"progra~1\longed~2" => ("Long Edition", 0),
            // Taken over by a folder that also moved in an old file.
            r"progra~1\longed~3" => ("Long Editor Old", u64::MAX),
            r"progra~1\longed~3\longna~1.exe" => ("Long Name.exe", 0),
            r"progra~1\longed~3\longna~2.exe" => ("Long Nail.exe", 0),
            r"progra~1\longed~4" => ("Long Editor", u64::MAX),
            r"progra~1\viewer~1.2" => ("Viewer 5.6.2", 0),
            r"progra~1\other~1" => ("Other Program", u64::MAX),
            r"progra~1\longed~1\longna~1.exe" => ("Long Name.exe", 0),
            r"progra~1\longed~1\longna~2.exe" => ("Long Name 2.exe", u64::MAX),
            r"byhand" => ("Program Files", 0),
            r"byhand\longed~1" => ("Long Editor", 0),
            r"windows" => ("Windows", 0),
            _ => return None,
        };
        let name = name.to_owned();
        let own = u64::MAX;
        Some(names::Found { name, folder, own })
    };
    let tree = Subject::Tree(id(r"\Device\HarddiskVolume3\Program Files\Long Editor\"));
    let versions = Subject::Tree(id(r"\Device\HarddiskVolume3\Program Files\Viewer "));
    let exact = Subject::Path(id(
        "\\Device\\HarddiskVolume3\\Program Files\\Long Editor\\Long Name.exe\0",
    ));
    let check = |path: &str, sure: bool| {
        let image = id(&format!("\\Device\\HarddiskVolume3\\{path}\0"));
        let mut names = Names::new(&find);
        let mut start = Start::new(Some(now() - 10_000_000), &image);
        start.learn(&names, |_| names::Image::Unknown);
        [&tree, &versions, &exact].map(|rule| relation(rule, &mut start, sure, &mut names))
    };
    for (path, wanted) in [
        (
            r"Program Files\Long Editor\Long Name.exe",
            [Covered, Other, Covered],
        ),
        (r"PROGRA~1\LONGED~1\LONGNA~1.EXE", [Covered, Other, Covered]),
        (r"PROGRA~1\Long Editor\bin\a.exe", [Covered, Other, Other]),
        (r"PROGRA~1\VIEWER~1.2\a.exe", [Other, Covered, Other]),
        (r"BYHAND\LONGED~1\a.exe", [Covered, Other, Other]),
        // Somebody else has the name now, which says nothing about the past.
        (r"PROGRA~1\LONGED~1\LONGNA~2.EXE", [Covered, Other, Unknown]),
        (r"PROGRA~1\LONGED~3\a.exe", [Unknown, Other, Other]),
        (r"PROGRA~1\LONGED~4\a.exe", [Unknown, Other, Other]),
        // Below such a folder an old file proves nothing either.
        (r"PROGRA~1\LONGED~3\LONGNA~1.EXE", [Unknown, Other, Unknown]),
        (r"PROGRA~1\LONGED~3\LONGNA~2.EXE", [Unknown, Other, Unknown]),
        // Nobody has it any more.
        (r"PROGRA~1\LONGED~9\a.exe", [Unknown, Other, Other]),
        (r"PROGRA~1\LO12EF~1\a.exe", [Unknown, Other, Other]),
        (r"PROGRA~1\VIEWER~9.6\a.exe", [Other, Unknown, Other]),
        (r"PROGRA~1\LONGED~1\LONGNA~9.EXE", [Covered, Other, Unknown]),
        // Processes that have nothing to do with the rules.
        (r"PROGRA~1\LONGED~2\LONGNA~1.EXE", [Other, Other, Other]),
        (r"PROGRA~1\OTHER~1\LONGNA~1.EXE", [Other, Other, Other]),
        (r"PROGRA~1\GONE~1\LONGNA~1.EXE", [Other, Other, Other]),
        (r"PROGRA~1\LONGED~3\LONGNA~1.COM", [Unknown, Other, Other]),
        (r"PROGRA~1\removed\LONGNA~1.EXE", [Other, Other, Other]),
        (r"Windows\System32\svchost.exe", [Other, Other, Other]),
    ] {
        assert_eq!(check(path, true), wanted, "{path}");
    }
    // The PID may belong to another process by now.
    assert_eq!(
        check(r"PROGRA~1\LONGED~2\LONGNA~1.EXE", false),
        [Unknown, Other, Unknown]
    );
    // The same names on another disk.
    let other = id("\\Device\\HarddiskVolume4\\PROGRA~1\\LONGED~1\\a.exe\0");
    let mut names = Names::new(&|_, _| None);
    let mut start = Start::new(None, &other);
    start.learn(&names, |_| names::Image::Unknown);
    assert_eq!(relation(&tree, &mut start, true, &mut names), Other);
    assert!(short("longpr~1.exe") && short("windows"));
    for name in [
        "",
        "long name",
        "program.files",
        "a.b.c",
        "abcdefghi",
        ".exe",
    ] {
        assert!(!short(name), "{name}");
    }
}

#[test]
fn an_instance_stays_known_until_its_pid_belongs_to_another_one() {
    let id = |path: &str| fold(path.encode_utf16());
    let rule = Subject::Path(id("\\Device\\HarddiskVolume3\\Long Program.exe\0"));
    let image = id("\\Device\\HarddiskVolume3\\LONGPR~1.EXE\0");
    let at = |name: &'static str, folder: u64| {
        move |_: &str, _: &[&str]| {
            let name = name.to_owned();
            let own = u64::MAX;
            Some(names::Found { name, folder, own })
        }
    };
    let created = now() - 10_000_000;
    let mut known = Instances::default();
    let mut check = |pid, created: Option<u64>, find: names::Find| {
        let mut names = Names::new(find);
        let start = known.start(pid, created, &image);
        start.learn(&names, |_| names::Image::Unknown);
        relation(&rule, start, created.is_some(), &mut names)
    };
    let own = at("Long Program.exe", 0);
    let reused = at("Long Program Zeta.exe", u64::MAX);
    let gone = |_: &str, _: &[&str]| None;
    assert_eq!(check(100, Some(created), &own), Relation::Covered);
    assert_eq!(check(100, Some(created), &reused), Relation::Covered);
    assert_eq!(check(100, Some(created), &gone), Relation::Covered);
    // It cannot be opened any more, but nothing says that it has ended.
    assert_eq!(check(100, None, &reused), Relation::Unknown);
    assert_eq!(check(100, Some(created), &reused), Relation::Covered);
    // A new process with this PID, started by the program that has the name.
    let next = at("Long Program Zeta.exe", created);
    let later = created + 5_000_000;
    assert_eq!(check(100, Some(later), &next), Relation::Other);
    assert_eq!(check(100, Some(later), &gone), Relation::Other);
    // Without its creation time it may be yet another one.
    assert_eq!(check(100, None, &gone), Relation::Unknown);
    // Files that changed at the very start or in the future prove nothing.
    let early = at("Long Program Zeta.exe", created - 100_000);
    assert_eq!(check(200, Some(created), &early), Relation::Unknown);
    assert_eq!(check(300, Some(now() * 2), &next), Relation::Unknown);
}

/// The processes seen so far. A PID alone does not identify one of them, it is
/// used again after the process has ended.
#[derive(Default)]
pub(crate) struct Instances(HashMap<u32, Start>);

impl Instances {
    /// Without a creation time the start path has to tell instances apart.
    fn start(&mut self, pid: u32, created: Option<u64>, image: &[u8]) -> &mut Start {
        let same = |known: &Start| {
            known.image == image
                && (known.created == created || known.created.is_none() || created.is_none())
        };
        if !self.0.get(&pid).is_some_and(same) {
            self.0.insert(pid, Start::new(created, image));
        }
        let start = self.0.get_mut(&pid).expect("inserted above");
        start.created = start.created.or(created);
        start
    }
}

#[test]
fn a_process_that_just_started_is_not_from_the_future() {
    for _ in 0..30 {
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("--list")
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let after = now();
        let handle = HANDLE(std::os::windows::io::AsRawHandle::as_raw_handle(&child));
        let started = created(handle);
        child.wait().unwrap();
        assert!(started.unwrap() <= after);
    }
}

#[derive(Default)]
pub(crate) struct Waiting {
    pub apps: Vec<usize>,
    /// Which processes hold them up, for the user.
    pub note: String,
}

pub(crate) fn waiting(apps: &[crate::policy::App], known: &mut Instances) -> Result<Waiting> {
    Ok(describe(&holding(apps, known)?))
}

/// Names up to six processes of each kind.
fn describe(held: &BTreeMap<u32, Held>) -> Waiting {
    let mut waiting: Vec<_> = held.values().flat_map(|held| held.apps.clone()).collect();
    waiting.sort_unstable();
    waiting.dedup();
    let list = |wanted: bool| {
        let mut names: Vec<_> = held
            .iter()
            .filter(|(_, held)| held.certain == wanted)
            .map(|(pid, held)| format!("{} (PID {pid})", held.exe))
            .collect();
        let more = names.len().saturating_sub(6);
        names.truncate(6);
        let mut text = names.join("、");
        if more > 0 {
            text.push_str(&format!(" 等 {} 个进程", more + 6));
        }
        text
    };
    let (known, unknown) = (list(true), list(false));
    let mut note = String::new();
    if !known.is_empty() {
        note = format!("仍在运行：{known}。请全部退出，无法退出的后台服务可重启电脑解决。");
    }
    if !unknown.is_empty() {
        note.push_str(&format!(
            "无法确认是否为旧实例，保持阻断：{unknown}。请退出，或重启电脑，重启后自动解除等待。"
        ));
    }
    Waiting {
        apps: waiting,
        note,
    }
}

#[test]
fn the_text_names_six_processes_of_each_kind_and_counts_all() {
    let text = |certain: u32, unsure: u32| {
        let held = |exe: &str, app, certain| Held {
            apps: vec![app],
            exe: exe.into(),
            certain,
        };
        let old = (0..certain).map(|i| (100 + i, held("main.exe", 2, true)));
        // Their PIDs are lower, that must not take places from the others.
        let other = (0..unsure).map(|i| (10 + i, held("other", 0, false)));
        describe(&old.chain(other).collect())
    };
    let names = |exe: &str, first: u32, count: u32| {
        let names: Vec<_> = (first..first + count)
            .map(|pid| format!("{exe} (PID {pid})"))
            .collect();
        names.join("、")
    };
    let old =
        |list: &str| format!("仍在运行：{list}。请全部退出，无法退出的后台服务可重启电脑解决。");
    let unsure = |list: &str| {
        format!("无法确认是否为旧实例，保持阻断：{list}。请退出，或重启电脑，重启后自动解除等待。")
    };
    let six = names("main.exe", 100, 6);
    let none = text(0, 0);
    assert!(none.apps.is_empty() && none.note.is_empty());
    assert_eq!(text(1, 0).note, old("main.exe (PID 100)"));
    assert_eq!(text(6, 0).note, old(&six));
    assert_eq!(text(7, 0).note, old(&format!("{six} 等 7 个进程")));
    assert_eq!(text(8, 0).apps, [2]);
    // Each kind is counted on its own.
    let eight = old(&format!("{six} 等 8 个进程"));
    assert_eq!(text(8, 0).note, eight);
    assert_eq!(text(8, 1).note, eight.clone() + &unsure("other (PID 10)"));
    assert_eq!(text(8, 1).apps, [0, 2]);
    let nine = unsure(&format!("{} 等 9 个进程", names("other", 10, 6)));
    assert_eq!(text(0, 9).note, nine);
    assert_eq!(text(8, 9).note, eight + &nine);
}

/// A process that holds up at least one rule.
#[derive(Debug)]
pub(crate) struct Held {
    pub apps: Vec<usize>,
    exe: String,
    /// It is an old instance of the last of them, not just possibly one.
    certain: bool,
}

// A pre-existing socket cannot be made safe retroactively. Withhold the
// entire rule's permit until every instance predating its deny has exited.
pub(crate) fn holding(
    apps: &[crate::policy::App],
    known: &mut Instances,
) -> Result<BTreeMap<u32, Held>> {
    // After a restart (0) nothing can predate the persistent denies.
    let watched: Vec<_> = apps
        .iter()
        .enumerate()
        .filter_map(|(i, app)| {
            let since = app.blocked_at.filter(|&t| t != 0)?;
            Some((i, app, app.subject(), since))
        })
        .collect();
    let mut holding = BTreeMap::<u32, Held>::new();
    if watched.is_empty() {
        return Ok(holding);
    }
    let entries = snapshot()?;
    known
        .0
        .retain(|pid, _| entries.iter().any(|(id, ..)| id == pid));
    let mut names = Names::new(&names::find);
    let mut images = HashMap::new();
    for (index, app, subject, since) in watched {
        let key = lower(&app.path);
        for (pid, parent, exe) in entries.iter().filter(|(pid, ..)| *pid > 4) {
            let named = app.scope.is_some() || name(&key) == exe;
            if kernel_process(*parent, exe) || !named && !short(exe) {
                continue;
            }
            // The files that exist now say nothing about what is still running.
            // Only a process whose own image is known to be another one, or to
            // be younger than the rule, does not hold it up.
            let image = images.entry(*pid).or_insert_with(|| {
                let image = image(*pid);
                if let Image::Known {
                    origin, created, ..
                } = &image
                {
                    let start = known.start(*pid, Some(*created), origin);
                    start.learn(&names, |path| names::image(*pid, *created, path));
                }
                image
            });
            let certain = match image {
                Image::Gone | Image::NoFile => continue,
                Image::Known { created, .. } if *created > since => continue,
                Image::Known { path, .. } if app.covers(path) => true,
                Image::Known {
                    origin, created, ..
                } => {
                    let start = known.start(*pid, Some(*created), origin);
                    match relation(&subject, start, true, &mut names) {
                        Relation::Covered => true,
                        Relation::Other => continue,
                        Relation::Unknown => false,
                    }
                }
                Image::Unreadable => {
                    let id = origin_of(*pid, exe);
                    let other = match &id {
                        Some(id) => {
                            let start = known.start(*pid, None, id);
                            start.learn(&names, |_| names::Image::Unknown);
                            relation(&subject, start, false, &mut names) == Relation::Other
                        }
                        None => !named && !exe.contains('~'),
                    };
                    if other {
                        continue;
                    }
                    false
                }
            };
            let held = holding.entry(*pid).or_insert_with(|| Held {
                apps: Vec::new(),
                exe: exe.clone(),
                certain,
            });
            held.apps.push(index);
            held.certain = certain;
        }
    }
    Ok(holding)
}

// Match directory boundaries, not just EXE names. Keep third-party Store apps
// and browsers such as Edge while skipping Windows' packaged UI and hosts.
pub fn windows_root() -> String {
    lower(&std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into()))
}

pub fn system_app(path: &str, windows: &str) -> bool {
    let path = lower(path);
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
    /// Lowercase EXE names that match a listed path but could not be opened, or
    /// that a process was or may have been started from, though not shown.
    /// Such an application must not be reported as stopped.
    pub unreadable: Vec<String>,
}

/// `trees` holds the lowercase scope and rule path of rules that cover a folder.
pub fn list(paths: &[String], trees: &[(String, String)]) -> Result<Listing> {
    if paths.is_empty() {
        return Ok(Listing::default());
    }
    let entries = snapshot()?;
    let mut unreadable = std::collections::BTreeSet::new();
    // Match full paths first. Follow only children whose parent predates them.
    let mut found = HashMap::<u32, Process>::new();
    let targets: Vec<_> = paths.iter().map(|s| lower(s)).collect();
    loop {
        let before = found.len();
        for (pid, parent, exe) in &entries {
            if found.contains_key(pid) {
                continue;
            }
            let named = targets.iter().any(|p| name(p) == exe);
            let candidate = before == 0 && (named || exe.contains('~') && short(exe));
            let tree = before == 0 && !trees.is_empty() && *pid > 4;
            if !candidate && !tree && !found.contains_key(parent) {
                continue;
            }
            let image = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, *pid) }
                .map_err(anyhow::Error::from)
                .and_then(|h| {
                    let h = Handle(h);
                    let (path, created) = identity(h.0)?;
                    Ok((start_path(h.0, &path, created), path, created))
                });
            let (start, path, created) = match image {
                Ok(image) => image,
                Err(e) => {
                    if candidate && named && !exited(&e) {
                        unreadable.insert(exe.clone());
                    }
                    continue;
                }
            };
            let key = lower(&path);
            let protected = targets.contains(&key) || rule(trees, &key).is_some();
            if !protected {
                // An old instance whose file was moved, or a process whose 8.3
                // names changed hands. Showing it as one of the programs could
                // make the user end another one, but it may still be running.
                let start = start.map(|path| lower(&path));
                let paths = [Some(&key), start.as_ref()];
                let may_be = |wanted: &str, tree| {
                    let mut paths = paths.iter().flatten();
                    paths.any(|path| names::possible(wanted, tree, path))
                };
                let exact = targets.iter().filter(|path| may_be(path, false));
                let below = trees.iter().filter(|(scope, _)| may_be(scope, true));
                let doubtful = exact.chain(below.map(|(_, root)| root));
                unreadable.extend(doubtful.map(|path| name(path).to_owned()));
            }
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

fn rule<'a>(trees: &'a [(String, String)], key: &str) -> Option<&'a String> {
    let (_, root) = trees.iter().find(|(scope, _)| key.starts_with(scope))?;
    Some(root)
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
            .filter(|p| !p.protected && seen.insert(lower(&p.path)))
            .map(|p| p.path.as_str())
            .collect()
    }
}

/// Shared helpers appear under their actual running application. Fall back
/// to the saved group for standalone launches or after a parent exits.
pub fn monitor(
    processes: Vec<Process>,
    families: &Families,
    trees: &[(String, String)],
) -> Vec<ProcessGroup> {
    let mut owners = HashMap::new();
    for (root, members) in families {
        for member in members {
            owners.insert(lower(member), lower(root));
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
                let mut key = lower(&owner.path);
                if let Some(root) = rule(trees, &key) {
                    key.clone_from(root);
                }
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
                let image = lower(&p.path);
                let same_parent = p.protected
                    && by_pid
                        .get(&p.parent)
                        .is_some_and(|a| a.created <= p.created && lower(&a.path) == image);
                // After an update the main program has the same name elsewhere.
                let other = name(&image) != name(&key);
                (
                    !p.protected,
                    image != key,
                    other,
                    same_parent,
                    p.created,
                    p.pid,
                )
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
