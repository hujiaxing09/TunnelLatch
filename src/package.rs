//! The package name is obtained from the deployment database at enrollment.
//! Never watch installation folders or resolve a new path to grant access.
use anyhow::{Context, Result, ensure};
use std::{path::Path, slice};
use windows::{
    Win32::{
        Foundation::*,
        Security::{Authorization::*, *},
        Storage::Packaging::Appx::*,
    },
    core::{HSTRING, PWSTR},
};

pub const PREFIX: &str = "msix:";
const UNSUPPORTED: &str = "不支持跨版本保护。仅支持已注册且携带同一包身份的 MSIX 进程。普通 Win32 程序只能按精确路径保护，更新换路径后不受原规则保护。";

pub(crate) fn validate(pfn: &str) -> Result<()> {
    // This value is also interpolated into a quoted conditional ACE.
    ensure!(
        pfn.len() <= 64
            && pfn
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".-_".contains(&b))
            && unsafe { VerifyPackageFamilyName(&HSTRING::from(pfn)) }.is_ok(),
        "无效的 MSIX 包族名"
    );
    Ok(())
}

// Used only to reject ambiguities, including paths left behind by old packages.
pub(crate) fn folder(path: &str) -> Option<&str> {
    let mut parts = path.split('\\');
    parts.find(|s| s.eq_ignore_ascii_case("WindowsApps"))?;
    parts.next()
}

pub(crate) fn from_folder(full: &str) -> Option<String> {
    let mut buf = [0u16; 128];
    let mut n = buf.len() as u32;
    unsafe {
        PackageFamilyNameFromFullName(&HSTRING::from(full), &mut n, Some(PWSTR(buf.as_mut_ptr())))
    }
    .ok()
    .ok()?;
    String::from_utf16(&buf[..n as usize - 1]).ok()
}

pub fn resolve(path: &str) -> Result<String> {
    let app = crate::policy::App::resolve(path)?;
    let full = folder(&app.path).context(UNSUPPORTED)?;
    from_folder(full).context(UNSUPPORTED)?;
    let mut buf = vec![0u16; 32768];
    let mut n = buf.len() as u32;
    unsafe {
        GetStagedPackagePathByFullName(&HSTRING::from(full), &mut n, Some(PWSTR(buf.as_mut_ptr())))
    }
    .ok()
    .context(UNSUPPORTED)?;
    let root = String::from_utf16(&buf[..n as usize - 1])?;
    let registered = Path::new(&root)
        .file_name()
        .and_then(|f| f.to_str())
        .context(UNSUPPORTED)?;
    let dir = std::fs::canonicalize(&root).context(UNSUPPORTED)?;
    let image = std::fs::canonicalize(&app.path).context(UNSUPPORTED)?;
    ensure!(
        image.starts_with(dir) && registered.eq_ignore_ascii_case(full),
        UNSUPPORTED
    );
    let pfn = from_folder(registered).context(UNSUPPORTED)?;
    validate(&pfn)?;
    Ok(pfn)
}

pub(crate) fn process_family(h: HANDLE) -> Result<Option<String>> {
    let mut buf = [0u16; 128];
    let mut n = buf.len() as u32;
    let rc = unsafe { GetPackageFamilyName(h, &mut n, Some(PWSTR(buf.as_mut_ptr()))) };
    if rc == APPMODEL_ERROR_NO_PACKAGE {
        return Ok(None);
    }
    rc.ok()?;
    Ok(Some(String::from_utf16(&buf[..n as usize - 1])?))
}

pub(crate) fn descriptor(pfn: &str) -> Result<Vec<u8>> {
    validate(pfn)?;
    // Only this PFN. In particular, don't copy the firewall's additional
    // capability ACEs, which would also match unrelated packages.
    let sddl = format!(r#"O:SYG:SYD:(XA;;CC;;;WD;(WIN://SYSAPPID Contains "{pfn}"))"#);
    let mut sd = PSECURITY_DESCRIPTOR::default();
    let mut size = 0;
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            &HSTRING::from(sddl),
            SDDL_REVISION_1,
            &mut sd,
            Some(&mut size),
        )?;
        let bytes = slice::from_raw_parts(sd.0.cast::<u8>(), size as usize).to_vec();
        LocalFree(Some(HLOCAL(sd.0)));
        Ok(bytes)
    }
}

/// Only for validated self-relative security descriptors owned by BFE.
/// Recover the candidate and compare the entire regenerated descriptor.
pub(crate) unsafe fn read_descriptor(bytes: &[u8]) -> Result<String> {
    let mut s = PWSTR::null();
    let text = unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            PSECURITY_DESCRIPTOR(bytes.as_ptr().cast_mut().cast()),
            SDDL_REVISION_1,
            DACL_SECURITY_INFORMATION,
            &mut s,
            None,
        )?;
        let text = s.to_string();
        LocalFree(Some(HLOCAL(s.0.cast())));
        text?
    };
    let pfn = text.split('"').nth(1).context("包身份条件缺失")?;
    ensure!(descriptor(pfn)? == bytes, "包身份规则回读不一致");
    Ok(pfn.to_string())
}
