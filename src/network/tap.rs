//! A TAP adapter looks like Ethernet to IP Helper. Only accept the GUIDs
//! reported by present devices bound to the TAP-Windows driver service.
use windows::{
    Win32::{Devices::DeviceAndDriverInstallation::*, System::Registry::*},
    core::{PCWSTR, w},
};

struct DeviceKey(HKEY);
impl Drop for DeviceKey {
    fn drop(&mut self) {
        unsafe {
            let _ = RegCloseKey(self.0);
        }
    }
}

impl DeviceKey {
    fn string(&self, name: PCWSTR) -> Option<String> {
        let mut buf = [0u16; 128];
        let mut bytes = size_of_val(&buf) as u32;
        unsafe {
            RegGetValueW(
                self.0,
                PCWSTR::null(),
                name,
                RRF_RT_REG_SZ,
                None,
                Some(buf.as_mut_ptr().cast()),
                Some(&mut bytes),
            )
            .ok()
            .ok()?;
        }
        let (end, value) = buf.get(..bytes as usize / 2)?.split_last()?;
        if !bytes.is_multiple_of(2) || *end != 0 || value.contains(&0) {
            return None;
        }
        String::from_utf16(value).ok()
    }
}

fn instance_id(id: &str) -> Option<String> {
    let mut node = 0;
    let mut key = HKEY::default();
    unsafe {
        if CM_Locate_DevNodeW(
            &mut node,
            &windows::core::HSTRING::from(id),
            CM_LOCATE_DEVNODE_NORMAL,
        ) != CR_SUCCESS
            || CM_Open_DevNode_Key(
                node,
                KEY_QUERY_VALUE.0,
                0,
                RegDisposition_OpenExisting,
                &mut key,
                CM_REGISTRY_SOFTWARE,
            ) != CR_SUCCESS
        {
            return None;
        }
    }
    let key = DeviceKey(key);
    let component = key.string(w!("ComponentId"))?;
    if !component.eq_ignore_ascii_case("tap0901")
        && !component.eq_ignore_ascii_case(r"root\tap0901")
    {
        return None;
    }
    let guid = key.string(w!("NetCfgInstanceId"))?;
    Some(guid.strip_prefix('{')?.strip_suffix('}')?.to_owned())
}

pub(super) fn present() -> Vec<String> {
    let flags =
        CM_GETIDLIST_FILTER_SERVICE | CM_GETIDLIST_FILTER_PRESENT | CM_GETIDLIST_DONOTGENERATE;
    let service = w!("tap0901");
    let mut len = 0;
    let mut ids;
    unsafe {
        if CM_Get_Device_ID_List_SizeW(&mut len, service, flags) != CR_SUCCESS
            || !(2..=1_048_576).contains(&len)
        {
            return vec![];
        }
        ids = vec![0u16; len as usize];
        if CM_Get_Device_ID_ListW(service, &mut ids, flags) != CR_SUCCESS {
            return vec![];
        }
    }
    ids.split(|&unit| unit == 0)
        .take_while(|id| !id.is_empty())
        .filter_map(|id| instance_id(&String::from_utf16(id).ok()?))
        .collect()
}
