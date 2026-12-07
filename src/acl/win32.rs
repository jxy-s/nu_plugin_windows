use std::ffi::c_void;

use nu_protocol::{Span, Value, record};
use windows::Win32::Foundation::{
    ERROR_HANDLE_EOF, ERROR_SUCCESS, HANDLE, HLOCAL, INVALID_HANDLE_VALUE, LocalFree, WIN32_ERROR,
};
use windows::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertSidToStringSidW,
    GetNamedSecurityInfoW, GetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT, SE_OBJECT_TYPE,
    SE_REGISTRY_KEY, SE_SERVICE,
};
use windows::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACCESS_DENIED_ACE, ACE_HEADER, ACL, ACL_SIZE_INFORMATION,
    AclSizeInformation, CONTAINER_INHERIT_ACE, DACL_SECURITY_INFORMATION,
    GROUP_SECURITY_INFORMATION, GetAce, GetAclInformation, GetSecurityDescriptorControl,
    INHERIT_ONLY_ACE, INHERITED_ACE, LookupAccountSidW, NO_PROPAGATE_INHERIT_ACE,
    OBJECT_INHERIT_ACE, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SE_DACL_PROTECTED,
    SID_NAME_USE,
};
use windows::Win32::Storage::FileSystem::{
    FindClose, FindFirstStreamW, FindNextStreamW, FindStreamInfoStandard, WIN32_FIND_STREAM_DATA,
};
use windows::Win32::System::Registry::{
    HKEY, HKEY_CLASSES_ROOT, HKEY_CURRENT_CONFIG, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE,
    HKEY_USERS, REG_SAM_FLAGS, RegCloseKey, RegOpenKeyExW,
};
use windows::core::{PCWSTR, PWSTR};

use crate::win_util::{from_wide_slice, last_win32_error, to_wide};

/// RAII wrapper for Win32 `LocalAlloc`-allocated pointers freed with `LocalFree`.
struct LocalGuard(*mut c_void);

impl Drop for LocalGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = LocalFree(Some(HLOCAL(self.0)));
            }
        }
    }
}

/// RAII wrapper for `FindFirstStreamW` search handle.
struct FindHandle(HANDLE);

impl Drop for FindHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                let _ = FindClose(self.0);
            }
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub enum ObjectKind {
    File,
    Registry,
    Service,
}

impl ObjectKind {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.to_ascii_lowercase().as_str() {
            "file" | "dir" | "fs" => Ok(Self::File),
            "reg" | "registry" => Ok(Self::Registry),
            "svc" | "service" => Ok(Self::Service),
            other => Err(format!(
                "invalid --type '{other}'; expected 'file', 'reg', or 'service'"
            )),
        }
    }

    fn to_raw(self) -> SE_OBJECT_TYPE {
        match self {
            Self::File => SE_FILE_OBJECT,
            Self::Registry => SE_REGISTRY_KEY,
            Self::Service => SE_SERVICE,
        }
    }
}

#[derive(Debug, Clone)]
pub struct AceInfo {
    pub ace_type: &'static str,
    pub account: String,
    pub sid: String,
    pub mask: u32,
    pub rights: Vec<&'static str>,
    pub inherited: bool,
    pub inheritance: Vec<&'static str>,
}

#[derive(Debug, Clone)]
pub struct AclInfo {
    pub owner: Option<String>,
    pub owner_sid: Option<String>,
    pub group: Option<String>,
    pub group_sid: Option<String>,
    pub dacl_protected: bool,
    pub sddl: Option<String>,
    pub aces: Vec<AceInfo>,
}

#[derive(Debug, Clone)]
pub struct AdsEntry {
    pub stream: String,
    pub size: i64,
    pub is_default: bool,
}

pub fn sid_to_string(sid: PSID) -> Option<String> {
    if sid.is_invalid() {
        return None;
    }
    let mut ptr = PWSTR::null();
    unsafe {
        ConvertSidToStringSidW(sid, &mut ptr).ok()?;
    }
    let _guard = LocalGuard(ptr.0.cast::<c_void>());
    unsafe { ptr.to_string().ok() }
}

pub fn lookup_sid_account(sid: PSID) -> Option<String> {
    if sid.is_invalid() {
        return None;
    }
    let mut name_len = 0u32;
    let mut domain_len = 0u32;
    let mut use_type = SID_NAME_USE::default();

    let _ = unsafe {
        LookupAccountSidW(
            PCWSTR::null(),
            sid,
            None,
            &mut name_len,
            None,
            &mut domain_len,
            &mut use_type,
        )
    };
    if name_len == 0 {
        return None;
    }

    let mut name_buf = vec![0u16; name_len as usize];
    let mut domain_buf = vec![0u16; domain_len.max(1) as usize];
    unsafe {
        LookupAccountSidW(
            PCWSTR::null(),
            sid,
            Some(PWSTR(name_buf.as_mut_ptr())),
            &mut name_len,
            Some(PWSTR(domain_buf.as_mut_ptr())),
            &mut domain_len,
            &mut use_type,
        )
        .ok()?;
    }

    let name = from_wide_slice(&name_buf[..name_len as usize]);
    let domain = from_wide_slice(&domain_buf[..domain_len as usize]);
    if domain.is_empty() {
        Some(name)
    } else {
        Some(format!("{domain}\\{name}"))
    }
}

fn sd_to_sddl(sd: PSECURITY_DESCRIPTOR) -> Option<String> {
    let mut ptr = PWSTR::null();
    let mut len = 0u32;
    let info = OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
    unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            sd,
            SDDL_REVISION_1,
            info,
            &mut ptr,
            Some(&mut len),
        )
        .ok()?;
    }
    let _guard = LocalGuard(ptr.0.cast::<c_void>());
    unsafe { ptr.to_string().ok() }
}

fn decode_file_rights(mask: u32) -> Vec<&'static str> {
    const FULL: u32 = 0x001F_01FF;
    const MODIFY: u32 = 0x0013_01BF;
    const READ_EXEC: u32 = 0x0012_00A9;
    const READ: u32 = 0x0012_0089;
    const WRITE: u32 = 0x0010_0116;

    if (mask & FULL) == FULL || (mask & 0x1000_0000) != 0 {
        return vec!["full_control"];
    }

    let mut out = Vec::new();
    let mut rem = mask;

    if (rem & MODIFY) == MODIFY {
        out.push("modify");
        rem &= !MODIFY;
    } else {
        if (rem & READ_EXEC) == READ_EXEC {
            out.push("read_execute");
            rem &= !READ_EXEC;
        } else if (rem & READ) == READ {
            out.push("read");
            rem &= !READ;
        }
        if (rem & WRITE) == WRITE {
            out.push("write");
            rem &= !WRITE;
        }
    }

    // Emit any remaining individual rights outside the matched composite (e.g. WD/AD on C:\Windows\Tasks).
    let extras: &[(u32, &str)] = &[
        (0x8000_0000, "generic_read"),
        (0x4000_0000, "generic_write"),
        (0x2000_0000, "generic_execute"),
        (0x0000_0001, "read_data"),
        (0x0000_0002, "write_data"),
        (0x0000_0004, "append_data"),
        (0x0000_0008, "read_ea"),
        (0x0000_0010, "write_ea"),
        (0x0000_0020, "execute"),
        (0x0000_0040, "delete_child"),
        (0x0000_0080, "read_attributes"),
        (0x0000_0100, "write_attributes"),
        (0x0001_0000, "delete"),
        (0x0002_0000, "read_control"),
        (0x0004_0000, "write_dac"),
        (0x0008_0000, "write_owner"),
        (0x0010_0000, "synchronize"),
    ];
    for &(bit, name) in extras {
        if (rem & bit) != 0 {
            out.push(name);
            rem &= !bit;
        }
    }
    if out.is_empty() && mask != 0 {
        out.push("custom");
    }
    out
}

fn decode_inheritance(flags: u8) -> Vec<&'static str> {
    let mut out = Vec::new();
    let f = flags as u32;
    if (f & OBJECT_INHERIT_ACE.0) != 0 {
        out.push("object_inherit");
    }
    if (f & CONTAINER_INHERIT_ACE.0) != 0 {
        out.push("container_inherit");
    }
    if (f & NO_PROPAGATE_INHERIT_ACE.0) != 0 {
        out.push("no_propagate");
    }
    if (f & INHERIT_ONLY_ACE.0) != 0 {
        out.push("inherit_only");
    }
    out
}

struct RegHandleGuard(HKEY);

impl Drop for RegHandleGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = RegCloseKey(self.0);
            }
        }
    }
}

fn parse_reg_hive_and_subkey(target: &str) -> Option<(HKEY, &str)> {
    let trimmed = target.trim().trim_start_matches('\\');
    let (head, rest) = match trimmed.split_once('\\') {
        Some((h, r)) => (h, r),
        None => (trimmed, ""),
    };
    let hive = match head.trim_end_matches(':').to_ascii_uppercase().as_str() {
        "HKLM" | "HKEY_LOCAL_MACHINE" | "MACHINE" => HKEY_LOCAL_MACHINE,
        "HKCU" | "HKEY_CURRENT_USER" | "CURRENT_USER" => HKEY_CURRENT_USER,
        "HKCR" | "HKEY_CLASSES_ROOT" | "CLASSES_ROOT" => HKEY_CLASSES_ROOT,
        "HKU" | "HKEY_USERS" | "USERS" => HKEY_USERS,
        "HKCC" | "HKEY_CURRENT_CONFIG" | "CURRENT_CONFIG" => HKEY_CURRENT_CONFIG,
        _ => return None,
    };
    Some((hive, rest))
}

pub fn get_acl(target: &str, kind: ObjectKind) -> Result<AclInfo, WIN32_ERROR> {
    let mut owner_sid = PSID::default();
    let mut group_sid = PSID::default();
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut sd = PSECURITY_DESCRIPTOR::default();

    let sec_info =
        OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;

    let status = if matches!(kind, ObjectKind::Registry)
        && let Some((root, subkey)) = parse_reg_hive_and_subkey(target)
    {
        let subkey_wide = to_wide(subkey);
        let subkey_ptr = if subkey.is_empty() {
            PCWSTR::null()
        } else {
            PCWSTR(subkey_wide.as_ptr())
        };
        let mut hkey = HKEY::default();
        const READ_CONTROL_ACCESS: u32 = 0x0002_0000;
        let open_status = unsafe {
            RegOpenKeyExW(
                root,
                subkey_ptr,
                Some(0),
                REG_SAM_FLAGS(READ_CONTROL_ACCESS),
                &mut hkey,
            )
        };
        if open_status != ERROR_SUCCESS {
            return Err(open_status);
        }
        let _reg_guard = RegHandleGuard(hkey);
        unsafe {
            GetSecurityInfo(
                HANDLE(hkey.0),
                SE_REGISTRY_KEY,
                sec_info,
                Some(&mut owner_sid),
                Some(&mut group_sid),
                Some(&mut dacl),
                None,
                Some(&mut sd),
            )
        }
    } else {
        let wide = to_wide(target);
        unsafe {
            GetNamedSecurityInfoW(
                PCWSTR(wide.as_ptr()),
                kind.to_raw(),
                sec_info,
                Some(&mut owner_sid),
                Some(&mut group_sid),
                Some(&mut dacl),
                None,
                &mut sd,
            )
        }
    };
    if status != ERROR_SUCCESS {
        return Err(status);
    }
    let _sd_guard = LocalGuard(sd.0);

    let owner_sid_str = sid_to_string(owner_sid);
    let owner = lookup_sid_account(owner_sid).or_else(|| owner_sid_str.clone());
    let group_sid_str = sid_to_string(group_sid);
    let group = lookup_sid_account(group_sid).or_else(|| group_sid_str.clone());
    let sddl = sd_to_sddl(sd);

    let mut control = 0u16;
    let mut revision = 0u32;
    let dacl_protected = unsafe {
        GetSecurityDescriptorControl(sd, &mut control, &mut revision)
            .map(|_| (control & SE_DACL_PROTECTED.0) != 0)
            .unwrap_or(false)
    };

    let mut aces = Vec::new();
    if !dacl.is_null() {
        let mut size_info = ACL_SIZE_INFORMATION::default();
        let got_info = unsafe {
            GetAclInformation(
                dacl,
                (&mut size_info as *mut ACL_SIZE_INFORMATION).cast::<c_void>(),
                std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
                AclSizeInformation,
            )
            .is_ok()
        };

        if got_info {
            for i in 0..size_info.AceCount {
                let mut ace_ptr: *mut c_void = std::ptr::null_mut();
                if unsafe { GetAce(dacl, i, &mut ace_ptr) }.is_err() || ace_ptr.is_null() {
                    continue;
                }
                let header = unsafe { &*ace_ptr.cast::<ACE_HEADER>() };
                let inherited = (header.AceFlags as u32 & INHERITED_ACE.0) != 0;
                let inheritance = decode_inheritance(header.AceFlags);

                // ACCESS_ALLOWED_ACE_TYPE = 0, ACCESS_DENIED_ACE_TYPE = 1
                let (ace_type, mask, sid_ptr) = match header.AceType {
                    0 => {
                        let ace = unsafe { &*ace_ptr.cast::<ACCESS_ALLOWED_ACE>() };
                        let sid =
                            PSID((&ace.SidStart as *const u32).cast::<c_void>() as *mut c_void);
                        ("allow", ace.Mask, sid)
                    }
                    1 => {
                        let ace = unsafe { &*ace_ptr.cast::<ACCESS_DENIED_ACE>() };
                        let sid =
                            PSID((&ace.SidStart as *const u32).cast::<c_void>() as *mut c_void);
                        ("deny", ace.Mask, sid)
                    }
                    _ => continue,
                };

                let sid_str = sid_to_string(sid_ptr).unwrap_or_default();
                let account = lookup_sid_account(sid_ptr).unwrap_or_else(|| sid_str.clone());
                let rights = match kind {
                    ObjectKind::File => decode_file_rights(mask),
                    _ => Vec::new(),
                };

                aces.push(AceInfo {
                    ace_type,
                    account,
                    sid: sid_str,
                    mask,
                    rights,
                    inherited,
                    inheritance,
                });
            }
        }
    }

    Ok(AclInfo {
        owner,
        owner_sid: owner_sid_str,
        group,
        group_sid: group_sid_str,
        dacl_protected,
        sddl,
        aces,
    })
}

pub fn list_ads(path: &str) -> Result<Vec<AdsEntry>, WIN32_ERROR> {
    let wide = to_wide(path);
    let mut data = WIN32_FIND_STREAM_DATA::default();
    let handle = unsafe {
        FindFirstStreamW(
            PCWSTR(wide.as_ptr()),
            FindStreamInfoStandard,
            (&mut data as *mut WIN32_FIND_STREAM_DATA).cast::<c_void>(),
            Some(0),
        )
    };

    let handle = match handle {
        Ok(h) if h != INVALID_HANDLE_VALUE => h,
        Ok(_) => return Err(last_win32_error()),
        Err(_) => {
            let err = last_win32_error();
            if err == ERROR_HANDLE_EOF {
                return Ok(Vec::new());
            }
            return Err(err);
        }
    };
    let _guard = FindHandle(handle);

    let mut entries = Vec::new();
    loop {
        let stream = from_wide_slice(&data.cStreamName);
        let is_default = stream == "::$DATA";
        entries.push(AdsEntry {
            stream,
            size: data.StreamSize,
            is_default,
        });

        let next = unsafe {
            FindNextStreamW(
                handle,
                (&mut data as *mut WIN32_FIND_STREAM_DATA).cast::<c_void>(),
            )
        };
        if next.is_err() {
            let err = last_win32_error();
            if err == ERROR_HANDLE_EOF {
                break;
            }
            return Err(err);
        }
    }

    Ok(entries)
}

impl AclInfo {
    pub fn to_nu_value(&self, span: Span) -> Value {
        let opt_str = |o: &Option<String>| match o {
            Some(s) => Value::string(s.clone(), span),
            None => Value::nothing(span),
        };

        let ace_rows: Vec<Value> = self
            .aces
            .iter()
            .map(|a| {
                let rights: Vec<Value> = a.rights.iter().map(|&r| Value::string(r, span)).collect();
                let inh: Vec<Value> = a
                    .inheritance
                    .iter()
                    .map(|&f| Value::string(f, span))
                    .collect();
                Value::record(
                    record! {
                        "type" => Value::string(a.ace_type, span),
                        "account" => Value::string(a.account.clone(), span),
                        "sid" => Value::string(a.sid.clone(), span),
                        "mask" => Value::string(format!("{:#010X}", a.mask), span),
                        "rights" => Value::list(rights, span),
                        "inherited" => Value::bool(a.inherited, span),
                        "inheritance" => Value::list(inh, span),
                    },
                    span,
                )
            })
            .collect();

        Value::record(
            record! {
                "owner" => opt_str(&self.owner),
                "owner_sid" => opt_str(&self.owner_sid),
                "group" => opt_str(&self.group),
                "group_sid" => opt_str(&self.group_sid),
                "dacl_protected" => Value::bool(self.dacl_protected, span),
                "sddl" => opt_str(&self.sddl),
                "aces" => Value::list(ace_rows, span),
            },
            span,
        )
    }
}
