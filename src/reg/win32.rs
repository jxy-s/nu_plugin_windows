use nu_protocol::{Span, Value};
use windows::Win32::Foundation::{
    ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS, FILETIME, WIN32_ERROR,
};
use windows::Win32::System::Registry::{
    HKEY, HKEY_CLASSES_ROOT, HKEY_CURRENT_CONFIG, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE,
    HKEY_USERS, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY, REG_BINARY, REG_DWORD,
    REG_DWORD_BIG_ENDIAN, REG_EXPAND_SZ, REG_LINK, REG_MULTI_SZ, REG_NONE, REG_OPTION_NON_VOLATILE,
    REG_QWORD, REG_SAM_FLAGS, REG_SZ, REG_VALUE_TYPE, RegCloseKey, RegCreateKeyExW,
    RegDeleteKeyExW, RegDeleteTreeW, RegDeleteValueW, RegEnumKeyExW, RegEnumValueW, RegOpenKeyExW,
    RegQueryInfoKeyW, RegQueryValueExW, RegSetValueExW,
};
use windows::core::{PCWSTR, PWSTR};

use crate::win_util::{from_wide_slice, to_wide};

pub const ROOT_HIVES: &[(&str, &str, HKEY)] = &[
    ("HKLM", "HKEY_LOCAL_MACHINE", HKEY_LOCAL_MACHINE),
    ("HKCU", "HKEY_CURRENT_USER", HKEY_CURRENT_USER),
    ("HKCR", "HKEY_CLASSES_ROOT", HKEY_CLASSES_ROOT),
    ("HKU", "HKEY_USERS", HKEY_USERS),
    ("HKCC", "HKEY_CURRENT_CONFIG", HKEY_CURRENT_CONFIG),
];

/// Registry view selector for WOW64 redirection.
#[derive(Debug, Clone, Copy, Default)]
pub enum RegView {
    #[default]
    Default,
    Wow64_32,
    Wow64_64,
}

impl RegView {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "32" => Ok(Self::Wow64_32),
            "64" => Ok(Self::Wow64_64),
            other => Err(format!(
                "invalid registry view '{other}'; expected '32' or '64'"
            )),
        }
    }

    pub fn sam_flags(self) -> REG_SAM_FLAGS {
        match self {
            Self::Default => REG_SAM_FLAGS(0),
            Self::Wow64_32 => KEY_WOW64_32KEY,
            Self::Wow64_64 => KEY_WOW64_64KEY,
        }
    }
}

/// Parsed registry path split into its predefined hive and normalized subkey path.
#[derive(Debug, Clone)]
pub struct ParsedRegPath {
    pub hive: HKEY,
    pub hive_name: &'static str,
    pub subkey: String,
}

impl ParsedRegPath {
    /// Parse paths like `HKLM\SOFTWARE\Microsoft`, `HKLM:\SOFTWARE`, or `HKEY_LOCAL_MACHINE`.
    /// Forward slashes are preserved because registry key names can legitimately contain `/`
    /// (e.g. `Content Type\application/json` or `Ciphers\RC4 128/128`).
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim().trim_start_matches('\\');
        if trimmed.is_empty() {
            return Err("registry path cannot be empty".into());
        }

        let (head, rest) = match trimmed.split_once('\\') {
            Some((h, r)) => (h, r.trim_matches('\\')),
            None => (trimmed, ""),
        };

        // Strip trailing ':' to accept PowerShell-style hive prefixes like `HKLM:\SOFTWARE`.
        let hive_token = head.trim_end_matches(':');
        for &(short, long, hkey) in ROOT_HIVES {
            if hive_token.eq_ignore_ascii_case(short) || hive_token.eq_ignore_ascii_case(long) {
                return Ok(Self {
                    hive: hkey,
                    hive_name: short,
                    subkey: rest.to_string(),
                });
            }
        }

        Err(format!(
            "unknown registry hive '{hive_token}'; expected one of HKLM, HKCU, HKCR, HKU, HKCC"
        ))
    }

    pub fn display_path(&self) -> String {
        if self.subkey.is_empty() {
            self.hive_name.to_string()
        } else {
            format!("{}\\{}", self.hive_name, self.subkey)
        }
    }

    pub fn join(&self, child: &str) -> Self {
        let subkey = if self.subkey.is_empty() {
            child.to_string()
        } else {
            format!("{}\\{child}", self.subkey)
        };
        Self {
            hive: self.hive,
            hive_name: self.hive_name,
            subkey,
        }
    }
}

/// RAII wrapper around a Win32 `HKEY`. Predefined root hives are not closed on drop.
pub struct RegKey {
    handle: HKEY,
    owned: bool,
}

impl Drop for RegKey {
    fn drop(&mut self) {
        if self.owned {
            unsafe {
                let _ = RegCloseKey(self.handle);
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct SubkeyEntry {
    pub name: String,
    pub modified: FILETIME,
}

#[derive(Debug, Clone)]
pub struct ValueEntry {
    pub name: String,
    pub kind: RegValueKind,
    pub data: RegValueData,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegValueKind {
    Sz,
    ExpandSz,
    Binary,
    Dword,
    DwordBigEndian,
    Link,
    MultiSz,
    Qword,
    None,
    Other(u32),
}

impl RegValueKind {
    pub fn from_raw(raw: REG_VALUE_TYPE) -> Self {
        match raw {
            REG_SZ => Self::Sz,
            REG_EXPAND_SZ => Self::ExpandSz,
            REG_BINARY => Self::Binary,
            REG_DWORD => Self::Dword,
            REG_DWORD_BIG_ENDIAN => Self::DwordBigEndian,
            REG_LINK => Self::Link,
            REG_MULTI_SZ => Self::MultiSz,
            REG_QWORD => Self::Qword,
            REG_NONE => Self::None,
            other => Self::Other(other.0),
        }
    }

    pub fn to_raw(self) -> REG_VALUE_TYPE {
        match self {
            Self::Sz => REG_SZ,
            Self::ExpandSz => REG_EXPAND_SZ,
            Self::Binary => REG_BINARY,
            Self::Dword => REG_DWORD,
            Self::DwordBigEndian => REG_DWORD_BIG_ENDIAN,
            Self::Link => REG_LINK,
            Self::MultiSz => REG_MULTI_SZ,
            Self::Qword => REG_QWORD,
            Self::None => REG_NONE,
            Self::Other(v) => REG_VALUE_TYPE(v),
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s.to_ascii_lowercase().as_str() {
            "sz" | "reg_sz" | "string" => Ok(Self::Sz),
            "expand_sz" | "reg_expand_sz" | "expand" => Ok(Self::ExpandSz),
            "binary" | "reg_binary" | "bin" => Ok(Self::Binary),
            "dword" | "reg_dword" => Ok(Self::Dword),
            "qword" | "reg_qword" => Ok(Self::Qword),
            "multi_sz" | "reg_multi_sz" | "multi" => Ok(Self::MultiSz),
            "none" | "reg_none" => Ok(Self::None),
            other => Err(format!(
                "unknown registry value type '{other}'; expected sz, expand_sz, dword, qword, binary, multi_sz, or none"
            )),
        }
    }

    pub fn as_str(self) -> String {
        match self {
            Self::Sz => "REG_SZ".into(),
            Self::ExpandSz => "REG_EXPAND_SZ".into(),
            Self::Binary => "REG_BINARY".into(),
            Self::Dword => "REG_DWORD".into(),
            Self::DwordBigEndian => "REG_DWORD_BIG_ENDIAN".into(),
            Self::Link => "REG_LINK".into(),
            Self::MultiSz => "REG_MULTI_SZ".into(),
            Self::Qword => "REG_QWORD".into(),
            Self::None => "REG_NONE".into(),
            Self::Other(v) => format!("REG_UNKNOWN({v})"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegValueData {
    Sz(String),
    ExpandSz(String),
    Dword(u32),
    Qword(u64),
    Binary(Vec<u8>),
    Link(String),
    MultiSz(Vec<String>),
    None(Vec<u8>),
    Raw(u32, Vec<u8>),
}

impl RegValueData {
    pub fn decode(kind: RegValueKind, bytes: &[u8]) -> Self {
        match kind {
            RegValueKind::Sz => Self::Sz(decode_utf16_le(bytes)),
            RegValueKind::ExpandSz => Self::ExpandSz(decode_utf16_le(bytes)),
            RegValueKind::Dword => {
                if bytes.len() >= 4 {
                    Self::Dword(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
                } else {
                    Self::Binary(bytes.to_vec())
                }
            }
            RegValueKind::DwordBigEndian => {
                if bytes.len() >= 4 {
                    Self::Dword(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
                } else {
                    Self::Binary(bytes.to_vec())
                }
            }
            RegValueKind::Qword => {
                if bytes.len() >= 8 {
                    Self::Qword(u64::from_le_bytes([
                        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6],
                        bytes[7],
                    ]))
                } else {
                    Self::Binary(bytes.to_vec())
                }
            }
            RegValueKind::MultiSz => Self::MultiSz(decode_multi_sz(bytes)),
            RegValueKind::Binary => Self::Binary(bytes.to_vec()),
            RegValueKind::Link => Self::Link(decode_utf16_le(bytes)),
            RegValueKind::None => Self::None(bytes.to_vec()),
            RegValueKind::Other(raw) => Self::Raw(raw, bytes.to_vec()),
        }
    }

    pub fn kind(&self) -> RegValueKind {
        match self {
            Self::Sz(_) => RegValueKind::Sz,
            Self::ExpandSz(_) => RegValueKind::ExpandSz,
            Self::Dword(_) => RegValueKind::Dword,
            Self::Qword(_) => RegValueKind::Qword,
            Self::Binary(_) => RegValueKind::Binary,
            Self::Link(_) => RegValueKind::Link,
            Self::MultiSz(_) => RegValueKind::MultiSz,
            Self::None(_) => RegValueKind::None,
            Self::Raw(raw, _) => RegValueKind::Other(*raw),
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            Self::Sz(s) | Self::ExpandSz(s) | Self::Link(s) => encode_wide_bytes(&to_wide(s)),
            Self::Dword(v) => v.to_le_bytes().to_vec(),
            Self::Qword(v) => v.to_le_bytes().to_vec(),
            Self::Binary(b) | Self::None(b) | Self::Raw(_, b) => b.clone(),
            Self::MultiSz(items) => {
                let mut wide = Vec::new();
                for item in items {
                    wide.extend(item.encode_utf16());
                    wide.push(0);
                }
                if wide.is_empty() {
                    wide.push(0);
                }
                wide.push(0);
                encode_wide_bytes(&wide)
            }
        }
    }

    pub fn to_nu_value(&self, span: Span) -> Value {
        match self {
            Self::Sz(s) | Self::ExpandSz(s) | Self::Link(s) => Value::string(s.clone(), span),
            Self::Dword(v) => Value::int(*v as i64, span),
            Self::Qword(v) => Value::int(*v as i64, span),
            Self::Binary(b) | Self::Raw(_, b) => Value::binary(b.clone(), span),
            Self::MultiSz(items) => {
                let vals = items
                    .iter()
                    .map(|s| Value::string(s.clone(), span))
                    .collect();
                Value::list(vals, span)
            }
            Self::None(b) => {
                if b.is_empty() {
                    Value::nothing(span)
                } else {
                    Value::binary(b.clone(), span)
                }
            }
        }
    }

    /// Return searchable text if this value is string-like (`REG_SZ`, `REG_EXPAND_SZ`, `REG_LINK`, `REG_MULTI_SZ`).
    pub fn searchable_text(&self) -> Option<String> {
        match self {
            Self::Sz(s) | Self::ExpandSz(s) | Self::Link(s) => Some(s.clone()),
            Self::MultiSz(items) => Some(items.join("\n")),
            _ => None,
        }
    }
}

fn decode_utf16_le(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    from_wide_slice(&units)
}

fn decode_multi_sz(bytes: &[u8]) -> Vec<String> {
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();

    let mut result = Vec::new();
    for part in units.split(|&c| c == 0) {
        if part.is_empty() {
            break;
        }
        result.push(String::from_utf16_lossy(part));
    }
    result
}

fn encode_wide_bytes(wide: &[u16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(wide.len() * 2);
    for &u in wide {
        out.extend_from_slice(&u.to_le_bytes());
    }
    out
}

impl RegKey {
    pub fn open(
        path: &ParsedRegPath,
        access: REG_SAM_FLAGS,
        view: RegView,
    ) -> Result<Self, WIN32_ERROR> {
        if path.subkey.is_empty() {
            return Ok(Self {
                handle: path.hive,
                owned: false,
            });
        }

        let wide = to_wide(&path.subkey);
        let mut handle = HKEY::default();
        let sam = access | view.sam_flags();
        let status =
            unsafe { RegOpenKeyExW(path.hive, PCWSTR(wide.as_ptr()), Some(0), sam, &mut handle) };
        if status != ERROR_SUCCESS {
            return Err(status);
        }
        Ok(Self {
            handle,
            owned: true,
        })
    }

    pub fn create(
        path: &ParsedRegPath,
        access: REG_SAM_FLAGS,
        view: RegView,
    ) -> Result<Self, WIN32_ERROR> {
        if path.subkey.is_empty() {
            return Ok(Self {
                handle: path.hive,
                owned: false,
            });
        }

        let wide = to_wide(&path.subkey);
        let mut handle = HKEY::default();
        let sam = access | view.sam_flags();
        let status = unsafe {
            RegCreateKeyExW(
                path.hive,
                PCWSTR(wide.as_ptr()),
                Some(0),
                PCWSTR::null(),
                REG_OPTION_NON_VOLATILE,
                sam,
                None,
                &mut handle,
                None,
            )
        };
        if status != ERROR_SUCCESS {
            return Err(status);
        }
        Ok(Self {
            handle,
            owned: true,
        })
    }

    pub fn enum_subkeys(&self) -> Result<Vec<SubkeyEntry>, WIN32_ERROR> {
        let mut subkey_count = 0u32;
        let mut max_subkey_len = 0u32;
        let status = unsafe {
            RegQueryInfoKeyW(
                self.handle,
                None,
                None,
                None,
                Some(&mut subkey_count),
                Some(&mut max_subkey_len),
                None,
                None,
                None,
                None,
                None,
                None,
            )
        };
        if status != ERROR_SUCCESS {
            return Err(status);
        }

        let buf_len = (max_subkey_len as usize).saturating_add(2).max(256);
        let mut name_buf = vec![0u16; buf_len];
        let mut entries = Vec::with_capacity(subkey_count as usize);

        let mut index = 0u32;
        loop {
            let mut len = name_buf.len() as u32;
            let mut modified = FILETIME::default();
            let status = unsafe {
                RegEnumKeyExW(
                    self.handle,
                    index,
                    Some(PWSTR(name_buf.as_mut_ptr())),
                    &mut len,
                    None,
                    None,
                    None,
                    Some(&mut modified),
                )
            };
            if status == ERROR_NO_MORE_ITEMS {
                break;
            }
            if status == ERROR_MORE_DATA {
                name_buf.resize(name_buf.len() * 2, 0);
                continue;
            }
            if status != ERROR_SUCCESS {
                return Err(status);
            }

            entries.push(SubkeyEntry {
                name: String::from_utf16_lossy(&name_buf[..len as usize]),
                modified,
            });
            index += 1;
        }

        Ok(entries)
    }

    pub fn enum_values(&self) -> Result<Vec<ValueEntry>, WIN32_ERROR> {
        let mut value_count = 0u32;
        let mut max_name_len = 0u32;
        let mut max_data_len = 0u32;
        let status = unsafe {
            RegQueryInfoKeyW(
                self.handle,
                None,
                None,
                None,
                None,
                None,
                None,
                Some(&mut value_count),
                Some(&mut max_name_len),
                Some(&mut max_data_len),
                None,
                None,
            )
        };
        if status != ERROR_SUCCESS {
            return Err(status);
        }

        let name_cap = (max_name_len as usize).saturating_add(2).max(256);
        let data_cap = (max_data_len as usize).saturating_add(4).max(256);
        let mut name_buf = vec![0u16; name_cap];
        let mut data_buf = vec![0u8; data_cap];
        let mut entries = Vec::with_capacity(value_count as usize);

        let mut index = 0u32;
        loop {
            let mut name_len = name_buf.len() as u32;
            let mut data_len = data_buf.len() as u32;
            let mut raw_type = 0u32;
            let status = unsafe {
                RegEnumValueW(
                    self.handle,
                    index,
                    Some(PWSTR(name_buf.as_mut_ptr())),
                    &mut name_len,
                    None,
                    Some(&mut raw_type),
                    Some(data_buf.as_mut_ptr()),
                    Some(&mut data_len),
                )
            };
            if status == ERROR_NO_MORE_ITEMS {
                break;
            }
            if status == ERROR_MORE_DATA {
                if data_len as usize > data_buf.len() {
                    data_buf.resize(data_len as usize + 4, 0);
                } else {
                    name_buf.resize(name_buf.len() * 2, 0);
                }
                continue;
            }
            if status != ERROR_SUCCESS {
                return Err(status);
            }

            let kind = RegValueKind::from_raw(REG_VALUE_TYPE(raw_type));
            let data = RegValueData::decode(kind, &data_buf[..data_len as usize]);
            entries.push(ValueEntry {
                name: String::from_utf16_lossy(&name_buf[..name_len as usize]),
                kind,
                data,
            });
            index += 1;
        }

        Ok(entries)
    }

    pub fn get_value(&self, name: &str) -> Result<ValueEntry, WIN32_ERROR> {
        let wide_name = to_wide(name);
        let name_ptr = if name.is_empty() {
            PCWSTR::null()
        } else {
            PCWSTR(wide_name.as_ptr())
        };

        let mut raw_type = REG_VALUE_TYPE(0);
        let mut data_len = 0u32;
        let status = unsafe {
            RegQueryValueExW(
                self.handle,
                name_ptr,
                None,
                Some(&mut raw_type),
                None,
                Some(&mut data_len),
            )
        };
        if status != ERROR_SUCCESS {
            return Err(status);
        }

        let mut data_buf = vec![0u8; data_len as usize];
        loop {
            let mut len = data_buf.len() as u32;
            let status = unsafe {
                RegQueryValueExW(
                    self.handle,
                    name_ptr,
                    None,
                    Some(&mut raw_type),
                    Some(data_buf.as_mut_ptr()),
                    Some(&mut len),
                )
            };
            if status == ERROR_MORE_DATA {
                data_buf.resize(len as usize, 0);
                continue;
            }
            if status != ERROR_SUCCESS {
                return Err(status);
            }
            data_buf.truncate(len as usize);
            break;
        }

        let kind = RegValueKind::from_raw(raw_type);
        let data = RegValueData::decode(kind, &data_buf);
        Ok(ValueEntry {
            name: name.to_string(),
            kind,
            data,
        })
    }

    pub fn set_value(&self, name: &str, data: &RegValueData) -> Result<(), WIN32_ERROR> {
        let wide_name = to_wide(name);
        let name_ptr = if name.is_empty() {
            PCWSTR::null()
        } else {
            PCWSTR(wide_name.as_ptr())
        };
        let bytes = data.to_bytes();
        let status = unsafe {
            RegSetValueExW(
                self.handle,
                name_ptr,
                Some(0),
                data.kind().to_raw(),
                Some(&bytes),
            )
        };
        if status != ERROR_SUCCESS {
            return Err(status);
        }
        Ok(())
    }

    pub fn delete_value(&self, name: &str) -> Result<(), WIN32_ERROR> {
        let wide_name = to_wide(name);
        let name_ptr = if name.is_empty() {
            PCWSTR::null()
        } else {
            PCWSTR(wide_name.as_ptr())
        };
        let status = unsafe { RegDeleteValueW(self.handle, name_ptr) };
        if status != ERROR_SUCCESS {
            return Err(status);
        }
        Ok(())
    }
}

pub fn delete_key(path: &ParsedRegPath, recursive: bool, view: RegView) -> Result<(), WIN32_ERROR> {
    if path.subkey.is_empty() {
        return Err(windows::Win32::Foundation::ERROR_ACCESS_DENIED);
    }

    if recursive {
        let key = RegKey::open(
            path,
            KEY_READ
                | windows::Win32::System::Registry::KEY_WRITE
                | windows::Win32::System::Registry::REG_SAM_FLAGS(0x0001_0000), // DELETE
            view,
        )?;
        let status = unsafe { RegDeleteTreeW(key.handle, PCWSTR::null()) };
        drop(key);
        if status != ERROR_SUCCESS {
            return Err(status);
        }
    }

    let wide = to_wide(&path.subkey);
    let sam = view.sam_flags().0;
    let status = unsafe { RegDeleteKeyExW(path.hive, PCWSTR(wide.as_ptr()), sam, Some(0)) };
    if status != ERROR_SUCCESS {
        return Err(status);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_reg_path_variants() {
        let p = ParsedRegPath::parse(r"HKLM\SOFTWARE\Microsoft").unwrap();
        assert_eq!(p.hive_name, "HKLM");
        assert_eq!(p.subkey, r"SOFTWARE\Microsoft");

        let p2 = ParsedRegPath::parse(r"hkey_current_user:\Environment\").unwrap();
        assert_eq!(p2.hive_name, "HKCU");
        assert_eq!(p2.subkey, "Environment");

        let p_slash =
            ParsedRegPath::parse(r"HKCR\MIME\Database\Content Type\application/json").unwrap();
        assert_eq!(p_slash.hive_name, "HKCR");
        assert_eq!(
            p_slash.subkey,
            r"MIME\Database\Content Type\application/json"
        );

        let p3 = ParsedRegPath::parse("HKCR").unwrap();
        assert_eq!(p3.hive_name, "HKCR");
        assert_eq!(p3.subkey, "");

        assert!(ParsedRegPath::parse("NOPE\\Foo").is_err());
    }

    #[test]
    fn value_roundtrip_encoding() {
        let s = RegValueData::Sz("hello".into());
        assert_eq!(RegValueData::decode(RegValueKind::Sz, &s.to_bytes()), s);

        let m = RegValueData::MultiSz(vec!["a".into(), "b".into()]);
        assert_eq!(
            RegValueData::decode(RegValueKind::MultiSz, &m.to_bytes()),
            m
        );

        let d = RegValueData::Dword(0x1234_5678);
        assert_eq!(RegValueData::decode(RegValueKind::Dword, &d.to_bytes()), d);

        let q = RegValueData::Qword(0x1122_3344_5566_7788);
        assert_eq!(RegValueData::decode(RegValueKind::Qword, &q.to_bytes()), q);

        let n = RegValueData::None(vec![1, 2, 3, 4]);
        assert_eq!(RegValueData::decode(RegValueKind::None, &n.to_bytes()), n);

        let l = RegValueData::Link(r"\Registry\Machine\Software".into());
        assert_eq!(RegValueData::decode(RegValueKind::Link, &l.to_bytes()), l);
    }
}
