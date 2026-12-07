use chrono::{DateTime, FixedOffset, Utc};
use nu_protocol::{Record, Span, Value, record};
use pelite::pe32::Pe as Pe32Trait;
use pelite::pe64::Pe as Pe64Trait;
use pelite::pe64::exports::Export;
use pelite::pe64::imports::Import;
use pelite::{PeFile, Wrap};

pub struct PeSummary {
    pub format: &'static str,
    pub machine: String,
    pub subsystem: String,
    pub timestamp: u32,
    pub entry_point: u32,
    pub image_base: u64,
    pub size_of_image: u32,
    pub checksum: u32,
    pub linker_version: String,
    pub characteristics: Vec<&'static str>,
    pub dll_characteristics: Vec<&'static str>,
    pub pdb: Option<PdbInfo>,
    pub version: Option<Vec<(String, String)>>,
    pub has_signature: bool,
    pub sections: Vec<SectionInfo>,
    pub imports: Vec<ImportInfo>,
    pub exports: Vec<ExportInfo>,
}

pub struct PdbInfo {
    pub path: String,
    pub guid: String,
    pub age: u32,
    pub sym_id: String,
}

pub struct SectionInfo {
    pub name: String,
    pub va: u32,
    pub virtual_size: u32,
    pub raw_offset: u32,
    pub raw_size: u32,
    pub entropy: f64,
    pub permissions: String,
    pub characteristics: Vec<&'static str>,
}

pub struct ImportInfo {
    pub dll: String,
    pub name: Option<String>,
    pub ordinal: Option<u16>,
    pub delay_load: bool,
}

pub struct ExportInfo {
    pub ordinal: u32,
    pub name: Option<String>,
    pub rva: Option<u32>,
    pub forwarder: Option<String>,
}

fn validate_pe_alignment(
    sections: &pelite::pe64::headers::SectionHeaders,
    data_dirs: &[pelite::image::IMAGE_DATA_DIRECTORY],
) -> Result<(), String> {
    for sec in sections.iter() {
        if sec.PointerToRawData % 8 != 0 || sec.VirtualAddress % 8 != 0 {
            return Err(format!(
                "malformed PE binary: unaligned section (raw_offset={:#x}, va={:#x})",
                sec.PointerToRawData, sec.VirtualAddress
            ));
        }
    }
    for (idx, dir) in data_dirs.iter().enumerate() {
        if dir.Size > 0 && dir.VirtualAddress.checked_add(dir.Size).is_none() {
            return Err(format!(
                "malformed PE binary: data directory {idx} overflows u32"
            ));
        }
    }
    const CHECKED_DIRS: &[usize] = &[
        pelite::image::IMAGE_DIRECTORY_ENTRY_EXPORT,
        pelite::image::IMAGE_DIRECTORY_ENTRY_IMPORT,
        pelite::image::IMAGE_DIRECTORY_ENTRY_RESOURCE,
        pelite::image::IMAGE_DIRECTORY_ENTRY_DEBUG,
        pelite::image::IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT,
    ];
    for &idx in CHECKED_DIRS {
        if let Some(dir) = data_dirs.get(idx)
            && dir.Size > 0
            && dir.VirtualAddress % 4 != 0
        {
            return Err(format!(
                "malformed PE binary: unaligned data directory {idx} (rva={:#x})",
                dir.VirtualAddress
            ));
        }
    }
    Ok(())
}

pub fn parse_pe(bytes: &[u8]) -> Result<PeSummary, String> {
    if bytes.len() >= 64 {
        let e_lfanew = u32::from_le_bytes([bytes[60], bytes[61], bytes[62], bytes[63]]);
        if e_lfanew % 4 != 0 {
            return Err(format!(
                "malformed PE binary: unaligned PE header offset ({e_lfanew:#x})"
            ));
        }
    }
    // pelite casts slices to up to 8-byte-aligned header/table structs.
    let aligned: Vec<u64> = {
        let words = bytes.len().div_ceil(8);
        let mut buf = vec![0u64; words];
        let dst =
            unsafe { std::slice::from_raw_parts_mut(buf.as_mut_ptr().cast::<u8>(), bytes.len()) };
        dst.copy_from_slice(bytes);
        buf
    };
    let slice = unsafe { std::slice::from_raw_parts(aligned.as_ptr().cast::<u8>(), bytes.len()) };
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let file = PeFile::from_bytes(slice).map_err(|e| format!("invalid PE binary: {e}"))?;
        match file {
            Wrap::T32(pe) => {
                validate_pe_alignment(pe.section_headers(), pe.data_directory())?;
                Ok(extract_pe32(pe, slice))
            }
            Wrap::T64(pe) => {
                validate_pe_alignment(pe.section_headers(), pe.data_directory())?;
                Ok(extract_pe64(pe, slice))
            }
        }
    }));
    match res {
        Ok(r) => r,
        Err(_) => Err("malformed PE binary caused parser abort".into()),
    }
}

fn extract_pe64(pe: pelite::pe64::PeFile<'_>, bytes: &[u8]) -> PeSummary {
    let fh = pe.file_header();
    let oh = pe.optional_header();

    let sections = extract_sections(pe.section_headers().iter(), bytes);

    let mut imports = Vec::new();
    if let Ok(imp) = pe.imports() {
        for desc in imp {
            let dll = desc
                .dll_name()
                .map(|s| s.to_str().unwrap_or(""))
                .unwrap_or("")
                .to_string();
            if let Ok(iat) = desc.int() {
                for entry in iat.flatten() {
                    imports.push(import_entry(&dll, entry, false));
                }
            }
        }
    }

    let mut exports = Vec::new();
    if let Ok(exp) = pe.exports() {
        if let Ok(by) = exp.by() {
            let base = by.ordinal_base();
            let count = by.functions().len();
            for i in 0..count {
                let ord = base.saturating_add(i as u16);
                let Ok(sym) = by.ordinal(ord) else {
                    continue;
                };
                let name = match by.name_lookup(i) {
                    Ok(Import::ByName { name, .. }) => {
                        Some(name.to_str().unwrap_or("").to_string())
                    }
                    _ => None,
                };
                let (rva, forwarder) = match sym {
                    Export::Symbol(r) => (Some(*r), None),
                    Export::Forward(f) => (None, Some(f.to_str().unwrap_or("").to_string())),
                };
                exports.push(ExportInfo {
                    ordinal: ord as u32,
                    name,
                    rva,
                    forwarder,
                });
            }
        }
    }

    let pdb = pe.debug().ok().and_then(|dbg| {
        dbg.iter().find_map(|entry| {
            let cv = entry.entry().ok()?.as_code_view()?;
            let path = cv.pdb_file_name().to_str().ok()?.to_string();
            let (guid, age, sym_id) = format_codeview_id(cv);
            Some(PdbInfo {
                path,
                guid,
                age,
                sym_id,
            })
        })
    });

    let version = pe
        .resources()
        .ok()
        .and_then(|r| r.version_info().ok())
        .and_then(|vi| extract_version_info(&vi));

    let has_signature = pe.security().is_ok();

    PeSummary {
        format: "PE32+",
        machine: machine_name(fh.Machine),
        subsystem: subsystem_name(oh.Subsystem),
        timestamp: fh.TimeDateStamp,
        entry_point: oh.AddressOfEntryPoint,
        image_base: oh.ImageBase,
        size_of_image: oh.SizeOfImage,
        checksum: oh.CheckSum,
        linker_version: format!("{}.{}", oh.LinkerVersion.Major, oh.LinkerVersion.Minor),
        characteristics: file_characteristics(fh.Characteristics),
        dll_characteristics: dll_characteristics(oh.DllCharacteristics),
        pdb,
        version,
        has_signature,
        sections,
        imports,
        exports,
    }
}

fn extract_pe32(pe: pelite::pe32::PeFile<'_>, bytes: &[u8]) -> PeSummary {
    let fh = pe.file_header();
    let oh = pe.optional_header();

    let sections = extract_sections(pe.section_headers().iter(), bytes);

    let mut imports = Vec::new();
    if let Ok(imp) = pe.imports() {
        for desc in imp {
            let dll = desc
                .dll_name()
                .map(|s| s.to_str().unwrap_or(""))
                .unwrap_or("")
                .to_string();
            if let Ok(iat) = desc.int() {
                for entry in iat.flatten() {
                    imports.push(import_entry(&dll, entry, false));
                }
            }
        }
    }

    let mut exports = Vec::new();
    if let Ok(exp) = pe.exports() {
        if let Ok(by) = exp.by() {
            let base = by.ordinal_base();
            let count = by.functions().len();
            for i in 0..count {
                let ord = base.saturating_add(i as u16);
                let Ok(sym) = by.ordinal(ord) else {
                    continue;
                };
                let name = match by.name_lookup(i) {
                    Ok(Import::ByName { name, .. }) => {
                        Some(name.to_str().unwrap_or("").to_string())
                    }
                    _ => None,
                };
                let (rva, forwarder) = match sym {
                    Export::Symbol(r) => (Some(*r), None),
                    Export::Forward(f) => (None, Some(f.to_str().unwrap_or("").to_string())),
                };
                exports.push(ExportInfo {
                    ordinal: ord as u32,
                    name,
                    rva,
                    forwarder,
                });
            }
        }
    }

    let pdb = pe.debug().ok().and_then(|dbg| {
        dbg.iter().find_map(|entry| {
            let cv = entry.entry().ok()?.as_code_view()?;
            let path = cv.pdb_file_name().to_str().ok()?.to_string();
            let (guid, age, sym_id) = format_codeview_id(cv);
            Some(PdbInfo {
                path,
                guid,
                age,
                sym_id,
            })
        })
    });

    let version = pe
        .resources()
        .ok()
        .and_then(|r| r.version_info().ok())
        .and_then(|vi| extract_version_info(&vi));

    let has_signature = pe.security().is_ok();

    PeSummary {
        format: "PE32",
        machine: machine_name(fh.Machine),
        subsystem: subsystem_name(oh.Subsystem),
        timestamp: fh.TimeDateStamp,
        entry_point: oh.AddressOfEntryPoint,
        image_base: oh.ImageBase as u64,
        size_of_image: oh.SizeOfImage,
        checksum: oh.CheckSum,
        linker_version: format!("{}.{}", oh.LinkerVersion.Major, oh.LinkerVersion.Minor),
        characteristics: file_characteristics(fh.Characteristics),
        dll_characteristics: dll_characteristics(oh.DllCharacteristics),
        pdb,
        version,
        has_signature,
        sections,
        imports,
        exports,
    }
}

fn import_entry(dll: &str, entry: Import<'_>, delay_load: bool) -> ImportInfo {
    match entry {
        Import::ByName { name, .. } => ImportInfo {
            dll: dll.to_string(),
            name: Some(name.to_str().unwrap_or("").to_string()),
            ordinal: None,
            delay_load,
        },
        Import::ByOrdinal { ord } => ImportInfo {
            dll: dll.to_string(),
            name: None,
            ordinal: Some(ord),
            delay_load,
        },
    }
}

fn format_codeview_id(cv: pelite::pe64::debug::CodeView<'_>) -> (String, u32, String) {
    match cv {
        pelite::pe64::debug::CodeView::Cv70 { image, .. } => {
            let g = &image.Signature;
            let guid = format!(
                "{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
                g.Data1,
                g.Data2,
                g.Data3,
                g.Data4[0],
                g.Data4[1],
                g.Data4[2],
                g.Data4[3],
                g.Data4[4],
                g.Data4[5],
                g.Data4[6],
                g.Data4[7],
            );
            let sym_id = format!(
                "{:08X}{:04X}{:04X}{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}{:X}",
                g.Data1,
                g.Data2,
                g.Data3,
                g.Data4[0],
                g.Data4[1],
                g.Data4[2],
                g.Data4[3],
                g.Data4[4],
                g.Data4[5],
                g.Data4[6],
                g.Data4[7],
                image.Age,
            );
            (guid, image.Age, sym_id)
        }
        pelite::pe64::debug::CodeView::Cv20 { image, .. } => {
            let guid = format!("{:08X}", image.TimeDateStamp);
            let sym_id = format!("{:08X}{:X}", image.TimeDateStamp, image.Age);
            (guid, image.Age, sym_id)
        }
    }
}

fn extract_version_info(
    vi: &pelite::resources::version_info::VersionInfo<'_>,
) -> Option<Vec<(String, String)>> {
    let lang = *vi.translation().first()?;
    let keys = [
        "CompanyName",
        "FileDescription",
        "FileVersion",
        "InternalName",
        "LegalCopyright",
        "OriginalFilename",
        "ProductName",
        "ProductVersion",
    ];
    let mut pairs = Vec::new();
    for key in keys {
        if let Some(val) = vi.value(lang, key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                pairs.push((key.to_string(), trimmed.to_string()));
            }
        }
    }
    if pairs.is_empty() { None } else { Some(pairs) }
}

fn extract_sections<'a>(
    iter: impl Iterator<Item = &'a pelite::pe64::headers::SectionHeader>,
    bytes: &[u8],
) -> Vec<SectionInfo> {
    iter.map(|s| {
        let name = s.name().unwrap_or("").to_string();
        let start = s.PointerToRawData as usize;
        let len = s.SizeOfRawData as usize;
        let data = bytes
            .get(start..start.saturating_add(len).min(bytes.len()))
            .unwrap_or(&[]);
        let entropy = (shannon_entropy(data) * 100.0).round() / 100.0;
        let c = s.Characteristics;
        let r = if c & 0x4000_0000 != 0 { 'r' } else { '-' };
        let w = if c & 0x8000_0000 != 0 { 'w' } else { '-' };
        let x = if c & 0x2000_0000 != 0 { 'x' } else { '-' };
        let permissions = format!("{r}{w}{x}");

        SectionInfo {
            name,
            va: s.VirtualAddress,
            virtual_size: s.VirtualSize,
            raw_offset: s.PointerToRawData,
            raw_size: s.SizeOfRawData,
            entropy,
            permissions,
            characteristics: section_characteristics(c),
        }
    })
    .collect()
}

fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let total = data.len() as f64;
    let mut entropy = 0.0;
    for &count in &counts {
        if count > 0 {
            let p = count as f64 / total;
            entropy -= p * p.log2();
        }
    }
    entropy
}

fn machine_name(m: u16) -> String {
    match m {
        0x014c => "x86".into(),
        0x8664 => "x64".into(),
        0xaa64 => "ARM64".into(),
        0x01c4 => "ARMv7".into(),
        0x0200 => "IA64".into(),
        other => format!("{other:#06x}"),
    }
}

fn subsystem_name(s: u16) -> String {
    match s {
        1 => "Native".into(),
        2 => "GUI".into(),
        3 => "CUI".into(),
        7 => "POSIX_CUI".into(),
        9 => "Windows_CE_GUI".into(),
        10 => "EFI_Application".into(),
        11 => "EFI_Boot_Service_Driver".into(),
        12 => "EFI_Runtime_Driver".into(),
        14 => "Xbox".into(),
        16 => "Windows_Boot_Application".into(),
        other => format!("{other}"),
    }
}

fn file_characteristics(c: u16) -> Vec<&'static str> {
    let flags: &[(u16, &str)] = &[
        (0x0001, "relocs_stripped"),
        (0x0002, "executable"),
        (0x0020, "large_address_aware"),
        (0x0100, "32bit_machine"),
        (0x0200, "debug_stripped"),
        (0x1000, "system"),
        (0x2000, "dll"),
    ];
    flags
        .iter()
        .filter_map(|&(bit, name)| if c & bit != 0 { Some(name) } else { None })
        .collect()
}

fn dll_characteristics(c: u16) -> Vec<&'static str> {
    let flags: &[(u16, &str)] = &[
        (0x0020, "high_entropy_va"),
        (0x0040, "dynamic_base"),
        (0x0080, "force_integrity"),
        (0x0100, "nx_compat"),
        (0x0200, "no_isolation"),
        (0x0400, "no_seh"),
        (0x0800, "no_bind"),
        (0x1000, "appcontainer"),
        (0x2000, "wdm_driver"),
        (0x4000, "guard_cf"),
        (0x8000, "terminal_server_aware"),
    ];
    flags
        .iter()
        .filter_map(|&(bit, name)| if c & bit != 0 { Some(name) } else { None })
        .collect()
}

fn section_characteristics(c: u32) -> Vec<&'static str> {
    let flags: &[(u32, &str)] = &[
        (0x0000_0020, "code"),
        (0x0000_0040, "initialized_data"),
        (0x0000_0080, "uninitialized_data"),
        (0x0200_0000, "discardable"),
        (0x0400_0000, "not_cached"),
        (0x0800_0000, "not_paged"),
        (0x1000_0000, "shared"),
        (0x2000_0000, "execute"),
        (0x4000_0000, "read"),
        (0x8000_0000, "write"),
    ];
    flags
        .iter()
        .filter_map(|&(bit, name)| if c & bit != 0 { Some(name) } else { None })
        .collect()
}

fn timestamp_to_value(ts: u32, span: Span) -> Value {
    if ts == 0 {
        return Value::nothing(span);
    }
    match DateTime::<Utc>::from_timestamp(ts as i64, 0) {
        Some(dt) => Value::date(dt.with_timezone(&FixedOffset::east_opt(0).unwrap()), span),
        None => Value::nothing(span),
    }
}

impl PeSummary {
    pub fn headers_to_value(&self, span: Span) -> Value {
        let chars: Vec<Value> = self
            .characteristics
            .iter()
            .map(|&s| Value::string(s, span))
            .collect();
        let dll_chars: Vec<Value> = self
            .dll_characteristics
            .iter()
            .map(|&s| Value::string(s, span))
            .collect();

        let pdb_val = match &self.pdb {
            Some(p) => Value::record(
                record! {
                    "path" => Value::string(p.path.clone(), span),
                    "guid" => Value::string(p.guid.clone(), span),
                    "age" => Value::int(p.age as i64, span),
                    "sym_id" => Value::string(p.sym_id.clone(), span),
                },
                span,
            ),
            None => Value::nothing(span),
        };

        let ver_val = match &self.version {
            Some(pairs) => {
                let mut rec = Record::new();
                for (k, v) in pairs {
                    rec.push(k.clone(), Value::string(v.clone(), span));
                }
                Value::record(rec, span)
            }
            None => Value::nothing(span),
        };

        Value::record(
            record! {
                "format" => Value::string(self.format, span),
                "machine" => Value::string(self.machine.clone(), span),
                "subsystem" => Value::string(self.subsystem.clone(), span),
                "timestamp" => timestamp_to_value(self.timestamp, span),
                "entry_point" => Value::string(format!("{:#010X}", self.entry_point), span),
                "image_base" => Value::string(format!("{:#018X}", self.image_base), span),
                "size_of_image" => Value::filesize(self.size_of_image as i64, span),
                "checksum" => Value::string(format!("{:#010X}", self.checksum), span),
                "linker_version" => Value::string(self.linker_version.clone(), span),
                "characteristics" => Value::list(chars, span),
                "dll_characteristics" => Value::list(dll_chars, span),
                "pdb" => pdb_val,
                "version" => ver_val,
                "has_signature" => Value::bool(self.has_signature, span),
                "section_count" => Value::int(self.sections.len() as i64, span),
                "import_count" => Value::int(self.imports.len() as i64, span),
                "export_count" => Value::int(self.exports.len() as i64, span),
            },
            span,
        )
    }

    pub fn sections_to_value(&self, span: Span) -> Value {
        let rows: Vec<Value> = self
            .sections
            .iter()
            .map(|s| {
                let chars: Vec<Value> = s
                    .characteristics
                    .iter()
                    .map(|&c| Value::string(c, span))
                    .collect();
                Value::record(
                    record! {
                        "name" => Value::string(s.name.clone(), span),
                        "va" => Value::string(format!("{:#010X}", s.va), span),
                        "virtual_size" => Value::filesize(s.virtual_size as i64, span),
                        "raw_offset" => Value::string(format!("{:#010X}", s.raw_offset), span),
                        "raw_size" => Value::filesize(s.raw_size as i64, span),
                        "entropy" => Value::float(s.entropy, span),
                        "permissions" => Value::string(s.permissions.clone(), span),
                        "characteristics" => Value::list(chars, span),
                    },
                    span,
                )
            })
            .collect();
        Value::list(rows, span)
    }

    pub fn imports_to_value(&self, span: Span) -> Value {
        let rows: Vec<Value> = self
            .imports
            .iter()
            .map(|i| {
                let name_val = match &i.name {
                    Some(n) => Value::string(n.clone(), span),
                    None => Value::nothing(span),
                };
                let ord_val = match i.ordinal {
                    Some(o) => Value::int(o as i64, span),
                    None => Value::nothing(span),
                };
                Value::record(
                    record! {
                        "dll" => Value::string(i.dll.clone(), span),
                        "name" => name_val,
                        "ordinal" => ord_val,
                        "delay_load" => Value::bool(i.delay_load, span),
                    },
                    span,
                )
            })
            .collect();
        Value::list(rows, span)
    }

    pub fn exports_to_value(&self, span: Span) -> Value {
        let rows: Vec<Value> = self
            .exports
            .iter()
            .map(|e| {
                let name_val = match &e.name {
                    Some(n) => Value::string(n.clone(), span),
                    None => Value::nothing(span),
                };
                let rva_val = match e.rva {
                    Some(r) => Value::string(format!("{:#010X}", r), span),
                    None => Value::nothing(span),
                };
                let fwd_val = match &e.forwarder {
                    Some(f) => Value::string(f.clone(), span),
                    None => Value::nothing(span),
                };
                Value::record(
                    record! {
                        "ordinal" => Value::int(e.ordinal as i64, span),
                        "name" => name_val,
                        "rva" => rva_val,
                        "forwarder" => fwd_val,
                    },
                    span,
                )
            })
            .collect();
        Value::list(rows, span)
    }

    pub fn full_to_value(&self, span: Span) -> Value {
        let mut rec = match self.headers_to_value(span) {
            Value::Record { val, .. } => val.into_owned(),
            _ => Record::new(),
        };
        rec.push("sections", self.sections_to_value(span));
        rec.push("imports", self.imports_to_value(span));
        rec.push("exports", self.exports_to_value(span));
        Value::record(rec, span)
    }
}

#[cfg(test)]
mod tests {
    use super::parse_pe;

    fn load_version_dll() -> Vec<u8> {
        std::fs::read(r"C:\Windows\System32\version.dll").expect("read version.dll")
    }

    #[test]
    fn rejects_unaligned_section_raw_offset() {
        let mut bytes = load_version_dll();
        let e_lfanew = u32::from_le_bytes(bytes[60..64].try_into().unwrap()) as usize;
        let opt_size =
            u16::from_le_bytes(bytes[e_lfanew + 20..e_lfanew + 22].try_into().unwrap()) as usize;
        let first_sec = e_lfanew + 24 + opt_size;
        // PointerToRawData is at offset 20 in IMAGE_SECTION_HEADER.
        let raw_ptr_off = first_sec + 20;
        let orig = u32::from_le_bytes(bytes[raw_ptr_off..raw_ptr_off + 4].try_into().unwrap());
        bytes[raw_ptr_off..raw_ptr_off + 4].copy_from_slice(&(orig | 1).to_le_bytes());

        let err = parse_pe(&bytes).err().expect("should reject unaligned section");
        assert!(err.contains("unaligned section"), "unexpected error: {err}");
    }

    #[test]
    fn rejects_unaligned_resource_directory_rva() {
        let mut bytes = load_version_dll();
        let e_lfanew = u32::from_le_bytes(bytes[60..64].try_into().unwrap()) as usize;
        let opt_start = e_lfanew + 24;
        let magic = u16::from_le_bytes(bytes[opt_start..opt_start + 2].try_into().unwrap());
        let dd_start = opt_start + if magic == 0x20b { 112 } else { 96 };
        // Resource directory is index 2 (each entry is 8 bytes).
        let rsrc_rva_off = dd_start + 2 * 8;
        let orig = u32::from_le_bytes(bytes[rsrc_rva_off..rsrc_rva_off + 4].try_into().unwrap());
        bytes[rsrc_rva_off..rsrc_rva_off + 4].copy_from_slice(&(orig | 1).to_le_bytes());

        let err = parse_pe(&bytes)
            .err()
            .expect("should reject unaligned resource dir");
        assert!(
            err.contains("unaligned data directory"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn rejects_overflowing_data_directory() {
        let mut bytes = load_version_dll();
        let e_lfanew = u32::from_le_bytes(bytes[60..64].try_into().unwrap()) as usize;
        let opt_start = e_lfanew + 24;
        let magic = u16::from_le_bytes(bytes[opt_start..opt_start + 2].try_into().unwrap());
        let dd_start = opt_start + if magic == 0x20b { 112 } else { 96 };
        // Security directory is index 4.
        let sec_dir_off = dd_start + 4 * 8;
        bytes[sec_dir_off..sec_dir_off + 4].copy_from_slice(&0xFFFF_FF00u32.to_le_bytes());
        bytes[sec_dir_off + 4..sec_dir_off + 8].copy_from_slice(&0x200u32.to_le_bytes());

        let err = parse_pe(&bytes)
            .err()
            .expect("should reject overflowing data directory");
        assert!(err.contains("overflows u32"), "unexpected error: {err}");
    }
}
