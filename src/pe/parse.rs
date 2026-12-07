use chrono::{DateTime, FixedOffset, Utc};
use nu_protocol::{Record, Span, Value, record};
use object::pe;
use object::pod::{self, Pod};
use object::read::pe::{
    ImageNtHeaders, ImageOptionalHeader, ImageThunkData, ResourceDirectory, SectionTable,
    optional_header_magic,
};
use object::{LittleEndian as LE, U16, U32};

const MAX_IMPORTS: usize = 50_000;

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
    pub imports_truncated: bool,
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

/// A PE file addressed by RVA. Section and directory fields are attacker-controlled, so every
/// read is bounds-checked against the file and nothing assumes alignment.
struct Image<'d> {
    data: &'d [u8],
    sections: SectionTable<'d>,
    size_of_headers: u32,
}

impl<'d> Image<'d> {
    /// File bytes from `rva` to the end of the section holding it. An address below the first
    /// section maps to the headers one to one, as the loader maps them. RVA 0 means "absent"
    /// throughout the format and resolves to nothing.
    fn at(&self, rva: u32) -> Option<&'d [u8]> {
        if rva == 0 {
            return None;
        }
        for section in self.sections.iter() {
            let raw_size = section.size_of_raw_data.get(LE);
            let virtual_size = section.virtual_size.get(LE);
            // The loader maps SizeOfRawData bytes when VirtualSize is zero.
            let size = if virtual_size == 0 {
                raw_size
            } else {
                raw_size.min(virtual_size)
            };
            let Some(offset) = rva.checked_sub(section.virtual_address.get(LE)) else {
                continue;
            };
            if offset < size {
                let start =
                    (section.pointer_to_raw_data.get(LE) as usize).checked_add(offset as usize)?;
                let end = start
                    .checked_add((size - offset) as usize)?
                    .min(self.data.len());
                return self.data.get(start..end);
            }
        }
        if rva < self.size_of_headers {
            let end = (self.size_of_headers as usize).min(self.data.len());
            return self.data.get(rva as usize..end);
        }
        None
    }

    fn read<T: Pod>(&self, rva: u32) -> Option<&'d T> {
        pod::from_bytes(self.at(rva)?).ok().map(|(value, _)| value)
    }

    /// Up to `count` items at `rva`, cut short at the end of the section holding them.
    fn slice<T: Pod>(&self, rva: u32, count: usize) -> &'d [T] {
        let Some(data) = self.at(rva) else {
            return &[];
        };
        let count = count.min(data.len() / std::mem::size_of::<T>());
        pod::slice_from_bytes(data, count)
            .map(|(items, _)| items)
            .unwrap_or(&[])
    }

    /// Consecutive `T` records starting at `rva`, to the end of the section holding them.
    /// Callers stop at the terminator their table defines.
    fn records<T: Pod>(&self, rva: u32) -> impl Iterator<Item = &'d T> + use<'d, T> {
        let mut data = self.at(rva).unwrap_or(&[]);
        std::iter::from_fn(move || {
            let (record, rest) = pod::from_bytes::<T>(data).ok()?;
            data = rest;
            Some(record)
        })
    }

    fn c_str(&self, rva: u32) -> Option<String> {
        let data = self.at(rva)?;
        let len = data.iter().position(|&b| b == 0)?;
        Some(String::from_utf8_lossy(&data[..len]).into_owned())
    }
}

pub fn parse_pe(bytes: &[u8]) -> Result<PeSummary, String> {
    let magic = optional_header_magic(bytes).map_err(|e| format!("invalid PE binary: {e}"))?;
    match magic {
        pe::IMAGE_NT_OPTIONAL_HDR32_MAGIC => extract::<pe::ImageNtHeaders32>(bytes, "PE32"),
        pe::IMAGE_NT_OPTIONAL_HDR64_MAGIC => extract::<pe::ImageNtHeaders64>(bytes, "PE32+"),
        other => Err(format!(
            "invalid PE binary: unknown optional header magic {other:#06x}"
        )),
    }
}

fn extract<Pe: ImageNtHeaders>(bytes: &[u8], format: &'static str) -> Result<PeSummary, String> {
    let invalid = |e: object::read::Error| format!("invalid PE binary: {e}");
    let dos = pe::ImageDosHeader::parse(bytes).map_err(invalid)?;
    let mut offset = u64::from(dos.nt_headers_offset());
    let (nt, directories) = Pe::parse(bytes, &mut offset).map_err(invalid)?;
    let sections = nt.sections(bytes, offset).map_err(invalid)?;
    let fh = nt.file_header();
    let oh = nt.optional_header();
    let image = Image {
        data: bytes,
        sections,
        size_of_headers: oh.size_of_headers(),
    };
    let directory = |index: usize| {
        directories
            .get(index)
            .map(|d| (d.virtual_address.get(LE), d.size.get(LE)))
    };

    let mut imports = Vec::new();
    let mut imports_truncated = false;
    if let Some((rva, _)) = directory(pe::IMAGE_DIRECTORY_ENTRY_IMPORT) {
        read_imports::<Pe>(&image, rva, &mut imports, &mut imports_truncated);
    }
    if let Some((rva, _)) = directory(pe::IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT) {
        read_delay_imports::<Pe>(&image, rva, &mut imports, &mut imports_truncated);
    }

    let exports = directory(pe::IMAGE_DIRECTORY_ENTRY_EXPORT)
        .map(|(rva, size)| read_exports(&image, rva, size))
        .unwrap_or_default();
    let pdb = directory(pe::IMAGE_DIRECTORY_ENTRY_DEBUG)
        .and_then(|(rva, size)| read_pdb(&image, rva, size));
    let version = directory(pe::IMAGE_DIRECTORY_ENTRY_RESOURCE)
        .and_then(|(rva, _)| read_version_info(&image, rva));
    // The security directory's address is a file offset, not an RVA.
    let has_signature = directory(pe::IMAGE_DIRECTORY_ENTRY_SECURITY).is_some_and(|(pos, size)| {
        size != 0 && u64::from(pos) + u64::from(size) <= bytes.len() as u64
    });

    Ok(PeSummary {
        format,
        machine: machine_name(fh.machine.get(LE).0),
        subsystem: subsystem_name(oh.subsystem().0),
        timestamp: fh.time_date_stamp.get(LE),
        entry_point: oh.address_of_entry_point(),
        image_base: oh.image_base(),
        size_of_image: oh.size_of_image(),
        checksum: oh.check_sum(),
        linker_version: format!(
            "{}.{}",
            oh.major_linker_version(),
            oh.minor_linker_version()
        ),
        characteristics: file_characteristics(fh.characteristics.get(LE).0),
        dll_characteristics: dll_characteristics(oh.dll_characteristics().0),
        pdb,
        version,
        has_signature,
        imports_truncated,
        sections: read_sections(&image),
        imports,
        exports,
    })
}

fn push_import(imports: &mut Vec<ImportInfo>, truncated: &mut bool, item: ImportInfo) -> bool {
    if imports.len() >= MAX_IMPORTS {
        *truncated = true;
        return false;
    }
    imports.push(item);
    true
}

fn read_thunks<Pe: ImageNtHeaders>(
    image: &Image<'_>,
    table_rva: u32,
    dll: &str,
    delay_load: bool,
    imports: &mut Vec<ImportInfo>,
    truncated: &mut bool,
) {
    for thunk in image.records::<Pe::ImageThunkData>(table_rva) {
        if thunk.raw() == 0 {
            break;
        }
        let (name, ordinal) = if thunk.is_ordinal() {
            (None, Some(thunk.ordinal()))
        } else {
            // The name follows a two-byte hint.
            let name = thunk
                .address()
                .checked_add(2)
                .and_then(|rva| image.c_str(rva));
            (name, None)
        };
        let item = ImportInfo {
            dll: dll.to_string(),
            name,
            ordinal,
            delay_load,
        };
        if !push_import(imports, truncated, item) {
            break;
        }
    }
}

fn read_imports<Pe: ImageNtHeaders>(
    image: &Image<'_>,
    rva: u32,
    imports: &mut Vec<ImportInfo>,
    truncated: &mut bool,
) {
    for desc in image.records::<pe::ImageImportDescriptor>(rva) {
        // The loader ends the list at the first descriptor with no name or no IAT, and ignores
        // the directory's size.
        let first_thunk = desc.first_thunk.get(LE);
        if desc.name.get(LE) == 0 || first_thunk == 0 || *truncated {
            break;
        }
        let dll = image.c_str(desc.name.get(LE)).unwrap_or_default();
        // Some linkers leave OriginalFirstThunk zero; the unbound IAT then holds the same entries.
        let lookup = desc.original_first_thunk.get(LE);
        let table = if image.at(lookup).is_some() {
            lookup
        } else {
            first_thunk
        };
        read_thunks::<Pe>(image, table, &dll, false, imports, truncated);
    }
}

fn read_delay_imports<Pe: ImageNtHeaders>(
    image: &Image<'_>,
    rva: u32,
    imports: &mut Vec<ImportInfo>,
    truncated: &mut bool,
) {
    for desc in image.records::<pe::ImageDelayloadDescriptor>(rva) {
        let dll_rva = desc.dll_name_rva.get(LE);
        if dll_rva == 0 || *truncated {
            break;
        }
        // Without attribute bit 0 the fields are absolute addresses (the pre-VC7 layout), which
        // this does not decode.
        let names = desc.import_name_table_rva.get(LE);
        if desc.attributes.get(LE) & 1 == 0 || names == 0 {
            continue;
        }
        let dll = image.c_str(dll_rva).unwrap_or_default();
        read_thunks::<Pe>(image, names, &dll, true, imports, truncated);
    }
}

fn read_exports(image: &Image<'_>, dir_rva: u32, dir_size: u32) -> Vec<ExportInfo> {
    let Some(dir) = image.read::<pe::ImageExportDirectory>(dir_rva) else {
        return Vec::new();
    };
    let functions: &[U32<LE>] = image.slice(
        dir.address_of_functions.get(LE),
        dir.number_of_functions.get(LE) as usize,
    );
    let name_count = dir.number_of_names.get(LE) as usize;
    let names: &[U32<LE>] = image.slice(dir.address_of_names.get(LE), name_count);
    let name_indices: &[U16<LE>] = image.slice(dir.address_of_name_ordinals.get(LE), name_count);

    let mut names_by_index: Vec<Option<String>> = vec![None; functions.len()];
    for (name_rva, index) in names.iter().zip(name_indices) {
        if let Some(slot) = names_by_index.get_mut(usize::from(index.get(LE)))
            && slot.is_none()
        {
            *slot = image.c_str(name_rva.get(LE));
        }
    }

    let base = dir.base.get(LE);
    let dir_end = dir_rva.saturating_add(dir_size);
    functions
        .iter()
        .zip(names_by_index)
        .enumerate()
        .filter_map(|(index, (function, name))| {
            let function = function.get(LE);
            if function == 0 {
                return None;
            }
            // An address inside the export directory is a forwarder string, not code.
            let (rva, forwarder) = if (dir_rva..dir_end).contains(&function) {
                (None, image.c_str(function))
            } else {
                (Some(function), None)
            };
            Some(ExportInfo {
                ordinal: base.saturating_add(index as u32),
                name,
                rva,
                forwarder,
            })
        })
        .collect()
}

fn read_pdb(image: &Image<'_>, dir_rva: u32, dir_size: u32) -> Option<PdbInfo> {
    let count = dir_size as usize / std::mem::size_of::<pe::ImageDebugDirectory>();
    image
        .slice::<pe::ImageDebugDirectory>(dir_rva, count)
        .iter()
        .filter(|entry| entry.typ.get(LE) == pe::IMAGE_DEBUG_TYPE_CODEVIEW)
        .find_map(|entry| {
            // Debug data need not be mapped, so its file offset is authoritative when present.
            let offset = entry.pointer_to_raw_data.get(LE) as usize;
            let data = if offset != 0 {
                image.data.get(offset..)?
            } else {
                image.at(entry.address_of_raw_data.get(LE))?
            };
            let len = (entry.size_of_data.get(LE) as usize).min(data.len());
            parse_codeview(&data[..len])
        })
}

fn parse_codeview(data: &[u8]) -> Option<PdbInfo> {
    let u32_at = |offset: usize| {
        let bytes = data.get(offset..offset.checked_add(4)?)?;
        Some(u32::from_le_bytes(bytes.try_into().ok()?))
    };
    let path_at = |offset: usize| {
        let bytes = data.get(offset..)?;
        let len = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
        Some(String::from_utf8_lossy(&bytes[..len]).into_owned())
    };
    match data.get(..4)? {
        b"RSDS" => {
            let g = data.get(4..20)?;
            let d1 = u32::from_le_bytes([g[0], g[1], g[2], g[3]]);
            let d2 = u16::from_le_bytes([g[4], g[5]]);
            let d3 = u16::from_le_bytes([g[6], g[7]]);
            let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02X}")).collect::<String>();
            let age = u32_at(20)?;
            Some(PdbInfo {
                path: path_at(24)?,
                guid: format!(
                    "{d1:08X}-{d2:04X}-{d3:04X}-{}-{}",
                    hex(&g[8..10]),
                    hex(&g[10..16])
                ),
                age,
                sym_id: format!("{d1:08X}{d2:04X}{d3:04X}{}{age:X}", hex(&g[8..16])),
            })
        }
        b"NB10" => {
            let timestamp = u32_at(8)?;
            let age = u32_at(12)?;
            Some(PdbInfo {
                path: path_at(16)?,
                guid: format!("{timestamp:08X}"),
                age,
                sym_id: format!("{timestamp:08X}{age:X}"),
            })
        }
        _ => None,
    }
}

const RT_VERSION: u16 = 16;

fn read_version_info(image: &Image<'_>, dir_rva: u32) -> Option<Vec<(String, String)>> {
    let resources = ResourceDirectory::new(image.at(dir_rva)?);
    let by_type = resources.root().ok()?;
    let version = by_type
        .entries
        .iter()
        .find(|entry| entry.name_or_id().id() == Some(RT_VERSION))?;
    let by_name = version.data(resources).ok()?.table()?;
    let by_language = by_name.entries.first()?.data(resources).ok()?.table()?;
    let entry = by_language.entries.first()?.data(resources).ok()?.data()?;
    let data = image.at(entry.offset_to_data.get(LE))?;
    let len = (entry.size.get(LE) as usize).min(data.len());
    parse_version_strings(&data[..len])
}

/// One node of a `VS_VERSIONINFO` tree: `wLength`, `wValueLength`, `wType`, a UTF-16 key, then
/// the value and child nodes, each padded to a 32-bit boundary.
struct VersionNode<'d> {
    key: String,
    /// Everything after the padded key: the value, then the children.
    after_key: &'d [u8],
    value: &'d [u8],
    children: &'d [u8],
}

/// Splits the first node off `data`, returning it and the bytes that follow it.
fn version_node(data: &[u8]) -> Option<(VersionNode<'_>, &[u8])> {
    let word = |offset: usize| {
        Some(u16::from_le_bytes([
            *data.get(offset)?,
            *data.get(offset + 1)?,
        ]))
    };
    let len = usize::from(word(0)?);
    let value_len = usize::from(word(2)?);
    let is_text = word(4)? == 1;
    let node = data.get(..len)?;

    let mut pos = 6;
    let mut key = Vec::new();
    loop {
        let unit = u16::from_le_bytes([*node.get(pos)?, *node.get(pos + 1)?]);
        pos += 2;
        if unit == 0 {
            break;
        }
        key.push(unit);
    }

    let align = |offset: usize| (offset + 3) & !3;
    let value_start = align(pos).min(len);
    // wValueLength counts UTF-16 units for text and bytes for binary.
    let value_bytes = if is_text { value_len * 2 } else { value_len };
    let value_end = (value_start + value_bytes).min(len);
    let children_start = align(value_end).min(len);
    let rest = data.get(align(len)..).unwrap_or(&[]);
    Some((
        VersionNode {
            key: String::from_utf16_lossy(&key),
            after_key: &node[value_start..],
            value: &node[value_start..value_end],
            children: &node[children_start..],
        },
        rest,
    ))
}

fn version_nodes(mut data: &[u8]) -> impl Iterator<Item = VersionNode<'_>> {
    std::iter::from_fn(move || {
        let (node, rest) = version_node(data)?;
        data = rest;
        Some(node)
    })
}

fn parse_version_strings(data: &[u8]) -> Option<Vec<(String, String)>> {
    let (root, _) = version_node(data)?;
    let mut tables = Vec::new();
    let mut translation = None;
    for block in version_nodes(root.children) {
        match block.key.as_str() {
            "StringFileInfo" => tables.extend(version_nodes(block.children)),
            "VarFileInfo" => {
                translation = version_nodes(block.children)
                    .find(|var| var.key == "Translation")
                    .and_then(|var| {
                        let v = var.value.get(..4)?;
                        let language = u16::from_le_bytes([v[0], v[1]]);
                        let code_page = u16::from_le_bytes([v[2], v[3]]);
                        Some(format!("{language:04X}{code_page:04X}"))
                    });
            }
            _ => {}
        }
    }
    // A string table is keyed by language and code page. Use the one the file declares first,
    // or the first table when the declaration is missing or names no table.
    let table = translation
        .and_then(|want| tables.iter().find(|t| t.key.eq_ignore_ascii_case(&want)))
        .or(tables.first())?;
    let strings: Vec<VersionNode<'_>> = version_nodes(table.children).collect();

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
        let Some(node) = strings.iter().find(|s| s.key == key) else {
            continue;
        };
        // Read to the terminator instead of trusting wValueLength, which real files get wrong.
        let units: Vec<u16> = node
            .after_key
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes(*pair))
            .take_while(|&unit| unit != 0)
            .collect();
        let text = String::from_utf16_lossy(&units);
        let trimmed = text.trim();
        if !trimmed.is_empty() {
            pairs.push((key.to_string(), trimmed.to_string()));
        }
    }
    if pairs.is_empty() { None } else { Some(pairs) }
}

fn read_sections(image: &Image<'_>) -> Vec<SectionInfo> {
    image
        .sections
        .iter()
        .map(|s| {
            let name_len = s.name.iter().position(|&b| b == 0).unwrap_or(s.name.len());
            let name = String::from_utf8_lossy(&s.name[..name_len]).into_owned();
            let raw_offset = s.pointer_to_raw_data.get(LE);
            let raw_size = s.size_of_raw_data.get(LE);
            let start = raw_offset as usize;
            let end = start
                .saturating_add(raw_size as usize)
                .min(image.data.len());
            let data = image.data.get(start..end).unwrap_or(&[]);
            let entropy = (shannon_entropy(data) * 100.0).round() / 100.0;
            let c = s.characteristics.get(LE).0;
            let r = if c & 0x4000_0000 != 0 { 'r' } else { '-' };
            let w = if c & 0x8000_0000 != 0 { 'w' } else { '-' };
            let x = if c & 0x2000_0000 != 0 { 'x' } else { '-' };
            let permissions = format!("{r}{w}{x}");

            SectionInfo {
                name,
                va: s.virtual_address.get(LE),
                virtual_size: s.virtual_size.get(LE),
                raw_offset,
                raw_size,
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
                "imports_truncated" => Value::bool(self.imports_truncated, span),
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
    use super::*;

    fn load_version_dll() -> Vec<u8> {
        std::fs::read(r"C:\Windows\System32\version.dll").expect("read version.dll")
    }

    fn le32(bytes: &[u8], offset: usize) -> u32 {
        u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
    }

    fn put32(bytes: &mut [u8], offset: usize, value: u32) {
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    /// File offsets of the first section header and of data directory `index`.
    fn header_offsets(bytes: &[u8], index: usize) -> (usize, usize) {
        let e_lfanew = le32(bytes, 60) as usize;
        let opt_start = e_lfanew + 24;
        let opt_size =
            u16::from_le_bytes(bytes[e_lfanew + 20..e_lfanew + 22].try_into().unwrap()) as usize;
        let magic = u16::from_le_bytes(bytes[opt_start..opt_start + 2].try_into().unwrap());
        let directories = opt_start + if magic == 0x20b { 112 } else { 96 };
        (opt_start + opt_size, directories + index * 8)
    }

    fn section_count(bytes: &[u8]) -> usize {
        let e_lfanew = le32(bytes, 60) as usize;
        u16::from_le_bytes(bytes[e_lfanew + 6..e_lfanew + 8].try_into().unwrap()) as usize
    }

    #[test]
    fn reads_headers_version_and_pdb() {
        let summary = parse_pe(&load_version_dll()).expect("parse version.dll");
        assert!(!summary.sections.is_empty());
        assert!(
            summary
                .exports
                .iter()
                .any(|e| e.name.as_deref() == Some("GetFileVersionInfoW"))
        );
        let version = summary.version.expect("version.dll has version info");
        assert!(
            version
                .iter()
                .any(|(k, v)| k == "CompanyName" && v == "Microsoft Corporation"),
            "unexpected version info: {version:?}"
        );
        let pdb = summary.pdb.expect("version.dll has a CodeView record");
        assert!(pdb.path.ends_with("version.pdb"), "{}", pdb.path);
        assert_eq!(pdb.sym_id.len(), 32 + format!("{:X}", pdb.age).len());
    }

    #[test]
    fn parses_unaligned_section_raw_offset() {
        let mut bytes = load_version_dll();
        let (first_section, _) = header_offsets(&bytes, 0);
        // PointerToRawData is at offset 20 in IMAGE_SECTION_HEADER.
        let raw_ptr = first_section + 20;
        let orig = le32(&bytes, raw_ptr);
        put32(&mut bytes, raw_ptr, orig | 1);

        let summary = parse_pe(&bytes).expect("unaligned raw offset must parse");
        assert_eq!(summary.sections[0].raw_offset, orig | 1);
    }

    #[test]
    fn parses_unaligned_resource_directory_rva() {
        let mut bytes = load_version_dll();
        let (_, resource_dir) = header_offsets(&bytes, 2);
        let orig = le32(&bytes, resource_dir);
        put32(&mut bytes, resource_dir, orig | 1);

        parse_pe(&bytes).expect("unaligned resource directory must parse");
    }

    #[test]
    fn ignores_security_directory_past_end_of_file() {
        let mut bytes = load_version_dll();
        let (_, security_dir) = header_offsets(&bytes, 4);
        put32(&mut bytes, security_dir, 0xFFFF_FF00);
        put32(&mut bytes, security_dir + 4, 0x200);

        let summary = parse_pe(&bytes).expect("overflowing security directory must parse");
        assert!(!summary.has_signature);
    }

    #[test]
    fn parses_delay_load_imports_on_shell32() {
        let bytes = std::fs::read(r"C:\Windows\System32\shell32.dll").expect("read shell32.dll");
        let summary = parse_pe(&bytes).expect("parse shell32.dll");
        assert!(
            summary.imports.iter().any(|i| i.delay_load),
            "expected delay-load imports in shell32.dll"
        );
    }

    #[test]
    fn falls_back_to_first_thunk_when_oft_is_zero() {
        let mut bytes = load_version_dll();
        let baseline = parse_pe(&bytes).expect("parse baseline version.dll");
        assert!(!baseline.imports.is_empty());

        let file = object::read::pe::PeFile64::parse(&*bytes).expect("version.dll is PE32+");
        let (import_offset, _) = file
            .data_directory(pe::IMAGE_DIRECTORY_ENTRY_IMPORT)
            .expect("import directory")
            .file_range(&file.section_table())
            .expect("import directory file range");
        // OriginalFirstThunk is the first field of IMAGE_IMPORT_DESCRIPTOR.
        put32(&mut bytes, import_offset as usize, 0);

        let patched = parse_pe(&bytes).expect("parse version.dll with zeroed OFT");
        assert_eq!(patched.imports.len(), baseline.imports.len());
    }

    #[test]
    fn maps_sections_with_zero_virtual_size() {
        let mut bytes = load_version_dll();
        let baseline = parse_pe(&bytes).expect("parse baseline version.dll");
        let (first_section, _) = header_offsets(&bytes, 0);
        for index in 0..section_count(&bytes) {
            // VirtualSize is at offset 8 in IMAGE_SECTION_HEADER.
            put32(&mut bytes, first_section + index * 40 + 8, 0);
        }

        let patched = parse_pe(&bytes).expect("parse version.dll with zero VirtualSize");
        assert_eq!(patched.imports.len(), baseline.imports.len());
        assert_eq!(patched.exports.len(), baseline.exports.len());
    }

    #[test]
    fn rejects_non_pe_input() {
        assert!(parse_pe(b"not a pe").is_err());
        assert!(parse_pe(&[]).is_err());
        let mut bytes = load_version_dll();
        bytes.truncate(0x80);
        assert!(parse_pe(&bytes).is_err());
    }

    /// Corrupts header, directory and table bytes at random. The parser may return anything
    /// except a panic, which would take the whole plugin process down.
    #[test]
    fn survives_random_corruption() {
        let images = [
            load_version_dll(),
            std::fs::read(r"C:\Windows\SysWOW64\version.dll").expect("read 32-bit version.dll"),
        ];
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for original in &images {
            for round in 0..4000 {
                let mut bytes = original.clone();
                // Even rounds stay in the headers, where every field steers the parser.
                let span = if round % 2 == 0 { 0x400 } else { bytes.len() };
                for _ in 0..1 + next() % 6 {
                    let offset = (next() as usize) % span.min(bytes.len());
                    bytes[offset] = next() as u8;
                }
                if round % 97 == 0 {
                    bytes.truncate((next() as usize) % bytes.len());
                }
                let _ = parse_pe(&bytes);
            }
        }
    }
}
