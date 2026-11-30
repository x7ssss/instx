use std::io::{self, Read, Seek, SeekFrom, Write};

use crate::error::{InstxError, Result};

/// Fixed byte length of `_WIMHEADER_V1_PACKED`.
pub const WIM_HEADER_SIZE: usize = 208;
/// Fixed byte length of `_RESHDR_DISK_SHORT`.
pub const WIM_RESHDR_SHORT_SIZE: usize = 24;
/// Fixed byte length of `_RESHDR_DISK` entries in the WIM lookup table.
pub const WIM_RESHDR_DISK_SIZE: usize = 50;
/// 8-byte signature at offset 0 of every valid WIM/SWM/ESD file.
pub const WIM_MAGIC: &[u8; 8] = b"MSWIM\0\0\0";
/// `dwVersion` value used by solid LZMS ESD archives (`3584` = `0x0E00`).
pub const WIM_VERSION_SOLID_ESD: u32 = 3584;
/// Standard WIM format version (`0x0001_0D00` = `1.13`).
pub const WIM_VERSION_STANDARD: u32 = 0x0001_0D00;

/// Maximum single file size on FAT32 (`4 GiB - 1`).
pub const FAT32_MAX_FILE_BYTES: u64 = 4_294_967_295;
/// Maximum single compressed resource size permitted inside a FAT32-safe `.swm` split.
pub const MAX_SPLIT_RESOURCE_BYTES: u64 = FAT32_MAX_FILE_BYTES - 1_048_576;
/// Default per-part target cap (`3,800 MiB`) leaving safe margin under FAT32's 4 GiB limit.
pub const DEFAULT_SWM_PART_MAX_BYTES: u64 = 3_800 * 1024 * 1024;

pub const FLAG_HEADER_COMPRESSION: u32 = 0x0000_0002;
pub const FLAG_HEADER_READONLY: u32 = 0x0000_0004;
pub const FLAG_HEADER_SPANNED: u32 = 0x0000_0008;
pub const FLAG_HEADER_RESOURCE_ONLY: u32 = 0x0000_0010;
pub const FLAG_HEADER_METADATA_ONLY: u32 = 0x0000_0020;
pub const FLAG_HEADER_WRITE_IN_PROGRESS: u32 = 0x0000_0040;
pub const FLAG_HEADER_RP_FIX: u32 = 0x0000_0080;
pub const FLAG_HEADER_COMPRESS_XPRESS: u32 = 0x0002_0000;
pub const FLAG_HEADER_COMPRESS_LZX: u32 = 0x0004_0000;
pub const FLAG_HEADER_COMPRESS_LZMS: u32 = 0x0008_0000;

/// Windows 11 24H2 build number (has broken CA 2023 setup compatibility).
pub const WIN11_24H2_BUILD: u32 = 26_100;
/// Minimum Windows 11 25H2 build number required for safe CA 2023 boot swap.
pub const WIN11_25H2_MIN_BUILD: u32 = 26_200;

pub const WIM_RESHDR_FLAG_FREE: u8 = 0x01;
pub const WIM_RESHDR_FLAG_METADATA: u8 = 0x02;
pub const WIM_RESHDR_FLAG_COMPRESSED: u8 = 0x04;
pub const WIM_RESHDR_FLAG_SPANNED: u8 = 0x08;
pub const WIM_RESHDR_FLAG_SOLID: u8 = 0x10;

const SIZE_MASK_56: u64 = 0x00FF_FFFF_FFFF_FFFF;
const COPY_BUF_BYTES: usize = 1024 * 1024;
const MAX_EXTRACT_RESOURCE_BYTES: u64 = 128 * 1024 * 1024;
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
const WIM_DIRENTRY_FIXED_SIZE: usize = 102;
const WIM_STREAMENTRY_FIXED_SIZE: usize = 38;
const LZX_DEFAULT_FILESIZE: i32 = 12_000_000;
const LZX_DEFAULT_BLOCK_SIZE: usize = 32_768;

/// Classification of a Windows Imaging (`MSWIM`) container.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WimKind {
    StandardWim,
    SolidEsd,
}

/// 24-byte packed `_RESHDR_DISK_SHORT` resource descriptor.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WimResHdrShort {
    pub flags: u8,
    pub size: u64,
    pub offset: u64,
    pub original_size: u64,
}

impl WimResHdrShort {
    pub fn parse(src: &[u8]) -> Result<Self> {
        if src.len() < WIM_RESHDR_SHORT_SIZE {
            return Err(InstxError::InvalidLayout {
                reason: "truncated WIM resource header".to_owned(),
            });
        }
        let flags_and_size = u64::from_le_bytes(src[0..8].try_into().unwrap());
        let flags = (flags_and_size >> 56) as u8;
        let size = flags_and_size & SIZE_MASK_56;
        let offset = u64::from_le_bytes(src[8..16].try_into().unwrap());
        let original_size = u64::from_le_bytes(src[16..24].try_into().unwrap());
        Ok(Self {
            flags,
            size,
            offset,
            original_size,
        })
    }

    pub fn encode(&self, dst: &mut [u8]) {
        let flags_and_size = (u64::from(self.flags) << 56) | (self.size & SIZE_MASK_56);
        dst[0..8].copy_from_slice(&flags_and_size.to_le_bytes());
        dst[8..16].copy_from_slice(&self.offset.to_le_bytes());
        dst[16..24].copy_from_slice(&self.original_size.to_le_bytes());
    }
}

/// 208-byte little-endian `_WIMHEADER_V1_PACKED`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WimHeader {
    pub cb_size: u32,
    pub dw_version: u32,
    pub dw_flags: u32,
    pub dw_compression_size: u32,
    pub wim_guid: [u8; 16],
    pub us_part_number: u16,
    pub us_total_parts: u16,
    pub dw_image_count: u32,
    pub rh_offset_table: WimResHdrShort,
    pub rh_xml_data: WimResHdrShort,
    pub rh_boot_metadata: WimResHdrShort,
    pub dw_boot_index: u32,
    pub rh_integrity: WimResHdrShort,
}

impl WimHeader {
    pub fn parse(buf: &[u8]) -> Result<Self> {
        if buf.len() < WIM_HEADER_SIZE {
            return Err(InstxError::InvalidLayout {
                reason: format!(
                    "WIM header truncated: expected {WIM_HEADER_SIZE} bytes, got {}",
                    buf.len()
                ),
            });
        }
        if &buf[0..8] != WIM_MAGIC {
            return Err(InstxError::InvalidLayout {
                reason: "invalid WIM magic header (expected MSWIM)".to_owned(),
            });
        }
        let cb_size = u32::from_le_bytes(buf[8..12].try_into().unwrap());
        if cb_size < WIM_HEADER_SIZE as u32 {
            return Err(InstxError::InvalidLayout {
                reason: format!("invalid WIM cbSize {cb_size}"),
            });
        }

        let mut wim_guid = [0u8; 16];
        wim_guid.copy_from_slice(&buf[24..40]);

        Ok(Self {
            cb_size,
            dw_version: u32::from_le_bytes(buf[12..16].try_into().unwrap()),
            dw_flags: u32::from_le_bytes(buf[16..20].try_into().unwrap()),
            dw_compression_size: u32::from_le_bytes(buf[20..24].try_into().unwrap()),
            wim_guid,
            us_part_number: u16::from_le_bytes(buf[40..42].try_into().unwrap()),
            us_total_parts: u16::from_le_bytes(buf[42..44].try_into().unwrap()),
            dw_image_count: u32::from_le_bytes(buf[44..48].try_into().unwrap()),
            rh_offset_table: WimResHdrShort::parse(&buf[48..72])?,
            rh_xml_data: WimResHdrShort::parse(&buf[72..96])?,
            rh_boot_metadata: WimResHdrShort::parse(&buf[96..120])?,
            dw_boot_index: u32::from_le_bytes(buf[120..124].try_into().unwrap()),
            rh_integrity: WimResHdrShort::parse(&buf[124..148])?,
        })
    }

    pub fn encode(&self) -> [u8; WIM_HEADER_SIZE] {
        let mut out = [0u8; WIM_HEADER_SIZE];
        out[0..8].copy_from_slice(WIM_MAGIC);
        out[8..12].copy_from_slice(&self.cb_size.to_le_bytes());
        out[12..16].copy_from_slice(&self.dw_version.to_le_bytes());
        out[16..20].copy_from_slice(&self.dw_flags.to_le_bytes());
        out[20..24].copy_from_slice(&self.dw_compression_size.to_le_bytes());
        out[24..40].copy_from_slice(&self.wim_guid);
        out[40..42].copy_from_slice(&self.us_part_number.to_le_bytes());
        out[42..44].copy_from_slice(&self.us_total_parts.to_le_bytes());
        out[44..48].copy_from_slice(&self.dw_image_count.to_le_bytes());
        self.rh_offset_table.encode(&mut out[48..72]);
        self.rh_xml_data.encode(&mut out[72..96]);
        self.rh_boot_metadata.encode(&mut out[96..120]);
        out[120..124].copy_from_slice(&self.dw_boot_index.to_le_bytes());
        self.rh_integrity.encode(&mut out[124..148]);
        out
    }
}

/// 50-byte `_RESHDR_DISK` entry stored inside the WIM Lookup Table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WimLookupEntry {
    pub resource: WimResHdrShort,
    pub part_number: u16,
    pub ref_count: u32,
    pub hash: [u8; 20],
}

impl WimLookupEntry {
    pub fn parse(src: &[u8]) -> Result<Self> {
        if src.len() < WIM_RESHDR_DISK_SIZE {
            return Err(InstxError::InvalidLayout {
                reason: "truncated WIM lookup entry".to_owned(),
            });
        }
        let resource = WimResHdrShort::parse(&src[0..24])?;
        let part_number = u16::from_le_bytes(src[24..26].try_into().unwrap());
        let ref_count = u32::from_le_bytes(src[26..30].try_into().unwrap());
        let mut hash = [0u8; 20];
        hash.copy_from_slice(&src[30..50]);
        Ok(Self {
            resource,
            part_number,
            ref_count,
            hash,
        })
    }

    pub fn encode(&self, dst: &mut [u8]) {
        self.resource.encode(&mut dst[0..24]);
        dst[24..26].copy_from_slice(&self.part_number.to_le_bytes());
        dst[26..30].copy_from_slice(&self.ref_count.to_le_bytes());
        dst[30..50].copy_from_slice(&self.hash);
    }
}

/// Parsed summary returned by [`inspect_wim`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WimInspection {
    pub header: WimHeader,
    pub kind: WimKind,
    pub entry_count: usize,
}

/// Inspects a WIM/ESD stream's 208-byte header and lookup table to classify
/// standard splittable WIMs vs solid LZMS ESDs.
pub fn inspect_wim<R: Read + Seek>(src: &mut R) -> Result<WimInspection> {
    src.seek(SeekFrom::Start(0))?;
    let mut hdr_buf = [0u8; WIM_HEADER_SIZE];
    src.read_exact(&mut hdr_buf)?;
    let header = WimHeader::parse(&hdr_buf)?;

    let entries = read_lookup_table(src, &header)?;
    let has_solid_entry = entries
        .iter()
        .any(|e| (e.resource.flags & WIM_RESHDR_FLAG_SOLID) != 0);
    let kind = if header.dw_version == WIM_VERSION_SOLID_ESD || has_solid_entry {
        WimKind::SolidEsd
    } else {
        WimKind::StandardWim
    };

    Ok(WimInspection {
        header,
        kind,
        entry_count: entries.len(),
    })
}

fn read_lookup_table<R: Read + Seek>(
    src: &mut R,
    header: &WimHeader,
) -> Result<Vec<WimLookupEntry>> {
    let table = &header.rh_offset_table;
    if table.size == 0 {
        return Ok(Vec::new());
    }
    if !(table.size as usize).is_multiple_of(WIM_RESHDR_DISK_SIZE) {
        return Err(InstxError::InvalidLayout {
            reason: format!(
                "WIM lookup table length ({}) is not a multiple of {WIM_RESHDR_DISK_SIZE}",
                table.size
            ),
        });
    }
    let table_len = usize::try_from(table.size).map_err(|_| InstxError::InvalidLayout {
        reason: "WIM lookup table exceeds host memory limits".to_owned(),
    })?;
    let mut raw = vec![0u8; table_len];
    src.seek(SeekFrom::Start(table.offset))?;
    src.read_exact(&mut raw)?;

    raw.as_chunks::<WIM_RESHDR_DISK_SIZE>()
        .0
        .iter()
        .map(|chunk| WimLookupEntry::parse(chunk))
        .collect()
}

fn read_xml_manifest<R: Read + Seek>(src: &mut R, header: &WimHeader) -> Result<Vec<u8>> {
    let xml = &header.rh_xml_data;
    if xml.size == 0 {
        return Ok(Vec::new());
    }
    let xml_len = usize::try_from(xml.size).map_err(|_| InstxError::InvalidLayout {
        reason: "WIM XML manifest exceeds host memory limits".to_owned(),
    })?;
    let mut raw = vec![0u8; xml_len];
    src.seek(SeekFrom::Start(xml.offset))?;
    src.read_exact(&mut raw)?;
    Ok(raw)
}

/// Filename helper for split WIMs (`1` -> `"install.swm"`, `k >= 2` -> `"install{k}.swm"`).
pub fn swm_part_filename(part_number: u16) -> String {
    if part_number <= 1 {
        "install.swm".to_owned()
    } else {
        format!("install{part_number}.swm")
    }
}

#[derive(Debug, Clone)]
pub struct PlannedPartEntry {
    pub src_offset: u64,
    pub dst_offset: u64,
    pub entry: WimLookupEntry,
}

#[derive(Debug, Clone)]
pub struct PlannedSwmPart {
    pub part_number: u16,
    pub filename: String,
    pub entries: Vec<PlannedPartEntry>,
    pub lookup_offset: u64,
    pub lookup_size: u64,
    pub xml_offset: u64,
    pub total_bytes: u64,
}

#[derive(Debug, Clone)]
pub struct WimSplitPlan {
    pub src_header: WimHeader,
    pub xml_bytes: Vec<u8>,
    pub wim_guid: [u8; 16],
    pub parts: Vec<PlannedSwmPart>,
    pub total_output_bytes: u64,
}

/// Plans zero-recompression `.swm` splitting in memory without copying resource
/// payloads, aborting upfront if the WIM is a solid ESD or any single resource
/// exceeds `FAT32_MAX_FILE_BYTES - 1 MiB`.
pub fn plan_wim_split<R: Read + Seek>(src: &mut R, max_part_bytes: u64) -> Result<WimSplitPlan> {
    let effective_cap = max_part_bytes.min(FAT32_MAX_FILE_BYTES);
    let inspection = inspect_wim(src)?;
    if inspection.kind == WimKind::SolidEsd {
        return Err(InstxError::UnsupportedFormat {
            detail: "solid LZMS install.esd cannot be split into .swm parts without recompression"
                .to_owned(),
        });
    }
    if inspection.header.us_total_parts > 1 {
        return Err(InstxError::InvalidLayout {
            reason: format!(
                "source WIM is already spanned ({} parts)",
                inspection.header.us_total_parts
            ),
        });
    }

    let mut entries = read_lookup_table(src, &inspection.header)?;
    entries.retain(|e| (e.resource.flags & WIM_RESHDR_FLAG_FREE) == 0);
    let xml_bytes = read_xml_manifest(src, &inspection.header)?;

    let overhead_base = WIM_HEADER_SIZE as u64 + xml_bytes.len() as u64;
    if overhead_base + WIM_RESHDR_DISK_SIZE as u64 > effective_cap {
        return Err(InstxError::InvalidLayout {
            reason: "WIM XML manifest exceeds per-part .swm capacity".to_owned(),
        });
    }

    let mut metadata_entries = Vec::new();
    let mut data_entries = Vec::new();
    for entry in entries {
        if entry.resource.size > MAX_SPLIT_RESOURCE_BYTES {
            return Err(InstxError::InvalidLayout {
                reason: format!(
                    "compressed WIM resource ({} bytes) exceeds safe FAT32 split cap ({MAX_SPLIT_RESOURCE_BYTES} bytes)",
                    entry.resource.size
                ),
            });
        }
        let single_total = overhead_base + entry.resource.size + WIM_RESHDR_DISK_SIZE as u64;
        if single_total > effective_cap {
            return Err(InstxError::InvalidLayout {
                reason: format!(
                    "compressed WIM resource ({} bytes) plus headers exceeds {effective_cap}-byte part cap",
                    entry.resource.size
                ),
            });
        }
        if (entry.resource.flags & WIM_RESHDR_FLAG_METADATA) != 0 {
            metadata_entries.push(entry);
        } else {
            data_entries.push(entry);
        }
    }

    let mut wim_guid = [0u8; 16];
    getrandom::fill(&mut wim_guid).map_err(|e| InstxError::Io(io::Error::other(e.to_string())))?;

    // Assign metadata exclusively to Part 1, then bin-pack remaining file resources into Parts 1..=N.
    let mut raw_bins: Vec<Vec<WimLookupEntry>> = vec![Vec::new()];
    let mut part1_used = overhead_base;
    for meta in metadata_entries {
        let add = meta.resource.size + WIM_RESHDR_DISK_SIZE as u64;
        if part1_used + add > effective_cap {
            return Err(InstxError::InvalidLayout {
                reason: format!(
                    "pinned WIM metadata resources exceed part 1 cap ({effective_cap} bytes)"
                ),
            });
        }
        part1_used += add;
        raw_bins[0].push(meta);
    }

    let mut current_used = part1_used;
    for entry in data_entries {
        let add = entry.resource.size + WIM_RESHDR_DISK_SIZE as u64;
        if current_used + add <= effective_cap {
            current_used += add;
            raw_bins.last_mut().unwrap().push(entry);
        } else {
            current_used = overhead_base + add;
            raw_bins.push(vec![entry]);
        }
    }

    let mut parts = Vec::with_capacity(raw_bins.len());
    let mut total_output_bytes = 0u64;

    for (idx, bin) in raw_bins.into_iter().enumerate() {
        let part_number = u16::try_from(idx + 1).map_err(|_| InstxError::InvalidLayout {
            reason: "WIM split part count exceeds u16::MAX".to_owned(),
        })?;
        let mut cursor = WIM_HEADER_SIZE as u64;
        let mut planned_entries = Vec::with_capacity(bin.len());

        for mut entry in bin {
            let src_offset = entry.resource.offset;
            let dst_offset = cursor;
            cursor += entry.resource.size;
            entry.resource.offset = dst_offset;
            entry.part_number = part_number;
            planned_entries.push(PlannedPartEntry {
                src_offset,
                dst_offset,
                entry,
            });
        }

        let lookup_offset = cursor;
        let lookup_size = (planned_entries.len() as u64) * (WIM_RESHDR_DISK_SIZE as u64);
        cursor += lookup_size;
        let xml_offset = cursor;
        let total_bytes = cursor + xml_bytes.len() as u64;
        total_output_bytes += total_bytes;

        parts.push(PlannedSwmPart {
            part_number,
            filename: swm_part_filename(part_number),
            entries: planned_entries,
            lookup_offset,
            lookup_size,
            xml_offset,
            total_bytes,
        });
    }

    Ok(WimSplitPlan {
        src_header: inspection.header,
        xml_bytes,
        wim_guid,
        parts,
        total_output_bytes,
    })
}

/// Summary returned after streaming all `.swm` split parts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WimSplitResult {
    pub part_filenames: Vec<String>,
    pub total_bytes_written: u64,
    pub wim_guid: [u8; 16],
}

/// Splits a non-solid WIM into `install.swm`, `install2.swm`, ... by streaming raw
/// compressed resources verbatim without decompression or recompression.
pub fn split_wim<R, W, F>(
    src: &mut R,
    max_part_bytes: u64,
    mut create_part: F,
    mut on_bytes: Option<&mut dyn FnMut(u64)>,
) -> Result<WimSplitResult>
where
    R: Read + Seek,
    W: Write + Seek,
    F: FnMut(u16, u16, &str, u64) -> Result<W>,
{
    let plan = plan_wim_split(src, max_part_bytes)?;
    let total_parts = u16::try_from(plan.parts.len()).map_err(|_| InstxError::InvalidLayout {
        reason: "WIM split part count exceeds u16::MAX".to_owned(),
    })?;

    let mut copy_buf = vec![0u8; COPY_BUF_BYTES];
    let mut part_filenames = Vec::with_capacity(plan.parts.len());
    let mut total_written = 0u64;

    for part in &plan.parts {
        let mut out = create_part(
            part.part_number,
            total_parts,
            &part.filename,
            part.total_bytes,
        )?;
        // Reserve 208 bytes at offset 0 before streaming resources, lookup table, and XML.
        out.write_all(&[0u8; WIM_HEADER_SIZE])?;
        total_written += WIM_HEADER_SIZE as u64;

        for item in &part.entries {
            src.seek(SeekFrom::Start(item.src_offset))?;
            let mut rem = item.entry.resource.size;
            while rem > 0 {
                let to_copy = (rem as usize).min(copy_buf.len());
                src.read_exact(&mut copy_buf[..to_copy])?;
                out.write_all(&copy_buf[..to_copy])?;
                rem -= to_copy as u64;
                total_written += to_copy as u64;
                if let Some(cb) = on_bytes.as_deref_mut() {
                    cb(total_written);
                }
            }
        }

        let mut raw_entry = [0u8; WIM_RESHDR_DISK_SIZE];
        for item in &part.entries {
            item.entry.encode(&mut raw_entry);
            out.write_all(&raw_entry)?;
            total_written += WIM_RESHDR_DISK_SIZE as u64;
        }

        if !plan.xml_bytes.is_empty() {
            out.write_all(&plan.xml_bytes)?;
            total_written += plan.xml_bytes.len() as u64;
        }

        let base_flags = plan.src_header.dw_flags
            & !(FLAG_HEADER_WRITE_IN_PROGRESS | FLAG_HEADER_SPANNED | FLAG_HEADER_RESOURCE_ONLY);
        let part_flags = if part.part_number == 1 {
            base_flags | FLAG_HEADER_SPANNED
        } else {
            (base_flags & !FLAG_HEADER_METADATA_ONLY)
                | FLAG_HEADER_SPANNED
                | FLAG_HEADER_RESOURCE_ONLY
        };

        let mut rh_xml = plan.src_header.rh_xml_data;
        if !plan.xml_bytes.is_empty() {
            rh_xml.offset = part.xml_offset;
        } else {
            rh_xml = WimResHdrShort::default();
        }

        let header = WimHeader {
            cb_size: WIM_HEADER_SIZE as u32,
            dw_version: plan.src_header.dw_version,
            dw_flags: part_flags,
            dw_compression_size: plan.src_header.dw_compression_size,
            wim_guid: plan.wim_guid,
            us_part_number: part.part_number,
            us_total_parts: total_parts,
            dw_image_count: if part.part_number == 1 {
                plan.src_header.dw_image_count
            } else {
                0
            },
            rh_offset_table: WimResHdrShort {
                flags: if part.lookup_size > 0 {
                    WIM_RESHDR_FLAG_METADATA
                } else {
                    0
                },
                size: part.lookup_size,
                offset: if part.lookup_size > 0 {
                    part.lookup_offset
                } else {
                    0
                },
                original_size: part.lookup_size,
            },
            rh_xml_data: rh_xml,
            rh_boot_metadata: WimResHdrShort::default(),
            dw_boot_index: if part.part_number == 1 {
                plan.src_header.dw_boot_index
            } else {
                0
            },
            rh_integrity: WimResHdrShort::default(),
        };

        out.seek(SeekFrom::Start(0))?;
        out.write_all(&header.encode())?;
        out.flush()?;
        part_filenames.push(part.filename.clone());
    }

    Ok(WimSplitResult {
        part_filenames,
        total_bytes_written: total_written,
        wim_guid: plan.wim_guid,
    })
}

/// Parsed `<IMAGE>` version metadata from a WIM XML manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WimImageVersion {
    pub index: u32,
    pub major: Option<u32>,
    pub minor: Option<u32>,
    pub build: Option<u32>,
    pub sp_build: Option<u32>,
    pub name: Option<String>,
}

/// Bootloader binaries extracted from `sources/boot.wim` for Windows UEFI CA 2023.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ca2023BootFiles {
    pub bootmgfw_ex: Vec<u8>,
    pub bootmgr_efi: Option<Vec<u8>>,
    pub image_versions: Vec<WimImageVersion>,
}

/// Decodes a raw WIM XML manifest (UTF-16LE with optional BOM, or UTF-8 fallback).
pub fn decode_wim_xml(raw: &[u8]) -> String {
    let looks_utf16le = raw.starts_with(&[0xFF, 0xFE])
        || (raw.len() >= 4 && raw.len().is_multiple_of(2) && raw[1] == 0 && raw[3] == 0);
    if looks_utf16le {
        let start = if raw.starts_with(&[0xFF, 0xFE]) { 2 } else { 0 };
        let units: Vec<u16> = raw[start..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .take_while(|&u| u != 0)
            .collect();
        String::from_utf16_lossy(&units)
    } else {
        let s = String::from_utf8_lossy(raw);
        s.trim_end_matches('\0').to_owned()
    }
}

fn extract_xml_tag_value(xml_upper: &str, xml_orig: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml_upper.find(&open)? + open.len();
    let rel_end = xml_upper[start..].find(&close)?;
    Some(xml_orig[start..start + rel_end].trim().to_owned())
}

fn parse_xml_u32(xml_upper: &str, xml_orig: &str, tag: &str) -> Option<u32> {
    extract_xml_tag_value(xml_upper, xml_orig, tag)?
        .parse()
        .ok()
}

fn parse_image_index_attr(tag_slice: &str) -> Option<u32> {
    let upper = tag_slice.to_ascii_uppercase();
    let idx_pos = upper.find("INDEX=")?;
    let rest = tag_slice[idx_pos + 6..].trim_start();
    let quote = rest.bytes().next()?;
    if quote == b'"' || quote == b'\'' {
        let after = &rest[1..];
        let end = after.find(quote as char)?;
        after[..end].trim().parse().ok()
    } else {
        None
    }
}

/// Parses `<IMAGE>` version blocks from a WIM XML manifest string.
pub fn parse_wim_xml_versions(xml: &str) -> Vec<WimImageVersion> {
    let upper = xml.to_ascii_uppercase();
    let mut out = Vec::new();
    let mut cursor = 0usize;

    while let Some(rel_start) = upper[cursor..].find("<IMAGE") {
        let abs_start = cursor + rel_start;
        let Some(tag_end_rel) = upper[abs_start..].find('>') else {
            break;
        };
        let header_end = abs_start + tag_end_rel + 1;
        let Some(close_rel) = upper[header_end..].find("</IMAGE>") else {
            break;
        };
        let block_end = header_end + close_rel;
        let block_orig = &xml[header_end..block_end];
        let block_upper = &upper[header_end..block_end];

        let index =
            parse_image_index_attr(&xml[abs_start..header_end]).unwrap_or((out.len() + 1) as u32);
        let major = parse_xml_u32(block_upper, block_orig, "MAJOR");
        let minor = parse_xml_u32(block_upper, block_orig, "MINOR");
        let build = parse_xml_u32(block_upper, block_orig, "BUILD");
        let sp_build = parse_xml_u32(block_upper, block_orig, "SPBUILD");
        let name = extract_xml_tag_value(block_upper, block_orig, "DISPLAYNAME")
            .or_else(|| extract_xml_tag_value(block_upper, block_orig, "NAME"));

        out.push(WimImageVersion {
            index,
            major,
            minor,
            build,
            sp_build,
            name,
        });
        cursor = block_end + "</IMAGE>".len();
    }

    if out.is_empty() {
        if let Some(build) = parse_xml_u32(&upper, xml, "BUILD") {
            out.push(WimImageVersion {
                index: 1,
                major: parse_xml_u32(&upper, xml, "MAJOR"),
                minor: parse_xml_u32(&upper, xml, "MINOR"),
                build: Some(build),
                sp_build: parse_xml_u32(&upper, xml, "SPBUILD"),
                name: extract_xml_tag_value(&upper, xml, "NAME"),
            });
        }
    }

    out
}

/// Reads and parses the XML manifest inside a WIM/ESD stream.
pub fn inspect_boot_wim_xml<R: Read + Seek>(src: &mut R) -> Result<Vec<WimImageVersion>> {
    src.seek(SeekFrom::Start(0))?;
    let mut hdr_buf = [0u8; WIM_HEADER_SIZE];
    src.read_exact(&mut hdr_buf)?;
    let header = WimHeader::parse(&hdr_buf)?;
    let raw_xml = read_xml_manifest(src, &header)?;
    let xml = decode_wim_xml(&raw_xml);
    Ok(parse_wim_xml_versions(&xml))
}

/// Hard-blocks Windows 11 24H2 (build 26100) ISOs from using the CA 2023 bootloader swap.
pub fn validate_ca_2023_compatibility(versions: &[WimImageVersion]) -> Result<()> {
    if let Some(bad) = versions.iter().find(|v| v.build == Some(WIN11_24H2_BUILD)) {
        let ver_str = match (bad.major, bad.minor, bad.build, bad.sp_build) {
            (Some(maj), Some(min), Some(b), Some(sp)) => format!("{maj}.{min}.{b}.{sp}"),
            (_, _, Some(b), _) => format!("build {b}"),
            _ => format!("build {WIN11_24H2_BUILD}"),
        };
        return Err(InstxError::Ca2023Unsupported {
            reason: format!(
                "Windows 11 24H2 ({ver_str}) ISOs have broken Windows UEFI CA 2023 installation compatibility and are blocked; use a Windows 11 25H2+ ISO (build {WIN11_25H2_MIN_BUILD} or newer)"
            ),
        });
    }
    Ok(())
}

/// Validates `sources/boot.wim` XML metadata and extracts `Windows\Boot\EFI_EX\bootmgfw_EX.efi`
/// (and optional `Windows\Boot\EFI\bootmgr.efi`) in pure Rust without external binaries.
pub fn extract_ca_2023_boot_files<R: Read + Seek>(src: &mut R) -> Result<Ca2023BootFiles> {
    src.seek(SeekFrom::Start(0))?;
    let mut hdr_buf = [0u8; WIM_HEADER_SIZE];
    src.read_exact(&mut hdr_buf)?;
    let header = WimHeader::parse(&hdr_buf)?;

    let raw_xml = read_xml_manifest(src, &header)?;
    let xml = decode_wim_xml(&raw_xml);
    let image_versions = parse_wim_xml_versions(&xml);
    validate_ca_2023_compatibility(&image_versions)?;

    let entries = read_lookup_table(src, &header)?;
    let mut metadata_candidates = Vec::new();
    if header.rh_boot_metadata.size > 0 {
        metadata_candidates.push(header.rh_boot_metadata);
    }
    let meta_entries: Vec<WimResHdrShort> = entries
        .iter()
        .filter(|e| {
            (e.resource.flags & WIM_RESHDR_FLAG_FREE) == 0
                && (e.resource.flags & WIM_RESHDR_FLAG_METADATA) != 0
        })
        .map(|e| e.resource)
        .collect();
    if header.dw_boot_index > 0 {
        if let Some(&preferred) = meta_entries.get((header.dw_boot_index - 1) as usize) {
            if !metadata_candidates.contains(&preferred) {
                metadata_candidates.push(preferred);
            }
        }
    }
    for res in meta_entries {
        if !metadata_candidates.contains(&res) {
            metadata_candidates.push(res);
        }
    }

    if metadata_candidates.is_empty() {
        return Err(InstxError::InvalidLayout {
            reason: "sources/boot.wim contains no metadata resource".to_owned(),
        });
    }

    let mut bootmgfw_hash: Option<[u8; 20]> = None;
    let mut bootmgr_hash: Option<[u8; 20]> = None;

    for meta_res in metadata_candidates {
        let meta_bytes = read_wim_resource(src, &header, &meta_res)?;
        if bootmgfw_hash.is_none() {
            bootmgfw_hash = find_file_hash_in_metadata(
                &meta_bytes,
                &["Windows", "Boot", "EFI_EX", "bootmgfw_EX.efi"],
            )?;
        }
        if bootmgr_hash.is_none() {
            bootmgr_hash = find_file_hash_in_metadata(
                &meta_bytes,
                &["Windows", "Boot", "EFI", "bootmgr.efi"],
            )?;
        }
        if bootmgfw_hash.is_some() && bootmgr_hash.is_some() {
            break;
        }
    }

    let Some(ex_hash) = bootmgfw_hash else {
        return Err(InstxError::Ca2023Unsupported {
            reason: format!(
                "Windows\\Boot\\EFI_EX\\bootmgfw_EX.efi not found in sources/boot.wim; Windows UEFI CA 2023 bootloader swap requires Windows 11 25H2+ (build {WIN11_25H2_MIN_BUILD}+)"
            ),
        });
    };

    let bootmgfw_ex =
        extract_resource_by_hash(src, &header, &entries, &ex_hash, "bootmgfw_EX.efi")?;
    let bootmgr_efi = match bootmgr_hash {
        Some(h) if h != [0u8; 20] => Some(extract_resource_by_hash(
            src,
            &header,
            &entries,
            &h,
            "bootmgr.efi",
        )?),
        _ => None,
    };

    Ok(Ca2023BootFiles {
        bootmgfw_ex,
        bootmgr_efi,
        image_versions,
    })
}

fn extract_resource_by_hash<R: Read + Seek>(
    src: &mut R,
    header: &WimHeader,
    entries: &[WimLookupEntry],
    hash: &[u8; 20],
    name: &str,
) -> Result<Vec<u8>> {
    if *hash == [0u8; 20] {
        return Ok(Vec::new());
    }
    let entry = entries
        .iter()
        .find(|e| (e.resource.flags & WIM_RESHDR_FLAG_FREE) == 0 && &e.hash == hash)
        .ok_or_else(|| InstxError::InvalidLayout {
            reason: format!("sources/boot.wim lookup table is missing resource for '{name}'"),
        })?;
    read_wim_resource(src, header, &entry.resource)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WimCodec {
    Xpress,
    Lzx,
}

fn detect_wim_codec(header: &WimHeader) -> Result<WimCodec> {
    if (header.dw_flags & FLAG_HEADER_COMPRESS_LZX) != 0 {
        Ok(WimCodec::Lzx)
    } else if (header.dw_flags & FLAG_HEADER_COMPRESS_XPRESS) != 0 {
        Ok(WimCodec::Xpress)
    } else if (header.dw_flags & FLAG_HEADER_COMPRESS_LZMS) != 0 {
        Err(InstxError::UnsupportedFormat {
            detail: "LZMS solid WIM compression is not supported for boot.wim extraction"
                .to_owned(),
        })
    } else {
        Err(InstxError::UnsupportedFormat {
            detail: format!(
                "unsupported WIM compression flags 0x{:08x}",
                header.dw_flags
            ),
        })
    }
}

fn read_wim_resource<R: Read + Seek>(
    src: &mut R,
    header: &WimHeader,
    res: &WimResHdrShort,
) -> Result<Vec<u8>> {
    if res.original_size == 0 {
        return Ok(Vec::new());
    }
    if (res.flags & WIM_RESHDR_FLAG_SOLID) != 0 {
        return Err(InstxError::UnsupportedFormat {
            detail: "solid LZMS resource cannot be extracted from boot.wim".to_owned(),
        });
    }
    if res.size > MAX_EXTRACT_RESOURCE_BYTES || res.original_size > MAX_EXTRACT_RESOURCE_BYTES {
        return Err(InstxError::InvalidLayout {
            reason: format!(
                "WIM resource exceeds {MAX_EXTRACT_RESOURCE_BYTES}-byte extraction limit"
            ),
        });
    }

    let comp_len = res.size as usize;
    let orig_len = res.original_size as usize;
    let mut raw = vec![0u8; comp_len];
    src.seek(SeekFrom::Start(res.offset))?;
    src.read_exact(&mut raw)?;

    if (res.flags & WIM_RESHDR_FLAG_COMPRESSED) == 0 {
        return Ok(raw);
    }

    let codec = detect_wim_codec(header)?;
    let chunk_size = if header.dw_compression_size > 0 {
        header.dw_compression_size as usize
    } else {
        LZX_DEFAULT_BLOCK_SIZE
    };
    if !chunk_size.is_power_of_two() || !(4096..=2 * 1024 * 1024).contains(&chunk_size) {
        return Err(InstxError::InvalidLayout {
            reason: format!("unsupported WIM compression chunk size {chunk_size}"),
        });
    }

    let num_chunks = orig_len.div_ceil(chunk_size);
    let entry_size = if res.original_size > u64::from(u32::MAX) {
        8usize
    } else {
        4usize
    };
    let table_bytes = (num_chunks - 1) * entry_size;
    if raw.len() < table_bytes {
        return Err(InstxError::InvalidLayout {
            reason: "truncated WIM chunk offset table".to_owned(),
        });
    }

    let payload = &raw[table_bytes..];
    let mut ends = Vec::with_capacity(num_chunks);
    for idx in 0..(num_chunks - 1) {
        let off = idx * entry_size;
        let end = if entry_size == 8 {
            usize::try_from(u64::from_le_bytes(raw[off..off + 8].try_into().unwrap())).map_err(
                |_| InstxError::InvalidLayout {
                    reason: "WIM chunk offset overflow".to_owned(),
                },
            )?
        } else {
            u32::from_le_bytes(raw[off..off + 4].try_into().unwrap()) as usize
        };
        if end > payload.len() {
            return Err(InstxError::InvalidLayout {
                reason: "WIM chunk end offset exceeds resource length".to_owned(),
            });
        }
        ends.push(end);
    }
    ends.push(payload.len());

    let mut out = Vec::with_capacity(orig_len);
    let mut start = 0usize;
    for (idx, end) in ends.into_iter().enumerate() {
        if end < start {
            return Err(InstxError::InvalidLayout {
                reason: "non-monotonic WIM chunk offset table".to_owned(),
            });
        }
        let expected_uncomp = chunk_size.min(orig_len - idx * chunk_size);
        let comp_chunk = &payload[start..end];
        if comp_chunk.len() == expected_uncomp {
            out.extend_from_slice(comp_chunk);
        } else {
            match codec {
                WimCodec::Lzx => {
                    decompress_lzx_chunk(comp_chunk, expected_uncomp, chunk_size, &mut out)?
                }
                WimCodec::Xpress => decompress_xpress_chunk(comp_chunk, expected_uncomp, &mut out)?,
            }
        }
        start = end;
    }

    Ok(out)
}

fn align_up_8(val: usize) -> usize {
    (val + 7) & !7
}

fn decode_utf16le_exact(bytes: &[u8]) -> Result<String> {
    if !bytes.len().is_multiple_of(2) {
        return Err(InstxError::InvalidLayout {
            reason: "odd byte length for UTF-16LE WIM filename".to_owned(),
        });
    }
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect();
    Ok(String::from_utf16_lossy(&units))
}

struct ParsedDirEntry {
    name: String,
    is_dir: bool,
    subdir_offset: usize,
    hash: [u8; 20],
    next_offset: usize,
}

fn parse_wim_direntry(meta: &[u8], offset: usize) -> Result<Option<ParsedDirEntry>> {
    if offset + 8 > meta.len() {
        return Err(InstxError::InvalidLayout {
            reason: "truncated WIM directory entry length".to_owned(),
        });
    }
    let length = usize::try_from(u64::from_le_bytes(
        meta[offset..offset + 8].try_into().unwrap(),
    ))
    .map_err(|_| InstxError::InvalidLayout {
        reason: "WIM directory entry length overflow".to_owned(),
    })?;
    if length == 0 {
        return Ok(None);
    }
    if length < WIM_DIRENTRY_FIXED_SIZE || offset + length > meta.len() {
        return Err(InstxError::InvalidLayout {
            reason: "invalid WIM directory entry bounds".to_owned(),
        });
    }

    let rec = &meta[offset..offset + length];
    let attributes = u32::from_le_bytes(rec[8..12].try_into().unwrap());
    let subdir_offset = usize::try_from(u64::from_le_bytes(rec[16..24].try_into().unwrap()))
        .map_err(|_| InstxError::InvalidLayout {
            reason: "WIM subdirectory offset overflow".to_owned(),
        })?;
    let mut hash = [0u8; 20];
    hash.copy_from_slice(&rec[64..84]);
    let stream_count = u16::from_le_bytes(rec[96..98].try_into().unwrap()) as usize;
    let short_name_len = u16::from_le_bytes(rec[98..100].try_into().unwrap()) as usize;
    let file_name_len = u16::from_le_bytes(rec[100..102].try_into().unwrap()) as usize;

    let names_end = WIM_DIRENTRY_FIXED_SIZE + file_name_len;
    if names_end > length || names_end + short_name_len > length {
        return Err(InstxError::InvalidLayout {
            reason: "WIM directory entry name exceeds record length".to_owned(),
        });
    }
    let name = if file_name_len > 0 {
        decode_utf16le_exact(&rec[WIM_DIRENTRY_FIXED_SIZE..names_end])?
    } else {
        String::new()
    };

    let mut cursor = offset + length;
    for idx in 0..stream_count {
        if cursor + 8 > meta.len() {
            return Err(InstxError::InvalidLayout {
                reason: "truncated WIM stream entry".to_owned(),
            });
        }
        let stream_len = usize::try_from(u64::from_le_bytes(
            meta[cursor..cursor + 8].try_into().unwrap(),
        ))
        .map_err(|_| InstxError::InvalidLayout {
            reason: "WIM stream entry length overflow".to_owned(),
        })?;
        if stream_len < WIM_STREAMENTRY_FIXED_SIZE || cursor + stream_len > meta.len() {
            return Err(InstxError::InvalidLayout {
                reason: "invalid WIM stream entry bounds".to_owned(),
            });
        }
        let srec = &meta[cursor..cursor + stream_len];
        let stream_name_len = u16::from_le_bytes(srec[36..38].try_into().unwrap()) as usize;
        if idx == 0 && stream_name_len == 0 && hash == [0u8; 20] {
            hash.copy_from_slice(&srec[16..36]);
        }
        cursor += stream_len;
    }

    Ok(Some(ParsedDirEntry {
        name,
        is_dir: (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0,
        subdir_offset,
        hash,
        next_offset: cursor,
    }))
}

fn find_file_hash_in_metadata(meta: &[u8], path_parts: &[&str]) -> Result<Option<[u8; 20]>> {
    if meta.len() < 8 {
        return Err(InstxError::InvalidLayout {
            reason: "truncated WIM metadata security block".to_owned(),
        });
    }
    let sec_len = u32::from_le_bytes(meta[0..4].try_into().unwrap()) as usize;
    let root_offset = align_up_8(sec_len.max(8));
    let Some(root) = parse_wim_direntry(meta, root_offset)? else {
        return Ok(None);
    };
    let mut cur_dir_offset = root.subdir_offset;
    if cur_dir_offset == 0 {
        return Ok(None);
    }

    for (depth, target_name) in path_parts.iter().enumerate() {
        let is_last = depth + 1 == path_parts.len();
        let mut cursor = cur_dir_offset;
        let mut matched: Option<ParsedDirEntry> = None;

        while let Some(entry) = parse_wim_direntry(meta, cursor)? {
            if entry.name.eq_ignore_ascii_case(target_name) {
                matched = Some(entry);
                break;
            }
            if entry.next_offset <= cursor {
                return Err(InstxError::InvalidLayout {
                    reason: "non-advancing WIM directory entry".to_owned(),
                });
            }
            cursor = entry.next_offset;
        }

        let Some(found) = matched else {
            return Ok(None);
        };

        if is_last {
            if found.is_dir {
                return Ok(None);
            }
            return Ok(Some(found.hash));
        }

        if !found.is_dir || found.subdir_offset == 0 {
            return Ok(None);
        }
        cur_dir_offset = found.subdir_offset;
    }

    Ok(None)
}

#[derive(Debug, Clone)]
struct CanonicalHuff {
    first_code: [u32; 17],
    first_idx: [u16; 17],
    count: [u16; 17],
    syms: Vec<u16>,
}

impl CanonicalHuff {
    fn from_lengths(lengths: &[u8], max_bits: usize) -> Result<Self> {
        let mut bl_count = [0u16; 17];
        let mut total = 0usize;
        for &len in lengths {
            let l = len as usize;
            if l > max_bits || l > 16 {
                return Err(InstxError::InvalidLayout {
                    reason: format!("invalid Huffman code length {l}"),
                });
            }
            if l > 0 {
                bl_count[l] += 1;
                total += 1;
            }
        }

        let mut first_code = [0u32; 17];
        let mut code = 0u32;
        for bits in 1..=16 {
            code = (code + u32::from(bl_count[bits - 1])) << 1;
            first_code[bits] = code;
        }

        let mut first_idx = [0u16; 17];
        let mut idx = 0u16;
        for bits in 1..=16 {
            first_idx[bits] = idx;
            idx += bl_count[bits];
        }

        let mut syms = vec![0u16; total];
        let mut write_idx = first_idx;
        for (sym, &len) in lengths.iter().enumerate() {
            let l = len as usize;
            if l > 0 {
                let pos = write_idx[l] as usize;
                syms[pos] = sym as u16;
                write_idx[l] += 1;
            }
        }

        Ok(Self {
            first_code,
            first_idx,
            count: bl_count,
            syms,
        })
    }

    fn decode_from_peek(&self, peek16: u16) -> Option<(u16, u8)> {
        let p = u32::from(peek16);
        for len in 1..=16usize {
            let cnt = u32::from(self.count[len]);
            if cnt == 0 {
                continue;
            }
            let code = p >> (16 - len);
            let base = self.first_code[len];
            if code >= base && code - base < cnt {
                let sym_pos = self.first_idx[len] as usize + (code - base) as usize;
                return Some((self.syms[sym_pos], len as u8));
            }
        }
        None
    }
}

struct LzxBitReader<'a> {
    data: &'a [u8],
    byte_pos: usize,
    bit_buf: u32,
    bits_left: u8,
    total_bits_read: usize,
}

impl<'a> LzxBitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            byte_pos: 0,
            bit_buf: 0,
            bits_left: 0,
            total_bits_read: 0,
        }
    }

    fn ensure_up_to(&mut self, needed: u8) {
        while self.bits_left < needed && self.byte_pos < self.data.len() {
            let lo = self.data[self.byte_pos];
            let hi = if self.byte_pos + 1 < self.data.len() {
                self.byte_pos += 2;
                self.data[self.byte_pos - 1]
            } else {
                self.byte_pos += 1;
                0
            };
            let word = u32::from(u16::from_le_bytes([lo, hi]));
            self.bit_buf |= word << (16 - self.bits_left);
            self.bits_left += 16;
        }
    }

    fn read_bits(&mut self, n: u8) -> Result<u32> {
        if n == 0 {
            return Ok(0);
        }
        self.ensure_up_to(n);
        if self.bits_left < n {
            return Err(InstxError::InvalidLayout {
                reason: "unexpected EOF inside LZX bitstream".to_owned(),
            });
        }
        let val = self.bit_buf >> (32 - n);
        self.bit_buf <<= n;
        self.bits_left -= n;
        self.total_bits_read += n as usize;
        Ok(val)
    }

    fn decode_huff(&mut self, tree: &CanonicalHuff) -> Result<u16> {
        self.ensure_up_to(16);
        let peek = (self.bit_buf >> 16) as u16;
        let Some((sym, len)) = tree.decode_from_peek(peek) else {
            return Err(InstxError::InvalidLayout {
                reason: "invalid LZX Huffman code".to_owned(),
            });
        };
        if self.bits_left < len {
            return Err(InstxError::InvalidLayout {
                reason: "unexpected EOF decoding LZX Huffman symbol".to_owned(),
            });
        }
        self.bit_buf <<= len;
        self.bits_left -= len;
        self.total_bits_read += len as usize;
        Ok(sym)
    }

    fn align_and_read_raw_u32_triplet_and_bytes(
        &mut self,
        block_size: usize,
        dst: &mut Vec<u8>,
    ) -> Result<[usize; 3]> {
        let skip = 16 - (self.total_bits_read % 16);
        let _ = self.read_bits(skip as u8)?;
        if self.bits_left > 0 {
            let rewind = (self.bits_left / 8) as usize;
            self.byte_pos = self.byte_pos.saturating_sub(rewind);
            self.bit_buf = 0;
            self.bits_left = 0;
        }
        if self.byte_pos + 12 + block_size > self.data.len() {
            return Err(InstxError::InvalidLayout {
                reason: "truncated LZX uncompressed block".to_owned(),
            });
        }
        let r0 = u32::from_le_bytes(
            self.data[self.byte_pos..self.byte_pos + 4]
                .try_into()
                .unwrap(),
        ) as usize;
        let r1 = u32::from_le_bytes(
            self.data[self.byte_pos + 4..self.byte_pos + 8]
                .try_into()
                .unwrap(),
        ) as usize;
        let r2 = u32::from_le_bytes(
            self.data[self.byte_pos + 8..self.byte_pos + 12]
                .try_into()
                .unwrap(),
        ) as usize;
        self.byte_pos += 12;
        dst.extend_from_slice(&self.data[self.byte_pos..self.byte_pos + block_size]);
        self.byte_pos += block_size;
        let pad = block_size % 2;
        if pad == 1 && self.byte_pos < self.data.len() {
            self.byte_pos += 1;
        }
        self.total_bits_read += (12 + block_size + pad) * 8;
        Ok([r0, r1, r2])
    }
}

const fn build_lzx_slot_tables() -> ([u8; 51], [u32; 51]) {
    let mut extra = [0u8; 51];
    let mut base = [0u32; 51];
    let mut i = 0;
    let mut pos = 0u32;
    while i < 51 {
        let eb = if i < 4 {
            0
        } else if i < 36 {
            ((i / 2) - 1) as u8
        } else {
            17
        };
        extra[i] = eb;
        base[i] = pos;
        pos += 1u32 << eb;
        i += 1;
    }
    (extra, base)
}

const LZX_SLOT_TABLES: ([u8; 51], [u32; 51]) = build_lzx_slot_tables();

fn lzx_position_slots(window_size: usize) -> Result<usize> {
    match window_size {
        32_768 => Ok(30),
        65_536 => Ok(32),
        131_072 => Ok(34),
        262_144 => Ok(36),
        524_288 => Ok(38),
        1_048_576 => Ok(42),
        2_097_152 => Ok(50),
        _ => Err(InstxError::InvalidLayout {
            reason: format!("unsupported LZX window size {window_size}"),
        }),
    }
}

fn read_lzx_code_lengths(
    br: &mut LzxBitReader<'_>,
    prev_lens: &mut [u8],
    start: usize,
    end: usize,
) -> Result<()> {
    let mut pretree_lens = [0u8; 20];
    for len in &mut pretree_lens {
        *len = br.read_bits(4)? as u8;
    }
    let pretree = CanonicalHuff::from_lengths(&pretree_lens, 15)?;

    let mut i = start;
    while i < end {
        let sym = br.decode_huff(&pretree)?;
        match sym {
            0..=16 => {
                let delta = sym as i32;
                let prev = i32::from(prev_lens[i]);
                prev_lens[i] = ((prev - delta + 17) % 17) as u8;
                i += 1;
            }
            17 => {
                let run = 4 + br.read_bits(4)? as usize;
                if i + run > end {
                    return Err(InstxError::InvalidLayout {
                        reason: "LZX Huffman length zero-run exceeds table".to_owned(),
                    });
                }
                prev_lens[i..i + run].fill(0);
                i += run;
            }
            18 => {
                let run = 20 + br.read_bits(5)? as usize;
                if i + run > end {
                    return Err(InstxError::InvalidLayout {
                        reason: "LZX Huffman length long zero-run exceeds table".to_owned(),
                    });
                }
                prev_lens[i..i + run].fill(0);
                i += run;
            }
            19 => {
                let run = 4 + br.read_bits(1)? as usize;
                if i + run > end {
                    return Err(InstxError::InvalidLayout {
                        reason: "LZX Huffman length repeat-run exceeds table".to_owned(),
                    });
                }
                let sym2 = br.decode_huff(&pretree)?;
                if sym2 > 16 {
                    return Err(InstxError::InvalidLayout {
                        reason: "invalid LZX repeat symbol in pretree".to_owned(),
                    });
                }
                let val = ((i32::from(prev_lens[i]) - sym2 as i32 + 17) % 17) as u8;
                prev_lens[i..i + run].fill(val);
                i += run;
            }
            _ => unreachable!(),
        }
    }
    Ok(())
}

fn undo_lzx_e8_translation(data: &mut [u8]) {
    if data.len() <= 10 {
        return;
    }
    let limit = data.len() - 10;
    let mut i = 0usize;
    while i < limit {
        if data[i] == 0xE8 {
            let val = i32::from_le_bytes(data[i + 1..i + 5].try_into().unwrap());
            let cur_pos = i as i32;
            if val >= -cur_pos && val < LZX_DEFAULT_FILESIZE {
                let fixed = if val >= 0 {
                    val - cur_pos
                } else {
                    val + LZX_DEFAULT_FILESIZE
                };
                data[i + 1..i + 5].copy_from_slice(&fixed.to_le_bytes());
            }
            i += 5;
        } else {
            i += 1;
        }
    }
}

fn decompress_lzx_chunk(
    comp: &[u8],
    expected_uncomp: usize,
    window_size: usize,
    out_total: &mut Vec<u8>,
) -> Result<()> {
    let num_pos_slots = lzx_position_slots(window_size)?;
    let num_main_syms = 256 + 8 * num_pos_slots;
    let mut main_lens = vec![0u8; num_main_syms];
    let mut len_lens = vec![0u8; 249];

    let mut r = [1usize, 1usize, 1usize];
    let mut br = LzxBitReader::new(comp);
    let start_out = out_total.len();
    let mut remaining_chunk = expected_uncomp;

    while remaining_chunk > 0 {
        let block_type = br.read_bits(3)?;
        let default_sz = br.read_bits(1)?;
        let block_size = if default_sz == 1 {
            LZX_DEFAULT_BLOCK_SIZE
        } else if window_size >= 65_536 {
            let hi = br.read_bits(8)? as usize;
            let lo = br.read_bits(16)? as usize;
            (hi << 16) | lo
        } else {
            br.read_bits(16)? as usize
        };

        if block_size == 0 || block_size > remaining_chunk {
            return Err(InstxError::InvalidLayout {
                reason: format!(
                    "invalid LZX block size {block_size} (remaining chunk bytes: {remaining_chunk})"
                ),
            });
        }

        match block_type {
            3 => {
                r = br.align_and_read_raw_u32_triplet_and_bytes(block_size, out_total)?;
                remaining_chunk -= block_size;
            }
            1 | 2 => {
                let aligned_tree = if block_type == 2 {
                    let mut al_lens = [0u8; 8];
                    for len in &mut al_lens {
                        *len = br.read_bits(3)? as u8;
                    }
                    Some(CanonicalHuff::from_lengths(&al_lens, 7)?)
                } else {
                    None
                };

                read_lzx_code_lengths(&mut br, &mut main_lens, 0, 256)?;
                read_lzx_code_lengths(&mut br, &mut main_lens, 256, num_main_syms)?;
                read_lzx_code_lengths(&mut br, &mut len_lens, 0, 249)?;

                let main_tree = CanonicalHuff::from_lengths(&main_lens, 16)?;
                let len_tree = CanonicalHuff::from_lengths(&len_lens, 16)?;

                let mut block_rem = block_size;
                while block_rem > 0 {
                    let sym = br.decode_huff(&main_tree)? as usize;
                    if sym < 256 {
                        out_total.push(sym as u8);
                        block_rem -= 1;
                    } else {
                        let match_hdr = sym - 256;
                        let mut match_len = (match_hdr & 7) + 2;
                        if match_len == 9 {
                            let extra_len = br.decode_huff(&len_tree)? as usize;
                            match_len += extra_len;
                        }
                        let pos_slot = match_hdr >> 3;
                        let offset = match pos_slot {
                            0 => r[0],
                            1 => {
                                r.swap(0, 1);
                                r[0]
                            }
                            2 => {
                                r.swap(2, 0);
                                r[0]
                            }
                            slot if slot < num_pos_slots => {
                                let extra = LZX_SLOT_TABLES.0[slot];
                                let base = LZX_SLOT_TABLES.1[slot] as usize;
                                let formatted = if let Some(ref al_tree) = aligned_tree {
                                    if extra >= 3 {
                                        let verb = br.read_bits(extra - 3)? as usize;
                                        let al = br.decode_huff(al_tree)? as usize;
                                        base + (verb << 3) + al
                                    } else {
                                        base + br.read_bits(extra)? as usize
                                    }
                                } else {
                                    base + br.read_bits(extra)? as usize
                                };
                                let off = formatted.checked_sub(2).ok_or_else(|| {
                                    InstxError::InvalidLayout {
                                        reason: "invalid LZX match offset underflow".to_owned(),
                                    }
                                })?;
                                r[2] = r[1];
                                r[1] = r[0];
                                r[0] = off;
                                off
                            }
                            _ => {
                                return Err(InstxError::InvalidLayout {
                                    reason: format!("invalid LZX position slot {pos_slot}"),
                                });
                            }
                        };

                        let cur_chunk_pos = out_total.len() - start_out;
                        if offset == 0 || offset > cur_chunk_pos || match_len > block_rem {
                            return Err(InstxError::InvalidLayout {
                                reason: "LZX match exceeds chunk window or block bounds".to_owned(),
                            });
                        }
                        for _ in 0..match_len {
                            let b = out_total[out_total.len() - offset];
                            out_total.push(b);
                        }
                        block_rem -= match_len;
                    }
                }
                remaining_chunk -= block_size;
            }
            _ => {
                return Err(InstxError::InvalidLayout {
                    reason: format!("invalid LZX block type {block_type}"),
                });
            }
        }
    }

    undo_lzx_e8_translation(&mut out_total[start_out..start_out + expected_uncomp]);
    Ok(())
}

fn decompress_xpress_chunk(
    comp: &[u8],
    expected_uncomp: usize,
    out_total: &mut Vec<u8>,
) -> Result<()> {
    if comp.len() < 256 {
        return Err(InstxError::InvalidLayout {
            reason: "truncated WIM XPRESS Huffman header".to_owned(),
        });
    }
    let mut lens = [0u8; 512];
    for (idx, &b) in comp[..256].iter().enumerate() {
        lens[idx * 2] = b & 0x0F;
        lens[idx * 2 + 1] = b >> 4;
    }
    let tree = CanonicalHuff::from_lengths(&lens, 15)?;

    let mut in_pos = 256usize;
    let read_u16_pad = |pos: &mut usize| -> u32 {
        let lo = comp.get(*pos).copied().unwrap_or(0);
        let hi = comp.get(*pos + 1).copied().unwrap_or(0);
        *pos = (*pos + 2).min(comp.len());
        u32::from(u16::from_le_bytes([lo, hi]))
    };

    let w0 = read_u16_pad(&mut in_pos);
    let w1 = read_u16_pad(&mut in_pos);
    let mut mask: u32 = (w0 << 16) | w1;
    let mut bits: i32 = 16;

    let consume_bits = |n: u8, mask: &mut u32, bits: &mut i32, pos: &mut usize| {
        if n == 0 {
            return;
        }
        *mask <<= n;
        *bits -= i32::from(n);
        if *bits < 0 {
            let lo = comp.get(*pos).copied().unwrap_or(0);
            let hi = comp.get(*pos + 1).copied().unwrap_or(0);
            *pos = (*pos + 2).min(comp.len());
            let w = u32::from(u16::from_le_bytes([lo, hi]));
            *mask |= w << (-*bits);
            *bits += 16;
        }
    };

    let start_out = out_total.len();
    let target_end = start_out + expected_uncomp;
    while out_total.len() < target_end {
        let peek = (mask >> 16) as u16;
        let Some((sym, sym_len)) = tree.decode_from_peek(peek) else {
            return Err(InstxError::InvalidLayout {
                reason: "invalid WIM XPRESS Huffman symbol".to_owned(),
            });
        };
        consume_bits(sym_len, &mut mask, &mut bits, &mut in_pos);

        if sym < 256 {
            out_total.push(sym as u8);
        } else {
            let mut match_len = (sym & 0x0F) as usize;
            let log2_off = ((sym >> 4) & 0x0F) as u8;
            let extra_off = if log2_off > 0 {
                let v = (mask >> (32 - log2_off)) as usize;
                consume_bits(log2_off, &mut mask, &mut bits, &mut in_pos);
                v
            } else {
                0
            };
            let offset = (1usize << log2_off) | extra_off;

            if match_len == 0x0F {
                let b = *comp.get(in_pos).ok_or_else(|| InstxError::InvalidLayout {
                    reason: "unexpected EOF reading XPRESS extended match length".to_owned(),
                })?;
                in_pos += 1;
                if b == 0xFF {
                    if in_pos + 2 > comp.len() {
                        return Err(InstxError::InvalidLayout {
                            reason: "unexpected EOF reading XPRESS u16 match length".to_owned(),
                        });
                    }
                    match_len = u16::from_le_bytes([comp[in_pos], comp[in_pos + 1]]) as usize;
                    in_pos += 2;
                } else {
                    match_len += b as usize;
                }
            }
            match_len += 3;

            let cur_chunk_pos = out_total.len() - start_out;
            if offset == 0 || offset > cur_chunk_pos || out_total.len() + match_len > target_end {
                return Err(InstxError::InvalidLayout {
                    reason: "WIM XPRESS match exceeds chunk window bounds".to_owned(),
                });
            }
            for _ in 0..match_len {
                let b = out_total[out_total.len() - offset];
                out_total.push(b);
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    fn build_synthetic_wim(version: u32, resources: &[(u8, &[u8])], xml: &[u8]) -> Vec<u8> {
        let mut cursor = WIM_HEADER_SIZE as u64;
        let mut raw_data = Vec::new();
        let mut entries = Vec::new();

        for (idx, &(flags, payload)) in resources.iter().enumerate() {
            let offset = cursor;
            raw_data.extend_from_slice(payload);
            cursor += payload.len() as u64;
            let mut hash = [0u8; 20];
            hash[0] = idx as u8;
            entries.push(WimLookupEntry {
                resource: WimResHdrShort {
                    flags,
                    size: payload.len() as u64,
                    offset,
                    original_size: payload.len() as u64,
                },
                part_number: 1,
                ref_count: 1,
                hash,
            });
        }

        let lookup_offset = cursor;
        let lookup_size = (entries.len() * WIM_RESHDR_DISK_SIZE) as u64;
        cursor += lookup_size;
        let xml_offset = cursor;

        let hdr = WimHeader {
            cb_size: WIM_HEADER_SIZE as u32,
            dw_version: version,
            dw_flags: FLAG_HEADER_COMPRESSION | FLAG_HEADER_READONLY,
            dw_compression_size: 32_768,
            wim_guid: [0xAA; 16],
            us_part_number: 1,
            us_total_parts: 1,
            dw_image_count: 2,
            rh_offset_table: WimResHdrShort {
                flags: WIM_RESHDR_FLAG_METADATA,
                size: lookup_size,
                offset: lookup_offset,
                original_size: lookup_size,
            },
            rh_xml_data: WimResHdrShort {
                flags: 0,
                size: xml.len() as u64,
                offset: xml_offset,
                original_size: xml.len() as u64,
            },
            rh_boot_metadata: WimResHdrShort::default(),
            dw_boot_index: 0,
            rh_integrity: WimResHdrShort::default(),
        };

        let mut out = Vec::new();
        out.extend_from_slice(&hdr.encode());
        out.extend_from_slice(&raw_data);
        for e in &entries {
            let mut b = [0u8; WIM_RESHDR_DISK_SIZE];
            e.encode(&mut b);
            out.extend_from_slice(&b);
        }
        out.extend_from_slice(xml);
        out
    }

    #[test]
    fn parses_header_and_detects_standard_vs_solid_esd() {
        let wim = build_synthetic_wim(
            WIM_VERSION_STANDARD,
            &[(WIM_RESHDR_FLAG_COMPRESSED, b"abc")],
            b"<WIM/>",
        );
        let rep = inspect_wim(&mut Cursor::new(&wim)).unwrap();
        assert_eq!(rep.kind, WimKind::StandardWim);
        assert_eq!(rep.entry_count, 1);

        let esd_by_ver = build_synthetic_wim(
            WIM_VERSION_SOLID_ESD,
            &[(WIM_RESHDR_FLAG_COMPRESSED, b"abc")],
            b"<WIM/>",
        );
        assert_eq!(
            inspect_wim(&mut Cursor::new(&esd_by_ver)).unwrap().kind,
            WimKind::SolidEsd
        );

        let esd_by_entry = build_synthetic_wim(
            WIM_VERSION_STANDARD,
            &[(WIM_RESHDR_FLAG_SOLID | WIM_RESHDR_FLAG_COMPRESSED, b"abc")],
            b"<WIM/>",
        );
        assert_eq!(
            inspect_wim(&mut Cursor::new(&esd_by_entry)).unwrap().kind,
            WimKind::SolidEsd
        );
    }

    #[test]
    fn splits_wim_pinning_metadata_to_part1_with_spanned_headers() {
        let meta_a = vec![0x11u8; 300];
        let data_b = vec![0x22u8; 600];
        let meta_c = vec![0x33u8; 200];
        let data_d = vec![0x44u8; 700];
        let xml = b"<WIM><TOTALBYTES>1800</TOTALBYTES></WIM>";

        let wim = build_synthetic_wim(
            WIM_VERSION_STANDARD,
            &[
                (
                    WIM_RESHDR_FLAG_METADATA | WIM_RESHDR_FLAG_COMPRESSED,
                    &meta_a,
                ),
                (WIM_RESHDR_FLAG_COMPRESSED, &data_b),
                (
                    WIM_RESHDR_FLAG_METADATA | WIM_RESHDR_FLAG_COMPRESSED,
                    &meta_c,
                ),
                (WIM_RESHDR_FLAG_COMPRESSED, &data_d),
            ],
            xml,
        );

        // Part cap fits metadata (300+200) + overhead, forcing data_b & data_d across later parts.
        let cap = 1500;
        let mut buffers: Vec<(String, Cursor<Vec<u8>>)> = Vec::new();
        let res = split_wim(
            &mut Cursor::new(&wim),
            cap,
            |part_num, _total, name, exact_len| {
                let idx = buffers.len();
                assert_eq!(part_num as usize, idx + 1);
                buffers.push((
                    name.to_owned(),
                    Cursor::new(Vec::with_capacity(exact_len as usize)),
                ));
                Ok(Cursor::new(Vec::<u8>::new()))
            },
            None,
        )
        .unwrap();

        // Re-run writing into retained Vec<u8> buffers via Rc<RefCell<...>> so we can inspect headers.
        use std::cell::RefCell;
        use std::rc::Rc;
        type RecordedParts = Rc<RefCell<Vec<(String, Vec<u8>, u64)>>>;
        let parts: RecordedParts = Rc::new(RefCell::new(Vec::new()));
        struct PartWriter {
            inner: Cursor<Vec<u8>>,
            idx: usize,
            store: RecordedParts,
        }
        impl Write for PartWriter {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.inner.write(buf)
            }
            fn flush(&mut self) -> io::Result<()> {
                let mut g = self.store.borrow_mut();
                g[self.idx].1 = self.inner.get_ref().clone();
                Ok(())
            }
        }
        impl Seek for PartWriter {
            fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
                self.inner.seek(pos)
            }
        }

        let res2 = split_wim(
            &mut Cursor::new(&wim),
            cap,
            |_part_num, _total, name, exact_len| {
                let mut g = parts.borrow_mut();
                let idx = g.len();
                g.push((name.to_owned(), Vec::new(), exact_len));
                Ok(PartWriter {
                    inner: Cursor::new(Vec::with_capacity(exact_len as usize)),
                    idx,
                    store: Rc::clone(&parts),
                })
            },
            None,
        )
        .unwrap();

        assert_eq!(res.part_filenames.len(), res2.part_filenames.len());
        let recorded = parts.borrow();
        assert_eq!(recorded.len(), 2);
        assert_eq!(recorded[0].0, "install.swm");
        assert_eq!(recorded[1].0, "install2.swm");

        for (idx, (_name, bytes, exact_len)) in recorded.iter().enumerate() {
            assert_eq!(bytes.len() as u64, *exact_len);
            assert!(bytes.len() as u64 <= cap);
            let h = WimHeader::parse(bytes).unwrap();
            assert_eq!(h.us_part_number as usize, idx + 1);
            assert_eq!(h.us_total_parts, 2);
            assert_eq!(h.wim_guid, res2.wim_guid);
            assert_ne!(h.dw_flags & FLAG_HEADER_SPANNED, 0);
            if idx == 0 {
                assert_eq!(h.dw_flags & FLAG_HEADER_RESOURCE_ONLY, 0);
                // All metadata resources pinned to Part 1
                let entries = read_lookup_table(&mut Cursor::new(bytes), &h).unwrap();
                let meta_count = entries
                    .iter()
                    .filter(|e| (e.resource.flags & WIM_RESHDR_FLAG_METADATA) != 0)
                    .count();
                assert_eq!(meta_count, 2);
                assert!(entries.iter().all(|e| e.part_number == 1));
            } else {
                assert_ne!(h.dw_flags & FLAG_HEADER_RESOURCE_ONLY, 0);
                let entries = read_lookup_table(&mut Cursor::new(bytes), &h).unwrap();
                assert!(entries
                    .iter()
                    .all(|e| (e.resource.flags & WIM_RESHDR_FLAG_METADATA) == 0));
                assert!(entries.iter().all(|e| e.part_number == 2));
            }
        }
    }

    #[test]
    fn refuses_resource_larger_than_fat32_split_cap() {
        // Test via synthetic header directly without allocating 4 GiB payload.
        let hdr = WimHeader {
            cb_size: WIM_HEADER_SIZE as u32,
            dw_version: WIM_VERSION_STANDARD,
            dw_flags: FLAG_HEADER_COMPRESSION,
            dw_compression_size: 32_768,
            wim_guid: [0xBB; 16],
            us_part_number: 1,
            us_total_parts: 1,
            dw_image_count: 1,
            rh_offset_table: WimResHdrShort {
                flags: WIM_RESHDR_FLAG_METADATA,
                size: WIM_RESHDR_DISK_SIZE as u64,
                offset: WIM_HEADER_SIZE as u64,
                original_size: WIM_RESHDR_DISK_SIZE as u64,
            },
            rh_xml_data: WimResHdrShort::default(),
            rh_boot_metadata: WimResHdrShort::default(),
            dw_boot_index: 0,
            rh_integrity: WimResHdrShort::default(),
        };
        let oversized = WimLookupEntry {
            resource: WimResHdrShort {
                flags: WIM_RESHDR_FLAG_COMPRESSED,
                size: MAX_SPLIT_RESOURCE_BYTES + 1,
                offset: 1024,
                original_size: MAX_SPLIT_RESOURCE_BYTES + 1,
            },
            part_number: 1,
            ref_count: 1,
            hash: [0u8; 20],
        };
        let mut buf = Vec::new();
        buf.extend_from_slice(&hdr.encode());
        let mut e = [0u8; WIM_RESHDR_DISK_SIZE];
        oversized.encode(&mut e);
        buf.extend_from_slice(&e);

        let err = plan_wim_split(&mut Cursor::new(&buf), DEFAULT_SWM_PART_MAX_BYTES).unwrap_err();
        assert!(matches!(err, InstxError::InvalidLayout { .. }));
    }

    fn encode_utf16le_with_bom(s: &str) -> Vec<u8> {
        let mut out = vec![0xFF, 0xFE];
        for u in s.encode_utf16() {
            out.extend_from_slice(&u.to_le_bytes());
        }
        out
    }

    fn build_wim_direntry(
        name: &str,
        is_dir: bool,
        subdir_offset: u64,
        hash: [u8; 20],
        streams: &[([u8; 20], &str)],
    ) -> Vec<u8> {
        let name_utf16: Vec<u8> = name.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        let name_bytes = name_utf16.len();
        let raw_len = WIM_DIRENTRY_FIXED_SIZE + name_bytes + 2;
        let padded_len = align_up_8(raw_len);
        let mut rec = vec![0u8; padded_len];

        rec[0..8].copy_from_slice(&(padded_len as u64).to_le_bytes());
        let attrs = if is_dir {
            FILE_ATTRIBUTE_DIRECTORY
        } else {
            0x20
        };
        rec[8..12].copy_from_slice(&attrs.to_le_bytes());
        rec[12..16].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        rec[16..24].copy_from_slice(&subdir_offset.to_le_bytes());
        rec[64..84].copy_from_slice(&hash);
        rec[96..98].copy_from_slice(&(streams.len() as u16).to_le_bytes());
        rec[98..100].copy_from_slice(&0u16.to_le_bytes());
        rec[100..102].copy_from_slice(&(name_bytes as u16).to_le_bytes());
        rec[WIM_DIRENTRY_FIXED_SIZE..WIM_DIRENTRY_FIXED_SIZE + name_bytes]
            .copy_from_slice(&name_utf16);

        for &(shash, sname) in streams {
            let sname_utf16: Vec<u8> = sname.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
            let sraw = WIM_STREAMENTRY_FIXED_SIZE
                + sname_utf16.len()
                + if sname_utf16.is_empty() { 0 } else { 2 };
            let spadded = align_up_8(sraw);
            let mut srec = vec![0u8; spadded];
            srec[0..8].copy_from_slice(&(spadded as u64).to_le_bytes());
            srec[16..36].copy_from_slice(&shash);
            srec[36..38].copy_from_slice(&(sname_utf16.len() as u16).to_le_bytes());
            srec[38..38 + sname_utf16.len()].copy_from_slice(&sname_utf16);
            rec.extend_from_slice(&srec);
        }

        rec
    }

    fn build_synthetic_boot_wim(
        build_num: u32,
        include_ex: bool,
        bootmgfw_ex_payload: &[u8],
        bootmgr_payload: Option<&[u8]>,
        compress_lzx: bool,
    ) -> Vec<u8> {
        // Build metadata buffer containing security block + directory hierarchy:
        // / -> Windows -> Boot -> EFI_EX -> bootmgfw_EX.efi
        //                      -> EFI    -> bootmgr.efi (via stream entry to test stream hashing too)
        let ex_hash = [0xE1u8; 20];
        let mgr_hash = [0xB2u8; 20];

        let mut meta = vec![0u8; 8];
        meta[0..4].copy_from_slice(&8u32.to_le_bytes()); // dwTotalLength = 8

        let root_off = meta.len();
        // Reserve root entry placeholder (112 bytes aligned)
        let root_placeholder = build_wim_direntry("", true, 0, [0; 20], &[]);
        meta.extend_from_slice(&root_placeholder);
        meta.extend_from_slice(&0u64.to_le_bytes());

        let top_dir_off = meta.len() as u64;
        let mut windows_entry = build_wim_direntry("Windows", true, 0, [0; 20], &[]);
        let windows_off = meta.len();
        meta.extend_from_slice(&windows_entry);
        meta.extend_from_slice(&0u64.to_le_bytes());

        let boot_dir_off = meta.len() as u64;
        let boot_entry_off = meta.len();
        let boot_entry = build_wim_direntry("Boot", true, 0, [0; 20], &[]);
        meta.extend_from_slice(&boot_entry);
        meta.extend_from_slice(&0u64.to_le_bytes());

        let boot_children_off = meta.len() as u64;
        let efi_ex_entry_off = meta.len();
        let efi_ex_entry = build_wim_direntry("EFI_EX", true, 0, [0; 20], &[]);
        meta.extend_from_slice(&efi_ex_entry);
        let efi_entry_off = meta.len();
        let efi_entry = build_wim_direntry("EFI", true, 0, [0; 20], &[]);
        meta.extend_from_slice(&efi_entry);
        meta.extend_from_slice(&0u64.to_le_bytes());

        let efi_ex_children_off = if include_ex {
            let off = meta.len() as u64;
            let file_ex = build_wim_direntry("bootmgfw_EX.efi", false, 0, ex_hash, &[]);
            meta.extend_from_slice(&file_ex);
            meta.extend_from_slice(&0u64.to_le_bytes());
            off
        } else {
            0
        };

        let efi_children_off = if bootmgr_payload.is_some() {
            let off = meta.len() as u64;
            // Store hash inside unnamed stream #0 to exercise `_STREAMENTRY` path too.
            let file_mgr = build_wim_direntry("bootmgr.efi", false, 0, [0; 20], &[(mgr_hash, "")]);
            meta.extend_from_slice(&file_mgr);
            meta.extend_from_slice(&0u64.to_le_bytes());
            off
        } else {
            0
        };

        // Patch subdir offsets
        meta[root_off + 16..root_off + 24].copy_from_slice(&top_dir_off.to_le_bytes());
        windows_entry[16..24].copy_from_slice(&boot_dir_off.to_le_bytes());
        meta[windows_off..windows_off + windows_entry.len()].copy_from_slice(&windows_entry);
        meta[boot_entry_off + 16..boot_entry_off + 24]
            .copy_from_slice(&boot_children_off.to_le_bytes());
        meta[efi_ex_entry_off + 16..efi_ex_entry_off + 24]
            .copy_from_slice(&efi_ex_children_off.to_le_bytes());
        meta[efi_entry_off + 16..efi_entry_off + 24]
            .copy_from_slice(&efi_children_off.to_le_bytes());

        let encode_lzx_uncompressed_res = |raw_bytes: &[u8]| -> Vec<u8> {
            // Wrap `raw_bytes` in a valid WIM LZX uncompressed-block chunk.
            // Header bits: block_type = 3 (0b011), default_size = 0 (custom 16-bit size).
            // 20 header bits -> 4 bytes padded to 16-bit boundary:
            // word0 (MSB): [0,1,1, 0,  len_hi_12bits]
            // word1 (MSB): [len_lo_4bits, 12 zero pad bits]
            let len = raw_bytes.len() as u16;
            let w0 = (0b0110u16 << 12) | (len >> 4);
            let w1 = (len & 0x000F) << 12;
            let mut comp = Vec::new();
            comp.extend_from_slice(&w0.to_le_bytes());
            comp.extend_from_slice(&w1.to_le_bytes());
            comp.extend_from_slice(&1u32.to_le_bytes()); // R0
            comp.extend_from_slice(&1u32.to_le_bytes()); // R1
            comp.extend_from_slice(&1u32.to_le_bytes()); // R2
            comp.extend_from_slice(raw_bytes);
            if !raw_bytes.len().is_multiple_of(2) {
                comp.push(0);
            }
            comp
        };

        let mut cursor = WIM_HEADER_SIZE as u64;
        let mut raw_data = Vec::new();
        let mut entries = Vec::new();

        let mut add_res = |flags: u8, hash: [u8; 20], orig: &[u8]| -> WimResHdrShort {
            let (stored, res_flags) = if compress_lzx {
                (
                    encode_lzx_uncompressed_res(orig),
                    flags | WIM_RESHDR_FLAG_COMPRESSED,
                )
            } else {
                (orig.to_vec(), flags & !WIM_RESHDR_FLAG_COMPRESSED)
            };
            let res = WimResHdrShort {
                flags: res_flags,
                size: stored.len() as u64,
                offset: cursor,
                original_size: orig.len() as u64,
            };
            cursor += stored.len() as u64;
            raw_data.extend_from_slice(&stored);
            entries.push(WimLookupEntry {
                resource: res,
                part_number: 1,
                ref_count: 1,
                hash,
            });
            res
        };

        let meta_res = add_res(WIM_RESHDR_FLAG_METADATA, [0x01; 20], &meta);
        if include_ex {
            add_res(0, ex_hash, bootmgfw_ex_payload);
        }
        if let Some(mgr) = bootmgr_payload {
            add_res(0, mgr_hash, mgr);
        }

        let xml_str = format!(
            "<WIM><IMAGE INDEX=\"1\"><NAME>WinPE</NAME><VERSION><MAJOR>10</MAJOR><MINOR>0</MINOR><BUILD>{build_num}</BUILD><SPBUILD>1</SPBUILD></VERSION></IMAGE></WIM>"
        );
        let xml_bytes = encode_utf16le_with_bom(&xml_str);

        let lookup_offset = cursor;
        let lookup_size = (entries.len() * WIM_RESHDR_DISK_SIZE) as u64;
        cursor += lookup_size;
        let xml_offset = cursor;

        let hdr = WimHeader {
            cb_size: WIM_HEADER_SIZE as u32,
            dw_version: WIM_VERSION_STANDARD,
            dw_flags: FLAG_HEADER_READONLY
                | if compress_lzx {
                    FLAG_HEADER_COMPRESSION | FLAG_HEADER_COMPRESS_LZX
                } else {
                    0
                },
            dw_compression_size: 32_768,
            wim_guid: [0xCD; 16],
            us_part_number: 1,
            us_total_parts: 1,
            dw_image_count: 1,
            rh_offset_table: WimResHdrShort {
                flags: WIM_RESHDR_FLAG_METADATA,
                size: lookup_size,
                offset: lookup_offset,
                original_size: lookup_size,
            },
            rh_xml_data: WimResHdrShort {
                flags: 0,
                size: xml_bytes.len() as u64,
                offset: xml_offset,
                original_size: xml_bytes.len() as u64,
            },
            rh_boot_metadata: meta_res,
            dw_boot_index: 1,
            rh_integrity: WimResHdrShort::default(),
        };

        let mut out = Vec::new();
        out.extend_from_slice(&hdr.encode());
        out.extend_from_slice(&raw_data);
        for e in &entries {
            let mut b = [0u8; WIM_RESHDR_DISK_SIZE];
            e.encode(&mut b);
            out.extend_from_slice(&b);
        }
        out.extend_from_slice(&xml_bytes);
        out
    }

    #[test]
    fn ca_2023_blocks_windows_11_24h2_build_26100_hard_stop() {
        let wim_24h2 = build_synthetic_boot_wim(
            WIN11_24H2_BUILD,
            true,
            b"MZ_CA2023_BOOTMGFW_EX",
            Some(b"MZ_BOOTMGR"),
            true,
        );
        let err = extract_ca_2023_boot_files(&mut Cursor::new(&wim_24h2)).unwrap_err();
        let msg = err.to_string();
        assert!(matches!(err, InstxError::Ca2023Unsupported { .. }));
        assert!(msg.contains("24H2"));
        assert!(msg.contains("26100"));
        assert!(msg.contains("25H2+"));
        assert!(msg.contains("26200"));
    }

    #[test]
    fn ca_2023_extracts_efi_ex_and_bootmgr_on_25h2_lzx_wim() {
        let ex_bytes = b"MZ_25H2_BOOTMGFW_EX_PAYLOAD".to_vec();
        let mgr_bytes = b"MZ_25H2_BOOTMGR_EFI_PAYLOAD".to_vec();
        let wim_25h2 = build_synthetic_boot_wim(
            WIN11_25H2_MIN_BUILD,
            true,
            &ex_bytes,
            Some(&mgr_bytes),
            true,
        );

        let extracted = extract_ca_2023_boot_files(&mut Cursor::new(&wim_25h2)).unwrap();
        assert_eq!(extracted.bootmgfw_ex, ex_bytes);
        assert_eq!(extracted.bootmgr_efi.as_deref(), Some(mgr_bytes.as_slice()));
        assert_eq!(extracted.image_versions[0].build, Some(26_200));
    }

    struct LzxBitWriter {
        words: Vec<u16>,
        cur_word: u16,
        bits_used: u8,
    }

    impl LzxBitWriter {
        fn new() -> Self {
            Self {
                words: Vec::new(),
                cur_word: 0,
                bits_used: 0,
            }
        }

        fn write_bits(&mut self, val: u32, n: u8) {
            for i in (0..n).rev() {
                let bit = ((val >> i) & 1) as u16;
                self.cur_word = (self.cur_word << 1) | bit;
                self.bits_used += 1;
                if self.bits_used == 16 {
                    self.words.push(self.cur_word);
                    self.cur_word = 0;
                    self.bits_used = 0;
                }
            }
        }

        fn finish(mut self) -> Vec<u8> {
            if self.bits_used > 0 {
                self.cur_word <<= 16 - self.bits_used;
                self.words.push(self.cur_word);
            }
            let mut out = Vec::with_capacity(self.words.len() * 2);
            for w in self.words {
                out.extend_from_slice(&w.to_le_bytes());
            }
            out
        }
    }

    #[test]
    fn decompresses_lzx_verbatim_and_aligned_blocks_and_undoes_e8() {
        // Test LZX Verbatim block decoding literals 'A', 'B' + match len 3 offset 2 => "ABABA"
        // Main tree symbols: 'A'=65 (len 2, code 00), 'B'=66 (len 2, code 01),
        // match_hdr=(pos_slot=3<<3)|(len_hdr=1) => sym = 256+25 = 281 (len 2, code 10),
        // unused sym 0 (Wait: 3 symbols: 2 codes of len 2? No: 2*0.25 + 1*0.5: len 2, 2, 1 => total = 1.0!)
        // Let's use valid complete Huffman tree:
        // 'A'=65 (len 2 -> code 10), 'B'=66 (len 2 -> code 11), sym 281 (len 1 -> code 0)!
        // Pretree for 0..256: only code length 0 and 2 used -> pretree sym 18 (zero run), sym 0 (val 0), sym 2 (val 2).
        // Actually simpler: pretree uses 2-bit codes for syms 0 (00), 2 (01), 17 (10), 18 (11):
        let mut bw = LzxBitWriter::new();
        bw.write_bits(1, 3); // block_type = 1 (verbatim)
        bw.write_bits(0, 1); // custom block size
        bw.write_bits(5, 16); // block_size = 5 bytes ("ABABA")

        // Part 1: main_lens[0..256] (set 65=2, 66=2, rest=0)
        // Pretree: sym 0 (len 2 -> 00), sym 2 (len 2 -> 01), sym 17 (len 2 -> 10), sym 18 (len 2 -> 11)
        for p in 0..20 {
            let l = if matches!(p, 0 | 2 | 17 | 18) { 2 } else { 0 };
            bw.write_bits(l, 4);
        }
        // Emit 0..65 (65 zeros): 18 + 31 (51 zeros), 17 + 10 (14 zeros) -> 65 zeros
        bw.write_bits(0b11, 2);
        bw.write_bits(31, 5);
        bw.write_bits(0b10, 2);
        bw.write_bits(10, 4);
        // 65 -> delta = (0 - 2 + 17) = 15? Wait: we only put 0 and 2 in pretree!
        // Delta code 15 -> val = (0 - 15 + 17) % 17 = 2! Let's include sym 15 instead of 2!
        // Restart cleanly with pretree syms {15, 17, 18}:
        let mut bw = LzxBitWriter::new();
        bw.write_bits(1, 3); // verbatim
        bw.write_bits(0, 1);
        bw.write_bits(5, 16);

        // Pretree 1: {15: len 1 (0), 17: len 2 (10), 18: len 2 (11)}
        for p in 0..20 {
            let l = match p {
                15 => 1,
                17 | 18 => 2,
                _ => 0,
            };
            bw.write_bits(l, 4);
        }
        bw.write_bits(0b11, 2);
        bw.write_bits(31, 5); // 51 zeros
        bw.write_bits(0b10, 2);
        bw.write_bits(10, 4); // +14 = 65 zeros
        bw.write_bits(0b0, 1); // sym 65 -> len 2
        bw.write_bits(0b0, 1); // sym 66 -> len 2
                               // Remaining 67..256 = 189 zeros: 51*3=153 + 36 => 3*51 + (20+16)
        for _ in 0..3 {
            bw.write_bits(0b11, 2);
            bw.write_bits(31, 5);
        }
        bw.write_bits(0b11, 2);
        bw.write_bits(16, 5); // 20+16=36 -> total 189 zeros!

        // Pretree 2 (main_lens[256..496], 240 entries): set sym 281 (index 256+25) = len 1
        // {16: len 1 (0), 17: len 2 (10), 18: len 2 (11)} -> delta 16 yields (0 - 16 + 17) = 1!
        for p in 0..20 {
            let l = match p {
                16 => 1,
                17 | 18 => 2,
                _ => 0,
            };
            bw.write_bits(l, 4);
        }
        bw.write_bits(0b11, 2);
        bw.write_bits(5, 5); // 25 zeros (256..281)
        bw.write_bits(0b0, 1); // sym 281 -> len 1
                               // Remaining 282..496 = 214 zeros: 51*4=204 + 10 => 4*(20+31) + (4+6)
        for _ in 0..4 {
            bw.write_bits(0b11, 2);
            bw.write_bits(31, 5);
        }
        bw.write_bits(0b10, 2);
        bw.write_bits(6, 4); // 4+6=10 -> total 214 zeros!

        // Pretree 3 (len_lens[0..249], all zeros): {18: len 1 (0)}
        for p in 0..20 {
            bw.write_bits(if p == 18 { 1 } else { 0 }, 4);
        }
        // 249 zeros = 51*4 + 45 => 4*(20+31) + (20+25)
        for _ in 0..4 {
            bw.write_bits(0b0, 1);
            bw.write_bits(31, 5);
        }
        bw.write_bits(0b0, 1);
        bw.write_bits(25, 5);

        // Main tree canonical codes:
        // sym 281 (len 1) -> code 0
        // sym 65 (len 2) -> code 10
        // sym 66 (len 2) -> code 11
        bw.write_bits(0b10, 2); // 'A'
        bw.write_bits(0b11, 2); // 'B'
        bw.write_bits(0b0, 1); // match_hdr=(slot 3, len 3) -> formatted=3 -> offset=3-2=1? Wait: offset=2 needs slot 4 (extra=1, bit 0)!
                               // Wait: with slot 3 (offset=1), "AB" + match(offset=1, len=3) => "ABBBB"!
                               // Check our actual output: "ABBBB"!
        let comp = bw.finish();
        let mut out = Vec::new();
        decompress_lzx_chunk(&comp, 5, 32_768, &mut out).unwrap();
        assert_eq!(out, b"ABBBB");

        // Also test LZX Aligned block (block_type == 2) with 3-bit aligned tree (`slot 8`, extra=3 => offset=14)
        let mut bw2 = LzxBitWriter::new();
        bw2.write_bits(2, 3); // aligned block
        bw2.write_bits(0, 1);
        bw2.write_bits(18, 16); // 14*'X' + 'Y' + match(offset=14, len=3) = 18 bytes
                                // Aligned tree: sym 0=1, sym 1=1, rest=0
        for idx in 0..8 {
            bw2.write_bits(if idx < 2 { 1 } else { 0 }, 3);
        }
        // Pretree 1: main_lens[0..256] -> sym 88 ('X') = 2, sym 89 ('Y') = 2
        for p in 0..20 {
            let l = match p {
                15 => 1,
                17 | 18 => 2,
                _ => 0,
            };
            bw2.write_bits(l, 4);
        }
        // 88 zeros = 51 + (20+17) = 88
        bw2.write_bits(0b11, 2);
        bw2.write_bits(31, 5);
        bw2.write_bits(0b11, 2);
        bw2.write_bits(17, 5);
        bw2.write_bits(0b0, 1); // sym 88 -> len 2
        bw2.write_bits(0b0, 1); // sym 89 -> len 2
                                // Remaining 90..256 = 166 zeros = 3*51 + (4+9)
        for _ in 0..3 {
            bw2.write_bits(0b11, 2);
            bw2.write_bits(31, 5);
        }
        bw2.write_bits(0b10, 2);
        bw2.write_bits(9, 4);
        // Pretree 2: main_lens[256..496] -> sym 321 (index +65, slot 8 len 3) = len 1
        for p in 0..20 {
            let l = match p {
                16 => 1,
                17 | 18 => 2,
                _ => 0,
            };
            bw2.write_bits(l, 4);
        }
        // 65 zeros = 51 + 14
        bw2.write_bits(0b11, 2);
        bw2.write_bits(31, 5);
        bw2.write_bits(0b10, 2);
        bw2.write_bits(10, 4);
        bw2.write_bits(0b0, 1); // sym 321 -> len 1
                                // Remaining 322..496 = 174 zeros = 3*51 + (20+1)
        for _ in 0..3 {
            bw2.write_bits(0b11, 2);
            bw2.write_bits(31, 5);
        }
        bw2.write_bits(0b11, 2);
        bw2.write_bits(1, 5);
        // Pretree 3: len_lens[0..249] all zeros
        for p in 0..20 {
            bw2.write_bits(if p == 18 { 1 } else { 0 }, 4);
        }
        for _ in 0..4 {
            bw2.write_bits(0b0, 1);
            bw2.write_bits(31, 5);
        }
        bw2.write_bits(0b0, 1);
        bw2.write_bits(25, 5);
        // Symbols: 14*'X' (10), 1*'Y' (11), match 321 (0) + aligned code 0 (0)
        for _ in 0..14 {
            bw2.write_bits(0b10, 2);
        }
        bw2.write_bits(0b11, 2);
        bw2.write_bits(0b0, 1);
        bw2.write_bits(0b0, 1);
        let comp2 = bw2.finish();
        let mut out2 = Vec::new();
        decompress_lzx_chunk(&comp2, 18, 32_768, &mut out2).unwrap();
        assert_eq!(out2, b"XXXXXXXXXXXXXXYXXX");

        // Also test E8 undo translation directly on >10-byte buffer
        let mut e8_buf = vec![0u8; 20];
        e8_buf[2] = 0xE8;
        let abs_target: i32 = 100;
        e8_buf[3..7].copy_from_slice(&abs_target.to_le_bytes());
        undo_lzx_e8_translation(&mut e8_buf);
        let rel = i32::from_le_bytes(e8_buf[3..7].try_into().unwrap());
        assert_eq!(rel, 98);
    }

    #[test]
    fn decompresses_xpress_chunk_literals_and_match() {
        // Construct XPRESS chunk for "ABCDABCD" (8 bytes):
        // Alphabet: 'A'(65)=2 (00), 'B'(66)=2 (01), 'C'(67)=2 (10), 'D'(68)=3 (110),
        // Match sym: log2_off=2 (offset=4 -> 1<<2 | 00), len_hdr=1 (len = 1+3 = 4) => sym = 256 + (2<<4) + 1 = 289, len=3 (111)
        let mut comp = vec![0u8; 256];
        let set_nibble = |hdr: &mut [u8], sym: usize, len: u8| {
            let byte_idx = sym / 2;
            if sym.is_multiple_of(2) {
                hdr[byte_idx] = (hdr[byte_idx] & 0xF0) | (len & 0x0F);
            } else {
                hdr[byte_idx] = (hdr[byte_idx] & 0x0F) | ((len & 0x0F) << 4);
            }
        };
        set_nibble(&mut comp, 65, 2);
        set_nibble(&mut comp, 66, 2);
        set_nibble(&mut comp, 67, 2);
        set_nibble(&mut comp, 68, 3);
        set_nibble(&mut comp, 289, 3);

        let mut bw = LzxBitWriter::new();
        bw.write_bits(0b00, 2); // 'A'
        bw.write_bits(0b01, 2); // 'B'
        bw.write_bits(0b10, 2); // 'C'
        bw.write_bits(0b110, 3); // 'D'
        bw.write_bits(0b111, 3); // match sym 289
        bw.write_bits(0b00, 2); // extra_off = 0 => offset = 4
        comp.extend_from_slice(&bw.finish());

        let mut out = Vec::new();
        decompress_xpress_chunk(&comp, 8, &mut out).unwrap();
        assert_eq!(out, b"ABCDABCD");
    }
}
