use std::io::{self, Seek, SeekFrom, Write};
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

use crc32fast::Hasher as Crc32Hasher;
use ferrosys::TreeBuilder;
use serde::{Deserialize, Serialize};

use crate::aligned::{AlignedBuf, DIRECT_IO_ALIGN};
use crate::direct_io::{zero_dual_ends, BlockDevice, DirectBlockDevice, DirectOpenOptions};
use crate::drives;
use crate::error::{InstxError, Result};
use crate::protocol::{FlashEvent, FlashStage};

/// Number of leading bytes zeroed when wiping old partition/bootloader headers (8 MiB).
pub const WIPE_HEAD_BYTES: u64 = 8 * 1024 * 1024;
/// Number of trailing bytes zeroed when wiping backup GPT headers (1 MiB).
pub const WIPE_TAIL_BYTES: u64 = 1024 * 1024;
/// Partition alignment boundary for restored clean storage (1 MiB).
pub const PARTITION_ALIGN_BYTES: u64 = 1024 * 1024;
/// Disk size threshold above which GPT is required over MBR (2 TiB).
pub const MBR_MAX_BYTES: u64 = 2 * 1024 * 1024 * 1024 * 1024;
/// Default volume label applied when none is specified.
pub const DEFAULT_VOLUME_LABEL: &str = "INSTX_USB";

const GPT_ENTRY_COUNT: usize = 128;
const GPT_ENTRY_SIZE: usize = 128;
const GPT_HEADER_SIZE: usize = 92;
/// Microsoft Basic Data Partition `{EBD0A0A2-B9E5-4433-87C0-68B6B72699C7}` (mixed-endian).
pub(crate) const BASIC_DATA_TYPE_GUID: [u8; 16] = [
    0xA2, 0xA0, 0xD0, 0xEB, 0xE5, 0xB9, 0x33, 0x44, 0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99, 0xC7,
];
/// EFI System Partition `{C12A7328-F81F-11D2-BA4B-00A0C93EC93B}` (mixed-endian).
pub(crate) const EFI_SYSTEM_TYPE_GUID: [u8; 16] = [
    0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B,
];

/// Descriptor for a single GPT partition entry written via [`write_gpt_partitions`].
#[derive(Debug, Clone, Copy)]
pub(crate) struct GptPartitionSpec<'a> {
    pub type_guid: [u8; 16],
    pub start_lba: u64,
    pub sector_count: u64,
    pub name: &'a str,
}

/// Target filesystem for "Restore USB to Clean Storage".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FilesystemKind {
    Fat32,
    Exfat,
}

impl FilesystemKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Fat32 => "fat32",
            Self::Exfat => "exfat",
        }
    }
}

impl std::fmt::Display for FilesystemKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for FilesystemKind {
    type Err = InstxError;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "fat32" => Ok(Self::Fat32),
            "exfat" => Ok(Self::Exfat),
            other => Err(InstxError::InvalidArgument {
                reason: format!("unsupported filesystem '{other}' (expected 'fat32' or 'exfat')"),
            }),
        }
    }
}

/// Options for the 1-click "Restore USB to Clean Storage" pipeline.
#[derive(Debug, Clone)]
pub struct RestoreOptions {
    pub target_device: String,
    pub filesystem: FilesystemKind,
    pub label: Option<String>,
}

/// Partitioning geometry selected for a restored storage device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PartitionScheme {
    Mbr {
        partition_type: u8,
    },
    Gpt {
        entry_sectors: u64,
        last_usable_lba: u64,
        backup_entries_lba: u64,
        backup_header_lba: u64,
    },
}

/// Validates and normalizes a volume label for FAT32 (`<= 11` ASCII chars) or
/// exFAT (`<= 11` UTF-16 code units, matching Microsoft exFAT spec).
pub fn validate_volume_label(label: &str, fs: FilesystemKind) -> Result<String> {
    let trimmed = label.trim();
    if trimmed.is_empty() {
        return Err(InstxError::InvalidVolumeLabel {
            reason: "volume label cannot be empty".to_owned(),
        });
    }

    match fs {
        FilesystemKind::Fat32 => {
            if !trimmed.is_ascii() || trimmed.len() > 11 {
                return Err(InstxError::InvalidVolumeLabel {
                    reason: "FAT32 volume labels must be at most 11 ASCII characters".to_owned(),
                });
            }
            const FORBIDDEN: &[char] = &[
                '"', '*', '+', ',', '.', '/', ':', ';', '<', '=', '>', '?', '[', '\\', ']', '|',
            ];
            if trimmed
                .chars()
                .any(|c| c.is_control() || FORBIDDEN.contains(&c))
            {
                return Err(InstxError::InvalidVolumeLabel {
                    reason: "FAT32 volume label contains forbidden characters".to_owned(),
                });
            }
            Ok(trimmed.to_ascii_uppercase())
        }
        FilesystemKind::Exfat => {
            if trimmed.encode_utf16().count() > 11 {
                return Err(InstxError::InvalidVolumeLabel {
                    reason: "exFAT volume labels must be at most 11 UTF-16 code units".to_owned(),
                });
            }
            const FORBIDDEN: &[char] = &['"', '*', '/', ':', '<', '>', '?', '\\', '|'];
            if trimmed
                .chars()
                .any(|c| c.is_control() || FORBIDDEN.contains(&c))
            {
                return Err(InstxError::InvalidVolumeLabel {
                    reason: "exFAT volume label contains forbidden characters".to_owned(),
                });
            }
            Ok(trimmed.to_owned())
        }
    }
}

/// Computes `(start_lba, sector_count)` for a single 1 MiB-aligned partition.
pub fn aligned_partition_layout(
    disk_size_bytes: u64,
    logical_sector_size: u32,
) -> Result<(u64, u64)> {
    let sector_size = u64::from(logical_sector_size.max(512));
    let total_sectors = disk_size_bytes / sector_size;
    let align_sectors = (PARTITION_ALIGN_BYTES / sector_size).max(1);

    // Reserve at least 1 MiB at head (covers MBR + primary GPT) and 1 MiB at tail (covers backup GPT).
    if total_sectors <= align_sectors * 2 {
        return Err(InstxError::InvalidLayout {
            reason: format!(
                "disk size ({disk_size_bytes} bytes) is too small for 1 MiB-aligned layout"
            ),
        });
    }

    let start_lba = align_sectors;
    let end_lba_exclusive = ((total_sectors - align_sectors) / align_sectors) * align_sectors;
    let end_lba_exclusive = if end_lba_exclusive <= start_lba {
        total_sectors - align_sectors
    } else {
        end_lba_exclusive
    };

    let sector_count = end_lba_exclusive
        .checked_sub(start_lba)
        .filter(|&c| c > 0)
        .ok_or_else(|| InstxError::InvalidLayout {
            reason: "insufficient sectors remaining after 1 MiB alignment".to_owned(),
        })?;

    Ok((start_lba, sector_count))
}

/// Selects MBR (`<= 2 TiB` & 32-bit LBA) or GPT (`> 2 TiB`) geometry.
pub fn select_partition_scheme(
    disk_size_bytes: u64,
    sector_size: usize,
    fs: FilesystemKind,
    start_lba: u64,
    sector_count: u64,
) -> Result<PartitionScheme> {
    let total_sectors = disk_size_bytes / sector_size as u64;
    let needs_gpt = disk_size_bytes > MBR_MAX_BYTES
        || total_sectors > u64::from(u32::MAX)
        || u32::try_from(start_lba).is_err()
        || u32::try_from(sector_count).is_err();

    if !needs_gpt {
        let partition_type = match fs {
            FilesystemKind::Fat32 => 0x0C,
            FilesystemKind::Exfat => 0x07,
        };
        return Ok(PartitionScheme::Mbr { partition_type });
    }

    let entry_array_bytes = GPT_ENTRY_COUNT * GPT_ENTRY_SIZE;
    let entry_sectors = entry_array_bytes.div_ceil(sector_size) as u64;
    let first_usable_lba = 2 + entry_sectors;
    let backup_header_lba =
        total_sectors
            .checked_sub(1)
            .ok_or_else(|| InstxError::InvalidLayout {
                reason: "disk has zero sectors".to_owned(),
            })?;
    let backup_entries_lba = backup_header_lba
        .checked_sub(entry_sectors)
        .ok_or_else(|| InstxError::InvalidLayout {
            reason: "disk too small for backup GPT entry array".to_owned(),
        })?;
    let last_usable_lba =
        backup_entries_lba
            .checked_sub(1)
            .ok_or_else(|| InstxError::InvalidLayout {
                reason: "disk too small for GPT usable range".to_owned(),
            })?;

    let ending_lba = start_lba + sector_count - 1;
    if start_lba < first_usable_lba || ending_lba > last_usable_lba {
        return Err(InstxError::InvalidLayout {
            reason: format!(
                "aligned GPT partition [{start_lba}..={ending_lba}] falls outside usable LBAs [{first_usable_lba}..={last_usable_lba}]"
            ),
        });
    }

    Ok(PartitionScheme::Gpt {
        entry_sectors,
        last_usable_lba,
        backup_entries_lba,
        backup_header_lba,
    })
}

/// Pure-Rust `Write + Seek` adapter bridging byte-level `ferrosys` formatters
/// onto a 4 KiB-aligned direct-I/O [`BlockDevice`] via `AlignedBuf` sector read-modify-write.
struct AlignedPartitionIo<'a, D: BlockDevice> {
    device: &'a mut D,
    part_offset: u64,
    part_bytes: u64,
    cursor: u64,
    io_buf: AlignedBuf,
}

impl<'a, D: BlockDevice> AlignedPartitionIo<'a, D> {
    fn new(device: &'a mut D, part_offset: u64, part_bytes: u64) -> Result<Self> {
        let sector_size = device.sector_size();
        let buf_len = device.chunk_size().max(DIRECT_IO_ALIGN);
        let io_buf = AlignedBuf::new_sector_aligned(buf_len, sector_size)?;
        Ok(Self {
            device,
            part_offset,
            part_bytes,
            cursor: 0,
            io_buf,
        })
    }

    fn map_err(err: InstxError) -> io::Error {
        match err {
            InstxError::Io(io_err) => io_err,
            other => io::Error::other(other.to_string()),
        }
    }
}

impl<D: BlockDevice> Seek for AlignedPartitionIo<'_, D> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        let target: i128 = match pos {
            SeekFrom::Start(offset) => i128::from(offset),
            SeekFrom::End(delta) => i128::from(self.part_bytes) + i128::from(delta),
            SeekFrom::Current(delta) => i128::from(self.cursor) + i128::from(delta),
        };
        if target < 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot seek before start of partition",
            ));
        }
        let target_u64 = u64::try_from(target)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "seek position overflow"))?;
        self.cursor = target_u64;
        Ok(self.cursor)
    }
}

impl<D: BlockDevice> Write for AlignedPartitionIo<'_, D> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        if self.cursor >= self.part_bytes {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "write past end of partition bounds",
            ));
        }

        let remaining_part = (self.part_bytes - self.cursor) as usize;
        let capped = &data[..data.len().min(remaining_part)];
        let sector_size = self.device.sector_size();
        let sec_u64 = sector_size as u64;
        let abs_pos = self.part_offset + self.cursor;
        let in_sec = (abs_pos & (sec_u64 - 1)) as usize;

        if in_sec != 0 || capped.len() < sector_size {
            let sec_off = abs_pos - in_sec as u64;
            let take = capped.len().min(sector_size - in_sec);
            self.device
                .read_at(sec_off, &mut self.io_buf.as_mut_slice()[..sector_size])
                .map_err(Self::map_err)?;
            self.io_buf.as_mut_slice()[in_sec..in_sec + take].copy_from_slice(&capped[..take]);
            self.device
                .write_at(sec_off, &self.io_buf.as_slice()[..sector_size])
                .map_err(Self::map_err)?;
            self.cursor += take as u64;
            return Ok(take);
        }

        let max_whole_sectors = (capped.len() / sector_size) * sector_size;
        let write_len = max_whole_sectors.min(self.io_buf.len());
        self.io_buf.as_mut_slice()[..write_len].copy_from_slice(&capped[..write_len]);
        self.device
            .write_at(abs_pos, &self.io_buf.as_slice()[..write_len])
            .map_err(Self::map_err)?;
        self.cursor += write_len as u64;
        Ok(write_len)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut out = [0u8; N];
    getrandom::fill(&mut out).map_err(|e| InstxError::Io(io::Error::other(e.to_string())))?;
    Ok(out)
}

pub(crate) fn random_volume_serial() -> Result<u32> {
    let bytes: [u8; 4] = random_bytes()?;
    let serial = u32::from_le_bytes(bytes);
    Ok(if serial == 0 { 0x494E_5354 } else { serial })
}

fn random_gpt_guid() -> Result<[u8; 16]> {
    let mut g: [u8; 16] = random_bytes()?;
    // Version 4 UUID in GPT mixed-endian layout (time_low LE, time_mid LE, time_hi_and_version LE).
    g[7] = (g[7] & 0x0F) | 0x40;
    g[8] = (g[8] & 0x3F) | 0x80;
    Ok(g)
}

pub(crate) fn current_timestamp() -> ferrosys::fat::Timestamp {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(1_700_000_000))
        .unwrap_or(1_700_000_000);
    // Clamp into FAT epoch (>= 1980-01-01).
    ferrosys::fat::Timestamp::from_secs(secs.max(315_532_800))
}

fn encode_lba_chs(lba: u64) -> [u8; 3] {
    if lba >= 16_450_560 {
        return [0xFE, 0xFF, 0xFF];
    }
    const HEADS: u64 = 255;
    const SECTORS_PER_TRACK: u64 = 63;
    let cyl = lba / (HEADS * SECTORS_PER_TRACK);
    if cyl > 1023 {
        return [0xFE, 0xFF, 0xFF];
    }
    let rem = lba % (HEADS * SECTORS_PER_TRACK);
    let head = rem / SECTORS_PER_TRACK;
    let sector = (rem % SECTORS_PER_TRACK) + 1;
    let c = cyl as u16;
    [
        head as u8,
        ((sector as u8) & 0x3F) | (((c >> 8) as u8 & 0x03) << 6),
        (c & 0xFF) as u8,
    ]
}

fn build_mbr_sector(
    buf: &mut [u8],
    disk_signature: u32,
    partition_type: u8,
    start_lba: u32,
    sector_count: u32,
) {
    buf.fill(0);
    buf[440..444].copy_from_slice(&disk_signature.to_le_bytes());

    let p0 = &mut buf[446..462];
    p0[0] = 0x00;
    p0[1..4].copy_from_slice(&encode_lba_chs(u64::from(start_lba)));
    p0[4] = partition_type;
    let end_lba = u64::from(start_lba) + u64::from(sector_count.saturating_sub(1));
    p0[5..8].copy_from_slice(&encode_lba_chs(end_lba));
    p0[8..12].copy_from_slice(&start_lba.to_le_bytes());
    p0[12..16].copy_from_slice(&sector_count.to_le_bytes());

    buf[510] = 0x55;
    buf[511] = 0xAA;
}

struct GptHeaderParams<'a> {
    my_lba: u64,
    alternate_lba: u64,
    first_usable_lba: u64,
    last_usable_lba: u64,
    disk_guid: &'a [u8; 16],
    partition_entry_lba: u64,
    entry_array_crc32: u32,
}

fn build_gpt_header(out: &mut [u8], params: &GptHeaderParams<'_>) {
    out.fill(0);
    out[0..8].copy_from_slice(b"EFI PART");
    out[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
    out[12..16].copy_from_slice(&(GPT_HEADER_SIZE as u32).to_le_bytes());
    // out[16..20] = HeaderCRC32 (zeroed before hashing [0..92])
    out[24..32].copy_from_slice(&params.my_lba.to_le_bytes());
    out[32..40].copy_from_slice(&params.alternate_lba.to_le_bytes());
    out[40..48].copy_from_slice(&params.first_usable_lba.to_le_bytes());
    out[48..56].copy_from_slice(&params.last_usable_lba.to_le_bytes());
    out[56..72].copy_from_slice(params.disk_guid);
    out[72..80].copy_from_slice(&params.partition_entry_lba.to_le_bytes());
    out[80..84].copy_from_slice(&(GPT_ENTRY_COUNT as u32).to_le_bytes());
    out[84..88].copy_from_slice(&(GPT_ENTRY_SIZE as u32).to_le_bytes());
    out[88..92].copy_from_slice(&params.entry_array_crc32.to_le_bytes());

    let mut hasher = Crc32Hasher::new();
    hasher.update(&out[..GPT_HEADER_SIZE]);
    let header_crc = hasher.finalize();
    out[16..20].copy_from_slice(&header_crc.to_le_bytes());
}

pub(crate) fn write_gpt_partitions<D: BlockDevice>(
    device: &mut D,
    partitions: &[GptPartitionSpec<'_>],
) -> Result<()> {
    if partitions.is_empty() || partitions.len() > GPT_ENTRY_COUNT {
        return Err(InstxError::InvalidLayout {
            reason: format!(
                "GPT partition count ({}) must be between 1 and {GPT_ENTRY_COUNT}",
                partitions.len()
            ),
        });
    }

    let sector_size = device.sector_size();
    let total_sectors = device.capacity_bytes() / sector_size as u64;
    let entry_bytes_len = GPT_ENTRY_COUNT * GPT_ENTRY_SIZE;
    let entry_sectors = entry_bytes_len.div_ceil(sector_size) as u64;
    let first_usable_lba = 2 + entry_sectors;
    let backup_header_lba =
        total_sectors
            .checked_sub(1)
            .ok_or_else(|| InstxError::InvalidLayout {
                reason: "disk has zero sectors".to_owned(),
            })?;
    let backup_entries_lba = backup_header_lba
        .checked_sub(entry_sectors)
        .ok_or_else(|| InstxError::InvalidLayout {
            reason: "disk too small for backup GPT entry array".to_owned(),
        })?;
    let last_usable_lba =
        backup_entries_lba
            .checked_sub(1)
            .ok_or_else(|| InstxError::InvalidLayout {
                reason: "disk too small for GPT usable range".to_owned(),
            })?;

    for part in partitions {
        if part.sector_count == 0 {
            return Err(InstxError::InvalidLayout {
                reason: format!("GPT partition '{}' cannot have zero sectors", part.name),
            });
        }
        let end_lba = part.start_lba + part.sector_count - 1;
        if part.start_lba < first_usable_lba || end_lba > last_usable_lba {
            return Err(InstxError::InvalidLayout {
                reason: format!(
                    "GPT partition '{}' [{}, {}] falls outside usable LBAs [{first_usable_lba}, {last_usable_lba}]",
                    part.name, part.start_lba, end_lba
                ),
            });
        }
    }

    let primary_sectors = (2 + entry_sectors) as usize;
    let primary_bytes = primary_sectors * sector_size;
    let mut primary_buf = AlignedBuf::new_sector_aligned(primary_bytes, sector_size)?;

    let pmbr_sectors = (total_sectors - 1).min(u64::from(u32::MAX)) as u32;
    build_mbr_sector(
        &mut primary_buf.as_mut_slice()[..sector_size],
        0,
        0xEE,
        1,
        pmbr_sectors,
    );
    // UEFI protective MBR specifies exact CHS start (0, 2, 0) / end (0xFF, 0xFF, 0xFF).
    primary_buf.as_mut_slice()[447..450].copy_from_slice(&[0x00, 0x02, 0x00]);
    primary_buf.as_mut_slice()[451..454].copy_from_slice(&[0xFF, 0xFF, 0xFF]);

    let disk_guid = random_gpt_guid()?;
    let entries_offset = 2 * sector_size;
    {
        let entries =
            &mut primary_buf.as_mut_slice()[entries_offset..entries_offset + entry_bytes_len];
        entries.fill(0);
        for (slot_idx, part) in partitions.iter().enumerate() {
            let off = slot_idx * GPT_ENTRY_SIZE;
            let p = &mut entries[off..off + GPT_ENTRY_SIZE];
            let part_guid = random_gpt_guid()?;
            p[0..16].copy_from_slice(&part.type_guid);
            p[16..32].copy_from_slice(&part_guid);
            p[32..40].copy_from_slice(&part.start_lba.to_le_bytes());
            p[40..48].copy_from_slice(&(part.start_lba + part.sector_count - 1).to_le_bytes());
            for (cu_idx, code_unit) in part.name.encode_utf16().take(36).enumerate() {
                let cu_off = 56 + cu_idx * 2;
                p[cu_off..cu_off + 2].copy_from_slice(&code_unit.to_le_bytes());
            }
        }
    }

    let entry_array_crc32 = {
        let mut h = Crc32Hasher::new();
        h.update(&primary_buf.as_slice()[entries_offset..entries_offset + entry_bytes_len]);
        h.finalize()
    };

    build_gpt_header(
        &mut primary_buf.as_mut_slice()[sector_size..sector_size * 2],
        &GptHeaderParams {
            my_lba: 1,
            alternate_lba: backup_header_lba,
            first_usable_lba,
            last_usable_lba,
            disk_guid: &disk_guid,
            partition_entry_lba: 2,
            entry_array_crc32,
        },
    );
    device.write_at(0, &primary_buf.as_slice()[..primary_bytes])?;

    let backup_sectors = (entry_sectors + 1) as usize;
    let backup_bytes = backup_sectors * sector_size;
    let mut backup_buf = AlignedBuf::new_sector_aligned(backup_bytes, sector_size)?;
    backup_buf.as_mut_slice()[..entry_bytes_len]
        .copy_from_slice(&primary_buf.as_slice()[entries_offset..entries_offset + entry_bytes_len]);
    let backup_hdr_off = (entry_sectors as usize) * sector_size;
    build_gpt_header(
        &mut backup_buf.as_mut_slice()[backup_hdr_off..backup_hdr_off + sector_size],
        &GptHeaderParams {
            my_lba: backup_header_lba,
            alternate_lba: 1,
            first_usable_lba,
            last_usable_lba,
            disk_guid: &disk_guid,
            partition_entry_lba: backup_entries_lba,
            entry_array_crc32,
        },
    );
    device.write_at(
        backup_entries_lba * sector_size as u64,
        &backup_buf.as_slice()[..backup_bytes],
    )?;

    Ok(())
}

fn write_partition_table<D: BlockDevice>(
    device: &mut D,
    scheme: PartitionScheme,
    start_lba: u64,
    sector_count: u64,
    disk_signature: u32,
) -> Result<()> {
    let sector_size = device.sector_size();

    match scheme {
        PartitionScheme::Mbr { partition_type } => {
            let mut buf =
                AlignedBuf::new_sector_aligned(sector_size.max(DIRECT_IO_ALIGN), sector_size)?;
            let mbr_len = sector_size;
            build_mbr_sector(
                &mut buf.as_mut_slice()[..mbr_len],
                disk_signature,
                partition_type,
                start_lba as u32,
                sector_count as u32,
            );
            device.write_at(0, &buf.as_slice()[..mbr_len])?;
            Ok(())
        }
        PartitionScheme::Gpt { .. } => write_gpt_partitions(
            device,
            &[GptPartitionSpec {
                type_guid: BASIC_DATA_TYPE_GUID,
                start_lba,
                sector_count,
                name: "Basic data partition",
            }],
        ),
    }
}

fn format_partition_filesystem<D: BlockDevice>(
    device: &mut D,
    fs: FilesystemKind,
    label: &str,
    start_lba: u64,
    sector_count: u64,
    volume_serial: u32,
) -> Result<()> {
    let sector_size = device.sector_size();
    let part_offset = start_lba * sector_size as u64;
    let part_bytes = sector_count * sector_size as u64;
    let mut sink = AlignedPartitionIo::new(device, part_offset, part_bytes)?;

    match fs {
        FilesystemKind::Fat32 => {
            let plan_req = ferrosys::fat::PlanRequest::new(part_bytes)
                .bytes_per_sector(sector_size as u32)
                .fat_type(ferrosys::fat::FatTypeRequest::Exactly(
                    ferrosys::fat::FatType::Fat32,
                ));
            let vol_label = ferrosys::fat::VolumeLabel::new(label).map_err(|e| {
                InstxError::InvalidVolumeLabel {
                    reason: e.to_string(),
                }
            })?;
            let hidden = u32::try_from(start_lba).unwrap_or(0);
            let mut opts = ferrosys::fat::FormatOptions::new(volume_serial, current_timestamp())
                .label(vol_label)
                .plan(plan_req);
            opts.hidden_sectors = hidden;
            let plan = ferrosys::fat::FormatPlan::new(TreeBuilder::new(), part_bytes, opts)
                .map_err(|e| InstxError::InvalidLayout {
                    reason: format!("FAT32 layout planning failed: {e}"),
                })?;
            plan.write_to(&mut sink)
                .map_err(|e| InstxError::InvalidLayout {
                    reason: format!("FAT32 formatting write failed: {e}"),
                })?;
        }
        FilesystemKind::Exfat => {
            let plan_req =
                ferrosys::exfat::PlanRequest::new(part_bytes).bytes_per_sector(sector_size as u32);
            let vol_label = ferrosys::exfat::VolumeLabel::new(label).map_err(|e| {
                InstxError::InvalidVolumeLabel {
                    reason: e.to_string(),
                }
            })?;
            let opts = ferrosys::exfat::FormatOptions::new(volume_serial)
                .label(vol_label)
                .plan(plan_req);
            let plan = ferrosys::exfat::FormatPlan::new(TreeBuilder::new(), part_bytes, opts)
                .map_err(|e| InstxError::InvalidLayout {
                    reason: format!("exFAT layout planning failed: {e}"),
                })?;
            plan.write_to(&mut sink)
                .map_err(|e| InstxError::InvalidLayout {
                    reason: format!("exFAT formatting write failed: {e}"),
                })?;
        }
    }

    Ok(())
}

fn execute_restore<D: BlockDevice, F: FnMut(FlashEvent)>(
    device: &mut D,
    fs: FilesystemKind,
    label: &str,
    on_event: &mut F,
) -> Result<()> {
    let sector_size = device.sector_size();
    let disk_size_bytes = device.capacity_bytes();
    let (start_lba, sector_count) = aligned_partition_layout(disk_size_bytes, sector_size as u32)?;
    let scheme =
        select_partition_scheme(disk_size_bytes, sector_size, fs, start_lba, sector_count)?;
    let serial = random_volume_serial()?;

    on_event(FlashEvent::Stage {
        stage: FlashStage::Writing,
        detail: Some(format!(
            "Writing 1 MiB-aligned {} table and formatting {} ('{}')",
            match scheme {
                PartitionScheme::Mbr { .. } => "MBR",
                PartitionScheme::Gpt { .. } => "GPT",
            },
            fs,
            label
        )),
    });

    write_partition_table(device, scheme, start_lba, sector_count, serial)?;
    format_partition_filesystem(device, fs, label, start_lba, sector_count, serial)?;
    Ok(())
}

fn normalize_restore_label(opts: &RestoreOptions) -> Result<String> {
    let raw_label = opts
        .label
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_VOLUME_LABEL);
    validate_volume_label(raw_label, opts.filesystem)
}

fn wipe_and_restore_on_device<D: BlockDevice, F: FnMut(FlashEvent)>(
    dev: &mut D,
    io_buf: &mut AlignedBuf,
    fs: FilesystemKind,
    normalized_label: &str,
    on_event: &mut F,
) -> Result<()> {
    on_event(FlashEvent::Stage {
        stage: FlashStage::Wiping,
        detail: Some("Zeroing leading 8 MiB and trailing 1 MiB".to_owned()),
    });
    zero_dual_ends(dev, io_buf)?;
    execute_restore(dev, fs, normalized_label, on_event)?;
    on_event(FlashEvent::Stage {
        stage: FlashStage::Syncing,
        detail: Some("Flushing filesystem metadata and remounting clean volume".to_owned()),
    });
    dev.flush()?;
    Ok(())
}

/// Executes the pure-Rust 1-click "Restore USB" pipeline directly against any [`BlockDevice`].
pub fn restore_drive_on_device<D: BlockDevice, F: FnMut(FlashEvent)>(
    dev: &mut D,
    opts: &RestoreOptions,
    mut on_event: F,
) -> Result<()> {
    let normalized_label = normalize_restore_label(opts)?;
    let _ = aligned_partition_layout(dev.capacity_bytes(), dev.sector_size() as u32)?;
    let mut io_buf = AlignedBuf::new_sector_aligned(dev.chunk_size(), dev.sector_size())?;
    wipe_and_restore_on_device(
        dev,
        &mut io_buf,
        opts.filesystem,
        &normalized_label,
        &mut on_event,
    )?;
    on_event(FlashEvent::Done {
        sha256: String::new(),
    });
    Ok(())
}

/// Executes the pure-Rust 1-click "Restore USB to Clean Storage" pipeline:
/// 1. Quiesces mounted volumes/partitions and validates safety invariants (`is_system_disk == false`)
/// 2. Zeroes the first 8 MiB and last 1 MiB (clears residual MBR/GPT/ISO/hybrid boot sectors)
/// 3. Rebuilds a 1 MiB-aligned MBR (`<= 2 TiB`) or Protective MBR + GPT (`> 2 TiB`) partition table
/// 4. Formats the partition as FAT32 or exFAT in pure Rust (`ferrosys`) via `AlignedBuf`
/// 5. Flushes caches and signals the OS to remount the restored volume without replugging
pub fn restore_drive<F>(opts: &RestoreOptions, mut on_event: F) -> Result<()>
where
    F: FnMut(FlashEvent),
{
    let normalized_label = normalize_restore_label(opts)?;

    let target = drives::validate_target_drive(&opts.target_device)?;
    // Hard invariant: re-verify `ensure_target_safe` right before opening any write handle.
    drives::ensure_target_safe(&target)?;

    let _ = aligned_partition_layout(target.size_bytes, target.logical_sector_size)?;

    let mut dev = DirectBlockDevice::open(
        &target,
        DirectOpenOptions { clear_layout: true },
        &mut on_event,
    )?;

    let mut io_buf = dev.allocate_io_buf()?;
    wipe_and_restore_on_device(
        &mut dev,
        &mut io_buf,
        opts.filesystem,
        &normalized_label,
        &mut on_event,
    )?;
    dev.finish(true, false)?;

    on_event(FlashEvent::Done {
        sha256: String::new(),
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MemSectorDevice {
        storage: AlignedBuf,
        sector_size: usize,
        chunk_size: usize,
    }

    impl MemSectorDevice {
        fn new(size_bytes: usize, sector_size: usize) -> Self {
            Self {
                storage: AlignedBuf::new_sector_aligned(size_bytes, sector_size).unwrap(),
                sector_size,
                chunk_size: 64 * 1024,
            }
        }
    }

    impl BlockDevice for MemSectorDevice {
        fn sector_size(&self) -> usize {
            self.sector_size
        }

        fn chunk_size(&self) -> usize {
            self.chunk_size
        }

        fn capacity_bytes(&self) -> u64 {
            self.storage.len() as u64
        }

        fn read_at(&mut self, offset: u64, dst: &mut [u8]) -> Result<()> {
            assert_eq!(dst.as_ptr() as usize % DIRECT_IO_ALIGN, 0);
            assert_eq!(offset as usize % self.sector_size, 0);
            assert_eq!(dst.len() % self.sector_size, 0);
            let off = offset as usize;
            dst.copy_from_slice(&self.storage.as_slice()[off..off + dst.len()]);
            Ok(())
        }

        fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<()> {
            assert_eq!(data.as_ptr() as usize % DIRECT_IO_ALIGN, 0);
            assert_eq!(offset as usize % self.sector_size, 0);
            assert_eq!(data.len() % self.sector_size, 0);
            let off = offset as usize;
            self.storage.as_mut_slice()[off..off + data.len()].copy_from_slice(data);
            Ok(())
        }

        fn flush(&mut self) -> Result<()> {
            Ok(())
        }

        fn flush_and_drop_cache(&mut self) -> Result<()> {
            Ok(())
        }
    }

    #[test]
    fn partition_layout_is_1mib_aligned() {
        // 16 GiB disk with 512-byte sectors
        let (start_lba, sectors) = aligned_partition_layout(16 * 1024 * 1024 * 1024, 512).unwrap();
        assert_eq!(start_lba, 2048); // 1 MiB
        assert_eq!((start_lba * 512) % PARTITION_ALIGN_BYTES, 0);
        assert_eq!((sectors * 512) % PARTITION_ALIGN_BYTES, 0);
        assert!(sectors > 0);
    }

    #[test]
    fn validates_fat32_and_exfat_volume_labels() {
        assert_eq!(
            validate_volume_label("instx_usb", FilesystemKind::Fat32).unwrap(),
            "INSTX_USB"
        );
        assert!(validate_volume_label("TOO_LONG_FAT32_LABEL", FilesystemKind::Fat32).is_err());
        assert!(validate_volume_label("BAD/NAME", FilesystemKind::Fat32).is_err());

        assert_eq!(
            validate_volume_label("Clean USB", FilesystemKind::Exfat).unwrap(),
            "Clean USB"
        );
        assert!(validate_volume_label("MoreThan11Ch", FilesystemKind::Exfat).is_err());
    }

    #[test]
    fn selects_mbr_below_2tib_and_gpt_above_2tib() {
        let size_16g = 16u64 * 1024 * 1024 * 1024;
        let (s16, c16) = aligned_partition_layout(size_16g, 512).unwrap();
        assert_eq!(
            select_partition_scheme(size_16g, 512, FilesystemKind::Fat32, s16, c16).unwrap(),
            PartitionScheme::Mbr {
                partition_type: 0x0C
            }
        );
        assert_eq!(
            select_partition_scheme(size_16g, 512, FilesystemKind::Exfat, s16, c16).unwrap(),
            PartitionScheme::Mbr {
                partition_type: 0x07
            }
        );

        let size_3t = 3u64 * 1024 * 1024 * 1024 * 1024;
        let (s3t, c3t) = aligned_partition_layout(size_3t, 512).unwrap();
        let total_3t_sectors = size_3t / 512;
        assert_eq!(
            select_partition_scheme(size_3t, 512, FilesystemKind::Exfat, s3t, c3t).unwrap(),
            PartitionScheme::Gpt {
                entry_sectors: 32,
                last_usable_lba: total_3t_sectors - 34,
                backup_entries_lba: total_3t_sectors - 33,
                backup_header_lba: total_3t_sectors - 1,
            }
        );
    }

    #[test]
    fn gpt_headers_compute_valid_crc32() {
        let mut sector_entries = vec![0u8; 128 * 128];
        sector_entries[0..16].copy_from_slice(&BASIC_DATA_TYPE_GUID);
        let mut h = Crc32Hasher::new();
        h.update(&sector_entries);
        let entries_crc = h.finalize();

        let disk_guid = random_gpt_guid().unwrap();
        let mut hdr = vec![0u8; 512];
        let last_lba = 7_000_000_000u64;
        build_gpt_header(
            &mut hdr,
            &GptHeaderParams {
                my_lba: 1,
                alternate_lba: last_lba,
                first_usable_lba: 34,
                last_usable_lba: last_lba - 33,
                disk_guid: &disk_guid,
                partition_entry_lba: 2,
                entry_array_crc32: entries_crc,
            },
        );

        assert_eq!(&hdr[0..8], b"EFI PART");
        let stored_crc = u32::from_le_bytes(hdr[16..20].try_into().unwrap());
        let mut check_hdr = hdr.clone();
        check_hdr[16..20].fill(0);
        let mut verify = Crc32Hasher::new();
        verify.update(&check_hdr[..92]);
        assert_eq!(stored_crc, verify.finalize());
    }

    #[test]
    fn formats_fat32_and_exfat_via_aligned_io() {
        // 64 MiB virtual disk exceeds FAT32 minimum cluster count (~33 MiB) and aligns to 1 MiB.
        for (fs, expected_type, expected_fs_tag) in [
            (FilesystemKind::Fat32, 0x0Cu8, b"FAT32   ".as_slice()),
            (FilesystemKind::Exfat, 0x07u8, b"EXFAT   ".as_slice()),
        ] {
            let mut dev = MemSectorDevice::new(64 * 1024 * 1024, 512);
            let mut events = Vec::new();
            execute_restore(&mut dev, fs, "INSTX_USB", &mut |ev| events.push(ev)).unwrap();

            let raw = dev.storage.as_slice();
            assert_eq!(raw[510], 0x55);
            assert_eq!(raw[511], 0xAA);
            assert_eq!(raw[446 + 4], expected_type);
            assert_eq!(
                u32::from_le_bytes(raw[446 + 8..446 + 12].try_into().unwrap()),
                2048
            );

            let vbr = &raw[2048 * 512..2048 * 512 + 512];
            assert_eq!(vbr[510], 0x55);
            assert_eq!(vbr[511], 0xAA);
            match fs {
                FilesystemKind::Fat32 => assert_eq!(&vbr[82..90], expected_fs_tag),
                FilesystemKind::Exfat => assert_eq!(&vbr[3..11], expected_fs_tag),
            }
        }
    }
}
