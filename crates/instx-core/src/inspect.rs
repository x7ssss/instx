use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::Result;
use crate::stream::{with_image_stream, StreamFormat};

/// Number of leading uncompressed bytes peeked for deterministic header classification.
pub const HEADER_PEEK_BYTES: usize = 64 * 1024;

/// High-level classification of an OS image based on its first 64 KiB.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImageKind {
    /// Raw disk image with MBR and/or GPT partition table, without ISO9660 volume descriptors.
    RawDisk,
    /// Hybrid ISO9660 (`CD001`) image that also carries an MBR and/or GPT partition table.
    /// Safe to write directly in Raw DD mode.
    IsoHybrid,
    /// Optical UDF image (`BEA01`/`NSR02`/`NSR03`) without MBR/GPT partition tables
    /// (e.g., official Windows 10/11 ISOs). Marked for v0.2 FST mode.
    WindowsOptical,
    /// Unrecognized or non-bootable image header.
    Unknown,
}

impl std::fmt::Display for ImageKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let name = match self {
            Self::RawDisk => "RawDisk",
            Self::IsoHybrid => "IsoHybrid",
            Self::WindowsOptical => "WindowsOptical",
            Self::Unknown => "Unknown",
        };
        f.write_str(name)
    }
}

/// Recommended flashing mode derived from image classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlashMode {
    RawDd,
    RequiresFstV02,
    Unsupported,
}

impl std::fmt::Display for FlashMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let name = match self {
            Self::RawDd => "Raw DD",
            Self::RequiresFstV02 => "v0.2 FST (File-System / UDF split) required",
            Self::Unsupported => "Unsupported / Unknown format",
        };
        f.write_str(name)
    }
}

/// Low-level structural signatures detected inside the 64 KiB header window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct HeaderSignals {
    pub has_mbr: bool,
    pub has_gpt: bool,
    pub has_iso9660: bool,
    pub has_udf: bool,
}

impl HeaderSignals {
    /// Derives [`ImageKind`] from detected header signals.
    pub fn classify(self) -> ImageKind {
        let has_partition_table = self.has_mbr || self.has_gpt;

        if has_partition_table && self.has_iso9660 {
            ImageKind::IsoHybrid
        } else if has_partition_table {
            ImageKind::RawDisk
        } else if self.has_udf {
            ImageKind::WindowsOptical
        } else {
            ImageKind::Unknown
        }
    }
}

/// Complete inspection report for an image file (raw or compressed).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageInspection {
    pub kind: ImageKind,
    pub flash_mode: FlashMode,
    pub recommended_mode: String,
    pub partition_table: Option<String>,
    pub first_usable_lba: Option<u64>,
    pub compression: StreamFormat,
    pub signals: HeaderSignals,
    pub peeked_bytes: usize,
    pub uncompressed_size: Option<u64>,
    pub archive_entry: Option<String>,
}

impl ImageKind {
    /// Returns the recommended flashing mode enum for this image kind.
    pub fn flash_mode(self) -> FlashMode {
        match self {
            Self::RawDisk | Self::IsoHybrid => FlashMode::RawDd,
            Self::WindowsOptical => FlashMode::RequiresFstV02,
            Self::Unknown => FlashMode::Unsupported,
        }
    }
}

/// Inspects an image file (raw or `.gz`/`.xz`/`.zst`/`.zip`) by peeking up to
/// 64 KiB of its decompressed header stream in memory without unpacking to disk.
pub fn inspect_image(path: &Path) -> Result<ImageInspection> {
    with_image_stream(path, |reader, meta| {
        let mut buf = [0u8; HEADER_PEEK_BYTES];
        let mut filled = 0usize;
        while filled < buf.len() {
            let n = reader.read(&mut buf[filled..])?;
            if n == 0 {
                break;
            }
            filled += n;
        }

        let header = &buf[..filled];
        let signals = detect_signals(header);
        let kind = signals.classify();
        let flash_mode = kind.flash_mode();
        let partition_table = detect_partition_table(header, signals);
        let first_usable_lba = parse_gpt_first_usable_lba(header, &[512, 2048, 4096]);
        let recommended_mode = match kind {
            ImageKind::RawDisk | ImageKind::IsoHybrid => "Raw DD".to_owned(),
            ImageKind::WindowsOptical => {
                if meta.format == StreamFormat::Raw {
                    crate::winiso::detect_windows_iso_strategy(path)
                        .unwrap_or("Windows UEFI (UDF 1.02)")
                        .to_owned()
                } else {
                    "Windows UEFI (UDF 1.02)".to_owned()
                }
            }
            ImageKind::Unknown => "Unsupported".to_owned(),
        };

        Ok(ImageInspection {
            kind,
            flash_mode,
            recommended_mode,
            partition_table,
            first_usable_lba,
            compression: meta.format,
            signals,
            peeked_bytes: filled,
            uncompressed_size: meta.uncompressed_size,
            archive_entry: meta.entry_name.clone(),
        })
    })
}

/// Deterministically classifies an in-memory header slice (up to 64 KiB).
pub fn classify_bytes(header: &[u8]) -> ImageKind {
    detect_signals(header).classify()
}

/// Scans an in-memory header slice for MBR, GPT, ISO9660, and UDF signatures.
pub fn detect_signals(header: &[u8]) -> HeaderSignals {
    HeaderSignals {
        has_mbr: has_mbr_signature(header),
        has_gpt: has_gpt_signature(header),
        has_iso9660: has_iso9660_signature(header),
        has_udf: has_udf_signature(header),
    }
}

fn has_mbr_signature(header: &[u8]) -> bool {
    if header.len() < 512 || header[510] != 0x55 || header[511] != 0xAA {
        return false;
    }

    let table = &header[446..510];
    if table.iter().all(|&b| b == 0) {
        return true;
    }

    // At least one valid MBR partition entry (including protective 0xEE for GPT).
    table.as_chunks::<16>().0.iter().any(|entry| {
        let boot_flag = entry[0];
        let part_type = entry[4];
        let sectors = u32::from_le_bytes([entry[12], entry[13], entry[14], entry[15]]);
        let valid_boot = boot_flag == 0x00 || boot_flag == 0x80;
        valid_boot && sectors > 0 && (part_type != 0x00 || boot_flag == 0x80)
    })
}

fn has_gpt_signature(header: &[u8]) -> bool {
    parse_gpt_first_usable_lba(header, &[512, 2048, 4096]).is_some()
        || [512usize, 2048, 4096]
            .into_iter()
            .any(|offset| header.get(offset..offset + 8) == Some(b"EFI PART"))
}

fn has_non_protective_mbr_partition(header: &[u8]) -> bool {
    let Some(table) = header.get(446..510) else {
        return false;
    };
    table.as_chunks::<16>().0.iter().any(|entry| {
        let part_type = entry[4];
        let sectors = u32::from_le_bytes([entry[12], entry[13], entry[14], entry[15]]);
        part_type != 0x00 && part_type != 0xEE && sectors > 0
    })
}

fn detect_partition_table(header: &[u8], signals: HeaderSignals) -> Option<String> {
    if signals.has_gpt {
        if signals.has_mbr && has_non_protective_mbr_partition(header) {
            return Some("Hybrid MBR".to_owned());
        }
        return Some("GPT".to_owned());
    }
    if signals.has_mbr {
        if signals.has_iso9660 {
            return Some("Hybrid MBR".to_owned());
        }
        return Some("MBR".to_owned());
    }
    if signals.has_udf {
        return Some("UDF 1.02".to_owned());
    }
    None
}

/// Scans `header` at LBA 1 candidate offsets for a GPT header (`EFI PART`) and
/// returns `FirstUsableLBA` (header offset `0x28`), identifying embedded
/// bootloaders residing in LBA `34..FirstUsableLBA`.
pub(crate) fn parse_gpt_first_usable_lba(header: &[u8], sector_hints: &[usize]) -> Option<u64> {
    for &lba1_off in sector_hints.iter().chain([512usize, 2048, 4096].iter()) {
        if let Some(gpt) = header.get(lba1_off..lba1_off + 92) {
            if &gpt[..8] == b"EFI PART" {
                let first_usable = u64::from_le_bytes(gpt[40..48].try_into().ok()?);
                return Some(first_usable);
            }
        }
    }
    None
}

fn has_iso9660_signature(header: &[u8]) -> bool {
    const ISO_SYSTEM_AREA_BYTES: usize = 32 * 1024;
    const SECTOR_SIZE: usize = 2048;

    let mut offset = ISO_SYSTEM_AREA_BYTES;
    while offset + 7 <= header.len() {
        let desc_type = header[offset];
        if &header[offset + 1..offset + 6] == b"CD001" {
            // Boot Record (0), Primary Volume Descriptor (1), Supplementary (2),
            // Volume Partition (3), or Terminator (255).
            if matches!(desc_type, 0 | 1 | 2 | 3 | 255) {
                return true;
            }
        }
        offset += SECTOR_SIZE;
    }
    false
}

fn has_udf_signature(header: &[u8]) -> bool {
    const VRS_START: usize = 32 * 1024;
    const SECTOR_SIZE: usize = 2048;

    let mut offset = VRS_START;
    while offset + 7 <= header.len() {
        let struct_type = header[offset];
        let id = &header[offset + 1..offset + 6];
        if struct_type == 0x00 && (id == b"BEA01" || id == b"NSR02" || id == b"NSR03") {
            return true;
        }
        offset += SECTOR_SIZE;
    }
    false
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::io::Write;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use xz2::write::XzEncoder;
    use zip::write::SimpleFileOptions;
    use zip::{CompressionMethod, ZipWriter};

    use super::*;

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(label: &str) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let id = COUNTER.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "instx_inspect_test_{label}_{}_{}",
                std::process::id(),
                id
            ));
            std::fs::create_dir_all(&dir).expect("create temp dir");
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn put_mbr(buf: &mut [u8], part_type: u8) {
        buf[510] = 0x55;
        buf[511] = 0xAA;
        buf[446] = 0x80; // bootable
        buf[446 + 4] = part_type;
        buf[446 + 8..446 + 12].copy_from_slice(&2048u32.to_le_bytes());
        buf[446 + 12..446 + 16].copy_from_slice(&102_400u32.to_le_bytes());
    }

    fn put_gpt(buf: &mut [u8], lba1_offset: usize) {
        buf[lba1_offset..lba1_offset + 8].copy_from_slice(b"EFI PART");
    }

    fn put_iso9660_pvd(buf: &mut [u8], sector_offset: usize) {
        buf[sector_offset] = 0x01;
        buf[sector_offset + 1..sector_offset + 6].copy_from_slice(b"CD001");
        buf[sector_offset + 6] = 0x01;
    }

    fn put_udf_vrs(buf: &mut [u8], sector_offset: usize, tag: &[u8; 5]) {
        buf[sector_offset] = 0x00;
        buf[sector_offset + 1..sector_offset + 6].copy_from_slice(tag);
        buf[sector_offset + 6] = 0x01;
    }

    #[test]
    fn classifies_raw_mbr_and_gpt_disks() {
        let mut mbr = vec![0u8; HEADER_PEEK_BYTES];
        put_mbr(&mut mbr, 0x83);
        assert_eq!(classify_bytes(&mbr), ImageKind::RawDisk);
        assert_eq!(ImageKind::RawDisk.flash_mode(), FlashMode::RawDd);

        let mut gpt = vec![0u8; HEADER_PEEK_BYTES];
        put_mbr(&mut gpt, 0xEE);
        put_gpt(&mut gpt, 512);
        let signals = detect_signals(&gpt);
        assert!(signals.has_mbr);
        assert!(signals.has_gpt);
        assert!(!signals.has_iso9660);
        assert_eq!(signals.classify(), ImageKind::RawDisk);
        assert_eq!(
            detect_partition_table(&gpt, signals).as_deref(),
            Some("GPT")
        );

        // 4Kn GPT without MBR
        let mut gpt_4k = vec![0u8; HEADER_PEEK_BYTES];
        put_gpt(&mut gpt_4k, 4096);
        assert_eq!(classify_bytes(&gpt_4k), ImageKind::RawDisk);
    }

    #[test]
    fn classifies_isohybrid_images() {
        let mut hybrid = vec![0u8; HEADER_PEEK_BYTES];
        put_mbr(&mut hybrid, 0x17);
        put_iso9660_pvd(&mut hybrid, 32 * 1024);

        let signals = detect_signals(&hybrid);
        assert!(signals.has_mbr);
        assert!(signals.has_iso9660);
        assert_eq!(signals.classify(), ImageKind::IsoHybrid);
        assert_eq!(ImageKind::IsoHybrid.flash_mode(), FlashMode::RawDd);
        assert_eq!(
            detect_partition_table(&hybrid, signals).as_deref(),
            Some("Hybrid MBR")
        );

        // GPT + ISO9660 hybrid
        let mut gpt_hybrid = vec![0u8; HEADER_PEEK_BYTES];
        put_gpt(&mut gpt_hybrid, 512);
        put_iso9660_pvd(&mut gpt_hybrid, 32 * 1024);
        assert_eq!(classify_bytes(&gpt_hybrid), ImageKind::IsoHybrid);
    }

    #[test]
    fn classifies_windows_optical_udf_without_partition_table() {
        // Pure UDF (BEA01 + NSR02)
        let mut udf_only = vec![0u8; HEADER_PEEK_BYTES];
        put_udf_vrs(&mut udf_only, 32 * 1024, b"BEA01");
        put_udf_vrs(&mut udf_only, 34 * 1024, b"NSR02");
        assert_eq!(classify_bytes(&udf_only), ImageKind::WindowsOptical);
        assert_eq!(
            ImageKind::WindowsOptical.flash_mode(),
            FlashMode::RequiresFstV02
        );
        assert_eq!(
            detect_partition_table(&udf_only, detect_signals(&udf_only)).as_deref(),
            Some("UDF 1.02")
        );

        // UDF Bridge ISO (CD001 stub + BEA01 + NSR03) without MBR/GPT, as used by Windows ISOs
        let mut udf_bridge = vec![0u8; HEADER_PEEK_BYTES];
        put_iso9660_pvd(&mut udf_bridge, 32 * 1024);
        udf_bridge[34 * 1024] = 0xFF;
        udf_bridge[34 * 1024 + 1..34 * 1024 + 6].copy_from_slice(b"CD001");
        put_udf_vrs(&mut udf_bridge, 36 * 1024, b"BEA01");
        put_udf_vrs(&mut udf_bridge, 38 * 1024, b"NSR03");
        let signals = detect_signals(&udf_bridge);
        assert!(!signals.has_mbr && !signals.has_gpt);
        assert!(signals.has_iso9660 && signals.has_udf);
        assert_eq!(signals.classify(), ImageKind::WindowsOptical);
    }

    #[test]
    fn classifies_unknown_headers() {
        assert_eq!(classify_bytes(&[]), ImageKind::Unknown);
        assert_eq!(classify_bytes(&[0u8; 512]), ImageKind::Unknown);

        // Plain non-hybrid ISO9660 without MBR/GPT or UDF
        let mut plain_iso = vec![0u8; HEADER_PEEK_BYTES];
        put_iso9660_pvd(&mut plain_iso, 32 * 1024);
        assert_eq!(classify_bytes(&plain_iso), ImageKind::Unknown);
    }

    #[test]
    fn inspects_compressed_xz_and_zip_streams_in_memory() {
        let tmp = TempDirGuard::new("inspect");

        let mut hybrid = vec![0u8; HEADER_PEEK_BYTES];
        put_mbr(&mut hybrid, 0x83);
        put_iso9660_pvd(&mut hybrid, 32 * 1024);

        let xz_path = tmp.path().join("linux-live.iso.xz");
        {
            let f = File::create(&xz_path).unwrap();
            let mut enc = XzEncoder::new(f, 1);
            enc.write_all(&hybrid).unwrap();
            enc.finish().unwrap();
        }

        let xz_report = inspect_image(&xz_path).unwrap();
        assert_eq!(xz_report.kind, ImageKind::IsoHybrid);
        assert_eq!(xz_report.compression, StreamFormat::Xz);
        assert_eq!(xz_report.flash_mode, FlashMode::RawDd);
        assert_eq!(xz_report.recommended_mode, "Raw DD");
        assert_eq!(xz_report.partition_table.as_deref(), Some("Hybrid MBR"));
        assert_eq!(xz_report.first_usable_lba, None);
        assert_eq!(xz_report.peeked_bytes, HEADER_PEEK_BYTES);

        let mut raw_disk = vec![0u8; HEADER_PEEK_BYTES];
        put_mbr(&mut raw_disk, 0xEE);
        put_gpt(&mut raw_disk, 512);
        // Set GPT FirstUsableLBA (offset 0x28 = 40) to 2048 to simulate U-Boot bootloader slack.
        raw_disk[512 + 40..512 + 48].copy_from_slice(&2048u64.to_le_bytes());

        let zip_path = tmp.path().join("sbc-os.zip");
        {
            let f = File::create(&zip_path).unwrap();
            let mut zw = ZipWriter::new(f);
            let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
            zw.start_file("SHA256SUMS", opts).unwrap();
            zw.write_all(b"deadbeef").unwrap();
            zw.start_file("sbc-os.img", opts).unwrap();
            zw.write_all(&raw_disk).unwrap();
            zw.finish().unwrap();
        }

        let zip_report = inspect_image(&zip_path).unwrap();
        assert_eq!(zip_report.kind, ImageKind::RawDisk);
        assert_eq!(zip_report.compression, StreamFormat::Zip);
        assert_eq!(zip_report.flash_mode, FlashMode::RawDd);
        assert_eq!(zip_report.recommended_mode, "Raw DD");
        assert_eq!(zip_report.partition_table.as_deref(), Some("GPT"));
        assert_eq!(zip_report.first_usable_lba, Some(2048));
        assert_eq!(zip_report.archive_entry.as_deref(), Some("sbc-os.img"));
        assert_eq!(zip_report.uncompressed_size, Some(HEADER_PEEK_BYTES as u64));
    }

    #[test]
    fn distinguishes_hybrid_mbr_gpt_from_protective_gpt() {
        let mut buf = vec![0u8; HEADER_PEEK_BYTES];
        // Slot 0: protective 0xEE, slot 1: hybrid MBR partition 0x83
        buf[510] = 0x55;
        buf[511] = 0xAA;
        buf[446 + 4] = 0xEE;
        buf[446 + 12..446 + 16].copy_from_slice(&4096u32.to_le_bytes());
        buf[446 + 16 + 4] = 0x83;
        buf[446 + 16 + 12..446 + 16 + 16].copy_from_slice(&1024u32.to_le_bytes());
        put_gpt(&mut buf, 512);
        buf[512 + 40..512 + 48].copy_from_slice(&34u64.to_le_bytes());

        let signals = detect_signals(&buf);
        assert_eq!(
            detect_partition_table(&buf, signals).as_deref(),
            Some("Hybrid MBR")
        );
        assert_eq!(parse_gpt_first_usable_lba(&buf, &[512]), Some(34));
    }
}
