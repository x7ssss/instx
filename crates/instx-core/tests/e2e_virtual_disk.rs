use std::fs::{self, File, OpenOptions};
use std::io::{Cursor, Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use sha2::{Digest, Sha256};

use instx_core::aligned::{AlignedBuf, DIRECT_IO_ALIGN};
use instx_core::checksum;
use instx_core::error::{InstxError, Result};
use instx_core::inspect::{self, FlashMode, ImageKind};
use instx_core::probe;
use instx_core::protocol::{FlashEvent, FlashStage, ProbeStatus};
use instx_core::restore::{self, FilesystemKind, RestoreOptions, PARTITION_ALIGN_BYTES};
use instx_core::writer::{self, WriteOptions};
use instx_core::BlockDevice;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn unique_temp_path(prefix: &str, ext: &str) -> PathBuf {
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "instx_e2e_{prefix}_{}_{seq}.{ext}",
        std::process::id()
    ))
}

struct TempFileGuard {
    path: PathBuf,
}

impl TempFileGuard {
    fn new(prefix: &str, ext: &str) -> Self {
        Self {
            path: unique_temp_path(prefix, ext),
        }
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// Real file-backed virtual block device enforcing 4 KiB buffer alignment and
/// sector-aligned I/O bounds identical to physical `O_DIRECT` / `FILE_FLAG_NO_BUFFERING`.
struct FileVirtualDisk {
    _guard: TempFileGuard,
    file: File,
    capacity_bytes: u64,
    sector_size: usize,
    chunk_size: usize,
}

impl FileVirtualDisk {
    fn create(prefix: &str, capacity_bytes: u64, sector_size: usize, fill_byte: u8) -> Self {
        assert!(sector_size >= 512 && sector_size.is_power_of_two());
        assert_eq!(capacity_bytes % sector_size as u64, 0);

        let guard = TempFileGuard::new(prefix, "vhd.bin");
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&guard.path)
            .expect("create virtual disk backing file");

        if fill_byte == 0 {
            file.set_len(capacity_bytes)
                .expect("preallocate zeroed virtual disk");
        } else {
            let chunk = vec![fill_byte; 64 * 1024];
            let mut rem = capacity_bytes;
            while rem > 0 {
                let n = (rem as usize).min(chunk.len());
                file.write_all(&chunk[..n]).expect("seed virtual disk");
                rem -= n as u64;
            }
        }
        file.flush().expect("flush initial virtual disk");

        Self {
            _guard: guard,
            file,
            capacity_bytes,
            sector_size,
            chunk_size: 256 * 1024,
        }
    }

    fn read_raw_range(&mut self, offset: u64, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        self.file.seek(SeekFrom::Start(offset)).unwrap();
        self.file.read_exact(&mut out).unwrap();
        out
    }

    fn write_raw_at(&mut self, offset: u64, bytes: &[u8]) {
        self.file.seek(SeekFrom::Start(offset)).unwrap();
        self.file.write_all(bytes).unwrap();
        self.file.flush().unwrap();
    }
}

impl BlockDevice for FileVirtualDisk {
    fn sector_size(&self) -> usize {
        self.sector_size
    }

    fn chunk_size(&self) -> usize {
        self.chunk_size
    }

    fn capacity_bytes(&self) -> u64 {
        self.capacity_bytes
    }

    fn read_at(&mut self, offset: u64, dst: &mut [u8]) -> Result<()> {
        assert_eq!(dst.as_ptr() as usize % DIRECT_IO_ALIGN, 0);
        assert_eq!(offset % self.sector_size as u64, 0);
        assert_eq!(dst.len() % self.sector_size, 0);
        let end =
            offset
                .checked_add(dst.len() as u64)
                .ok_or_else(|| InstxError::InvalidLayout {
                    reason: "virtual disk read overflow".to_owned(),
                })?;
        assert!(end <= self.capacity_bytes);

        self.file.seek(SeekFrom::Start(offset))?;
        self.file.read_exact(dst)?;
        Ok(())
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<()> {
        assert_eq!(data.as_ptr() as usize % DIRECT_IO_ALIGN, 0);
        assert_eq!(offset % self.sector_size as u64, 0);
        assert_eq!(data.len() % self.sector_size, 0);
        let end =
            offset
                .checked_add(data.len() as u64)
                .ok_or_else(|| InstxError::InvalidLayout {
                    reason: "virtual disk write overflow".to_owned(),
                })?;
        assert!(end <= self.capacity_bytes);

        self.file.seek(SeekFrom::Start(offset))?;
        self.file.write_all(data)?;
        Ok(())
    }

    fn flush(&mut self) -> Result<()> {
        self.file.sync_all()?;
        Ok(())
    }

    fn flush_and_drop_cache(&mut self) -> Result<()> {
        self.file.sync_all()?;
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum FakeMediaBehavior {
    Genuine,
    Wraparound { real_bytes: u64 },
    Limbo { real_bytes: u64 },
}

/// Configurable virtual USB controller simulating genuine media, modulo wraparound,
/// and silent limbo discard past physical NAND capacity.
struct MockCounterfeitDisk {
    backing: AlignedBuf,
    declared_bytes: u64,
    behavior: FakeMediaBehavior,
    sector_size: usize,
    chunk_size: usize,
}

impl MockCounterfeitDisk {
    fn new(declared_bytes: u64, behavior: FakeMediaBehavior, seed_pattern: Option<u8>) -> Self {
        let physical_bytes = match behavior {
            FakeMediaBehavior::Genuine => declared_bytes as usize,
            FakeMediaBehavior::Wraparound { real_bytes }
            | FakeMediaBehavior::Limbo { real_bytes } => real_bytes as usize,
        };
        let mut backing = AlignedBuf::new_sector_aligned(physical_bytes, 512).unwrap();
        if let Some(seed) = seed_pattern {
            for (idx, byte) in backing.as_mut_slice().iter_mut().enumerate() {
                *byte = seed.wrapping_add((idx >> 12) as u8).wrapping_mul(17);
            }
        }
        Self {
            backing,
            declared_bytes,
            behavior,
            sector_size: 512,
            chunk_size: 1024 * 1024,
        }
    }
}

impl BlockDevice for MockCounterfeitDisk {
    fn sector_size(&self) -> usize {
        self.sector_size
    }

    fn chunk_size(&self) -> usize {
        self.chunk_size
    }

    fn capacity_bytes(&self) -> u64 {
        self.declared_bytes
    }

    fn read_at(&mut self, offset: u64, dst: &mut [u8]) -> Result<()> {
        assert_eq!(dst.as_ptr() as usize % DIRECT_IO_ALIGN, 0);
        assert_eq!(offset as usize % 4096, 0);
        assert_eq!(dst.len() % 4096, 0);

        match self.behavior {
            FakeMediaBehavior::Genuine => {
                let off = offset as usize;
                dst.copy_from_slice(&self.backing.as_slice()[off..off + dst.len()]);
            }
            FakeMediaBehavior::Wraparound { real_bytes } => {
                let blocks = dst.len() / 4096;
                for i in 0..blocks {
                    let phys = ((offset + (i * 4096) as u64) % real_bytes) as usize;
                    let out_off = i * 4096;
                    dst[out_off..out_off + 4096]
                        .copy_from_slice(&self.backing.as_slice()[phys..phys + 4096]);
                }
            }
            FakeMediaBehavior::Limbo { real_bytes } => {
                let blocks = dst.len() / 4096;
                for i in 0..blocks {
                    let req = offset + (i * 4096) as u64;
                    let out_off = i * 4096;
                    if req + 4096 <= real_bytes {
                        let phys = req as usize;
                        dst[out_off..out_off + 4096]
                            .copy_from_slice(&self.backing.as_slice()[phys..phys + 4096]);
                    } else {
                        dst[out_off..out_off + 4096].fill(0xFF);
                    }
                }
            }
        }
        Ok(())
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<()> {
        assert_eq!(data.as_ptr() as usize % DIRECT_IO_ALIGN, 0);
        assert_eq!(offset as usize % 4096, 0);
        assert_eq!(data.len() % 4096, 0);

        match self.behavior {
            FakeMediaBehavior::Genuine => {
                let off = offset as usize;
                self.backing.as_mut_slice()[off..off + data.len()].copy_from_slice(data);
            }
            FakeMediaBehavior::Wraparound { real_bytes } => {
                let blocks = data.len() / 4096;
                for i in 0..blocks {
                    let phys = ((offset + (i * 4096) as u64) % real_bytes) as usize;
                    let in_off = i * 4096;
                    self.backing.as_mut_slice()[phys..phys + 4096]
                        .copy_from_slice(&data[in_off..in_off + 4096]);
                }
            }
            FakeMediaBehavior::Limbo { real_bytes } => {
                let blocks = data.len() / 4096;
                for i in 0..blocks {
                    let req = offset + (i * 4096) as u64;
                    if req + 4096 <= real_bytes {
                        let phys = req as usize;
                        let in_off = i * 4096;
                        self.backing.as_mut_slice()[phys..phys + 4096]
                            .copy_from_slice(&data[in_off..in_off + 4096]);
                    }
                }
            }
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<()> {
        Ok(())
    }

    fn flush_and_drop_cache(&mut self) -> Result<()> {
        Ok(())
    }
}

fn build_synthetic_hybrid_iso(total_bytes: usize) -> Vec<u8> {
    let mut img = vec![0u8; total_bytes];

    // Deterministic pseudo-random OS payload across entire image.
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    for chunk in img.as_chunks_mut::<8>().0 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        chunk.copy_from_slice(&state.to_le_bytes());
    }

    // LBA 0: Hybrid MBR (protective 0xEE + ISO partition 0x17)
    img[446..510].fill(0);
    img[446 + 4] = 0xEE;
    img[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
    img[446 + 12..446 + 16].copy_from_slice(&((total_bytes / 512) as u32 - 1).to_le_bytes());
    img[446 + 16 + 4] = 0x17;
    img[446 + 16 + 8..446 + 16 + 12].copy_from_slice(&2048u32.to_le_bytes());
    img[446 + 16 + 12..446 + 16 + 16].copy_from_slice(&4096u32.to_le_bytes());
    img[510] = 0x55;
    img[511] = 0xAA;

    // LBA 1: GPT header (`EFI PART`) with FirstUsableLBA = 2048 at offset 0x28
    img[512..512 + 92].fill(0);
    img[512..520].copy_from_slice(b"EFI PART");
    img[512 + 40..512 + 48].copy_from_slice(&2048u64.to_le_bytes());

    // 32 KiB: ISO9660 Primary Volume Descriptor (`CD001`)
    img[32 * 1024..34 * 1024].fill(0);
    img[32 * 1024] = 0x01;
    img[32 * 1024 + 1..32 * 1024 + 6].copy_from_slice(b"CD001");
    img[32 * 1024 + 6] = 0x01;

    img
}

#[test]
fn e2e_raw_flash_and_cold_sha256_verify_on_file_virtual_disk() {
    let iso_bytes = build_synthetic_hybrid_iso(4 * 1024 * 1024);
    let expected_sha = checksum::encode_lower_hex(&Sha256::digest(&iso_bytes));

    let iso_guard = TempFileGuard::new("hybrid_src", "iso");
    fs::write(&iso_guard.path, &iso_bytes).expect("write temp synthetic ISO");

    let inspection = inspect::inspect_image(&iso_guard.path).expect("inspect synthetic ISO");
    assert_eq!(inspection.kind, ImageKind::IsoHybrid);
    assert_eq!(inspection.flash_mode, FlashMode::RawDd);
    assert_eq!(inspection.recommended_mode, "Raw DD");
    assert_eq!(inspection.partition_table.as_deref(), Some("Hybrid MBR"));
    assert_eq!(inspection.first_usable_lba, Some(2048));

    // Seed virtual 16 MiB disk with non-zero stale noise across all sectors (including tail).
    let mut disk = FileVirtualDisk::create("flash_target", 16 * 1024 * 1024, 512, 0xAA);
    let mut events = Vec::new();
    let opts = WriteOptions {
        image_path: iso_guard.path.clone(),
        target_device: "virtual-disk".to_owned(),
        verify: true,
        expected_sha256: Some(expected_sha.clone()),
    };

    let result =
        writer::flash_image_on_device(&mut disk, &opts, |ev| events.push(ev)).expect("flash E2E");
    assert_eq!(result.bytes_written, iso_bytes.len() as u64);
    assert_eq!(result.sha256, expected_sha);
    assert!(result.verified);

    assert!(events.iter().any(|e| matches!(
        e,
        FlashEvent::Stage {
            stage: FlashStage::Wiping,
            ..
        }
    )));
    assert!(events.iter().any(|e| matches!(
        e,
        FlashEvent::Stage {
            stage: FlashStage::Verifying,
            ..
        }
    )));

    // Confirm written bytes match the 4 MiB ISO verbatim and the trailing 1 MiB was wiped to zero.
    let written_slice = disk.read_raw_range(0, iso_bytes.len());
    assert_eq!(written_slice, iso_bytes);
    let tail_slice = disk.read_raw_range(15 * 1024 * 1024, 1024 * 1024);
    assert!(tail_slice.iter().all(|&b| b == 0));
}

#[test]
fn e2e_restore_usb_cleans_dirty_disk_and_mounts_via_fatfs() {
    let disk_bytes: u64 = 64 * 1024 * 1024;
    let mut disk = FileVirtualDisk::create("restore_fat32", disk_bytes, 512, 0x5A);

    // Inject fake MBR, fake primary GPT, ISO9660 signature, and ghost backup GPT at the very end.
    let mut dirty_head = vec![0xCCu8; 64 * 1024];
    dirty_head[446 + 4] = 0x83;
    dirty_head[510] = 0x55;
    dirty_head[511] = 0xAA;
    dirty_head[512..520].copy_from_slice(b"EFI PART");
    dirty_head[32 * 1024 + 1..32 * 1024 + 6].copy_from_slice(b"CD001");
    disk.write_raw_at(0, &dirty_head);

    let mut ghost_tail = vec![0xDDu8; 64 * 1024];
    let tail_hdr_off = ghost_tail.len() - 512;
    ghost_tail[tail_hdr_off..tail_hdr_off + 8].copy_from_slice(b"EFI PART");
    disk.write_raw_at(disk_bytes - ghost_tail.len() as u64, &ghost_tail);

    let mut events = Vec::new();
    restore::restore_drive_on_device(
        &mut disk,
        &RestoreOptions {
            target_device: "virtual-disk".to_owned(),
            filesystem: FilesystemKind::Fat32,
            label: Some("clean_usb".to_owned()),
        },
        |ev| events.push(ev),
    )
    .expect("restore FAT32 E2E");

    assert!(matches!(events.last(), Some(FlashEvent::Done { sha256 }) if sha256.is_empty()));

    // Verify ghost backup GPT in the trailing 1 MiB was wiped clean.
    let tail = disk.read_raw_range(disk_bytes - 1024 * 1024, 1024 * 1024);
    assert!(tail.iter().all(|&b| b == 0));

    // Verify 1 MiB-aligned MBR entry and FAT32 partition via independent `fatfs::FileSystem` reader.
    let mbr = disk.read_raw_range(0, 512);
    assert_eq!(mbr[510], 0x55);
    assert_eq!(mbr[511], 0xAA);
    assert_eq!(mbr[446 + 4], 0x0C);
    let start_lba = u32::from_le_bytes(mbr[446 + 8..446 + 12].try_into().unwrap()) as u64;
    let sector_count = u32::from_le_bytes(mbr[446 + 12..446 + 16].try_into().unwrap()) as u64;
    let (expected_start, expected_count) =
        restore::aligned_partition_layout(disk_bytes, 512).unwrap();
    assert_eq!(start_lba, 2048);
    assert_eq!(start_lba, expected_start);
    assert_eq!((start_lba * 512) % PARTITION_ALIGN_BYTES, 0);
    assert_eq!(sector_count, expected_count);
    assert_eq!((sector_count * 512) % PARTITION_ALIGN_BYTES, 0);

    // Ensure stale primary GPT at LBA 1..2048 was completely zeroed before partition 1.
    let pre_part = disk.read_raw_range(512, 1024);
    assert!(pre_part.iter().all(|&b| b == 0));

    let part_bytes = disk.read_raw_range(start_lba * 512, (sector_count * 512) as usize);
    let fs = fatfs::FileSystem::new(Cursor::new(part_bytes), fatfs::FsOptions::new())
        .expect("mount restored FAT32 partition with fatfs");
    assert_eq!(fs.volume_label(), "CLEAN_USB");
    assert_eq!(fs.root_dir().iter().count(), 0);

    // Also verify exFAT restore path on a dirty virtual disk clears ghost GPT and formats VBR.
    let mut exfat_disk = FileVirtualDisk::create("restore_exfat", disk_bytes, 512, 0xEE);
    exfat_disk.write_raw_at(disk_bytes - 512, b"EFI PART");
    restore::restore_drive_on_device(
        &mut exfat_disk,
        &RestoreOptions {
            target_device: "virtual-disk".to_owned(),
            filesystem: FilesystemKind::Exfat,
            label: Some("ExFatClean".to_owned()),
        },
        |_| {},
    )
    .expect("restore exFAT E2E");
    let ex_tail = exfat_disk.read_raw_range(disk_bytes - 1024 * 1024, 1024 * 1024);
    assert!(ex_tail.iter().all(|&b| b == 0));
    let ex_mbr = exfat_disk.read_raw_range(0, 512);
    assert_eq!(ex_mbr[446 + 4], 0x07);
    let ex_vbr = exfat_disk.read_raw_range(2048 * 512, 512);
    assert_eq!(&ex_vbr[3..11], b"EXFAT   ");
    assert_eq!(&ex_vbr[510..512], &[0x55, 0xAA]);
}

#[test]
fn e2e_counterfeit_probe_detects_genuine_limbo_and_wraparound() {
    // 1. Genuine 32 MiB drive in non-destructive mode preserves initial sector contents verbatim.
    let declared_32m = 32 * 1024 * 1024;
    let mut genuine =
        MockCounterfeitDisk::new(declared_32m, FakeMediaBehavior::Genuine, Some(0x5B));
    let snapshot = genuine.backing.as_slice().to_vec();
    let mut genuine_events = Vec::new();
    let genuine_rep = probe::probe_drive_on_device(&mut genuine, true, |ev| {
        genuine_events.push(ev);
    })
    .expect("probe genuine");
    assert_eq!(genuine_rep.status, ProbeStatus::Genuine);
    assert_eq!(genuine_rep.declared_bytes, declared_32m);
    assert_eq!(genuine_rep.verified_bytes, declared_32m);
    assert_eq!(genuine_rep.wrap_offset_bytes, None);
    assert_eq!(genuine.backing.as_slice(), snapshot.as_slice());
    assert!(genuine_events
        .iter()
        .any(|e| matches!(e, FlashEvent::ProbeDone(r) if r == &genuine_rep)));

    // 2. Counterfeit Limbo drive (64 MiB declared, 16 MiB real physical flash).
    let declared_64m = 64 * 1024 * 1024;
    let real_16m = 16 * 1024 * 1024;
    let mut limbo = MockCounterfeitDisk::new(
        declared_64m,
        FakeMediaBehavior::Limbo {
            real_bytes: real_16m,
        },
        None,
    );
    let limbo_rep = probe::probe_drive_on_device(&mut limbo, false, |_| {}).expect("probe limbo");
    assert_eq!(limbo_rep.status, ProbeStatus::Limbo);
    assert_eq!(limbo_rep.declared_bytes, declared_64m);
    assert_eq!(limbo_rep.verified_bytes, real_16m);

    // 3. Counterfeit Modulo-Wraparound drive (64 MiB declared, wraps modulo 16 MiB).
    let mut wrap = MockCounterfeitDisk::new(
        declared_64m,
        FakeMediaBehavior::Wraparound {
            real_bytes: real_16m,
        },
        None,
    );
    let wrap_rep =
        probe::probe_drive_on_device(&mut wrap, false, |_| {}).expect("probe wraparound");
    assert_eq!(wrap_rep.status, ProbeStatus::Wraparound);
    assert_eq!(wrap_rep.declared_bytes, declared_64m);
    assert_eq!(wrap_rep.verified_bytes, real_16m);
    assert_eq!(wrap_rep.wrap_offset_bytes, Some(real_16m));
}
