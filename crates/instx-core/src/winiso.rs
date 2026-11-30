use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use ferrosys::exfat::{
    FormatOptions as ExfatFormatOptions, FormatPlan as ExfatFormatPlan, Piece as ExfatPiece,
    VolumeLabel as ExfatVolumeLabel,
};
use ferrosys::{FileContent, Metadata, TreeBuilder};
use lamfold::{BlockCache, BlockSource, FileKind, FoldFrontend, NoVerifier, NodeId, SubstrateCtx};
use lamfold_udf::Udf;
use sha2::{Digest, Sha256};

use crate::aligned::{round_up_to, AlignedBuf, DIRECT_IO_ALIGN};
use crate::checksum;
use crate::direct_io::{zero_dual_ends, BlockDevice, DirectBlockDevice, DirectOpenOptions};
use crate::drives;
use crate::error::{InstxError, Result};
use crate::inspect::{self, ImageKind};
use crate::protocol::{FlashEvent, FlashStage};
use crate::restore::{
    self, current_timestamp, random_volume_serial, GptPartitionSpec, BASIC_DATA_TYPE_GUID,
    EFI_SYSTEM_TYPE_GUID, MBR_MAX_BYTES, PARTITION_ALIGN_BYTES,
};
use crate::stream::StreamFormat;
use crate::unattend::{generate_unattend_xml, WindowsArch, WindowsUnattendOptions};
use crate::wim::{
    self, Ca2023BootFiles, WimKind, DEFAULT_SWM_PART_MAX_BYTES, FAT32_MAX_FILE_BYTES,
};

const CACHE_SLOTS: usize = 16;
const MAX_CACHE_LINE_BYTES: usize = 64 * 1024;
const ESP_PARTITION_BYTES: u64 = 1536 * 1024 * 1024; // 1.5 GiB FAT32 ESP for Fallback Path
const PROGRESS_THROTTLE: Duration = Duration::from_millis(100);
const COPY_CHUNK_BYTES: usize = 256 * 1024;
const MAX_DRIVER_WALK_DEPTH: usize = 64;

/// Root folder created on the target USB when driver injection is enabled.
pub const WINPE_DRIVER_DIR_NAME: &str = "$WinPEDriver$";

/// Configuration for zero-blob flashing of an official Windows 10/11 UDF ISO.
#[derive(Debug, Clone)]
pub struct WindowsIsoOptions {
    pub iso_path: PathBuf,
    pub target_device: String,
    pub verify: bool,
    pub expected_sha256: Option<String>,
    pub ca_2023_bootloader: bool,
    pub driver_dir: Option<PathBuf>,
    pub unattend: WindowsUnattendOptions,
}

/// One driver file mapped to its `/$WinPEDriver$/...` target layout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriverFileEntry {
    pub host_path: PathBuf,
    pub components: Vec<String>,
    pub rel_path: String,
    pub lower_path: String,
    pub size: u64,
}

/// Collected directories and files from a user-selected WinPE driver folder.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DriverCollection {
    pub dirs: Vec<Vec<String>>,
    pub files: Vec<DriverFileEntry>,
    pub total_bytes: u64,
}

/// Recursively collects driver files from `driver_dir`, mapping every entry under
/// `/$WinPEDriver$` for automatic WinPE driver discovery.
pub fn collect_driver_files(driver_dir: &Path) -> Result<DriverCollection> {
    let meta = fs::metadata(driver_dir).map_err(|e| InstxError::InvalidArgument {
        reason: format!(
            "cannot inspect driver directory '{}': {e}",
            driver_dir.display()
        ),
    })?;
    if !meta.is_dir() {
        return Err(InstxError::InvalidArgument {
            reason: format!("driver path '{}' is not a directory", driver_dir.display()),
        });
    }

    let mut visited = HashSet::new();
    let canonical_root = fs::canonicalize(driver_dir).unwrap_or_else(|_| driver_dir.to_path_buf());
    visited.insert(canonical_root);

    let mut collection = DriverCollection {
        dirs: vec![vec![WINPE_DRIVER_DIR_NAME.to_owned()]],
        files: Vec::new(),
        total_bytes: 0,
    };

    walk_driver_dir_recursive(
        driver_dir,
        &[WINPE_DRIVER_DIR_NAME.to_owned()],
        0,
        &mut visited,
        &mut collection,
    )?;

    collection.dirs.sort_by(|a, b| {
        a.len().cmp(&b.len()).then_with(|| {
            a.join("/")
                .to_ascii_lowercase()
                .cmp(&b.join("/").to_ascii_lowercase())
        })
    });
    collection
        .files
        .sort_by(|a, b| a.lower_path.cmp(&b.lower_path));

    Ok(collection)
}

fn walk_driver_dir_recursive(
    host_dir: &Path,
    prefix: &[String],
    depth: usize,
    visited: &mut HashSet<PathBuf>,
    out: &mut DriverCollection,
) -> Result<()> {
    if depth >= MAX_DRIVER_WALK_DEPTH {
        return Err(InstxError::InvalidLayout {
            reason: format!("driver directory nesting exceeds {MAX_DRIVER_WALK_DEPTH} levels"),
        });
    }

    let mut entries: Vec<_> = fs::read_dir(host_dir)?.collect::<std::io::Result<Vec<_>>>()?;
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let name_os = entry.file_name();
        let name = name_os
            .to_str()
            .ok_or_else(|| InstxError::InvalidArgument {
                reason: format!(
                    "driver entry name under '{}' is not valid UTF-8",
                    host_dir.display()
                ),
            })?;
        if name.is_empty() || name == "." || name == ".." {
            continue;
        }

        let path = entry.path();
        let meta = fs::metadata(&path)?;
        let mut components = prefix.to_vec();
        components.push(name.to_owned());

        if meta.is_dir() {
            let canon = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
            if !visited.insert(canon) {
                continue;
            }
            out.dirs.push(components.clone());
            walk_driver_dir_recursive(&path, &components, depth + 1, visited, out)?;
        } else if meta.is_file() {
            let size = meta.len();
            let rel_path = components.join("/");
            let lower_path = rel_path.to_ascii_lowercase();
            out.total_bytes =
                out.total_bytes
                    .checked_add(size)
                    .ok_or_else(|| InstxError::InvalidLayout {
                        reason: "driver directory total size overflows u64".to_owned(),
                    })?;
            out.files.push(DriverFileEntry {
                host_path: path,
                components,
                rel_path,
                lower_path,
                size,
            });
        }
    }

    Ok(())
}

/// Summary returned after flashing and optionally cold-verifying a Windows ISO.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsIsoResult {
    pub boot_sha256: String,
    pub split_parts: u16,
    pub dual_partition: bool,
    pub verified: bool,
}

/// Read-only `lamfold::BlockSource` adapter over `std::fs::File`.
struct FileBlockSource {
    file: File,
    len: u64,
}

impl FileBlockSource {
    fn open(path: &Path) -> Result<Self> {
        let file = File::open(path)?;
        let len = file.metadata()?.len();
        Ok(Self { file, len })
    }
}

impl BlockSource for FileBlockSource {
    fn len(&self) -> u64 {
        self.len
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> lamfold::Result<()> {
        self.file
            .seek(SeekFrom::Start(offset))
            .map_err(|_| lamfold::FoldError::Io("seek failed reading ISO"))?;
        self.file
            .read_exact(buf)
            .map_err(|_| lamfold::FoldError::Io("read failed reading ISO"))
    }
}

/// Random-access `Read + Seek` reader over one file inside a mounted `Udf`.
struct UdfNodeReader<'a, S: BlockSource> {
    udf: &'a mut Udf<S>,
    node: NodeId,
    size: u64,
    pos: u64,
}

impl<'a, S: BlockSource> UdfNodeReader<'a, S> {
    fn new(udf: &'a mut Udf<S>, node: NodeId, size: u64) -> Self {
        Self {
            udf,
            node,
            size,
            pos: 0,
        }
    }
}

impl<S: BlockSource> Read for UdfNodeReader<'_, S> {
    fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.size || dst.is_empty() {
            return Ok(0);
        }
        let mut cache = BlockCache::new(0);
        let verifier = NoVerifier;
        let mut cx = SubstrateCtx {
            cache: &mut cache,
            verifier: &verifier,
        };
        let n = self
            .udf
            .read_at(self.node, self.pos, dst, &mut cx)
            .map_err(|e| io::Error::other(format!("UDF read error: {e:?}")))?;
        self.pos += n as u64;
        Ok(n)
    }
}

impl<S: BlockSource> Seek for UdfNodeReader<'_, S> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        let next: i128 = match pos {
            SeekFrom::Start(off) => i128::from(off),
            SeekFrom::End(delta) => i128::from(self.size) + i128::from(delta),
            SeekFrom::Current(delta) => i128::from(self.pos) + i128::from(delta),
        };
        if next < 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot seek before start of UDF file",
            ));
        }
        self.pos = u64::try_from(next).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "UDF file seek position overflow",
            )
        })?;
        Ok(self.pos)
    }
}

#[derive(Debug, Clone)]
struct IsoFileEntry {
    components: Vec<String>,
    rel_path: String,
    lower_path: String,
    node: NodeId,
    size: u64,
}

#[derive(Debug, Clone)]
struct IsoDirEntry {
    components: Vec<String>,
    rel_path: String,
}

struct MountedUdfIso {
    udf: Udf<FileBlockSource>,
    dirs: Vec<IsoDirEntry>,
    files: Vec<IsoFileEntry>,
    detected_arch: WindowsArch,
    install_idx: usize,
}

impl MountedUdfIso {
    fn open(path: &Path) -> Result<Self> {
        let mut source = FileBlockSource::open(path)?;
        let looks_udf = Udf::probe(&mut source).map_err(|e| InstxError::UnsupportedFormat {
            detail: format!("not a valid ECMA-167 UDF ISO: {e:?}"),
        })?;
        if !looks_udf {
            return Err(InstxError::UnsupportedFormat {
                detail: "ISO missing UDF Anchor Volume Descriptor Pointer at sector 256".to_owned(),
            });
        }

        let mut cache = BlockCache::new(512 * 1024);
        let verifier = NoVerifier;
        let mut cx = SubstrateCtx {
            cache: &mut cache,
            verifier: &verifier,
        };
        let mut udf = Udf::open(source, &mut cx).map_err(|e| InstxError::UnsupportedFormat {
            detail: format!("failed to mount UDF 1.02 volume: {e:?}"),
        })?;

        let mut dirs = Vec::new();
        let mut files = Vec::new();
        let mut queue: Vec<(NodeId, Vec<String>)> = vec![(udf.root(), Vec::new())];

        while let Some((dir_node, prefix)) = queue.pop() {
            let entries =
                udf.read_dir(dir_node, &mut cx)
                    .map_err(|e| InstxError::UnsupportedFormat {
                        detail: format!("failed reading UDF directory: {e:?}"),
                    })?;
            for entry in entries {
                if entry.name == "." || entry.name == ".." {
                    continue;
                }
                let mut components = prefix.clone();
                components.push(entry.name.clone());
                let rel_path = components.join("/");
                let lower_path = rel_path.to_ascii_lowercase();
                let meta = udf.metadata(entry.node, &mut cx).map_err(|e| {
                    InstxError::UnsupportedFormat {
                        detail: format!("failed reading UDF metadata for '{rel_path}': {e:?}"),
                    }
                })?;

                match entry.kind {
                    FileKind::Directory => {
                        dirs.push(IsoDirEntry {
                            components: components.clone(),
                            rel_path,
                        });
                        queue.push((entry.node, components));
                    }
                    FileKind::Regular => {
                        files.push(IsoFileEntry {
                            components,
                            rel_path,
                            lower_path,
                            node: entry.node,
                            size: meta.size,
                        });
                    }
                    FileKind::Symlink | FileKind::Other => {}
                }
            }
        }

        // Keep directories in deterministic top-down depth order for clean creation.
        dirs.sort_by(|a, b| {
            a.components
                .len()
                .cmp(&b.components.len())
                .then_with(|| a.lower_cmp(b))
        });

        let has_x64 = files.iter().any(|f| f.lower_path == "efi/boot/bootx64.efi");
        let has_aa64 = files
            .iter()
            .any(|f| f.lower_path == "efi/boot/bootaa64.efi");
        if !has_x64 && !has_aa64 {
            return Err(InstxError::UnsupportedFormat {
                detail: "Windows ISO lacks required UEFI bootloader (/efi/boot/bootx64.efi or bootaa64.efi)"
                    .to_owned(),
            });
        }
        if !files.iter().any(|f| f.lower_path == "sources/boot.wim") {
            return Err(InstxError::UnsupportedFormat {
                detail: "Windows ISO lacks required /sources/boot.wim".to_owned(),
            });
        }

        let install_idx = files
            .iter()
            .position(|f| f.lower_path == "sources/install.wim")
            .or_else(|| {
                files
                    .iter()
                    .position(|f| f.lower_path == "sources/install.esd")
            })
            .ok_or_else(|| InstxError::UnsupportedFormat {
                detail: "Windows ISO lacks required /sources/install.wim or /sources/install.esd"
                    .to_owned(),
            })?;

        let detected_arch = if has_aa64 && !has_x64 {
            WindowsArch::Arm64
        } else {
            WindowsArch::Amd64
        };

        Ok(Self {
            udf,
            dirs,
            files,
            detected_arch,
            install_idx,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WindowsIsoStrategy {
    SingleFat32,
    Fat32SplitWim,
    DualPartitionSolidEsd,
}

impl WindowsIsoStrategy {
    const fn label(self) -> &'static str {
        match self {
            Self::SingleFat32 => "Windows FAT32 (UEFI)",
            Self::Fat32SplitWim => "Windows FAT32 + Split WIM",
            Self::DualPartitionSolidEsd => "Windows Dual-Partition (Solid ESD)",
        }
    }
}

fn classify_windows_iso_strategy(install_size: u64, install_kind: WimKind) -> WindowsIsoStrategy {
    if install_size > FAT32_MAX_FILE_BYTES && install_kind == WimKind::SolidEsd {
        WindowsIsoStrategy::DualPartitionSolidEsd
    } else if install_size > FAT32_MAX_FILE_BYTES && install_kind == WimKind::StandardWim {
        WindowsIsoStrategy::Fat32SplitWim
    } else {
        WindowsIsoStrategy::SingleFat32
    }
}

/// Inspects an uncompressed Windows UDF ISO and returns the recommended deployment mode string.
pub(crate) fn detect_windows_iso_strategy(path: &Path) -> Option<&'static str> {
    let mut iso = MountedUdfIso::open(path).ok()?;
    let install_entry = iso.files[iso.install_idx].clone();
    let mut reader = UdfNodeReader::new(&mut iso.udf, install_entry.node, install_entry.size);
    let install_kind = wim::inspect_wim(&mut reader).ok()?.kind;
    Some(classify_windows_iso_strategy(install_entry.size, install_kind).label())
}

/// Validates upfront (unprivileged) whether a Windows UDF ISO is compatible with
/// the opt-in Windows UEFI CA 2023 bootloader swap before elevating privileges.
pub fn validate_ca_2023_iso(iso_path: &Path) -> Result<()> {
    let mut iso = MountedUdfIso::open(iso_path)?;
    let boot_wim_entry = iso
        .files
        .iter()
        .find(|f| f.lower_path == "sources/boot.wim")
        .ok_or_else(|| InstxError::UnsupportedFormat {
            detail: "Windows ISO lacks required /sources/boot.wim".to_owned(),
        })?
        .clone();
    let mut reader = UdfNodeReader::new(&mut iso.udf, boot_wim_entry.node, boot_wim_entry.size);
    let versions = wim::inspect_boot_wim_xml(&mut reader)?;
    wim::validate_ca_2023_compatibility(&versions)
}

impl IsoDirEntry {
    fn lower_cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.rel_path
            .to_ascii_lowercase()
            .cmp(&other.rel_path.to_ascii_lowercase())
    }
}

#[derive(Clone, Copy, Default)]
struct CacheSlotMeta {
    block_idx: Option<u64>,
    dirty: bool,
    last_used: u64,
}

/// Write-back / read-ahead `AlignedBuf` block cache implementing `Read + Write + Seek`
/// over a single GPT partition slice `[part_offset, part_offset + part_bytes)` to avoid
/// sector-by-sector flash write amplification.
struct PartitionSlice<'a, D: BlockDevice> {
    device: &'a mut D,
    part_offset: u64,
    part_bytes: u64,
    cursor: u64,
    line_bytes: usize,
    slab: AlignedBuf,
    slots: [CacheSlotMeta; CACHE_SLOTS],
    tick: u64,
}

impl<'a, D: BlockDevice> PartitionSlice<'a, D> {
    fn new(device: &'a mut D, part_offset: u64, part_bytes: u64) -> Result<Self> {
        let sector_size = device.sector_size();
        let line_bytes = device
            .chunk_size()
            .clamp(DIRECT_IO_ALIGN, MAX_CACHE_LINE_BYTES);
        let aligned_line =
            round_up_to(line_bytes, DIRECT_IO_ALIGN.max(sector_size)).ok_or_else(|| {
                InstxError::InvalidLayout {
                    reason: "partition cache line overflow".to_owned(),
                }
            })?;
        let slab = AlignedBuf::new_sector_aligned(aligned_line * CACHE_SLOTS, sector_size)?;
        Ok(Self {
            device,
            part_offset,
            part_bytes,
            cursor: 0,
            line_bytes: aligned_line,
            slab,
            slots: [CacheSlotMeta::default(); CACHE_SLOTS],
            tick: 0,
        })
    }

    fn flush_slot(&mut self, slot: usize) -> io::Result<()> {
        let meta = self.slots[slot];
        if !meta.dirty {
            return Ok(());
        }
        let Some(block_idx) = meta.block_idx else {
            return Ok(());
        };
        let block_off = block_idx * self.line_bytes as u64;
        if block_off >= self.part_bytes {
            self.slots[slot].dirty = false;
            return Ok(());
        }

        let sector_size = self.device.sector_size();
        let max_bytes = (self.part_bytes - block_off).min(self.line_bytes as u64) as usize;
        let io_len = round_up_to(max_bytes, sector_size).unwrap_or(self.line_bytes);
        let slab_off = slot * self.line_bytes;

        self.device
            .write_at(
                self.part_offset + block_off,
                &self.slab.as_slice()[slab_off..slab_off + io_len],
            )
            .map_err(|e| io::Error::other(e.to_string()))?;
        self.slots[slot].dirty = false;
        Ok(())
    }

    fn acquire_slot(&mut self, block_idx: u64, skip_disk_load: bool) -> io::Result<usize> {
        self.tick = self.tick.wrapping_add(1);
        if let Some(pos) = self
            .slots
            .iter()
            .position(|s| s.block_idx == Some(block_idx))
        {
            self.slots[pos].last_used = self.tick;
            return Ok(pos);
        }

        let victim = if let Some(empty) = self.slots.iter().position(|s| s.block_idx.is_none()) {
            empty
        } else {
            self.slots
                .iter()
                .enumerate()
                .min_by_key(|(_, s)| s.last_used)
                .map(|(i, _)| i)
                .unwrap_or(0)
        };

        self.flush_slot(victim)?;

        let slab_off = victim * self.line_bytes;
        if skip_disk_load {
            self.slab.as_mut_slice()[slab_off..slab_off + self.line_bytes].fill(0);
        } else {
            let block_off = block_idx * self.line_bytes as u64;
            let max_bytes = (self.part_bytes - block_off).min(self.line_bytes as u64) as usize;
            let sector_size = self.device.sector_size();
            let io_len = round_up_to(max_bytes, sector_size).unwrap_or(self.line_bytes);
            self.device
                .read_at(
                    self.part_offset + block_off,
                    &mut self.slab.as_mut_slice()[slab_off..slab_off + io_len],
                )
                .map_err(|e| io::Error::other(e.to_string()))?;
        }

        self.slots[victim] = CacheSlotMeta {
            block_idx: Some(block_idx),
            dirty: false,
            last_used: self.tick,
        };
        Ok(victim)
    }

    fn flush_all(&mut self) -> io::Result<()> {
        let mut dirty_list: Vec<(u64, usize)> = self
            .slots
            .iter()
            .enumerate()
            .filter_map(|(idx, s)| (s.dirty).then_some((s.block_idx?, idx)))
            .collect();
        dirty_list.sort_unstable_by_key(|(b, _)| *b);
        for (_, slot) in dirty_list {
            self.flush_slot(slot)?;
        }
        Ok(())
    }
}

impl<D: BlockDevice> Seek for PartitionSlice<'_, D> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        let target: i128 = match pos {
            SeekFrom::Start(offset) => i128::from(offset),
            SeekFrom::End(delta) => i128::from(self.part_bytes) + i128::from(delta),
            SeekFrom::Current(delta) => i128::from(self.cursor) + i128::from(delta),
        };
        if target < 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot seek before partition start",
            ));
        }
        self.cursor = u64::try_from(target)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "seek overflow"))?;
        Ok(self.cursor)
    }
}

impl<D: BlockDevice> Read for PartitionSlice<'_, D> {
    fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        if self.cursor >= self.part_bytes || dst.is_empty() {
            return Ok(0);
        }
        let max_read = (self.part_bytes - self.cursor).min(dst.len() as u64) as usize;
        let mut done = 0usize;
        while done < max_read {
            let cur = self.cursor + done as u64;
            let block_idx = cur / self.line_bytes as u64;
            let in_line = (cur % self.line_bytes as u64) as usize;
            let take = (self.line_bytes - in_line).min(max_read - done);

            let slot = self.acquire_slot(block_idx, false)?;
            let slab_off = slot * self.line_bytes + in_line;
            dst[done..done + take]
                .copy_from_slice(&self.slab.as_slice()[slab_off..slab_off + take]);
            done += take;
        }
        self.cursor += done as u64;
        Ok(done)
    }
}

impl<D: BlockDevice> Write for PartitionSlice<'_, D> {
    fn write(&mut self, src: &[u8]) -> io::Result<usize> {
        if src.is_empty() {
            return Ok(0);
        }
        if self.cursor >= self.part_bytes {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "write past end of partition",
            ));
        }
        let max_write = (self.part_bytes - self.cursor).min(src.len() as u64) as usize;
        let mut done = 0usize;
        while done < max_write {
            let cur = self.cursor + done as u64;
            let block_idx = cur / self.line_bytes as u64;
            let in_line = (cur % self.line_bytes as u64) as usize;
            let line_valid = (self.part_bytes - block_idx * self.line_bytes as u64)
                .min(self.line_bytes as u64) as usize;
            let take = (self.line_bytes - in_line).min(max_write - done);
            let skip_load = in_line == 0 && take == line_valid;

            let slot = self.acquire_slot(block_idx, skip_load)?;
            let slab_off = slot * self.line_bytes + in_line;
            self.slab.as_mut_slice()[slab_off..slab_off + take]
                .copy_from_slice(&src[done..done + take]);
            self.slots[slot].dirty = true;
            done += take;
        }
        self.cursor += done as u64;
        Ok(done)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flush_all()
    }
}

fn select_fat32_cluster_size(part_bytes: u64, sector_size: usize) -> u32 {
    let base = if part_bytes <= 260 * 1024 * 1024 {
        512
    } else if part_bytes <= 8 * 1024 * 1024 * 1024 {
        4096
    } else if part_bytes <= 16 * 1024 * 1024 * 1024 {
        8192
    } else if part_bytes <= 32 * 1024 * 1024 * 1024 {
        16_384
    } else {
        32_768
    };
    base.max(sector_size).min(32_768) as u32
}

/// Formats `slice` as FAT32 using `fatfs` with `cluster_size <= 32 KiB`, then
/// adjusts `BPB_RsvdSecCnt` so Cluster 2 starts at a `1 MiB` boundary.
fn format_fat32_1mib_aligned<D: BlockDevice>(
    slice: &mut PartitionSlice<'_, D>,
    sector_size: usize,
    part_bytes: u64,
    label: &[u8; 11],
) -> Result<()> {
    let bytes_per_cluster = select_fat32_cluster_size(part_bytes, sector_size);
    let serial = random_volume_serial()?;
    let opts = fatfs::FormatVolumeOptions::new()
        .fat_type(fatfs::FatType::Fat32)
        .bytes_per_sector(sector_size as u16)
        .bytes_per_cluster(bytes_per_cluster)
        .volume_id(serial)
        .volume_label(*label);

    slice.seek(SeekFrom::Start(0))?;
    fatfs::format_volume(&mut *slice, opts)?;

    // Align `FirstDataSector = reserved_sectors + num_fats * sectors_per_fat` to 1 MiB.
    let mut vbr = vec![0u8; sector_size];
    slice.seek(SeekFrom::Start(0))?;
    slice.read_exact(&mut vbr)?;

    let old_reserved = u16::from_le_bytes(vbr[14..16].try_into().unwrap());
    let num_fats = vbr[16];
    let fat_sz = u32::from_le_bytes(vbr[36..40].try_into().unwrap());
    let spc = u32::from(vbr[13]);
    let old_first_data = u32::from(old_reserved) + u32::from(num_fats) * fat_sz;
    let align_sectors = (PARTITION_ALIGN_BYTES / sector_size as u64).max(1) as u32;
    let rem = old_first_data % align_sectors;

    if rem != 0 {
        let pad = align_sectors - rem;
        let new_reserved = u16::try_from(u32::from(old_reserved) + pad).map_err(|_| {
            InstxError::InvalidLayout {
                reason: "FAT32 1 MiB data-region padding overflows u16 reserved_sectors".to_owned(),
            }
        })?;
        let sec_u64 = sector_size as u64;

        let mut fat_head = [0u8; 16];
        slice.seek(SeekFrom::Start(u64::from(old_reserved) * sec_u64))?;
        slice.read_exact(&mut fat_head)?;

        let cluster_bytes = (spc as usize) * sector_size;
        let mut root_cluster = vec![0u8; cluster_bytes];
        slice.seek(SeekFrom::Start(u64::from(old_first_data) * sec_u64))?;
        slice.read_exact(&mut root_cluster)?;

        let zero_block = [0u8; 64 * 1024];
        let mut zero_slice = |start: u64, end: u64| -> Result<()> {
            slice.seek(SeekFrom::Start(start))?;
            let mut rem = end.saturating_sub(start);
            while rem > 0 {
                let chunk = (rem as usize).min(zero_block.len());
                slice.write_all(&zero_block[..chunk])?;
                rem -= chunk as u64;
            }
            Ok(())
        };

        if fat_sz < 4096 {
            zero_slice(
                u64::from(old_reserved) * sec_u64,
                u64::from(old_first_data + pad + spc) * sec_u64,
            )?;
        } else {
            // `fatfs::format_volume` already zeroed [old_reserved..old_first_data];
            // only clear old FAT heads and the shifted data-region boundary.
            zero_slice(
                u64::from(old_reserved) * sec_u64,
                u64::from(old_reserved + 1) * sec_u64,
            )?;
            if num_fats >= 2 {
                zero_slice(
                    u64::from(u32::from(old_reserved) + fat_sz) * sec_u64,
                    u64::from(u32::from(old_reserved) + fat_sz + 1) * sec_u64,
                )?;
            }
            zero_slice(
                u64::from(old_first_data) * sec_u64,
                u64::from(old_first_data + pad + spc) * sec_u64,
            )?;
        }

        slice.seek(SeekFrom::Start(u64::from(new_reserved) * sec_u64))?;
        slice.write_all(&fat_head)?;
        if num_fats >= 2 {
            slice.seek(SeekFrom::Start(
                u64::from(u32::from(new_reserved) + fat_sz) * sec_u64,
            ))?;
            slice.write_all(&fat_head)?;
        }

        slice.seek(SeekFrom::Start(u64::from(old_first_data + pad) * sec_u64))?;
        slice.write_all(&root_cluster)?;

        vbr[14..16].copy_from_slice(&new_reserved.to_le_bytes());
        slice.seek(SeekFrom::Start(0))?;
        slice.write_all(&vbr)?;
        // Mirror updated BPB to FAT32 backup boot sector (sector 6).
        let backup_sector = u16::from_le_bytes(vbr[50..52].try_into().unwrap());
        if backup_sector > 0 && backup_sector < new_reserved {
            slice.seek(SeekFrom::Start(u64::from(backup_sector) * sec_u64))?;
            slice.write_all(&vbr)?;
        }
    }

    slice.flush()?;
    slice.seek(SeekFrom::Start(0))?;
    Ok(())
}

fn compute_primary_gpt_partition(disk_size_bytes: u64, sector_size: usize) -> Result<(u64, u64)> {
    let sec_u64 = sector_size as u64;
    let usable_bytes = disk_size_bytes.min(MBR_MAX_BYTES);
    let align_sectors = (PARTITION_ALIGN_BYTES / sec_u64).max(1);
    let total_disk_sectors = disk_size_bytes / sec_u64;
    let cap_sectors = (usable_bytes / sec_u64).min(total_disk_sectors);

    if cap_sectors <= align_sectors * 2 {
        return Err(InstxError::InvalidLayout {
            reason: "target drive is too small for 1 MiB-aligned GPT partition".to_owned(),
        });
    }

    let start_lba = align_sectors;
    let end_excl = ((cap_sectors - align_sectors) / align_sectors) * align_sectors;
    let sector_count = end_excl
        .checked_sub(start_lba)
        .filter(|&c| c > 0)
        .ok_or_else(|| InstxError::InvalidLayout {
            reason: "insufficient sectors remaining for FAT32 primary partition".to_owned(),
        })?;
    Ok((start_lba, sector_count))
}

fn compute_fallback_gpt_partitions(
    disk_size_bytes: u64,
    sector_size: usize,
) -> Result<((u64, u64), (u64, u64))> {
    let sec_u64 = sector_size as u64;
    let align_sectors = (PARTITION_ALIGN_BYTES / sec_u64).max(1);
    let total_sectors = disk_size_bytes / sec_u64;
    let p1_start = align_sectors;
    let p1_sectors = ESP_PARTITION_BYTES / sec_u64;
    let p2_start = p1_start + p1_sectors;

    if total_sectors <= p2_start + align_sectors {
        return Err(InstxError::InvalidLayout {
            reason: "target drive is too small for 1.5 GiB ESP + exFAT dual-partition layout"
                .to_owned(),
        });
    }

    let end_excl = ((total_sectors - align_sectors) / align_sectors) * align_sectors;
    let p2_sectors = end_excl
        .checked_sub(p2_start)
        .filter(|&c| c > 0)
        .ok_or_else(|| InstxError::InvalidLayout {
            reason: "insufficient remaining space for exFAT data partition".to_owned(),
        })?;

    Ok(((p1_start, p1_sectors), (p2_start, p2_sectors)))
}

fn is_esp_partition_path(lower_path: &str) -> bool {
    lower_path.starts_with("efi/")
        || lower_path.starts_with("boot/")
        || lower_path == "bootmgr.efi"
        || lower_path == "sources/boot.wim"
}

fn is_critical_boot_file(lower_path: &str) -> bool {
    lower_path == "efi/boot/bootx64.efi"
        || lower_path == "efi/boot/bootaa64.efi"
        || lower_path == "efi/microsoft/boot/bootmgfw.efi"
        || lower_path == "bootmgr.efi"
        || lower_path == "sources/boot.wim"
        || lower_path == "sources/install.wim"
        || lower_path == "sources/install.esd"
        || (lower_path.starts_with("sources/install") && lower_path.ends_with(".swm"))
        || lower_path == "autounattend.xml"
}

fn ca_2023_replacement_bytes<'a>(
    ca: Option<&'a Ca2023BootFiles>,
    lower_path: &str,
) -> Option<&'a [u8]> {
    let ca = ca?;
    match lower_path {
        "efi/boot/bootx64.efi" | "efi/boot/bootaa64.efi" | "efi/microsoft/boot/bootmgfw.efi" => {
            Some(&ca.bootmgfw_ex)
        }
        "bootmgr.efi" => ca.bootmgr_efi.as_deref(),
        _ => None,
    }
}

fn ca_2023_missing_bootmgfw_path(files: &[IsoFileEntry]) -> bool {
    !files
        .iter()
        .any(|f| f.lower_path == "efi/microsoft/boot/bootmgfw.efi")
}

fn ca_2023_missing_bootmgr_path(files: &[IsoFileEntry], ca: &Ca2023BootFiles) -> bool {
    ca.bootmgr_efi.is_some() && !files.iter().any(|f| f.lower_path == "bootmgr.efi")
}

fn ensure_fat_dirs_for_path<T: fatfs::ReadWriteSeek>(
    root: &fatfs::Dir<'_, T>,
    components: &[String],
) -> Result<()> {
    let mut cur = String::new();
    for comp in components {
        if !cur.is_empty() {
            cur.push('/');
        }
        cur.push_str(comp);
        root.create_dir(&cur)?;
    }
    Ok(())
}

fn copy_stream_with_hash<R: Read, W: Write>(
    src: &mut R,
    dst: &mut W,
    hash_out: Option<&mut Sha256>,
    on_bytes: &mut dyn FnMut(u64),
) -> Result<u64> {
    let mut buf = vec![0u8; COPY_CHUNK_BYTES];
    let mut copied = 0u64;
    let mut hasher = hash_out;
    loop {
        crate::abort::check_abort()?;
        let n = src.read(&mut buf)?;
        if n == 0 {
            break;
        }
        if let Some(h) = hasher.as_deref_mut() {
            h.update(&buf[..n]);
        }
        dst.write_all(&buf[..n])?;
        copied += n as u64;
        on_bytes(copied);
    }
    Ok(copied)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VerifyPartition {
    Fat32Primary,
    Fat32Esp,
    ExfatData,
}

struct RecordedCriticalFile {
    partition: VerifyPartition,
    rel_path: String,
    lower_path: String,
    expected_sha256: String,
    size: u64,
}

fn make_composite_boot_sha(files: &[RecordedCriticalFile]) -> String {
    let mut sorted: Vec<(&str, &str)> = files
        .iter()
        .map(|f| (f.lower_path.as_str(), f.expected_sha256.as_str()))
        .collect();
    sorted.sort_unstable();
    let mut h = Sha256::new();
    for (p, dig) in sorted {
        h.update(p.as_bytes());
        h.update(b":");
        h.update(dig.as_bytes());
        h.update(b"\n");
    }
    checksum::encode_lower_hex(&h.finalize())
}

fn verify_recorded_files<D: BlockDevice, F: FnMut(FlashEvent)>(
    device: &mut D,
    records: &[RecordedCriticalFile],
    p1_range: (u64, u64),
    p2_range: Option<(u64, u64)>,
    on_event: &mut F,
) -> Result<()> {
    let total_verify_bytes: u64 = records.iter().map(|r| r.size).sum();
    let mut checked_bytes = 0u64;
    let mut last_emit = Instant::now();
    let mut read_buf = vec![0u8; COPY_CHUNK_BYTES];

    let fat_records: Vec<&RecordedCriticalFile> = records
        .iter()
        .filter(|r| r.partition != VerifyPartition::ExfatData)
        .collect();

    if !fat_records.is_empty() {
        let (p_off, p_len) = p1_range;
        let mut slice = PartitionSlice::new(device, p_off, p_len)?;
        slice.seek(SeekFrom::Start(0))?;
        let fs = fatfs::FileSystem::new(slice, fatfs::FsOptions::new())?;
        let root = fs.root_dir();

        for rec in fat_records {
            let mut file = root.open_file(&rec.rel_path)?;
            let mut h = Sha256::new();
            loop {
                let n = file.read(&mut read_buf)?;
                if n == 0 {
                    break;
                }
                h.update(&read_buf[..n]);
                checked_bytes += n as u64;
                if last_emit.elapsed() >= PROGRESS_THROTTLE {
                    on_event(FlashEvent::Verifying {
                        bytes_checked: checked_bytes,
                        total_bytes: total_verify_bytes,
                    });
                    last_emit = Instant::now();
                }
            }
            let actual = checksum::encode_lower_hex(&h.finalize());
            if actual != rec.expected_sha256 {
                return Err(InstxError::ChecksumMismatch {
                    algorithm: "sha256",
                    expected: rec.expected_sha256.clone(),
                    actual,
                });
            }
        }
    }

    let exfat_records: Vec<&RecordedCriticalFile> = records
        .iter()
        .filter(|r| r.partition == VerifyPartition::ExfatData)
        .collect();

    if !exfat_records.is_empty() {
        let (p2_off, p2_len) = p2_range.ok_or_else(|| InstxError::InvalidLayout {
            reason: "missing partition 2 coordinates for exFAT cold-cache verify".to_owned(),
        })?;
        let slice = PartitionSlice::new(device, p2_off, p2_len)?;
        let mut reader =
            ferrosys::exfat::Reader::open(slice).map_err(|e| InstxError::InvalidLayout {
                reason: format!("failed opening exFAT partition for verification: {e}"),
            })?;

        struct HashSink<'a, G: FnMut(u64)> {
            hasher: &'a mut Sha256,
            on_chunk: G,
        }
        impl<G: FnMut(u64)> Write for HashSink<'_, G> {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.hasher.update(buf);
                (self.on_chunk)(buf.len() as u64);
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        for rec in exfat_records {
            let lookup_path = format!("/{}", rec.rel_path);
            let node =
                reader
                    .lookup(lookup_path.as_bytes())
                    .map_err(|e| InstxError::InvalidLayout {
                        reason: format!(
                            "exFAT verification lookup failed for '{}': {e}",
                            rec.rel_path
                        ),
                    })?;
            let mut h = Sha256::new();
            let mut sink = HashSink {
                hasher: &mut h,
                on_chunk: |n| {
                    checked_bytes += n;
                    if last_emit.elapsed() >= PROGRESS_THROTTLE {
                        on_event(FlashEvent::Verifying {
                            bytes_checked: checked_bytes,
                            total_bytes: total_verify_bytes,
                        });
                        last_emit = Instant::now();
                    }
                },
            };
            reader
                .read_data_to(&node, &mut sink)
                .map_err(|e| InstxError::InvalidLayout {
                    reason: format!("exFAT verification read failed for '{}': {e}", rec.rel_path),
                })?;
            let actual = checksum::encode_lower_hex(&h.finalize());
            if actual != rec.expected_sha256 {
                return Err(InstxError::ChecksumMismatch {
                    algorithm: "sha256",
                    expected: rec.expected_sha256.clone(),
                    actual,
                });
            }
        }
    }

    on_event(FlashEvent::Verifying {
        bytes_checked: checked_bytes,
        total_bytes: total_verify_bytes,
    });
    Ok(())
}

/// Flashes an official Windows 10/11 UDF ISO cleanly in pure Rust without any
/// third-party binary blobs or `boot.wim` mutation.
pub fn flash_windows_iso<F>(opts: &WindowsIsoOptions, mut on_event: F) -> Result<WindowsIsoResult>
where
    F: FnMut(FlashEvent),
{
    on_event(FlashEvent::Stage {
        stage: FlashStage::Inspecting,
        detail: Some(format!(
            "Inspecting Windows ISO {}",
            opts.iso_path.display()
        )),
    });

    if let Some(expected) = opts
        .expected_sha256
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        checksum::verify_file(&opts.iso_path, expected)?;
    }

    let inspection = inspect::inspect_image(&opts.iso_path)?;
    if inspection.kind != ImageKind::WindowsOptical {
        return Err(InstxError::UnsupportedImageMode {
            kind: inspection.kind.to_string(),
            reason: "image is not classified as a Windows UDF optical ISO".to_owned(),
        });
    }
    if inspection.compression != StreamFormat::Raw {
        return Err(InstxError::UnsupportedImageMode {
            kind: inspection.kind.to_string(),
            reason: "Windows UDF ISOs must be uncompressed .iso files for direct UDF reading"
                .to_owned(),
        });
    }

    let mut unattend_opts = opts.unattend.clone();
    let use_ca_2023 = opts.ca_2023_bootloader || unattend_opts.ca_2023_bootloader;
    let driver_collection = opts
        .driver_dir
        .as_deref()
        .map(collect_driver_files)
        .transpose()?;

    let mut iso = MountedUdfIso::open(&opts.iso_path)?;
    if unattend_opts.arch == WindowsArch::Amd64 && iso.detected_arch == WindowsArch::Arm64 {
        unattend_opts.arch = WindowsArch::Arm64;
    }
    let unattend_xml = generate_unattend_xml(&unattend_opts)?;

    let ca_2023_files = if use_ca_2023 {
        on_event(FlashEvent::Stage {
            stage: FlashStage::Inspecting,
            detail: Some(
                "Validating boot.wim version and extracting Windows UEFI CA 2023 bootloaders"
                    .to_owned(),
            ),
        });
        let boot_wim_entry = iso
            .files
            .iter()
            .find(|f| f.lower_path == "sources/boot.wim")
            .ok_or_else(|| InstxError::UnsupportedFormat {
                detail: "Windows ISO lacks required /sources/boot.wim".to_owned(),
            })?
            .clone();
        let mut boot_wim_reader =
            UdfNodeReader::new(&mut iso.udf, boot_wim_entry.node, boot_wim_entry.size);
        Some(wim::extract_ca_2023_boot_files(&mut boot_wim_reader)?)
    } else {
        None
    };

    // Inspect install.wim / install.esd upfront to decide Primary vs Fallback path before touching disk.
    let install_entry = iso.files[iso.install_idx].clone();
    let install_kind = {
        let mut reader = UdfNodeReader::new(&mut iso.udf, install_entry.node, install_entry.size);
        wim::inspect_wim(&mut reader)?.kind
    };
    let strategy = classify_windows_iso_strategy(install_entry.size, install_kind);
    let use_dual_partition = strategy == WindowsIsoStrategy::DualPartitionSolidEsd;
    let needs_wim_split = strategy == WindowsIsoStrategy::Fat32SplitWim;

    if !use_dual_partition {
        if let Some(ref drivers) = driver_collection {
            if let Some(oversized) = drivers.files.iter().find(|f| f.size > FAT32_MAX_FILE_BYTES) {
                return Err(InstxError::InvalidLayout {
                    reason: format!(
                        "driver file '{}' ({} bytes) exceeds FAT32 single-file limit",
                        oversized.rel_path, oversized.size
                    ),
                });
            }
        }
    }

    if needs_wim_split {
        on_event(FlashEvent::Stage {
            stage: FlashStage::Inspecting,
            detail: Some(
                "Validating WIM resources for zero-recompression .swm splitting".to_owned(),
            ),
        });
        let mut reader = UdfNodeReader::new(&mut iso.udf, install_entry.node, install_entry.size);
        let _ = wim::plan_wim_split(&mut reader, DEFAULT_SWM_PART_MAX_BYTES)?;
    }

    let iso_payload_bytes = compute_effective_iso_bytes(&iso, ca_2023_files.as_ref());
    let driver_bytes = driver_collection.as_ref().map_or(0, |d| d.total_bytes);
    let total_payload_bytes =
        iso_payload_bytes + unattend_xml.as_ref().map_or(0, |s| s.len() as u64) + driver_bytes;

    let target = drives::validate_target_drive(&opts.target_device)?;
    // Hard invariant: re-verify `ensure_target_safe` right before opening any write handle.
    drives::ensure_target_safe(&target)?;

    let sector_size = target.logical_sector_size.max(512) as usize;
    let sec_u64 = sector_size as u64;

    // Pre-flight capacity verification before erasing the target drive.
    let (p1_lba, p1_sectors, p2_opt_lba) = if use_dual_partition {
        let ((p1_s, p1_c), (p2_s, p2_c)) =
            compute_fallback_gpt_partitions(target.size_bytes, sector_size)?;
        let non_esp_bytes: u64 = iso
            .files
            .iter()
            .filter(|f| !is_esp_partition_path(&f.lower_path))
            .map(|f| f.size)
            .sum::<u64>()
            + unattend_xml.as_ref().map_or(0, |s| s.len() as u64)
            + driver_bytes;
        if p2_c * sec_u64 < non_esp_bytes + 64 * 1024 * 1024 {
            return Err(InstxError::InvalidLayout {
                reason: format!(
                    "target drive ({} bytes) is too small for solid ESD exFAT partition ({} bytes needed)",
                    target.size_bytes,
                    non_esp_bytes + ESP_PARTITION_BYTES
                ),
            });
        }
        (p1_s, p1_c, Some((p2_s, p2_c)))
    } else {
        let (p1_s, p1_c) = compute_primary_gpt_partition(target.size_bytes, sector_size)?;
        if p1_c * sec_u64 < total_payload_bytes + 64 * 1024 * 1024 {
            return Err(InstxError::InvalidLayout {
                reason: format!(
                    "target drive ({} bytes) is too small for Windows ISO ({total_payload_bytes} bytes payload)",
                    target.size_bytes
                ),
            });
        }
        (p1_s, p1_c, None)
    };

    let mut dev = DirectBlockDevice::open(
        &target,
        DirectOpenOptions { clear_layout: true },
        &mut on_event,
    )?;
    let mut io_buf = dev.allocate_io_buf()?;

    on_event(FlashEvent::Stage {
        stage: FlashStage::Wiping,
        detail: Some("Zeroing leading 8 MiB and trailing 1 MiB".to_owned()),
    });
    zero_dual_ends(&mut dev, &mut io_buf)?;

    on_event(FlashEvent::Stage {
        stage: FlashStage::Partitioning,
        detail: Some(if use_dual_partition {
            "Writing dual-partition GPT layout (1.5 GiB FAT32 ESP + exFAT Data)".to_owned()
        } else {
            "Writing 1 MiB-aligned single-partition GPT layout".to_owned()
        }),
    });

    if let Some((p2_s, p2_c)) = p2_opt_lba {
        restore::write_gpt_partitions(
            &mut dev,
            &[
                GptPartitionSpec {
                    type_guid: EFI_SYSTEM_TYPE_GUID,
                    start_lba: p1_lba,
                    sector_count: p1_sectors,
                    name: "EFI System",
                },
                GptPartitionSpec {
                    type_guid: BASIC_DATA_TYPE_GUID,
                    start_lba: p2_s,
                    sector_count: p2_c,
                    name: "Windows Data",
                },
            ],
        )?;
    } else {
        restore::write_gpt_partitions(
            &mut dev,
            &[GptPartitionSpec {
                type_guid: BASIC_DATA_TYPE_GUID,
                start_lba: p1_lba,
                sector_count: p1_sectors,
                name: "Windows USB",
            }],
        )?;
    }

    let p1_range = (p1_lba * sec_u64, p1_sectors * sec_u64);
    let p2_range = p2_opt_lba.map(|(s, c)| (s * sec_u64, c * sec_u64));

    let mut critical_records = Vec::new();
    let mut split_parts = 1u16;
    let started = Instant::now();
    let mut last_emit = Instant::now();
    let mut total_written_bytes = 0u64;

    if !use_dual_partition {
        let (boot_files, parts) = deploy_primary_fat32(
            &mut dev,
            &mut iso,
            p1_range,
            needs_wim_split,
            &install_entry,
            ca_2023_files.as_ref(),
            driver_collection.as_ref(),
            unattend_xml.as_deref(),
            total_payload_bytes,
            &mut total_written_bytes,
            &started,
            &mut last_emit,
            &mut on_event,
        )?;
        critical_records.extend(boot_files);
        split_parts = parts;
    } else {
        let esp_files = deploy_fallback_esp_fat32(
            &mut dev,
            &mut iso,
            p1_range,
            ca_2023_files.as_ref(),
            total_payload_bytes,
            &mut total_written_bytes,
            &started,
            &mut last_emit,
            &mut on_event,
        )?;
        critical_records.extend(esp_files);

        let exfat_files = deploy_fallback_data_exfat(
            &mut dev,
            &mut iso,
            p2_range.unwrap(),
            driver_collection.as_ref(),
            unattend_xml.as_deref(),
            total_payload_bytes,
            &mut total_written_bytes,
            &started,
            &mut last_emit,
            &mut on_event,
        )?;
        critical_records.extend(exfat_files);
    }

    on_event(FlashEvent::Progress {
        bytes_written: total_written_bytes,
        total_bytes: total_payload_bytes.max(total_written_bytes),
        speed_bps: compute_speed_bps(total_written_bytes, started.elapsed()),
    });

    on_event(FlashEvent::Stage {
        stage: FlashStage::Syncing,
        detail: Some("Flushing filesystem buffers and invalidating OS page cache".to_owned()),
    });
    dev.flush()?;

    if opts.verify {
        on_event(FlashEvent::Stage {
            stage: FlashStage::Verifying,
            detail: Some(
                "Running cold-cache SHA-256 verification of critical boot files".to_owned(),
            ),
        });
        dev.flush_and_drop_cache()?;
        verify_recorded_files(
            &mut dev,
            &critical_records,
            p1_range,
            p2_range,
            &mut on_event,
        )?;
    }

    let boot_sha256 = make_composite_boot_sha(&critical_records);
    dev.finish(true, false)?;

    Ok(WindowsIsoResult {
        boot_sha256,
        split_parts,
        dual_partition: use_dual_partition,
        verified: opts.verify,
    })
}

fn compute_effective_iso_bytes(iso: &MountedUdfIso, ca: Option<&Ca2023BootFiles>) -> u64 {
    let mut sum = 0u64;
    for f in &iso.files {
        if let Some(rep) = ca_2023_replacement_bytes(ca, &f.lower_path) {
            sum += rep.len() as u64;
        } else {
            sum += f.size;
        }
    }
    if let Some(ca_files) = ca {
        if ca_2023_missing_bootmgfw_path(&iso.files) {
            sum += ca_files.bootmgfw_ex.len() as u64;
        }
        if ca_2023_missing_bootmgr_path(&iso.files, ca_files) {
            sum += ca_files.bootmgr_efi.as_ref().map_or(0, |b| b.len() as u64);
        }
    }
    sum
}

fn write_fat32_bytes<T: fatfs::ReadWriteSeek>(
    root: &fatfs::Dir<'_, T>,
    partition: VerifyPartition,
    rel_path: &str,
    data: &[u8],
    record_hash: bool,
    total_written_bytes: &mut u64,
    records: &mut Vec<RecordedCriticalFile>,
) -> Result<()> {
    let mut dst = root.create_file(rel_path)?;
    dst.truncate()?;
    dst.write_all(data)?;
    dst.flush()?;
    *total_written_bytes += data.len() as u64;

    if record_hash {
        let mut h = Sha256::new();
        h.update(data);
        records.push(RecordedCriticalFile {
            partition,
            rel_path: rel_path.to_owned(),
            lower_path: rel_path.to_ascii_lowercase(),
            expected_sha256: checksum::encode_lower_hex(&h.finalize()),
            size: data.len() as u64,
        });
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn write_fat32_iso_entries<T: fatfs::ReadWriteSeek, F: FnMut(FlashEvent)>(
    root: &fatfs::Dir<'_, T>,
    iso: &mut MountedUdfIso,
    entries: &[IsoFileEntry],
    partition: VerifyPartition,
    ca_2023: Option<&Ca2023BootFiles>,
    total_payload_bytes: u64,
    total_written_bytes: &mut u64,
    started: &Instant,
    last_emit: &mut Instant,
    on_event: &mut F,
    records: &mut Vec<RecordedCriticalFile>,
) -> Result<()> {
    let mut wrote_bootmgfw = false;
    let mut wrote_bootmgr = false;

    for f in entries {
        if let Some(parent_len) = f.components.len().checked_sub(1) {
            if parent_len > 0 {
                ensure_fat_dirs_for_path(root, &f.components[..parent_len])?;
            }
        }

        if f.lower_path == "efi/microsoft/boot/bootmgfw.efi" {
            wrote_bootmgfw = true;
        } else if f.lower_path == "bootmgr.efi" {
            wrote_bootmgr = true;
        }

        let critical = is_critical_boot_file(&f.lower_path);
        if let Some(rep_bytes) = ca_2023_replacement_bytes(ca_2023, &f.lower_path) {
            write_fat32_bytes(
                root,
                partition,
                &f.rel_path,
                rep_bytes,
                critical,
                total_written_bytes,
                records,
            )?;
            continue;
        }

        let mut reader = UdfNodeReader::new(&mut iso.udf, f.node, f.size);
        let mut dst = root.create_file(&f.rel_path)?;
        dst.truncate()?;

        let mut hasher = critical.then(Sha256::new);
        let base_written = *total_written_bytes;

        copy_stream_with_hash(&mut reader, &mut dst, hasher.as_mut(), &mut |delta| {
            let now_written = base_written + delta;
            if last_emit.elapsed() >= PROGRESS_THROTTLE {
                on_event(FlashEvent::Progress {
                    bytes_written: now_written,
                    total_bytes: total_payload_bytes,
                    speed_bps: compute_speed_bps(now_written, started.elapsed()),
                });
                *last_emit = Instant::now();
            }
        })?;
        dst.flush()?;
        *total_written_bytes += f.size;

        if let Some(h) = hasher {
            records.push(RecordedCriticalFile {
                partition,
                rel_path: f.rel_path.clone(),
                lower_path: f.lower_path.clone(),
                expected_sha256: checksum::encode_lower_hex(&h.finalize()),
                size: f.size,
            });
        }
    }

    if let Some(ca) = ca_2023 {
        if !wrote_bootmgfw {
            ensure_fat_dirs_for_path(
                root,
                &["EFI".to_owned(), "Microsoft".to_owned(), "Boot".to_owned()],
            )?;
            write_fat32_bytes(
                root,
                partition,
                "EFI/Microsoft/Boot/bootmgfw.efi",
                &ca.bootmgfw_ex,
                true,
                total_written_bytes,
                records,
            )?;
        }
        if !wrote_bootmgr {
            if let Some(ref mgr) = ca.bootmgr_efi {
                write_fat32_bytes(
                    root,
                    partition,
                    "bootmgr.efi",
                    mgr,
                    true,
                    total_written_bytes,
                    records,
                )?;
            }
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn write_fat32_driver_collection<T: fatfs::ReadWriteSeek, F: FnMut(FlashEvent)>(
    root: &fatfs::Dir<'_, T>,
    drivers: &DriverCollection,
    partition: VerifyPartition,
    total_payload_bytes: u64,
    total_written_bytes: &mut u64,
    started: &Instant,
    last_emit: &mut Instant,
    on_event: &mut F,
    records: &mut Vec<RecordedCriticalFile>,
) -> Result<()> {
    on_event(FlashEvent::Stage {
        stage: FlashStage::Writing,
        detail: Some(format!(
            "Injecting {} WinPE driver file(s) into /{WINPE_DRIVER_DIR_NAME}",
            drivers.files.len()
        )),
    });

    for dir_parts in &drivers.dirs {
        ensure_fat_dirs_for_path(root, dir_parts)?;
    }

    for df in &drivers.files {
        let mut src = File::open(&df.host_path)?;
        let mut dst = root.create_file(&df.rel_path)?;
        dst.truncate()?;

        let mut hasher = Sha256::new();
        let base_written = *total_written_bytes;

        copy_stream_with_hash(&mut src, &mut dst, Some(&mut hasher), &mut |delta| {
            let now_written = base_written + delta;
            if last_emit.elapsed() >= PROGRESS_THROTTLE {
                on_event(FlashEvent::Progress {
                    bytes_written: now_written,
                    total_bytes: total_payload_bytes,
                    speed_bps: compute_speed_bps(now_written, started.elapsed()),
                });
                *last_emit = Instant::now();
            }
        })?;
        dst.flush()?;
        *total_written_bytes += df.size;

        records.push(RecordedCriticalFile {
            partition,
            rel_path: df.rel_path.clone(),
            lower_path: df.lower_path.clone(),
            expected_sha256: checksum::encode_lower_hex(&hasher.finalize()),
            size: df.size,
        });
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn deploy_primary_fat32<D: BlockDevice, F: FnMut(FlashEvent)>(
    device: &mut D,
    iso: &mut MountedUdfIso,
    p1_range: (u64, u64),
    needs_wim_split: bool,
    install_entry: &IsoFileEntry,
    ca_2023: Option<&Ca2023BootFiles>,
    driver_collection: Option<&DriverCollection>,
    unattend_xml: Option<&str>,
    total_payload_bytes: u64,
    total_written_bytes: &mut u64,
    started: &Instant,
    last_emit: &mut Instant,
    on_event: &mut F,
) -> Result<(Vec<RecordedCriticalFile>, u16)> {
    let sector_size = device.sector_size();
    let (p_off, p_len) = p1_range;

    on_event(FlashEvent::Stage {
        stage: FlashStage::Formatting,
        detail: Some("Formatting 1 MiB data-aligned FAT32 partition".to_owned()),
    });
    let mut slice = PartitionSlice::new(device, p_off, p_len)?;
    format_fat32_1mib_aligned(&mut slice, sector_size, p_len, b"INSTX_WIN  ")?;

    let mut records = Vec::new();
    let mut split_parts = 1u16;

    {
        slice.seek(SeekFrom::Start(0))?;
        let fs = fatfs::FileSystem::new(&mut slice, fatfs::FsOptions::new())?;
        {
            let root = fs.root_dir();

            on_event(FlashEvent::Stage {
                stage: FlashStage::Writing,
                detail: Some("Streaming Windows ISO files onto FAT32 filesystem".to_owned()),
            });

            for dir in &iso.dirs {
                ensure_fat_dirs_for_path(&root, &dir.components)?;
            }
            if needs_wim_split {
                root.create_dir("sources")?;
            }

            let files_to_write: Vec<IsoFileEntry> = iso
                .files
                .iter()
                .filter(|f| !(needs_wim_split && f.lower_path == install_entry.lower_path))
                .cloned()
                .collect();

            write_fat32_iso_entries(
                &root,
                iso,
                &files_to_write,
                VerifyPartition::Fat32Primary,
                ca_2023,
                total_payload_bytes,
                total_written_bytes,
                started,
                last_emit,
                on_event,
                &mut records,
            )?;

            if needs_wim_split {
                on_event(FlashEvent::Stage {
                    stage: FlashStage::Writing,
                    detail: Some(
                        "Splitting install.wim into FAT32-safe .swm parts (zero recompression)"
                            .to_owned(),
                    ),
                });
                let mut wim_reader =
                    UdfNodeReader::new(&mut iso.udf, install_entry.node, install_entry.size);
                let swm_base = *total_written_bytes;
                let mut on_swm_bytes = |written_swm: u64| {
                    let cur = swm_base + written_swm;
                    if last_emit.elapsed() >= PROGRESS_THROTTLE {
                        on_event(FlashEvent::Progress {
                            bytes_written: cur,
                            total_bytes: total_payload_bytes,
                            speed_bps: compute_speed_bps(cur, started.elapsed()),
                        });
                        *last_emit = Instant::now();
                    }
                };
                let split_res = wim::split_wim(
                    &mut wim_reader,
                    DEFAULT_SWM_PART_MAX_BYTES,
                    |_part_num, _total, filename, _exact_len| {
                        let rel = format!("sources/{filename}");
                        let mut f = root.create_file(&rel)?;
                        f.truncate()?;
                        Ok(f)
                    },
                    Some(&mut on_swm_bytes),
                )?;
                *total_written_bytes = swm_base + split_res.total_bytes_written;
                split_parts = split_res.part_filenames.len() as u16;

                // Hash finalized `.swm` files directly from FAT32 filesystem via open handles before close.
                let mut hash_buf = vec![0u8; COPY_CHUNK_BYTES];
                for name in &split_res.part_filenames {
                    let rel = format!("sources/{name}");
                    let mut f = root.open_file(&rel)?;
                    let mut h = Sha256::new();
                    let mut sz = 0u64;
                    loop {
                        let n = f.read(&mut hash_buf)?;
                        if n == 0 {
                            break;
                        }
                        h.update(&hash_buf[..n]);
                        sz += n as u64;
                    }
                    records.push(RecordedCriticalFile {
                        partition: VerifyPartition::Fat32Primary,
                        lower_path: rel.to_ascii_lowercase(),
                        rel_path: rel,
                        expected_sha256: checksum::encode_lower_hex(&h.finalize()),
                        size: sz,
                    });
                }
            }

            if let Some(drivers) = driver_collection {
                write_fat32_driver_collection(
                    &root,
                    drivers,
                    VerifyPartition::Fat32Primary,
                    total_payload_bytes,
                    total_written_bytes,
                    started,
                    last_emit,
                    on_event,
                    &mut records,
                )?;
            }

            if let Some(xml) = unattend_xml {
                write_fat32_bytes(
                    &root,
                    VerifyPartition::Fat32Primary,
                    "autounattend.xml",
                    xml.as_bytes(),
                    true,
                    total_written_bytes,
                    &mut records,
                )?;
            }
        }

        fs.unmount()?;
    }

    slice.flush()?;
    Ok((records, split_parts))
}

#[allow(clippy::too_many_arguments)]
fn deploy_fallback_esp_fat32<D: BlockDevice, F: FnMut(FlashEvent)>(
    device: &mut D,
    iso: &mut MountedUdfIso,
    p1_range: (u64, u64),
    ca_2023: Option<&Ca2023BootFiles>,
    total_payload_bytes: u64,
    total_written_bytes: &mut u64,
    started: &Instant,
    last_emit: &mut Instant,
    on_event: &mut F,
) -> Result<Vec<RecordedCriticalFile>> {
    let sector_size = device.sector_size();
    let (p_off, p_len) = p1_range;

    on_event(FlashEvent::Stage {
        stage: FlashStage::Formatting,
        detail: Some("Formatting 1.5 GiB FAT32 EFI System Partition".to_owned()),
    });
    let mut slice = PartitionSlice::new(device, p_off, p_len)?;
    format_fat32_1mib_aligned(&mut slice, sector_size, p_len, b"INSTX_ESP  ")?;

    let mut records = Vec::new();
    {
        slice.seek(SeekFrom::Start(0))?;
        let fs = fatfs::FileSystem::new(&mut slice, fatfs::FsOptions::new())?;
        {
            let root = fs.root_dir();

            on_event(FlashEvent::Stage {
                stage: FlashStage::Writing,
                detail: Some("Writing UEFI bootloaders and boot.wim onto FAT32 ESP".to_owned()),
            });

            let esp_files: Vec<IsoFileEntry> = iso
                .files
                .iter()
                .filter(|f| is_esp_partition_path(&f.lower_path))
                .cloned()
                .collect();

            write_fat32_iso_entries(
                &root,
                iso,
                &esp_files,
                VerifyPartition::Fat32Esp,
                ca_2023,
                total_payload_bytes,
                total_written_bytes,
                started,
                last_emit,
                on_event,
                &mut records,
            )?;
        }

        fs.unmount()?;
    }

    slice.flush()?;
    Ok(records)
}

enum ExfatDeclaredSource {
    Iso(IsoFileEntry),
    Driver(DriverFileEntry),
}

#[allow(clippy::too_many_arguments)]
fn deploy_fallback_data_exfat<D: BlockDevice, F: FnMut(FlashEvent)>(
    device: &mut D,
    iso: &mut MountedUdfIso,
    p2_range: (u64, u64),
    driver_collection: Option<&DriverCollection>,
    unattend_xml: Option<&str>,
    total_payload_bytes: u64,
    total_written_bytes: &mut u64,
    started: &Instant,
    last_emit: &mut Instant,
    on_event: &mut F,
) -> Result<Vec<RecordedCriticalFile>> {
    let sector_size = device.sector_size();
    let (p_off, p_len) = p2_range;

    on_event(FlashEvent::Stage {
        stage: FlashStage::Formatting,
        detail: Some("Planning pure-Rust exFAT partition for large install.esd".to_owned()),
    });

    let ts = current_timestamp();
    let dir_meta = Metadata::new(0o755, ts);
    let file_meta = Metadata::new(0o644, ts);

    let data_files: Vec<IsoFileEntry> = iso
        .files
        .iter()
        .filter(|f| !is_esp_partition_path(&f.lower_path))
        .cloned()
        .collect();

    let mut needed_dirs: BTreeSet<String> = BTreeSet::new();
    for f in &data_files {
        for depth in 1..f.components.len() {
            needed_dirs.insert(format!("/{}", f.components[..depth].join("/")));
        }
    }
    if let Some(drivers) = driver_collection {
        for dir_parts in &drivers.dirs {
            needed_dirs.insert(format!("/{}", dir_parts.join("/")));
        }
    }
    let mut sorted_dirs: Vec<String> = needed_dirs.into_iter().collect();
    sorted_dirs.sort_by_key(|p| (p.matches('/').count(), p.clone()));

    let mut tree = TreeBuilder::new();
    for d in sorted_dirs {
        tree = tree.directory(d.into_bytes(), dir_meta);
    }

    let mut key_map: BTreeMap<u64, ExfatDeclaredSource> = BTreeMap::new();
    let mut next_key = 1u64;
    for f in data_files {
        let key = next_key;
        next_key += 1;
        let path_bytes = format!("/{}", f.rel_path).into_bytes();
        let size = f.size;
        tree = tree.file(
            path_bytes,
            FileContent::Declared { len: size, key },
            file_meta,
        );
        key_map.insert(key, ExfatDeclaredSource::Iso(f));
    }

    if let Some(drivers) = driver_collection {
        for df in &drivers.files {
            let key = next_key;
            next_key += 1;
            let path_bytes = format!("/{}", df.rel_path).into_bytes();
            tree = tree.file(
                path_bytes,
                FileContent::Declared { len: df.size, key },
                file_meta,
            );
            key_map.insert(key, ExfatDeclaredSource::Driver(df.clone()));
        }
    }

    const UNATTEND_KEY: u64 = u64::MAX;
    if let Some(xml) = unattend_xml {
        tree = tree.file(
            b"/autounattend.xml".to_vec(),
            FileContent::Declared {
                len: xml.len() as u64,
                key: UNATTEND_KEY,
            },
            file_meta,
        );
    }

    let serial = random_volume_serial()?;
    let plan_req = ferrosys::exfat::PlanRequest::new(p_len).bytes_per_sector(sector_size as u32);
    let vol_label =
        ExfatVolumeLabel::new("INSTX_DATA").map_err(|e| InstxError::InvalidVolumeLabel {
            reason: e.to_string(),
        })?;
    let opts = ExfatFormatOptions::new(serial)
        .label(vol_label)
        .plan(plan_req);
    let plan = ExfatFormatPlan::new(tree, p_len, opts).map_err(|e| InstxError::InvalidLayout {
        reason: format!("exFAT layout planning failed: {e}"),
    })?;

    on_event(FlashEvent::Stage {
        stage: FlashStage::Writing,
        detail: Some("Streaming install.esd and files to exFAT partition".to_owned()),
    });

    let mut slice = PartitionSlice::new(device, p_off, p_len)?;
    let mut records = Vec::new();
    let zero_block = [0u8; 64 * 1024];

    for stage in plan.stages() {
        for piece in stage.pieces() {
            let piece = piece.map_err(|e| InstxError::InvalidLayout {
                reason: format!("exFAT materialization error: {e}"),
            })?;
            match piece {
                ExfatPiece::Bytes { offset, bytes, .. } => {
                    slice.seek(SeekFrom::Start(offset))?;
                    slice.write_all(&bytes)?;
                }
                ExfatPiece::Zeros { offset, len, .. } => {
                    slice.seek(SeekFrom::Start(offset))?;
                    let mut rem = len;
                    while rem > 0 {
                        let n = (rem as usize).min(zero_block.len());
                        slice.write_all(&zero_block[..n])?;
                        rem -= n as u64;
                    }
                }
                ExfatPiece::Declared {
                    offset, len, key, ..
                } => {
                    slice.seek(SeekFrom::Start(offset))?;
                    if key == UNATTEND_KEY {
                        let xml = unattend_xml.unwrap_or("");
                        slice.write_all(xml.as_bytes())?;
                        *total_written_bytes += len;
                        let mut h = Sha256::new();
                        h.update(xml.as_bytes());
                        records.push(RecordedCriticalFile {
                            partition: VerifyPartition::ExfatData,
                            rel_path: "autounattend.xml".to_owned(),
                            lower_path: "autounattend.xml".to_owned(),
                            expected_sha256: checksum::encode_lower_hex(&h.finalize()),
                            size: len,
                        });
                    } else if let Some(src_item) = key_map.get(&key) {
                        match src_item {
                            ExfatDeclaredSource::Iso(f) => {
                                let mut reader = UdfNodeReader::new(&mut iso.udf, f.node, f.size);
                                let critical = is_critical_boot_file(&f.lower_path);
                                let mut hasher = critical.then(Sha256::new);
                                let base_written = *total_written_bytes;

                                copy_stream_with_hash(
                                    &mut reader,
                                    &mut slice,
                                    hasher.as_mut(),
                                    &mut |delta| {
                                        let cur = base_written + delta;
                                        if last_emit.elapsed() >= PROGRESS_THROTTLE {
                                            on_event(FlashEvent::Progress {
                                                bytes_written: cur,
                                                total_bytes: total_payload_bytes,
                                                speed_bps: compute_speed_bps(
                                                    cur,
                                                    started.elapsed(),
                                                ),
                                            });
                                            *last_emit = Instant::now();
                                        }
                                    },
                                )?;
                                *total_written_bytes += f.size;

                                if let Some(h) = hasher {
                                    records.push(RecordedCriticalFile {
                                        partition: VerifyPartition::ExfatData,
                                        rel_path: f.rel_path.clone(),
                                        lower_path: f.lower_path.clone(),
                                        expected_sha256: checksum::encode_lower_hex(&h.finalize()),
                                        size: f.size,
                                    });
                                }
                            }
                            ExfatDeclaredSource::Driver(df) => {
                                let mut src = File::open(&df.host_path)?;
                                let mut hasher = Sha256::new();
                                let base_written = *total_written_bytes;

                                copy_stream_with_hash(
                                    &mut src,
                                    &mut slice,
                                    Some(&mut hasher),
                                    &mut |delta| {
                                        let cur = base_written + delta;
                                        if last_emit.elapsed() >= PROGRESS_THROTTLE {
                                            on_event(FlashEvent::Progress {
                                                bytes_written: cur,
                                                total_bytes: total_payload_bytes,
                                                speed_bps: compute_speed_bps(
                                                    cur,
                                                    started.elapsed(),
                                                ),
                                            });
                                            *last_emit = Instant::now();
                                        }
                                    },
                                )?;
                                *total_written_bytes += df.size;

                                records.push(RecordedCriticalFile {
                                    partition: VerifyPartition::ExfatData,
                                    rel_path: df.rel_path.clone(),
                                    lower_path: df.lower_path.clone(),
                                    expected_sha256: checksum::encode_lower_hex(&hasher.finalize()),
                                    size: df.size,
                                });
                            }
                        }
                    }
                }
                _ => {
                    return Err(InstxError::InvalidLayout {
                        reason: "unexpected exFAT FormatPlan piece kind".to_owned(),
                    });
                }
            }
        }
        slice.flush()?;
    }

    Ok(records)
}

fn compute_speed_bps(bytes: u64, elapsed: Duration) -> u64 {
    let secs = elapsed.as_secs_f64();
    if secs <= 0.001 {
        0
    } else {
        (bytes as f64 / secs) as u64
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aligned::DIRECT_IO_ALIGN;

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
                chunk_size: 256 * 1024,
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
    fn partition_slice_coalesces_unaligned_writes_into_4k_aligned_io() {
        let mut dev = MemSectorDevice::new(4 * 1024 * 1024, 512);
        {
            let mut slice = PartitionSlice::new(&mut dev, 1024 * 1024, 2 * 1024 * 1024).unwrap();
            slice.seek(SeekFrom::Start(3)).unwrap();
            slice.write_all(b"instx-partition-slice").unwrap();
            slice.seek(SeekFrom::Start(130 * 1024 + 511)).unwrap();
            slice.write_all(&[0x5A; 4096]).unwrap();
            slice.flush().unwrap();
        }

        let raw = dev.storage.as_slice();
        assert_eq!(
            &raw[1024 * 1024 + 3..1024 * 1024 + 24],
            b"instx-partition-slice"
        );
        assert!(
            raw[1024 * 1024 + 130 * 1024 + 511..1024 * 1024 + 130 * 1024 + 511 + 4096]
                .iter()
                .all(|&b| b == 0x5A)
        );
    }

    #[test]
    fn formats_fat32_with_1mib_aligned_data_region_and_writes_boot_files() {
        let disk_bytes = 64 * 1024 * 1024;
        let mut dev = MemSectorDevice::new(disk_bytes, 512);
        let (p_start_lba, p_sectors) =
            compute_primary_gpt_partition(disk_bytes as u64, 512).unwrap();
        restore::write_gpt_partitions(
            &mut dev,
            &[GptPartitionSpec {
                type_guid: BASIC_DATA_TYPE_GUID,
                start_lba: p_start_lba,
                sector_count: p_sectors,
                name: "Windows USB",
            }],
        )
        .unwrap();

        let p_off = p_start_lba * 512;
        let p_len = p_sectors * 512;
        {
            let mut slice = PartitionSlice::new(&mut dev, p_off, p_len).unwrap();
            format_fat32_1mib_aligned(&mut slice, 512, p_len, b"INSTX_WIN  ").unwrap();

            let mut vbr = [0u8; 512];
            slice.seek(SeekFrom::Start(0)).unwrap();
            slice.read_exact(&mut vbr).unwrap();
            let reserved = u16::from_le_bytes(vbr[14..16].try_into().unwrap());
            let fats = u32::from(vbr[16]);
            let fat_sz = u32::from_le_bytes(vbr[36..40].try_into().unwrap());
            let data_start_bytes = u64::from(u32::from(reserved) + fats * fat_sz) * 512;
            assert_eq!(data_start_bytes % PARTITION_ALIGN_BYTES, 0);

            slice.seek(SeekFrom::Start(0)).unwrap();
            let fs = fatfs::FileSystem::new(&mut slice, fatfs::FsOptions::new()).unwrap();
            assert_eq!(fs.fat_type(), fatfs::FatType::Fat32);
            assert!(fs.cluster_size() <= 32_768);
            {
                let root = fs.root_dir();
                root.create_dir("efi").unwrap();
                root.create_dir("efi/boot").unwrap();
                let mut efi = root.create_file("efi/boot/bootx64.efi").unwrap();
                efi.write_all(b"MZ_FAKE_BOOTX64").unwrap();
                efi.flush().unwrap();
            }
            fs.unmount().unwrap();
            slice.flush().unwrap();
        }

        // Cold readback from uncached PartitionSlice
        let slice2 = PartitionSlice::new(&mut dev, p_off, p_len).unwrap();
        let fs2 = fatfs::FileSystem::new(slice2, fatfs::FsOptions::new()).unwrap();
        let mut efi_read = Vec::new();
        fs2.root_dir()
            .open_file("efi/boot/bootx64.efi")
            .unwrap()
            .read_to_end(&mut efi_read)
            .unwrap();
        assert_eq!(efi_read, b"MZ_FAKE_BOOTX64");
    }

    #[test]
    fn fallback_exfat_declared_streaming_and_cold_verify_succeed() {
        let disk_bytes = 64 * 1024 * 1024u64;
        let mut dev = MemSectorDevice::new(disk_bytes as usize, 512);
        let p_off = 2048 * 512u64;
        let p_len = 32 * 1024 * 1024u64;
        let esd_payload = vec![0xD5u8; 700_000];
        let xml_payload = b"<?xml version=\"1.0\" encoding=\"utf-8\"?><unattend/>".to_vec();

        let ts = current_timestamp();
        let dir_meta = Metadata::new(0o755, ts);
        let file_meta = Metadata::new(0o644, ts);
        let tree = TreeBuilder::new()
            .directory(b"/sources".to_vec(), dir_meta)
            .file(
                b"/sources/install.esd".to_vec(),
                FileContent::Declared {
                    len: esd_payload.len() as u64,
                    key: 1,
                },
                file_meta,
            )
            .file(
                b"/autounattend.xml".to_vec(),
                FileContent::Declared {
                    len: xml_payload.len() as u64,
                    key: 2,
                },
                file_meta,
            );

        let plan_req = ferrosys::exfat::PlanRequest::new(p_len).bytes_per_sector(512);
        let opts = ExfatFormatOptions::new(0x1234_5678)
            .label(ExfatVolumeLabel::new("INSTX_DATA").unwrap())
            .plan(plan_req);
        let plan = ExfatFormatPlan::new(tree, p_len, opts).unwrap();

        {
            let mut slice = PartitionSlice::new(&mut dev, p_off, p_len).unwrap();
            let zeros = [0u8; 64 * 1024];
            for stage in plan.stages() {
                for piece in stage.pieces() {
                    match piece.unwrap() {
                        ExfatPiece::Bytes { offset, bytes, .. } => {
                            slice.seek(SeekFrom::Start(offset)).unwrap();
                            slice.write_all(&bytes).unwrap();
                        }
                        ExfatPiece::Zeros { offset, len, .. } => {
                            slice.seek(SeekFrom::Start(offset)).unwrap();
                            let mut rem = len;
                            while rem > 0 {
                                let n = (rem as usize).min(zeros.len());
                                slice.write_all(&zeros[..n]).unwrap();
                                rem -= n as u64;
                            }
                        }
                        ExfatPiece::Declared { offset, key, .. } => {
                            slice.seek(SeekFrom::Start(offset)).unwrap();
                            if key == 1 {
                                slice.write_all(&esd_payload).unwrap();
                            } else {
                                slice.write_all(&xml_payload).unwrap();
                            }
                        }
                        _ => unreachable!(),
                    }
                }
                slice.flush().unwrap();
            }
        }

        let mut h_esd = Sha256::new();
        h_esd.update(&esd_payload);
        let mut h_xml = Sha256::new();
        h_xml.update(&xml_payload);
        let records = vec![
            RecordedCriticalFile {
                partition: VerifyPartition::ExfatData,
                rel_path: "sources/install.esd".to_owned(),
                lower_path: "sources/install.esd".to_owned(),
                expected_sha256: checksum::encode_lower_hex(&h_esd.finalize()),
                size: esd_payload.len() as u64,
            },
            RecordedCriticalFile {
                partition: VerifyPartition::ExfatData,
                rel_path: "autounattend.xml".to_owned(),
                lower_path: "autounattend.xml".to_owned(),
                expected_sha256: checksum::encode_lower_hex(&h_xml.finalize()),
                size: xml_payload.len() as u64,
            },
        ];

        verify_recorded_files(
            &mut dev,
            &records,
            (0, 0),
            Some((p_off, p_len)),
            &mut |_| {},
        )
        .unwrap();
    }

    #[test]
    fn primary_and_fallback_gpt_plans_honor_caps_and_1mib_alignment() {
        // 3 TiB disk -> Primary GPT partition must stay capped at 2 TiB.
        let size_3t = 3 * 1024 * 1024 * 1024 * 1024u64;
        let (p1_s, p1_c) = compute_primary_gpt_partition(size_3t, 512).unwrap();
        assert_eq!(p1_s, 2048);
        assert!(p1_c * 512 <= MBR_MAX_BYTES);
        assert_eq!((p1_c * 512) % PARTITION_ALIGN_BYTES, 0);

        // 32 GiB disk -> Fallback ESP = 1.5 GiB, Partition 2 starts seamlessly 1 MiB aligned.
        let size_32g = 32 * 1024 * 1024 * 1024u64;
        let ((esp_s, esp_c), (data_s, data_c)) =
            compute_fallback_gpt_partitions(size_32g, 512).unwrap();
        assert_eq!(esp_s, 2048);
        assert_eq!(esp_c * 512, ESP_PARTITION_BYTES);
        assert_eq!(data_s, esp_s + esp_c);
        assert_eq!((data_s * 512) % PARTITION_ALIGN_BYTES, 0);
        assert!(data_c > 0);
    }

    #[test]
    fn collect_driver_files_maps_nested_dirs_under_winpedriver_and_rejects_invalid_paths() {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let base = std::env::temp_dir().join(format!(
            "instx_winpedriver_test_{}_{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let nested = base.join("IntelVMD").join("x64");
        fs::create_dir_all(&nested).unwrap();
        let inf_path = nested.join("iaStorVD.inf");
        let sys_path = nested.join("iaStorVD.sys");
        let root_cat = base.join("wifi.cat");
        fs::write(&inf_path, b"[Version]\nSignature=$WINDOWS NT$\n").unwrap();
        fs::write(&sys_path, vec![0xA5u8; 4096]).unwrap();
        fs::write(&root_cat, b"CATDATA").unwrap();

        let collected = collect_driver_files(&base).unwrap();
        assert_eq!(collected.dirs[0], vec!["$WinPEDriver$".to_owned()]);
        assert!(collected
            .dirs
            .contains(&vec!["$WinPEDriver$".to_owned(), "IntelVMD".to_owned()]));
        assert!(collected.dirs.contains(&vec![
            "$WinPEDriver$".to_owned(),
            "IntelVMD".to_owned(),
            "x64".to_owned()
        ]));

        let rels: Vec<&str> = collected
            .files
            .iter()
            .map(|f| f.rel_path.as_str())
            .collect();
        assert_eq!(
            rels,
            vec![
                "$WinPEDriver$/IntelVMD/x64/iaStorVD.inf",
                "$WinPEDriver$/IntelVMD/x64/iaStorVD.sys",
                "$WinPEDriver$/wifi.cat",
            ]
        );
        assert_eq!(
            collected.total_bytes,
            "[Version]\nSignature=$WINDOWS NT$\n".len() as u64 + 4096 + 7
        );

        assert!(collect_driver_files(&root_cat).is_err());
        assert!(collect_driver_files(&base.join("does_not_exist")).is_err());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn writes_winpedriver_and_ca2023_overrides_onto_fat32_and_verifies_cold() {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let drv_root = std::env::temp_dir().join(format!(
            "instx_fat_driver_test_{}_{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let drv_sub = drv_root.join("NetWiFi");
        fs::create_dir_all(&drv_sub).unwrap();
        fs::write(drv_sub.join("netwtw.inf"), b"WIFI_INF").unwrap();
        let drivers = collect_driver_files(&drv_root).unwrap();

        let disk_bytes = 64 * 1024 * 1024u64;
        let mut dev = MemSectorDevice::new(disk_bytes as usize, 512);
        let (p_start_lba, p_sectors) = compute_primary_gpt_partition(disk_bytes, 512).unwrap();
        let p_off = p_start_lba * 512;
        let p_len = p_sectors * 512;

        let ca_files = Ca2023BootFiles {
            bootmgfw_ex: b"CA2023_EX_BOOTLOADER".to_vec(),
            bootmgr_efi: Some(b"CA2023_BOOTMGR".to_vec()),
            image_versions: Vec::new(),
        };
        let mut records = Vec::new();
        let mut written = 0u64;
        let started = Instant::now();
        let mut last_emit = Instant::now();

        {
            let mut slice = PartitionSlice::new(&mut dev, p_off, p_len).unwrap();
            format_fat32_1mib_aligned(&mut slice, 512, p_len, b"INSTX_WIN  ").unwrap();
            slice.seek(SeekFrom::Start(0)).unwrap();
            let fs = fatfs::FileSystem::new(&mut slice, fatfs::FsOptions::new()).unwrap();
            {
                let root = fs.root_dir();
                ensure_fat_dirs_for_path(&root, &["EFI".to_owned(), "Boot".to_owned()]).unwrap();
                ensure_fat_dirs_for_path(
                    &root,
                    &["EFI".to_owned(), "Microsoft".to_owned(), "Boot".to_owned()],
                )
                .unwrap();

                let bootx64 =
                    ca_2023_replacement_bytes(Some(&ca_files), "efi/boot/bootx64.efi").unwrap();
                let bootmgfw =
                    ca_2023_replacement_bytes(Some(&ca_files), "efi/microsoft/boot/bootmgfw.efi")
                        .unwrap();
                let bootmgr = ca_2023_replacement_bytes(Some(&ca_files), "bootmgr.efi").unwrap();

                write_fat32_bytes(
                    &root,
                    VerifyPartition::Fat32Primary,
                    "EFI/Boot/bootx64.efi",
                    bootx64,
                    true,
                    &mut written,
                    &mut records,
                )
                .unwrap();
                write_fat32_bytes(
                    &root,
                    VerifyPartition::Fat32Primary,
                    "EFI/Microsoft/Boot/bootmgfw.efi",
                    bootmgfw,
                    true,
                    &mut written,
                    &mut records,
                )
                .unwrap();
                write_fat32_bytes(
                    &root,
                    VerifyPartition::Fat32Primary,
                    "bootmgr.efi",
                    bootmgr,
                    true,
                    &mut written,
                    &mut records,
                )
                .unwrap();

                write_fat32_driver_collection(
                    &root,
                    &drivers,
                    VerifyPartition::Fat32Primary,
                    written + drivers.total_bytes,
                    &mut written,
                    &started,
                    &mut last_emit,
                    &mut |_| {},
                    &mut records,
                )
                .unwrap();
            }
            fs.unmount().unwrap();
            slice.flush().unwrap();
        }

        verify_recorded_files(&mut dev, &records, (p_off, p_len), None, &mut |_| {}).unwrap();

        let slice_ro = PartitionSlice::new(&mut dev, p_off, p_len).unwrap();
        let fs_ro = fatfs::FileSystem::new(slice_ro, fatfs::FsOptions::new()).unwrap();
        let root_ro = fs_ro.root_dir();

        let mut buf = Vec::new();
        root_ro
            .open_file("EFI/Boot/bootx64.efi")
            .unwrap()
            .read_to_end(&mut buf)
            .unwrap();
        assert_eq!(buf, b"CA2023_EX_BOOTLOADER");

        buf.clear();
        root_ro
            .open_file("EFI/Microsoft/Boot/bootmgfw.efi")
            .unwrap()
            .read_to_end(&mut buf)
            .unwrap();
        assert_eq!(buf, b"CA2023_EX_BOOTLOADER");

        buf.clear();
        root_ro
            .open_file("bootmgr.efi")
            .unwrap()
            .read_to_end(&mut buf)
            .unwrap();
        assert_eq!(buf, b"CA2023_BOOTMGR");

        buf.clear();
        root_ro
            .open_file("$WinPEDriver$/NetWiFi/netwtw.inf")
            .unwrap()
            .read_to_end(&mut buf)
            .unwrap();
        assert_eq!(buf, b"WIFI_INF");

        let _ = fs::remove_dir_all(&drv_root);
    }
}
