use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::drives::{BusType, DriveInfo};
use crate::error::{InstxError, Result};

const VIRTUAL_PREFIXES: &[&str] = &["loop", "ram", "zram", "dm-", "sr", "fd"];

const SYSTEM_MOUNT_POINTS: &[&str] = &[
    "/",
    "/boot",
    "/boot/efi",
    "/home",
    "/var",
    "/usr",
    "/etc",
    "/opt",
];

fn is_virtual_block_name(name: &str) -> bool {
    VIRTUAL_PREFIXES
        .iter()
        .any(|prefix| name.starts_with(prefix))
}

fn read_trimmed(path: &Path) -> Option<String> {
    fs::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

fn detect_bus_type(sys_block_dir: &Path, dev_name: &str) -> BusType {
    let class_path = Path::new("/sys/class/block").join(dev_name);
    let canonical = fs::canonicalize(&class_path)
        .or_else(|_| fs::canonicalize(sys_block_dir.join("device")))
        .or_else(|_| fs::canonicalize(sys_block_dir));

    if let Ok(resolved) = canonical {
        let lower = resolved.to_string_lossy().to_ascii_lowercase();
        if lower.contains("/usb") {
            return BusType::Usb;
        }
        if lower.contains("/mmc") || dev_name.starts_with("mmcblk") {
            return BusType::Mmc;
        }
        if dev_name.starts_with("nvme") || lower.contains("/nvme") {
            return BusType::Nvme;
        }
        if lower.contains("/ata") {
            return BusType::Sata;
        }
        if lower.contains("/sas") {
            return BusType::Sas;
        }
        if lower.contains("/virtio")
            || lower.contains("/vbd")
            || lower.contains("/devices/virtual/")
        {
            return BusType::Virtual;
        }
        if lower.contains("/scsi") || lower.contains("/host") {
            return BusType::Scsi;
        }
    }

    if dev_name.starts_with("mmcblk") {
        BusType::Mmc
    } else if dev_name.starts_with("nvme") {
        BusType::Nvme
    } else {
        BusType::Unknown
    }
}

fn collect_device_majmin_map(sys_block_dir: &Path, dev_name: &str) -> Vec<String> {
    let mut majmins = Vec::new();
    if let Some(root_mm) = read_trimmed(&sys_block_dir.join("dev")) {
        majmins.push(root_mm);
    }

    // Collect partition major:minor numbers (`sda1`, `nvme0n1p1`, `mmcblk0p1`, etc.)
    if let Ok(entries) = fs::read_dir(sys_block_dir) {
        for entry in entries.flatten() {
            let fname = entry.file_name();
            let fname_str = fname.to_string_lossy();
            if fname_str.starts_with(dev_name) && fname_str != dev_name {
                if let Some(part_mm) = read_trimmed(&entry.path().join("dev")) {
                    majmins.push(part_mm);
                }
                collect_holder_majmins(&entry.path(), &mut majmins, 0);
            }
        }
    }

    collect_holder_majmins(sys_block_dir, &mut majmins, 0);
    majmins
}

fn collect_holder_majmins(block_dir: &Path, out: &mut Vec<String>, depth: usize) {
    if depth >= 4 {
        return;
    }
    let holders_dir = block_dir.join("holders");
    let Ok(entries) = fs::read_dir(holders_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let holder_name = entry.file_name();
        let holder_block = Path::new("/sys/class/block").join(&holder_name);
        if let Some(mm) = read_trimmed(&holder_block.join("dev")) {
            if !out.contains(&mm) {
                out.push(mm);
            }
        }
        collect_holder_majmins(&holder_block, out, depth + 1);
    }
}

fn unescape_mountinfo_path(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() {
            let oct = &bytes[i + 1..i + 4];
            if oct.iter().all(|b| (b'0'..=b'7').contains(b)) {
                let val = ((oct[0] - b'0') << 6) | ((oct[1] - b'0') << 3) | (oct[2] - b'0');
                out.push(val);
                i += 4;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

struct LinuxMountInfo {
    mounts_by_majmin: BTreeMap<String, BTreeSet<String>>,
    swap_majmins: HashSet<String>,
    swap_dev_paths: HashSet<PathBuf>,
}

fn parse_proc_mounts_and_swaps() -> LinuxMountInfo {
    let mut mounts_by_majmin: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut swap_majmins = HashSet::new();
    let mut swap_dev_paths = HashSet::new();

    if let Ok(content) = fs::read_to_string("/proc/self/mountinfo") {
        for line in content.lines() {
            let parts: Vec<&str> = line.split(' ').collect();
            if parts.len() < 6 {
                continue;
            }
            let majmin = parts[2];
            let mount_point = unescape_mountinfo_path(parts[4]);
            mounts_by_majmin
                .entry(majmin.to_owned())
                .or_default()
                .insert(mount_point.clone());

            // Filesystems such as Btrfs report an anonymous `0:XX` in field 3;
            // also resolve the mount source after ` - <fstype> <source>`.
            if let Some(after_sep) = line.split(" - ").nth(1) {
                if let Some(source) = after_sep.split(' ').nth(1) {
                    if source.starts_with('/') {
                        if let Ok(canon) = fs::canonicalize(source) {
                            if let Some(name) = canon.file_name() {
                                let sys_dev = Path::new("/sys/class/block").join(name).join("dev");
                                if let Some(src_mm) = read_trimmed(&sys_dev) {
                                    mounts_by_majmin
                                        .entry(src_mm)
                                        .or_default()
                                        .insert(mount_point.clone());
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if let Ok(swaps) = fs::read_to_string("/proc/swaps") {
        for line in swaps.lines().skip(1) {
            let Some(dev_str) = line.split_whitespace().next() else {
                continue;
            };
            let dev_path = Path::new(dev_str);
            if let Ok(canon) = fs::canonicalize(dev_path) {
                if let Some(name) = canon.file_name() {
                    let sys_dev = Path::new("/sys/class/block").join(name).join("dev");
                    if let Some(mm) = read_trimmed(&sys_dev) {
                        swap_majmins.insert(mm);
                    }
                }
                swap_dev_paths.insert(canon);
            }
            swap_dev_paths.insert(dev_path.to_path_buf());
        }
    }

    LinuxMountInfo {
        mounts_by_majmin,
        swap_majmins,
        swap_dev_paths,
    }
}

fn is_system_mount_point(mount: &str) -> bool {
    SYSTEM_MOUNT_POINTS.iter().any(|&sys| mount == sys)
}

/// Enumerates all physical block devices via Linux `/sys/block` and `/proc`.
pub(super) fn list_all_drives() -> Result<Vec<DriveInfo>> {
    let proc_info = parse_proc_mounts_and_swaps();
    let mut drives = Vec::new();

    let entries = fs::read_dir("/sys/block")?;
    for entry in entries.flatten() {
        let dev_name = entry.file_name().to_string_lossy().into_owned();
        if is_virtual_block_name(&dev_name) {
            continue;
        }

        let sys_dir = entry.path();
        let sectors = read_trimmed(&sys_dir.join("size"))
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        let size_bytes = sectors.saturating_mul(512);

        let is_removable = read_trimmed(&sys_dir.join("removable")).as_deref() == Some("1");
        let logical_sector_size = read_trimmed(&sys_dir.join("queue/logical_block_size"))
            .and_then(|s| s.parse::<u32>().ok())
            .filter(|&v| v > 0)
            .unwrap_or(512);
        let physical_sector_size = read_trimmed(&sys_dir.join("queue/physical_block_size"))
            .and_then(|s| s.parse::<u32>().ok())
            .filter(|&v| v > 0)
            .unwrap_or(4096);

        let vendor = read_trimmed(&sys_dir.join("device/vendor"));
        let raw_model = read_trimmed(&sys_dir.join("device/model"));
        let model = match (vendor, raw_model) {
            (Some(v), Some(m)) if m.to_ascii_lowercase().starts_with(&v.to_ascii_lowercase()) => m,
            (Some(v), Some(m)) => format!("{v} {m}"),
            (Some(v), None) => v,
            (None, Some(m)) => m,
            (None, None) => dev_name.clone(),
        };

        let bus_type = detect_bus_type(&sys_dir, &dev_name);
        let majmins = collect_device_majmin_map(&sys_dir, &dev_name);

        let mut mount_set = BTreeSet::new();
        let mut is_system_disk = false;

        for mm in &majmins {
            if proc_info.swap_majmins.contains(mm) {
                is_system_disk = true;
            }
            if let Some(mounts) = proc_info.mounts_by_majmin.get(mm) {
                for mp in mounts {
                    if is_system_mount_point(mp) {
                        is_system_disk = true;
                    }
                    mount_set.insert(mp.clone());
                }
            }
        }

        let dev_path = format!("/dev/{dev_name}");
        if proc_info.swap_dev_paths.contains(Path::new(&dev_path)) {
            is_system_disk = true;
        }

        drives.push(DriveInfo {
            id: dev_name,
            device_path: dev_path,
            model,
            bus_type,
            size_bytes,
            logical_sector_size,
            physical_sector_size,
            is_removable,
            is_system_disk,
            mount_points: mount_set.into_iter().collect(),
        });
    }

    drives.sort_by(|a, b| a.device_path.cmp(&b.device_path));
    Ok(drives)
}

/// Inspects a single block device path (e.g. `/dev/sdX`) and checks system-disk status.
pub(super) fn inspect_drive(device_path: &str) -> Result<DriveInfo> {
    let canonical_target = fs::canonicalize(device_path).ok();
    let drives = list_all_drives()?;
    drives
        .into_iter()
        .find(|d| {
            d.device_path == device_path
                || d.id == device_path
                || canonical_target
                    .as_ref()
                    .is_some_and(|c| c == Path::new(&d.device_path))
        })
        .ok_or_else(|| InstxError::InvalidArgument {
            reason: format!("target drive '{device_path}' not found"),
        })
}

/// Collects all active mount points backing `dev_name` (whole disk, partitions, or holders).
pub(crate) fn collect_mount_points_for_device(dev_name: &str) -> Vec<String> {
    let sys_dir = Path::new("/sys/block").join(dev_name);
    let proc_info = parse_proc_mounts_and_swaps();
    let majmins = collect_device_majmin_map(&sys_dir, dev_name);
    let mut mounts = BTreeSet::new();
    for mm in &majmins {
        if let Some(mps) = proc_info.mounts_by_majmin.get(mm) {
            for mp in mps {
                mounts.insert(mp.clone());
            }
        }
    }
    mounts.into_iter().collect()
}
