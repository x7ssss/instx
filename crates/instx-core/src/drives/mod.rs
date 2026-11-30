use serde::{Deserialize, Serialize};

use crate::error::{InstxError, Result};

#[cfg(target_os = "windows")]
pub(crate) mod windows;
#[cfg(target_os = "windows")]
use windows as platform;

#[cfg(target_os = "linux")]
pub(crate) mod linux;
#[cfg(target_os = "linux")]
use linux as platform;

/// Storage interconnect bus type reported by the OS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BusType {
    Usb,
    Nvme,
    Sata,
    Scsi,
    Sas,
    Mmc,
    Virtual,
    Unknown,
}

impl std::fmt::Display for BusType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let name = match self {
            Self::Usb => "USB",
            Self::Nvme => "NVMe",
            Self::Sata => "SATA",
            Self::Scsi => "SCSI",
            Self::Sas => "SAS",
            Self::Mmc => "MMC/SD",
            Self::Virtual => "Virtual",
            Self::Unknown => "Unknown",
        };
        f.write_str(name)
    }
}

/// Metadata for a candidate physical block device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriveInfo {
    pub id: String,
    pub device_path: String,
    pub model: String,
    pub bus_type: BusType,
    pub size_bytes: u64,
    pub logical_sector_size: u32,
    pub physical_sector_size: u32,
    pub is_removable: bool,
    pub is_system_disk: bool,
    pub mount_points: Vec<String>,
}

/// Returns `true` if `drive` is an eligible flashable external target:
/// never a system/boot/pagefile disk, and strictly on a USB or SD/MMC bus.
#[inline]
pub fn is_flashable_drive(drive: &DriveInfo) -> bool {
    !drive.is_system_disk && matches!(drive.bus_type, BusType::Usb | BusType::Mmc)
}

/// Hard safety filter that strictly excludes any `is_system_disk == true`
/// target and any non-USB/non-SD internal fixed drives.
pub fn filter_flashable_drives(drives: Vec<DriveInfo>) -> Vec<DriveInfo> {
    drives.into_iter().filter(is_flashable_drive).collect()
}

/// Hard safety guard rejecting any target marked as a system disk or non-USB/non-SD drive.
pub fn ensure_target_safe(drive: &DriveInfo) -> Result<()> {
    if drive.is_system_disk {
        return Err(InstxError::SystemDiskRejected {
            device_path: drive.device_path.clone(),
        });
    }
    if !matches!(drive.bus_type, BusType::Usb | BusType::Mmc) {
        return Err(InstxError::InvalidArgument {
            reason: format!(
                "refusing non-USB/non-SD internal drive '{}' (bus: {})",
                drive.device_path, drive.bus_type
            ),
        });
    }
    Ok(())
}

/// Enumerates all physical drives visible to the OS (including system and internal disks).
pub fn list_all_drives() -> Result<Vec<DriveInfo>> {
    #[cfg(any(target_os = "windows", target_os = "linux"))]
    {
        platform::list_all_drives()
    }

    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        Err(InstxError::UnsupportedFormat {
            detail: "drive enumeration is only supported on Windows and Linux x64".to_owned(),
        })
    }
}

/// Enumerates non-system USB and SD/MMC physical drives eligible for flashing/restoring.
///
/// Any drive flagged `is_system_disk == true` or attached to a non-USB/non-SD internal
/// fixed bus (NVMe/SATA/SAS/SCSI/Virtual) is unconditionally excluded.
pub fn list_flashable_drives() -> Result<Vec<DriveInfo>> {
    let raw = list_all_drives()?;
    Ok(filter_flashable_drives(raw))
}

/// Looks up `device_path` and validates that it is a safe flashable target.
pub fn validate_target_drive(device_path: &str) -> Result<DriveInfo> {
    #[cfg(any(target_os = "windows", target_os = "linux"))]
    {
        let drive = platform::inspect_drive(device_path)?;
        ensure_target_safe(&drive)?;
        Ok(drive)
    }

    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        let _ = device_path;
        Err(InstxError::UnsupportedFormat {
            detail: "drive inspection is only supported on Windows and Linux x64".to_owned(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_drive(
        id: &str,
        device_path: &str,
        bus_type: BusType,
        is_removable: bool,
        is_system_disk: bool,
    ) -> DriveInfo {
        DriveInfo {
            id: id.to_owned(),
            device_path: device_path.to_owned(),
            model: "Test Storage".to_owned(),
            bus_type,
            size_bytes: 32 * 1024 * 1024 * 1024,
            logical_sector_size: 512,
            physical_sector_size: 4096,
            is_removable,
            is_system_disk,
            mount_points: if is_system_disk {
                vec!["C:\\".to_owned()]
            } else {
                vec!["E:\\".to_owned()]
            },
        }
    }

    #[test]
    fn hard_filter_rejects_system_disks_and_internal_fixed_drives() {
        let sys_nvme = sample_drive("disk0", "\\\\.\\PhysicalDrive0", BusType::Nvme, false, true);
        let fixed_sata = sample_drive(
            "disk1",
            "\\\\.\\PhysicalDrive1",
            BusType::Sata,
            false,
            false,
        );
        let sys_usb = sample_drive("disk2", "\\\\.\\PhysicalDrive2", BusType::Usb, true, true);
        let usb = sample_drive("disk3", "\\\\.\\PhysicalDrive3", BusType::Usb, true, false);
        let sd = sample_drive("disk4", "\\\\.\\PhysicalDrive4", BusType::Mmc, true, false);

        let filtered = filter_flashable_drives(vec![
            sys_nvme.clone(),
            fixed_sata.clone(),
            sys_usb.clone(),
            usb.clone(),
            sd.clone(),
        ]);
        assert_eq!(filtered, vec![usb.clone(), sd.clone()]);

        assert!(matches!(
            ensure_target_safe(&sys_nvme).unwrap_err(),
            InstxError::SystemDiskRejected { .. }
        ));
        assert!(matches!(
            ensure_target_safe(&sys_usb).unwrap_err(),
            InstxError::SystemDiskRejected { .. }
        ));
        assert!(matches!(
            ensure_target_safe(&fixed_sata).unwrap_err(),
            InstxError::InvalidArgument { .. }
        ));
        assert!(ensure_target_safe(&usb).is_ok());
        assert!(ensure_target_safe(&sd).is_ok());
    }
}
