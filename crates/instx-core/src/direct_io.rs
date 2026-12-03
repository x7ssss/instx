use crate::aligned::{AlignedBuf, DIRECT_IO_ALIGN};
use crate::drives::DriveInfo;
use crate::error::{InstxError, Result};
use crate::protocol::FlashEvent;

/// Hard upper bound for a single synchronous direct-I/O transfer (1 MiB).
pub const MAX_TRANSFER_BYTES: usize = 1024 * 1024;
pub(crate) const WIPE_HEAD_BYTES: u64 = 8 * 1024 * 1024;
pub(crate) const WIPE_TAIL_BYTES: u64 = 1024 * 1024;

/// Abstract direct-I/O block device interface implemented by OS raw disk handles
/// (`DirectBlockDevice`) as well as file-backed and simulated virtual disks in E2E tests.
pub trait BlockDevice {
    fn sector_size(&self) -> usize;
    fn chunk_size(&self) -> usize;
    fn capacity_bytes(&self) -> u64;
    fn read_at(&mut self, offset: u64, dst: &mut [u8]) -> Result<()>;
    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<()>;
    fn flush(&mut self) -> Result<()>;
    fn flush_and_drop_cache(&mut self) -> Result<()>;
}

/// Zeros the leading 8 MiB and trailing 1 MiB of `device` using `buf`.
pub(crate) fn zero_dual_ends<D: BlockDevice>(device: &mut D, buf: &mut AlignedBuf) -> Result<()> {
    let (head_wipe, tail_off, tail_wipe) =
        dual_end_wipe_ranges(device.capacity_bytes(), device.sector_size());
    zero_region_at(device, 0, head_wipe, buf)?;
    zero_region_at(device, tail_off, tail_wipe, buf)?;
    Ok(())
}

pub(crate) fn zero_region_at<D: BlockDevice>(
    device: &mut D,
    start_offset: u64,
    byte_len: u64,
    zero_buf: &mut AlignedBuf,
) -> Result<()> {
    if byte_len == 0 {
        return Ok(());
    }
    zero_buf.zero();
    let mut offset = start_offset;
    let mut remaining = byte_len;
    while remaining > 0 {
        crate::abort::check_abort()?;
        let chunk_len = (remaining as usize).min(zero_buf.len());
        device.write_at(offset, &zero_buf.as_slice()[..chunk_len])?;
        offset += chunk_len as u64;
        remaining -= chunk_len as u64;
    }
    Ok(())
}

/// Configuration options when opening a physical block device for direct I/O.
#[derive(Debug, Clone, Copy)]
pub(crate) struct DirectOpenOptions {
    /// Whether to clear read-only/offline disk attributes and wipe any existing
    /// partition layout via OS IOCTLs on open (`true` for flash/restore,
    /// `false` for non-destructive probing).
    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    pub clear_layout: bool,
}

/// Computes the aligned direct-I/O transfer chunk size capped at
/// `min(1 MiB, MaximumTransferLength)` and aligned to sector/page boundaries.
pub fn compute_transfer_size(max_transfer_length: Option<u32>, logical_sector_size: u32) -> usize {
    let cap = max_transfer_length
        .filter(|&v| v > 0)
        .map(|v| (v as usize).min(MAX_TRANSFER_BYTES))
        .unwrap_or(MAX_TRANSFER_BYTES);
    let sector = (logical_sector_size as usize).max(512);
    let align = sector.max(DIRECT_IO_ALIGN);

    if cap >= align {
        (cap / align) * align
    } else if cap >= sector {
        (cap / sector) * sector
    } else {
        sector
    }
}

/// Computes sector-aligned `(head_wipe_bytes, tail_wipe_offset, tail_wipe_bytes)`.
pub(crate) fn dual_end_wipe_ranges(disk_size_bytes: u64, sector_size: usize) -> (u64, u64, u64) {
    let sec = (sector_size.max(512)) as u64;
    let aligned_disk = (disk_size_bytes / sec) * sec;
    if aligned_disk == 0 {
        return (0, 0, 0);
    }

    let head = ((aligned_disk.min(WIPE_HEAD_BYTES)) / sec) * sec;
    let tail_desired = aligned_disk.min(WIPE_TAIL_BYTES);
    let tail_offset = ((aligned_disk.saturating_sub(tail_desired)) / sec) * sec;
    let tail_bytes = aligned_disk.saturating_sub(tail_offset);
    (head, tail_offset, tail_bytes)
}

fn validate_direct_io_slice(ptr: usize, len: usize, sector_size: usize) -> Result<()> {
    if (ptr & (DIRECT_IO_ALIGN - 1)) != 0 {
        return Err(InstxError::InvalidLayout {
            reason: format!(
                "direct I/O buffer address {ptr:#x} is not {DIRECT_IO_ALIGN}-byte aligned"
            ),
        });
    }
    if len == 0 || (len & (sector_size - 1)) != 0 {
        return Err(InstxError::InvalidLayout {
            reason: format!(
                "direct I/O transfer length ({len} bytes) must be non-zero and sector-aligned ({sector_size} bytes)"
            ),
        });
    }
    Ok(())
}

fn validate_sector_offset(offset: u64, sector_size: usize) -> Result<()> {
    let sec = sector_size as u64;
    if (offset & (sec - 1)) != 0 {
        return Err(InstxError::InvalidLayout {
            reason: format!(
                "direct I/O byte offset ({offset}) is not aligned to {sector_size}-byte sector boundary"
            ),
        });
    }
    Ok(())
}

/// Platform handle for hardened, unbuffered, quiesced block-device I/O.
pub(crate) struct DirectBlockDevice {
    inner: platform::PlatformDevice,
    sector_size: usize,
    chunk_size: usize,
    size_bytes: u64,
}

impl DirectBlockDevice {
    /// Opens `target` cleanly after quiescing mounted volumes (Windows) or
    /// unmounting partitions (Linux).
    pub fn open<F>(target: &DriveInfo, opts: DirectOpenOptions, on_event: &mut F) -> Result<Self>
    where
        F: FnMut(FlashEvent),
    {
        platform::open(target, opts, on_event)
    }

    /// Allocates a 4 KiB-aligned `AlignedBuf` sized for `chunk_size()`.
    pub fn allocate_io_buf(&self) -> Result<AlignedBuf> {
        AlignedBuf::new_sector_aligned(self.chunk_size, self.sector_size)
    }

    /// Seeks the raw block handle to a sector-aligned byte `offset`.
    pub fn seek_to(&mut self, offset: u64) -> Result<()> {
        validate_sector_offset(offset, self.sector_size)?;
        self.inner.seek_to(offset)
    }

    /// Writes `data` sequentially from the current cursor.
    /// Caller must supply a 4 KiB-aligned, sector-multiple slice from an `AlignedBuf`.
    pub fn write_sequential(&mut self, data: &[u8]) -> Result<()> {
        validate_direct_io_slice(data.as_ptr() as usize, data.len(), self.sector_size)?;
        self.inner.write_all(data)
    }

    /// Reads `dst.len()` bytes sequentially from the current cursor.
    /// Caller must supply a 4 KiB-aligned, sector-multiple slice from an `AlignedBuf`.
    pub fn read_sequential(&mut self, dst: &mut [u8]) -> Result<()> {
        validate_direct_io_slice(dst.as_ptr() as usize, dst.len(), self.sector_size)?;
        self.inner.read_exact(dst)
    }

    /// Seeks to `offset` and writes `data` via direct I/O.
    pub fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<()> {
        self.seek_to(offset)?;
        self.write_sequential(data)
    }

    /// Seeks to `offset` and reads `dst.len()` bytes via direct I/O.
    pub fn read_at(&mut self, offset: u64, dst: &mut [u8]) -> Result<()> {
        self.seek_to(offset)?;
        self.read_sequential(dst)
    }

    /// Flushes device write buffers to physical media.
    pub fn flush(&mut self) -> Result<()> {
        self.inner.flush()
    }

    /// Flushes device buffers and invalidates OS block page caches so subsequent
    /// reads come cold from the physical storage media.
    pub fn flush_and_invalidate_cache(&mut self) -> Result<()> {
        self.inner.flush_and_invalidate_cache()
    }

    /// Releases volume locks, restores OS automount, and optionally asks the OS
    /// to re-scan the partition table without requiring physical replug.
    pub fn finish(
        self,
        update_partition_table: bool,
        bring_existing_volumes_online: bool,
    ) -> Result<()> {
        self.inner
            .finish(update_partition_table, bring_existing_volumes_online)
    }
}

impl BlockDevice for DirectBlockDevice {
    fn sector_size(&self) -> usize {
        self.sector_size
    }

    fn chunk_size(&self) -> usize {
        self.chunk_size
    }

    fn capacity_bytes(&self) -> u64 {
        self.size_bytes
    }

    fn read_at(&mut self, offset: u64, dst: &mut [u8]) -> Result<()> {
        DirectBlockDevice::read_at(self, offset, dst)
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<()> {
        DirectBlockDevice::write_at(self, offset, data)
    }

    fn flush(&mut self) -> Result<()> {
        DirectBlockDevice::flush(self)
    }

    fn flush_and_drop_cache(&mut self) -> Result<()> {
        DirectBlockDevice::flush_and_invalidate_cache(self)
    }
}

#[cfg(target_os = "windows")]
mod platform {
    use std::mem::size_of;
    use std::ptr::{null, null_mut};
    use std::time::Duration;

    use windows_sys::Win32::Foundation::{
        GetLastError, ERROR_ACCESS_DENIED, ERROR_INVALID_FUNCTION, ERROR_NOT_SUPPORTED,
        ERROR_SHARING_VIOLATION, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FlushFileBuffers, ReadFile, SetFilePointerEx, WriteFile, FILE_BEGIN,
        FILE_FLAG_NO_BUFFERING, FILE_FLAG_WRITE_THROUGH, FILE_SHARE_READ, FILE_SHARE_WRITE,
        IOCTL_VOLUME_OFFLINE, IOCTL_VOLUME_ONLINE, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::Ioctl::{
        PropertyStandardQuery, StorageAdapterProperty, DISK_ATTRIBUTE_OFFLINE,
        DISK_ATTRIBUTE_READ_ONLY, FSCTL_ALLOW_EXTENDED_DASD_IO, FSCTL_DISMOUNT_VOLUME,
        FSCTL_LOCK_VOLUME, IOCTL_DISK_DELETE_DRIVE_LAYOUT, IOCTL_DISK_SET_DISK_ATTRIBUTES,
        IOCTL_DISK_UPDATE_PROPERTIES, IOCTL_STORAGE_QUERY_PROPERTY, SET_DISK_ATTRIBUTES,
        STORAGE_ADAPTER_DESCRIPTOR, STORAGE_PROPERTY_QUERY,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;

    use super::*;
    use crate::drives::windows::{
        enumerate_volume_guids_for_disk, format_blocking_process_hint,
        mount_points_for_volume_guid, query_access_alignment, query_blocking_processes_for_volume,
        query_device_number, read_registry_dword, to_wide_null, OwnedHandle,
    };
    use crate::protocol::FlashStage;

    // `mountmgr.h` (`MOUNTMGRCONTROLTYPE = 'm' = 0x6D`):
    // IOCTL_MOUNTMGR_QUERY_AUTO_MOUNT = CTL_CODE(0x6D, 15, METHOD_BUFFERED, FILE_ANY_ACCESS)
    // IOCTL_MOUNTMGR_SET_AUTO_MOUNT   = CTL_CODE(0x6D, 16, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)
    const IOCTL_MOUNTMGR_QUERY_AUTO_MOUNT: u32 = 0x006D_003C;
    const IOCTL_MOUNTMGR_SET_AUTO_MOUNT: u32 = 0x006D_C040;
    const MOUNTMGR_AUTO_MOUNT_DISABLED: u32 = 0;

    #[repr(C)]
    #[derive(Default)]
    struct MountMgrAutoMountState {
        state: u32,
    }

    struct AutomountGuard {
        handle: OwnedHandle,
        previous_state: u32,
        restored: bool,
    }

    impl AutomountGuard {
        fn disable() -> Result<Self> {
            let mgr_w = to_wide_null(r"\\.\MountPointManager");
            // SAFETY: Valid null-terminated UTF-16 device path.
            let raw = unsafe {
                CreateFileW(
                    mgr_w.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    null(),
                    OPEN_EXISTING,
                    0,
                    null_mut(),
                )
            };
            let handle = OwnedHandle::from_raw(raw)
                .ok_or_else(|| InstxError::Io(std::io::Error::last_os_error()))?;

            let mut query_out = MountMgrAutoMountState::default();
            let mut returned = 0u32;
            // SAFETY: Valid `MountMgrAutoMountState` output buffer.
            let q_ok = unsafe {
                DeviceIoControl(
                    handle.raw(),
                    IOCTL_MOUNTMGR_QUERY_AUTO_MOUNT,
                    null(),
                    0,
                    (&raw mut query_out).cast(),
                    size_of::<MountMgrAutoMountState>() as u32,
                    &mut returned,
                    null_mut(),
                )
            };
            if q_ok == 0 {
                return Err(InstxError::Io(std::io::Error::last_os_error()));
            }

            let set_in = MountMgrAutoMountState {
                state: MOUNTMGR_AUTO_MOUNT_DISABLED,
            };
            let mut s_returned = 0u32;
            // SAFETY: Valid `MountMgrAutoMountState` input buffer.
            let s_ok = unsafe {
                DeviceIoControl(
                    handle.raw(),
                    IOCTL_MOUNTMGR_SET_AUTO_MOUNT,
                    (&raw const set_in).cast(),
                    size_of::<MountMgrAutoMountState>() as u32,
                    null_mut(),
                    0,
                    &mut s_returned,
                    null_mut(),
                )
            };
            if s_ok == 0 {
                return Err(InstxError::Io(std::io::Error::last_os_error()));
            }

            Ok(Self {
                handle,
                previous_state: query_out.state,
                restored: false,
            })
        }

        fn restore_now(&mut self) {
            if self.restored {
                return;
            }
            let set_in = MountMgrAutoMountState {
                state: self.previous_state,
            };
            let mut returned = 0u32;
            // SAFETY: Valid `MountMgrAutoMountState` input buffer.
            unsafe {
                DeviceIoControl(
                    self.handle.raw(),
                    IOCTL_MOUNTMGR_SET_AUTO_MOUNT,
                    (&raw const set_in).cast(),
                    size_of::<MountMgrAutoMountState>() as u32,
                    null_mut(),
                    0,
                    &mut returned,
                    null_mut(),
                );
            }
            self.restored = true;
        }
    }

    impl Drop for AutomountGuard {
        fn drop(&mut self) {
            self.restore_now();
        }
    }

    pub(super) struct PlatformDevice {
        // Declared first so disk handle closes before locked volume handles and automount guard.
        disk_handle: OwnedHandle,
        locked_volumes: Vec<OwnedHandle>,
        automount_guard: AutomountGuard,
        cfa_active: bool,
    }

    fn is_cfa_enabled() -> bool {
        const POLICY_KEY: &str = r"SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\Controlled Folder Access";
        const DEFENDER_KEY: &str = r"SOFTWARE\Microsoft\Windows Defender\Windows Defender Exploit Guard\Controlled Folder Access";
        const VALUE_NAME: &str = "EnableControlledFolderAccess";

        for subkey in [POLICY_KEY, DEFENDER_KEY] {
            if let Some(val) = read_registry_dword(subkey, VALUE_NAME) {
                if val == 1 || val == 3 {
                    return true;
                }
            }
        }
        false
    }

    fn map_write_error(err: std::io::Error, cfa_active: bool) -> InstxError {
        if cfa_active && err.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) {
            InstxError::ControlledFolderAccessBlocked {
                message: "Raw disk write blocked by Windows Defender Controlled Folder Access (ERROR_ACCESS_DENIED)."
                    .to_owned(),
                hint: "Windows Defender Controlled Folder Access blocked raw disk access. Open windowsdefender://ransomwareprotection and allow instx-writer.exe.".to_owned(),
            }
        } else {
            InstxError::Io(err)
        }
    }

    fn build_volume_lock_error(vol_path: &str, err: std::io::Error) -> InstxError {
        let code = err.raw_os_error();
        if code == Some(ERROR_SHARING_VIOLATION as i32) || code == Some(ERROR_ACCESS_DENIED as i32)
        {
            let mounts = mount_points_for_volume_guid(vol_path);
            let blocking = query_blocking_processes_for_volume(vol_path);
            let vol_desc = if mounts.is_empty() {
                vol_path.to_owned()
            } else {
                mounts.join(", ")
            };
            let hint = format_blocking_process_hint(&blocking).or_else(|| {
                Some(
                    "Close Explorer windows, terminals, or disk utilities accessing this drive and retry."
                        .to_owned(),
                )
            });
            return InstxError::VolumeLocked {
                message: format!("Volume lock failed on {vol_desc}: {err}"),
                hint,
            };
        }
        InstxError::Io(err)
    }

    fn parse_disk_number(target: &DriveInfo) -> Option<u32> {
        target
            .device_path
            .rsplit("PhysicalDrive")
            .next()
            .and_then(|s| s.parse::<u32>().ok())
    }

    fn quiesce_target_volumes(disk_num: u32) -> Result<Vec<OwnedHandle>> {
        let vol_paths = enumerate_volume_guids_for_disk(disk_num);
        let mut locked = Vec::with_capacity(vol_paths.len());

        for vol_path in vol_paths {
            let vol_w = to_wide_null(&vol_path);
            // SAFETY: Valid null-terminated UTF-16 volume path (`\\?\Volume{GUID}`).
            let raw = unsafe {
                CreateFileW(
                    vol_w.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    null(),
                    OPEN_EXISTING,
                    0,
                    null_mut(),
                )
            };
            let handle = OwnedHandle::from_raw(raw).ok_or_else(|| {
                build_volume_lock_error(&vol_path, std::io::Error::last_os_error())
            })?;

            let mut returned = 0u32;
            // SAFETY: `handle` is open.
            unsafe {
                DeviceIoControl(
                    handle.raw(),
                    FSCTL_ALLOW_EXTENDED_DASD_IO,
                    null(),
                    0,
                    null_mut(),
                    0,
                    &mut returned,
                    null_mut(),
                );
            }

            let mut lock_ok = false;
            let mut last_err = std::io::Error::other("FSCTL_LOCK_VOLUME failed");
            for attempt in 0..20 {
                let mut l_ret = 0u32;
                // SAFETY: `handle` is open.
                let ok = unsafe {
                    DeviceIoControl(
                        handle.raw(),
                        FSCTL_LOCK_VOLUME,
                        null(),
                        0,
                        null_mut(),
                        0,
                        &mut l_ret,
                        null_mut(),
                    )
                };
                if ok != 0 {
                    lock_ok = true;
                    break;
                }
                last_err = std::io::Error::last_os_error();
                if attempt < 19 {
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
            if !lock_ok {
                return Err(build_volume_lock_error(&vol_path, last_err));
            }

            let mut d_ret = 0u32;
            // SAFETY: Volume is locked by `handle`.
            let dismount_ok = unsafe {
                DeviceIoControl(
                    handle.raw(),
                    FSCTL_DISMOUNT_VOLUME,
                    null(),
                    0,
                    null_mut(),
                    0,
                    &mut d_ret,
                    null_mut(),
                )
            };
            if dismount_ok == 0 {
                return Err(InstxError::Io(std::io::Error::last_os_error()));
            }

            let mut o_ret = 0u32;
            // SAFETY: Volume is dismounted by `handle`.
            let offline_ok = unsafe {
                DeviceIoControl(
                    handle.raw(),
                    IOCTL_VOLUME_OFFLINE,
                    null(),
                    0,
                    null_mut(),
                    0,
                    &mut o_ret,
                    null_mut(),
                )
            };
            if offline_ok == 0 {
                return Err(InstxError::Io(std::io::Error::last_os_error()));
            }

            locked.push(handle);
        }

        Ok(locked)
    }

    fn clear_disk_attributes_and_layout(disk_handle: HANDLE, clear_layout: bool) -> Result<()> {
        let attrs = SET_DISK_ATTRIBUTES {
            Version: size_of::<SET_DISK_ATTRIBUTES>() as u32,
            Persist: false,
            Reserved1: [0; 3],
            Attributes: 0,
            AttributesMask: DISK_ATTRIBUTE_READ_ONLY | DISK_ATTRIBUTE_OFFLINE,
            Reserved2: [0; 4],
        };
        let mut returned = 0u32;
        // SAFETY: Valid `SET_DISK_ATTRIBUTES` input struct.
        let attr_ok = unsafe {
            DeviceIoControl(
                disk_handle,
                IOCTL_DISK_SET_DISK_ATTRIBUTES,
                (&raw const attrs).cast(),
                size_of::<SET_DISK_ATTRIBUTES>() as u32,
                null_mut(),
                0,
                &mut returned,
                null_mut(),
            )
        };
        if attr_ok == 0 {
            let err = unsafe { GetLastError() };
            if err != ERROR_INVALID_FUNCTION && err != ERROR_NOT_SUPPORTED {
                return Err(InstxError::Io(std::io::Error::from_raw_os_error(
                    err as i32,
                )));
            }
        }

        if clear_layout {
            let mut layout_ret = 0u32;
            // SAFETY: `disk_handle` is opened for read/write physical disk access.
            let del_ok = unsafe {
                DeviceIoControl(
                    disk_handle,
                    IOCTL_DISK_DELETE_DRIVE_LAYOUT,
                    null(),
                    0,
                    null_mut(),
                    0,
                    &mut layout_ret,
                    null_mut(),
                )
            };
            if del_ok == 0 {
                let err = unsafe { GetLastError() };
                if err != ERROR_INVALID_FUNCTION && err != ERROR_NOT_SUPPORTED {
                    return Err(InstxError::Io(std::io::Error::from_raw_os_error(
                        err as i32,
                    )));
                }
            }
        }

        Ok(())
    }

    fn query_max_transfer_length(disk_handle: HANDLE) -> Option<u32> {
        let query = STORAGE_PROPERTY_QUERY {
            PropertyId: StorageAdapterProperty,
            QueryType: PropertyStandardQuery,
            AdditionalParameters: [0],
        };
        let mut desc = STORAGE_ADAPTER_DESCRIPTOR::default();
        let mut returned = 0u32;
        // SAFETY: Valid `STORAGE_PROPERTY_QUERY` input and `STORAGE_ADAPTER_DESCRIPTOR` out buffer.
        let ok = unsafe {
            DeviceIoControl(
                disk_handle,
                IOCTL_STORAGE_QUERY_PROPERTY,
                (&raw const query).cast(),
                size_of::<STORAGE_PROPERTY_QUERY>() as u32,
                (&raw mut desc).cast(),
                size_of::<STORAGE_ADAPTER_DESCRIPTOR>() as u32,
                &mut returned,
                null_mut(),
            )
        };
        if ok != 0
            && (returned as usize) >= size_of::<STORAGE_ADAPTER_DESCRIPTOR>()
            && desc.MaximumTransferLength > 0
        {
            Some(desc.MaximumTransferLength)
        } else {
            None
        }
    }

    pub(super) fn open<F>(
        target: &DriveInfo,
        opts: DirectOpenOptions,
        on_event: &mut F,
    ) -> Result<DirectBlockDevice>
    where
        F: FnMut(FlashEvent),
    {
        let cfa_active = is_cfa_enabled();

        on_event(FlashEvent::Stage {
            stage: FlashStage::LockingTarget,
            detail: Some(format!(
                "Disabling automount and locking {}",
                target.device_path
            )),
        });

        let automount_guard = AutomountGuard::disable()?;

        let path_w = to_wide_null(&target.device_path);
        // SAFETY: Valid null-terminated UTF-16 physical drive path (`\\.\PhysicalDriveN`).
        let probe_raw = unsafe {
            CreateFileW(
                path_w.as_ptr(),
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                null(),
                OPEN_EXISTING,
                0,
                null_mut(),
            )
        };
        let disk_num = if let Some(probe) = OwnedHandle::from_raw(probe_raw) {
            query_device_number(probe.raw()).or_else(|| parse_disk_number(target))
        } else {
            parse_disk_number(target)
        }
        .ok_or_else(|| InstxError::InvalidArgument {
            reason: format!("unable to resolve disk number for '{}'", target.device_path),
        })?;

        let locked_volumes = quiesce_target_volumes(disk_num)?;

        // SAFETY: Valid null-terminated UTF-16 physical drive path with unbuffered direct I/O flags.
        let disk_raw = unsafe {
            CreateFileW(
                path_w.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                null(),
                OPEN_EXISTING,
                FILE_FLAG_NO_BUFFERING | FILE_FLAG_WRITE_THROUGH,
                null_mut(),
            )
        };
        let disk_handle = if disk_raw == INVALID_HANDLE_VALUE {
            return Err(map_write_error(std::io::Error::last_os_error(), cfa_active));
        } else {
            OwnedHandle(disk_raw)
        };

        clear_disk_attributes_and_layout(disk_handle.raw(), opts.clear_layout)?;

        let (logical_sec, _physical_sec) = query_access_alignment(disk_handle.raw());
        let sector_size = (logical_sec.max(target.logical_sector_size).max(512)) as usize;
        let max_transfer = query_max_transfer_length(disk_handle.raw());
        let chunk_size = compute_transfer_size(max_transfer, sector_size as u32);

        Ok(DirectBlockDevice {
            inner: PlatformDevice {
                disk_handle,
                locked_volumes,
                automount_guard,
                cfa_active,
            },
            sector_size,
            chunk_size,
            size_bytes: target.size_bytes,
        })
    }

    impl PlatformDevice {
        pub(super) fn seek_to(&mut self, offset: u64) -> Result<()> {
            let dist = i64::try_from(offset).map_err(|_| InstxError::InvalidLayout {
                reason: "seek offset overflows i64".to_owned(),
            })?;
            let mut new_pos = 0i64;
            // SAFETY: `self.disk_handle` is an open Win32 file/disk handle.
            let ok =
                unsafe { SetFilePointerEx(self.disk_handle.raw(), dist, &mut new_pos, FILE_BEGIN) };
            if ok == 0 {
                Err(InstxError::Io(std::io::Error::last_os_error()))
            } else {
                Ok(())
            }
        }

        pub(super) fn write_all(&mut self, data: &[u8]) -> Result<()> {
            let mut offset = 0usize;
            while offset < data.len() {
                let chunk = &data[offset..];
                let to_write = u32::try_from(chunk.len()).unwrap_or(u32::MAX);
                let mut written = 0u32;
                // SAFETY: `chunk` is valid for `to_write` bytes; handle is synchronous.
                let ok = unsafe {
                    WriteFile(
                        self.disk_handle.raw(),
                        chunk.as_ptr(),
                        to_write,
                        &mut written,
                        null_mut(),
                    )
                };
                if ok == 0 {
                    return Err(map_write_error(
                        std::io::Error::last_os_error(),
                        self.cfa_active,
                    ));
                }
                if written == 0 {
                    return Err(InstxError::Io(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "WriteFile wrote 0 bytes",
                    )));
                }
                offset += written as usize;
            }
            Ok(())
        }

        pub(super) fn read_exact(&mut self, dst: &mut [u8]) -> Result<()> {
            let mut offset = 0usize;
            while offset < dst.len() {
                let remaining = &mut dst[offset..];
                let to_read = u32::try_from(remaining.len()).unwrap_or(u32::MAX);
                let mut read = 0u32;
                // SAFETY: `remaining` is valid for `to_read` bytes; handle is synchronous.
                let ok = unsafe {
                    ReadFile(
                        self.disk_handle.raw(),
                        remaining.as_mut_ptr(),
                        to_read,
                        &mut read,
                        null_mut(),
                    )
                };
                if ok == 0 {
                    return Err(InstxError::Io(std::io::Error::last_os_error()));
                }
                if read == 0 {
                    return Err(InstxError::Io(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "ReadFile reached unexpected EOF",
                    )));
                }
                offset += read as usize;
            }
            Ok(())
        }

        pub(super) fn flush(&mut self) -> Result<()> {
            // SAFETY: `disk_handle` is an open synchronous disk handle.
            if unsafe { FlushFileBuffers(self.disk_handle.raw()) } == 0 {
                return Err(InstxError::Io(std::io::Error::last_os_error()));
            }
            Ok(())
        }

        pub(super) fn flush_and_invalidate_cache(&mut self) -> Result<()> {
            self.flush()
        }

        pub(super) fn finish(
            mut self,
            update_partition_table: bool,
            bring_existing_volumes_online: bool,
        ) -> Result<()> {
            if bring_existing_volumes_online {
                for vol in &self.locked_volumes {
                    let mut ret = 0u32;
                    // SAFETY: Re-online previously offlined volume before unlocking.
                    unsafe {
                        DeviceIoControl(
                            vol.raw(),
                            IOCTL_VOLUME_ONLINE,
                            null(),
                            0,
                            null_mut(),
                            0,
                            &mut ret,
                            null_mut(),
                        );
                    }
                }
            }

            self.locked_volumes.clear();
            self.automount_guard.restore_now();

            if update_partition_table {
                let mut upd_ret = 0u32;
                // SAFETY: `disk_handle` is still open; notify storage stack of partition table.
                unsafe {
                    DeviceIoControl(
                        self.disk_handle.raw(),
                        IOCTL_DISK_UPDATE_PROPERTIES,
                        null(),
                        0,
                        null_mut(),
                        0,
                        &mut upd_ret,
                        null_mut(),
                    );
                }
            }

            Ok(())
        }
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use std::ffi::CString;
    use std::os::fd::RawFd;

    use super::*;
    use crate::drives::linux::collect_mount_points_for_device;
    use crate::protocol::FlashStage;

    const BLKRRPART: libc::c_ulong = 0x125f;
    const BLKFLSBUF: libc::c_ulong = 0x1261;

    struct OwnedFd(RawFd);

    impl Drop for OwnedFd {
        fn drop(&mut self) {
            if self.0 >= 0 {
                // SAFETY: `self.0` is an exclusively owned file descriptor.
                unsafe {
                    libc::close(self.0);
                }
            }
        }
    }

    pub(super) struct PlatformDevice {
        fd: OwnedFd,
    }

    fn unmount_target_partitions(dev_id: &str) -> Result<()> {
        let mut mounts = collect_mount_points_for_device(dev_id);
        mounts.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));

        for mp in mounts {
            let c_mp = CString::new(mp.as_str()).map_err(|_| InstxError::InvalidArgument {
                reason: format!("mount point contains interior NUL byte: '{mp}'"),
            })?;
            // SAFETY: `c_mp` is a valid NUL-terminated C string.
            let rc = unsafe { libc::umount2(c_mp.as_ptr(), 0) };
            if rc != 0 {
                return Err(InstxError::Io(std::io::Error::last_os_error()));
            }
        }
        Ok(())
    }

    pub(super) fn open<F>(
        target: &DriveInfo,
        _opts: DirectOpenOptions,
        on_event: &mut F,
    ) -> Result<DirectBlockDevice>
    where
        F: FnMut(FlashEvent),
    {
        on_event(FlashEvent::Stage {
            stage: FlashStage::Unmounting,
            detail: Some(format!("Unmounting partitions on {}", target.device_path)),
        });
        unmount_target_partitions(&target.id)?;

        let c_dev =
            CString::new(target.device_path.as_str()).map_err(|_| InstxError::InvalidArgument {
                reason: "target device path contains interior NUL byte".to_owned(),
            })?;
        // SAFETY: `c_dev` is a valid NUL-terminated C string.
        let raw_fd =
            unsafe { libc::open(c_dev.as_ptr(), libc::O_RDWR | libc::O_DIRECT | libc::O_EXCL) };
        if raw_fd < 0 {
            return Err(InstxError::Io(std::io::Error::last_os_error()));
        }
        let fd = OwnedFd(raw_fd);

        let sector_size = target.logical_sector_size.max(512) as usize;
        let chunk_size = compute_transfer_size(None, sector_size as u32);

        Ok(DirectBlockDevice {
            inner: PlatformDevice { fd },
            sector_size,
            chunk_size,
            size_bytes: target.size_bytes,
        })
    }

    impl PlatformDevice {
        pub(super) fn seek_to(&mut self, offset: u64) -> Result<()> {
            let off = libc::off_t::try_from(offset).map_err(|_| InstxError::InvalidLayout {
                reason: "seek offset overflows off_t".to_owned(),
            })?;
            // SAFETY: `self.fd.0` is an open block device descriptor.
            let rc = unsafe { libc::lseek(self.fd.0, off, libc::SEEK_SET) };
            if rc < 0 {
                Err(InstxError::Io(std::io::Error::last_os_error()))
            } else {
                Ok(())
            }
        }

        pub(super) fn write_all(&mut self, data: &[u8]) -> Result<()> {
            let mut offset = 0usize;
            while offset < data.len() {
                let chunk = &data[offset..];
                // SAFETY: `chunk` points to valid `AlignedBuf` memory.
                let rc = unsafe { libc::write(self.fd.0, chunk.as_ptr().cast(), chunk.len()) };
                if rc < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(InstxError::Io(err));
                }
                if rc == 0 {
                    return Err(InstxError::Io(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "write(2) wrote 0 bytes",
                    )));
                }
                offset += rc as usize;
            }
            Ok(())
        }

        pub(super) fn read_exact(&mut self, dst: &mut [u8]) -> Result<()> {
            let mut offset = 0usize;
            while offset < dst.len() {
                let remaining = &mut dst[offset..];
                // SAFETY: `remaining` points to valid `AlignedBuf` memory.
                let rc = unsafe {
                    libc::read(self.fd.0, remaining.as_mut_ptr().cast(), remaining.len())
                };
                if rc < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(InstxError::Io(err));
                }
                if rc == 0 {
                    return Err(InstxError::Io(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "read(2) reached unexpected EOF",
                    )));
                }
                offset += rc as usize;
            }
            Ok(())
        }

        pub(super) fn flush(&mut self) -> Result<()> {
            // SAFETY: `self.fd.0` is an open block device descriptor.
            if unsafe { libc::fsync(self.fd.0) } != 0 {
                return Err(InstxError::Io(std::io::Error::last_os_error()));
            }
            Ok(())
        }

        pub(super) fn flush_and_invalidate_cache(&mut self) -> Result<()> {
            self.flush()?;
            // SAFETY: `BLKFLSBUF` flushes kernel block cache for `self.fd.0`.
            if unsafe { libc::ioctl(self.fd.0, BLKFLSBUF as _) } != 0 {
                return Err(InstxError::Io(std::io::Error::last_os_error()));
            }
            Ok(())
        }

        pub(super) fn finish(
            mut self,
            update_partition_table: bool,
            _bring_existing_volumes_online: bool,
        ) -> Result<()> {
            self.flush()?;
            if update_partition_table {
                // SAFETY: Inform kernel to re-read partition table on completion.
                unsafe {
                    libc::ioctl(self.fd.0, BLKRRPART as _);
                }
            }
            Ok(())
        }
    }
}

#[cfg(not(any(target_os = "windows", target_os = "linux")))]
mod platform {
    use super::*;

    pub(super) struct PlatformDevice;

    pub(super) fn open<F>(
        _target: &DriveInfo,
        _opts: DirectOpenOptions,
        _on_event: &mut F,
    ) -> Result<DirectBlockDevice>
    where
        F: FnMut(FlashEvent),
    {
        Err(InstxError::UnsupportedFormat {
            detail: "raw block direct I/O is only supported on Windows and Linux x64".to_owned(),
        })
    }

    impl PlatformDevice {
        pub(super) fn seek_to(&mut self, _offset: u64) -> Result<()> {
            unreachable!()
        }
        pub(super) fn write_all(&mut self, _data: &[u8]) -> Result<()> {
            unreachable!()
        }
        pub(super) fn read_exact(&mut self, _dst: &mut [u8]) -> Result<()> {
            unreachable!()
        }
        pub(super) fn flush(&mut self) -> Result<()> {
            unreachable!()
        }
        pub(super) fn flush_and_invalidate_cache(&mut self) -> Result<()> {
            unreachable!()
        }
        pub(super) fn finish(
            self,
            _update_partition_table: bool,
            _bring_existing_volumes_online: bool,
        ) -> Result<()> {
            unreachable!()
        }
    }
}
