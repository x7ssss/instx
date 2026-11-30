use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::ffi::OsStr;
use std::fs;
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr::{self, null, null_mut};

use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
    SetupDiDestroyDeviceInfoList, SetupDiEnumDeviceInterfaces, SetupDiGetClassDevsW,
    SetupDiGetDeviceInterfaceDetailW, DIGCF_DEVICEINTERFACE, DIGCF_PRESENT, HDEVINFO,
    SP_DEVICE_INTERFACE_DATA, SP_DEVICE_INTERFACE_DETAIL_DATA_W,
};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_ACCESS_DENIED, ERROR_INSUFFICIENT_BUFFER, ERROR_MORE_DATA,
    ERROR_NO_MORE_ITEMS, GENERIC_READ, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    BusType1394, BusTypeAta, BusTypeAtapi, BusTypeFibre, BusTypeFileBackedVirtual, BusTypeMmc,
    BusTypeNvme, BusTypeRAID, BusTypeSas, BusTypeSata, BusTypeScsi, BusTypeSd, BusTypeSpaces,
    BusTypeUsb, BusTypeVirtual, BusTypeiScsi, CreateFileW, FindFirstVolumeW, FindNextVolumeW,
    FindVolumeClose, GetVolumeNameForVolumeMountPointW, GetVolumePathNameW,
    GetVolumePathNamesForVolumeNameW, FILE_READ_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE,
    IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, OPEN_EXISTING, STORAGE_BUS_TYPE,
};
use windows_sys::Win32::System::Ioctl::{
    PropertyStandardQuery, StorageAccessAlignmentProperty, StorageDeviceProperty, DISK_EXTENT,
    DISK_GEOMETRY_EX, GET_LENGTH_INFORMATION, GUID_DEVINTERFACE_DISK,
    IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, IOCTL_DISK_GET_LENGTH_INFO, IOCTL_STORAGE_GET_DEVICE_NUMBER,
    IOCTL_STORAGE_QUERY_PROPERTY, STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR, STORAGE_DEVICE_DESCRIPTOR,
    STORAGE_DEVICE_NUMBER, STORAGE_PROPERTY_QUERY, VOLUME_DISK_EXTENTS,
};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ, REG_DWORD,
    REG_MULTI_SZ,
};
use windows_sys::Win32::System::RestartManager::{
    RmEndSession, RmGetList, RmRegisterResources, RmStartSession, CCH_RM_SESSION_KEY,
    RM_PROCESS_INFO,
};
use windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;
use windows_sys::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows_sys::Win32::System::IO::DeviceIoControl;

use crate::drives::{BusType, DriveInfo};
use crate::error::{InstxError, Result};

pub(crate) struct OwnedHandle(pub(crate) HANDLE);

impl OwnedHandle {
    pub(crate) fn from_raw(handle: HANDLE) -> Option<Self> {
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            None
        } else {
            Some(Self(handle))
        }
    }
    fn open_device_query(path_w: &[u16]) -> Option<Self> {
        // Try read-attributes first (works unprivileged for volume & storage metadata),
        // then fall back to 0 access or GENERIC_READ if needed.
        for access in [FILE_READ_ATTRIBUTES, 0u32, GENERIC_READ] {
            // SAFETY: `path_w` is null-terminated UTF-16.
            let h = unsafe {
                CreateFileW(
                    path_w.as_ptr(),
                    access,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    null(),
                    OPEN_EXISTING,
                    0,
                    null_mut(),
                )
            };
            if h != INVALID_HANDLE_VALUE {
                return Some(Self(h));
            }
        }
        None
    }

    fn open_for_length(path_w: &[u16]) -> Option<Self> {
        // `IOCTL_DISK_GET_LENGTH_INFO` may require GENERIC_READ if elevated, while
        // `IOCTL_DISK_GET_DRIVE_GEOMETRY_EX` works with `FILE_READ_ATTRIBUTES` / `0`.
        for access in [GENERIC_READ, FILE_READ_ATTRIBUTES, 0u32] {
            // SAFETY: `path_w` is null-terminated UTF-16.
            let h = unsafe {
                CreateFileW(
                    path_w.as_ptr(),
                    access,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    null(),
                    OPEN_EXISTING,
                    0,
                    null_mut(),
                )
            };
            if h != INVALID_HANDLE_VALUE {
                return Some(Self(h));
            }
            let err = unsafe { GetLastError() };
            if err != ERROR_ACCESS_DENIED {
                break;
            }
        }
        None
    }

    #[inline]
    pub(crate) fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: `self.0` is an open Win32 handle owned exclusively by this wrapper.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

struct OwnedVolumeFindHandle(HANDLE);

impl Drop for OwnedVolumeFindHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: `self.0` was returned by `FindFirstVolumeW`.
            unsafe {
                FindVolumeClose(self.0);
            }
        }
    }
}

struct OwnedDevInfo(HDEVINFO);

impl Drop for OwnedDevInfo {
    fn drop(&mut self) {
        if self.0 != 0 && self.0 != INVALID_HANDLE_VALUE as isize {
            // SAFETY: `self.0` was returned by `SetupDiGetClassDevsW`.
            unsafe {
                SetupDiDestroyDeviceInfoList(self.0);
            }
        }
    }
}

struct OwnedRegKey(HKEY);

impl Drop for OwnedRegKey {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was opened by `RegOpenKeyExW`.
            unsafe {
                RegCloseKey(self.0);
            }
        }
    }
}

pub(crate) fn to_wide_null(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

fn wide_slice_to_string(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

fn parse_multi_sz(buf: &[u16]) -> Vec<String> {
    let mut out = Vec::new();
    let mut idx = 0;
    while idx < buf.len() {
        let len = buf[idx..]
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(buf.len() - idx);
        if len == 0 {
            break;
        }
        out.push(String::from_utf16_lossy(&buf[idx..idx + len]));
        idx += len + 1;
    }
    out
}

fn query_volume_disk_extents(handle: HANDLE) -> Vec<u32> {
    let mut buf = vec![0u8; 256];
    loop {
        let mut returned = 0u32;
        // SAFETY: `handle` is open; `buf` is at least `size_of::<VOLUME_DISK_EXTENTS>()` bytes.
        let ok = unsafe {
            DeviceIoControl(
                handle,
                IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS,
                null(),
                0,
                buf.as_mut_ptr().cast(),
                buf.len() as u32,
                &mut returned,
                null_mut(),
            )
        };

        if ok != 0 {
            if (returned as usize) < std::mem::offset_of!(VOLUME_DISK_EXTENTS, Extents) {
                return Vec::new();
            }
            // SAFETY: Buffer was populated by `IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS`.
            let header = unsafe { &*(buf.as_ptr().cast::<VOLUME_DISK_EXTENTS>()) };
            let count = header.NumberOfDiskExtents as usize;
            let header_offset = std::mem::offset_of!(VOLUME_DISK_EXTENTS, Extents);
            let max_fitting =
                (returned as usize).saturating_sub(header_offset) / size_of::<DISK_EXTENT>();
            let actual = count.min(max_fitting);

            let mut disks = Vec::with_capacity(actual);
            for i in 0..actual {
                let offset = header_offset + i * size_of::<DISK_EXTENT>();
                // SAFETY: `offset + size_of::<DISK_EXTENT>() <= returned <= buf.len()`.
                let extent =
                    unsafe { ptr::read_unaligned(buf.as_ptr().add(offset).cast::<DISK_EXTENT>()) };
                disks.push(extent.DiskNumber);
            }
            return disks;
        }

        // SAFETY: Querying thread-local last error.
        let err = unsafe { GetLastError() };
        if err == ERROR_MORE_DATA && buf.len() >= size_of::<VOLUME_DISK_EXTENTS>() {
            // SAFETY: When `ERROR_MORE_DATA` is returned, `NumberOfDiskExtents` indicates total extents.
            let count =
                unsafe { (*(buf.as_ptr().cast::<VOLUME_DISK_EXTENTS>())).NumberOfDiskExtents }
                    as usize;
            let needed = std::mem::offset_of!(VOLUME_DISK_EXTENTS, Extents)
                + count.saturating_mul(size_of::<DISK_EXTENT>());
            if needed > buf.len() && needed <= 1024 * 1024 {
                buf.resize(needed, 0);
                continue;
            }
        }
        return Vec::new();
    }
}

fn query_volume_mount_points(volume_name_w: &[u16]) -> Vec<String> {
    let mut buf = vec![0u16; 512];
    loop {
        let mut needed = 0u32;
        // SAFETY: `volume_name_w` is null-terminated UTF-16 (`\\?\Volume{...}\`).
        let ok = unsafe {
            GetVolumePathNamesForVolumeNameW(
                volume_name_w.as_ptr(),
                buf.as_mut_ptr(),
                buf.len() as u32,
                &mut needed,
            )
        };
        if ok != 0 {
            return parse_multi_sz(&buf);
        }
        // SAFETY: Querying thread-local last error.
        let err = unsafe { GetLastError() };
        if err == ERROR_MORE_DATA && (needed as usize) > buf.len() {
            buf.resize(needed as usize, 0);
            continue;
        }
        return Vec::new();
    }
}

fn disk_numbers_for_path(path: &str) -> Vec<u32> {
    let path_w = to_wide_null(path);
    let mut vol_root = vec![0u16; 260];
    // SAFETY: `path_w` is null-terminated UTF-16.
    let ok = unsafe {
        GetVolumePathNameW(
            path_w.as_ptr(),
            vol_root.as_mut_ptr(),
            vol_root.len() as u32,
        )
    };
    if ok == 0 {
        return Vec::new();
    }

    let mut vol_guid = vec![0u16; 64];
    // SAFETY: `vol_root` is null-terminated UTF-16 returned by `GetVolumePathNameW`.
    let guid_ok = unsafe {
        GetVolumeNameForVolumeMountPointW(
            vol_root.as_ptr(),
            vol_guid.as_mut_ptr(),
            vol_guid.len() as u32,
        )
    };

    if guid_ok != 0 {
        let guid_str = wide_slice_to_string(&vol_guid);
        let trimmed = guid_str.trim_end_matches('\\');
        if let Some(handle) = OwnedHandle::open_device_query(&to_wide_null(trimmed)) {
            return query_volume_disk_extents(handle.raw());
        }
    }

    // Fallback: open `\\.\X:` directly if volume GUID resolution failed.
    let root_str = wide_slice_to_string(&vol_root);
    let trimmed = root_str.trim_end_matches('\\');
    if trimmed.len() == 2 && trimmed.ends_with(':') {
        let dev = format!(r"\\.\{trimmed}");
        if let Some(handle) = OwnedHandle::open_device_query(&to_wide_null(&dev)) {
            return query_volume_disk_extents(handle.raw());
        }
    }

    Vec::new()
}

pub(crate) fn read_registry_dword(subkey: &str, value_name: &str) -> Option<u32> {
    let subkey_w = to_wide_null(subkey);
    let value_w = to_wide_null(value_name);
    let mut hkey: HKEY = null_mut();

    // SAFETY: Valid null-terminated UTF-16 subkey under `HKEY_LOCAL_MACHINE`.
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            subkey_w.as_ptr(),
            0,
            KEY_READ,
            &mut hkey,
        )
    };
    if status != 0 || hkey.is_null() {
        return None;
    }
    let _key_guard = OwnedRegKey(hkey);

    let mut reg_type = 0u32;
    let mut val = 0u32;
    let mut byte_len = size_of::<u32>() as u32;
    // SAFETY: `val` is a 4-byte aligned `u32` matching `REG_DWORD`.
    let read_status = unsafe {
        RegQueryValueExW(
            hkey,
            value_w.as_ptr(),
            null(),
            &mut reg_type,
            (&raw mut val).cast(),
            &mut byte_len,
        )
    };
    if read_status == 0 && reg_type == REG_DWORD && byte_len as usize == size_of::<u32>() {
        Some(val)
    } else {
        None
    }
}

pub(crate) fn enumerate_volume_guids_for_disk(target_disk_num: u32) -> Vec<String> {
    let mut guids = Vec::new();
    let mut vol_buf = vec![0u16; 260];
    // SAFETY: `vol_buf` is a mutable UTF-16 buffer of length 260.
    let find_handle = unsafe { FindFirstVolumeW(vol_buf.as_mut_ptr(), vol_buf.len() as u32) };
    if find_handle == INVALID_HANDLE_VALUE {
        return guids;
    }
    let _find_guard = OwnedVolumeFindHandle(find_handle);

    loop {
        let vol_name = wide_slice_to_string(&vol_buf);
        let dev_path = vol_name.trim_end_matches('\\');
        if let Some(handle) = OwnedHandle::open_device_query(&to_wide_null(dev_path)) {
            let disks = query_volume_disk_extents(handle.raw());
            if disks.contains(&target_disk_num) {
                guids.push(dev_path.to_owned());
            }
        }

        vol_buf.fill(0);
        // SAFETY: `find_handle` is active and `vol_buf` has capacity 260.
        let next_ok =
            unsafe { FindNextVolumeW(find_handle, vol_buf.as_mut_ptr(), vol_buf.len() as u32) };
        if next_ok == 0 {
            break;
        }
    }

    guids
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BlockingProcess {
    pub(crate) pid: u32,
    pub(crate) name: String,
}

/// Returns all mounted drive letters/folder paths (e.g. `E:\`) for a trimmed
/// volume GUID path (`\\?\Volume{GUID}`).
pub(crate) fn mount_points_for_volume_guid(vol_guid_no_slash: &str) -> Vec<String> {
    let trimmed = vol_guid_no_slash.trim_end_matches('\\');
    if trimmed.is_empty() {
        return Vec::new();
    }
    let with_slash = format!("{trimmed}\\");
    query_volume_mount_points(&to_wide_null(&with_slash))
}

fn collect_candidate_open_paths(roots: &[String], max_paths: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut queue: VecDeque<(PathBuf, usize)> = VecDeque::new();

    for root in roots {
        if out.len() >= max_paths {
            break;
        }
        out.push(root.clone());
        queue.push_back((PathBuf::from(root), 0));
    }

    while let Some((dir, depth)) = queue.pop_front() {
        if out.len() >= max_paths || depth >= 2 {
            continue;
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            if out.len() >= max_paths {
                break;
            }
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            // Never traverse reparse points or directory junctions on arbitrary USB media.
            if ft.is_symlink() {
                continue;
            }
            let path = entry.path();
            out.push(path.to_string_lossy().into_owned());
            if ft.is_dir() && depth + 1 < 2 {
                queue.push_back((path, depth + 1));
            }
        }
    }

    out
}

fn process_image_basename(pid: u32) -> Option<String> {
    // SAFETY: Valid Win32 access flag and PID query; handle closed by `OwnedHandle`.
    let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    let handle = OwnedHandle::from_raw(raw)?;
    let mut buf = vec![0u16; 512];
    let mut len = buf.len() as u32;
    // SAFETY: `handle` is valid and `buf` has capacity `len`.
    let ok = unsafe { QueryFullProcessImageNameW(handle.raw(), 0, buf.as_mut_ptr(), &mut len) };
    if ok == 0 || len == 0 {
        return None;
    }
    let slice = &buf[..(len as usize).min(buf.len())];
    let full = String::from_utf16_lossy(slice);
    let base = full
        .rsplit(['\\', '/'])
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    Some(base.to_owned())
}

struct RmSessionGuard(u32);

impl Drop for RmSessionGuard {
    fn drop(&mut self) {
        // SAFETY: `self.0` was opened by `RmStartSession`.
        unsafe {
            RmEndSession(self.0);
        }
    }
}

pub(crate) fn query_blocking_processes_for_paths(paths: &[String]) -> Vec<BlockingProcess> {
    if paths.is_empty() {
        return Vec::new();
    }

    let mut session = 0u32;
    let mut session_key = [0u16; (CCH_RM_SESSION_KEY as usize) + 1];
    // SAFETY: Output pointers refer to stack buffers of the exact sizes required by Restart Manager.
    let start_rc = unsafe { RmStartSession(&mut session, 0, session_key.as_mut_ptr()) };
    if start_rc != 0 {
        return Vec::new();
    }
    let _guard = RmSessionGuard(session);

    let register = |slice: &[String]| -> u32 {
        let wide_paths: Vec<Vec<u16>> = slice.iter().map(|p| to_wide_null(p)).collect();
        let ptrs: Vec<*const u16> = wide_paths.iter().map(|w| w.as_ptr()).collect();
        // SAFETY: `ptrs` points into `wide_paths` kept alive across this synchronous call.
        unsafe {
            RmRegisterResources(
                session,
                ptrs.len() as u32,
                ptrs.as_ptr(),
                0,
                null(),
                0,
                null(),
            )
        }
    };

    if register(paths) != 0 {
        let files_only: Vec<String> = paths
            .iter()
            .filter(|p| Path::new(p).is_file())
            .cloned()
            .collect();
        if files_only.is_empty() || register(&files_only) != 0 {
            return Vec::new();
        }
    }

    let mut needed = 0u32;
    let mut reboot_reasons = 0u32;
    let mut info_buf: Vec<RM_PROCESS_INFO> = Vec::new();

    for _ in 0..4 {
        let (ptr, cap) = if info_buf.is_empty() {
            (null_mut(), 0u32)
        } else {
            (info_buf.as_mut_ptr(), info_buf.len() as u32)
        };
        let mut count = cap;
        // SAFETY: Output pointers valid for `cap` entries of `RM_PROCESS_INFO`.
        let rc = unsafe { RmGetList(session, &mut needed, &mut count, ptr, &mut reboot_reasons) };
        if rc == 0 {
            let valid_len = (count as usize).min(info_buf.len());
            let self_pid = std::process::id();
            let mut by_pid: BTreeMap<u32, BlockingProcess> = BTreeMap::new();
            for item in &info_buf[..valid_len] {
                let pid = item.Process.dwProcessId;
                if pid == 0 || pid == self_pid {
                    continue;
                }
                let app_name = wide_slice_to_string(&item.strAppName);
                let name = process_image_basename(pid)
                    .or_else(|| (!app_name.trim().is_empty()).then_some(app_name))
                    .unwrap_or_else(|| format!("PID {pid}"));
                by_pid.entry(pid).or_insert(BlockingProcess { pid, name });
            }
            let mut out: Vec<BlockingProcess> = by_pid.into_values().collect();
            out.sort_by(|a, b| {
                a.name
                    .to_ascii_lowercase()
                    .cmp(&b.name.to_ascii_lowercase())
                    .then_with(|| a.pid.cmp(&b.pid))
            });
            return out;
        }
        if rc == ERROR_MORE_DATA && needed > 0 {
            info_buf.resize(needed as usize + 4, RM_PROCESS_INFO::default());
            continue;
        }
        break;
    }

    Vec::new()
}

pub(crate) fn query_blocking_processes_for_volume(vol_guid_no_slash: &str) -> Vec<BlockingProcess> {
    let mounts = mount_points_for_volume_guid(vol_guid_no_slash);
    if mounts.is_empty() {
        return Vec::new();
    }
    let candidates = collect_candidate_open_paths(&mounts, 64);
    query_blocking_processes_for_paths(&candidates)
}

pub(crate) fn format_blocking_process_hint(processes: &[BlockingProcess]) -> Option<String> {
    if processes.is_empty() {
        return None;
    }
    let shown: Vec<String> = processes
        .iter()
        .take(4)
        .map(|p| format!("{} (PID {})", p.name, p.pid))
        .collect();
    let suffix = if processes.len() > 4 { ", ..." } else { "" };
    Some(format!("Close {}{} and retry.", shown.join(", "), suffix))
}

fn read_registry_multi_sz(subkey: &str, value_name: &str) -> Vec<String> {
    let subkey_w = to_wide_null(subkey);
    let value_w = to_wide_null(value_name);
    let mut hkey: HKEY = null_mut();

    // SAFETY: Valid null-terminated UTF-16 subkey under `HKEY_LOCAL_MACHINE`.
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            subkey_w.as_ptr(),
            0,
            KEY_READ,
            &mut hkey,
        )
    };
    if status != 0 || hkey.is_null() {
        return Vec::new();
    }
    let _key_guard = OwnedRegKey(hkey);

    let mut reg_type = 0u32;
    let mut byte_len = 0u32;
    // SAFETY: Query required buffer size first.
    let size_status = unsafe {
        RegQueryValueExW(
            hkey,
            value_w.as_ptr(),
            null(),
            &mut reg_type,
            null_mut(),
            &mut byte_len,
        )
    };
    if size_status != 0 || reg_type != REG_MULTI_SZ || byte_len == 0 {
        return Vec::new();
    }

    let u16_len = (byte_len as usize).div_ceil(2) + 2;
    let mut buf = vec![0u16; u16_len];
    let mut actual_bytes = (buf.len() * 2) as u32;
    // SAFETY: `buf` is large enough for `actual_bytes` UTF-16 units.
    let read_status = unsafe {
        RegQueryValueExW(
            hkey,
            value_w.as_ptr(),
            null(),
            &mut reg_type,
            buf.as_mut_ptr().cast(),
            &mut actual_bytes,
        )
    };
    if read_status != 0 || reg_type != REG_MULTI_SZ {
        return Vec::new();
    }

    let chars = (actual_bytes as usize) / 2;
    parse_multi_sz(&buf[..chars.min(buf.len())])
}

fn parse_paging_file_path(raw_entry: &str) -> Option<String> {
    let trimmed = raw_entry.trim();
    if trimmed.is_empty() {
        return None;
    }

    // `PagingFiles` entries look like `C:\pagefile.sys 0 0` or `?:\pagefile.sys`.
    // `ExistingPageFiles` entries look like `\??\C:\pagefile.sys`.
    let without_nt_prefix = trimmed.strip_prefix(r"\??\").unwrap_or(trimmed);
    let mut path_part = without_nt_prefix;

    // Strip optional trailing `<min_mb> <max_mb>` integers in `PagingFiles`.
    let parts: Vec<&str> = without_nt_prefix.rsplitn(3, char::is_whitespace).collect();
    if parts.len() == 3
        && parts[0].bytes().all(|b| b.is_ascii_digit())
        && parts[1].bytes().all(|b| b.is_ascii_digit())
    {
        path_part = parts[2].trim();
    }

    if path_part.starts_with("?:") || path_part.is_empty() {
        return None;
    }

    Some(path_part.to_owned())
}

struct VolumeMap {
    mount_points_by_disk: BTreeMap<u32, BTreeSet<String>>,
    system_disks: HashSet<u32>,
}

fn collect_volume_and_system_map() -> VolumeMap {
    let mut mount_points_by_disk: BTreeMap<u32, BTreeSet<String>> = BTreeMap::new();
    let mut system_disks: HashSet<u32> = HashSet::new();

    // 1. Enumerate all mounted volumes and map their mount points to DiskNumbers.
    let mut vol_buf = vec![0u16; 260];
    // SAFETY: `vol_buf` is a mutable UTF-16 buffer of length 260.
    let find_handle = unsafe { FindFirstVolumeW(vol_buf.as_mut_ptr(), vol_buf.len() as u32) };
    if find_handle != INVALID_HANDLE_VALUE {
        let _find_guard = OwnedVolumeFindHandle(find_handle);
        loop {
            let vol_name = wide_slice_to_string(&vol_buf);
            let mounts = query_volume_mount_points(&vol_buf);

            // `CreateFileW` opens the volume device itself when the trailing backslash is stripped.
            let dev_path = vol_name.trim_end_matches('\\');
            if let Some(handle) = OwnedHandle::open_device_query(&to_wide_null(dev_path)) {
                let disks = query_volume_disk_extents(handle.raw());
                for disk_num in disks {
                    let entry = mount_points_by_disk.entry(disk_num).or_default();
                    for mp in &mounts {
                        entry.insert(mp.clone());
                    }
                }
            }

            vol_buf.fill(0);
            // SAFETY: `find_handle` is active and `vol_buf` has capacity 260.
            let next_ok =
                unsafe { FindNextVolumeW(find_handle, vol_buf.as_mut_ptr(), vol_buf.len() as u32) };
            if next_ok == 0 {
                break;
            }
        }
    }

    // 2. Resolve `%SystemRoot%` backing disk(s) via `GetSystemWindowsDirectoryW`.
    let mut sys_win_buf = vec![0u16; 260];
    // SAFETY: `sys_win_buf` has capacity 260 UTF-16 code units.
    let len =
        unsafe { GetSystemWindowsDirectoryW(sys_win_buf.as_mut_ptr(), sys_win_buf.len() as u32) };
    if len > 0 {
        let sys_win_path = if (len as usize) < sys_win_buf.len() {
            String::from_utf16_lossy(&sys_win_buf[..len as usize])
        } else {
            let mut larger = vec![0u16; len as usize + 1];
            let len2 =
                unsafe { GetSystemWindowsDirectoryW(larger.as_mut_ptr(), larger.len() as u32) };
            String::from_utf16_lossy(&larger[..len2 as usize])
        };
        for disk_num in disk_numbers_for_path(&sys_win_path) {
            system_disks.insert(disk_num);
        }
    }

    // Also resolve `%SystemDrive%` as defense-in-depth.
    if let Some(sys_drive) = std::env::var_os("SystemDrive") {
        let mut s = sys_drive.to_string_lossy().into_owned();
        if !s.ends_with('\\') {
            s.push('\\');
        }
        for disk_num in disk_numbers_for_path(&s) {
            system_disks.insert(disk_num);
        }
    }

    // 3. Resolve active pagefile backing disk(s) from the registry.
    const MEM_MGMT_KEY: &str =
        r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management";
    for value_name in ["PagingFiles", "ExistingPageFiles"] {
        for raw_entry in read_registry_multi_sz(MEM_MGMT_KEY, value_name) {
            if let Some(pagefile_path) = parse_paging_file_path(&raw_entry) {
                for disk_num in disk_numbers_for_path(&pagefile_path) {
                    system_disks.insert(disk_num);
                }
            }
        }
    }

    VolumeMap {
        mount_points_by_disk,
        system_disks,
    }
}

#[allow(non_upper_case_globals)]
fn map_bus_type(raw: STORAGE_BUS_TYPE) -> BusType {
    match raw {
        BusTypeUsb => BusType::Usb,
        BusTypeSd | BusTypeMmc => BusType::Mmc,
        BusTypeNvme => BusType::Nvme,
        BusTypeSata | BusTypeAta | BusTypeAtapi => BusType::Sata,
        BusTypeSas => BusType::Sas,
        BusTypeScsi | BusTypeFibre | BusType1394 | BusTypeiScsi | BusTypeRAID => BusType::Scsi,
        BusTypeVirtual | BusTypeFileBackedVirtual | BusTypeSpaces => BusType::Virtual,
        _ => BusType::Unknown,
    }
}

fn extract_ascii_cstr(buf: &[u8], offset: u32) -> Option<String> {
    let off = offset as usize;
    if off == 0 || off >= buf.len() {
        return None;
    }
    let slice = &buf[off..];
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    let text = String::from_utf8_lossy(&slice[..end]).trim().to_owned();
    if text.is_empty() {
        None
    } else {
        Some(text)
    }
}

pub(crate) fn query_device_number(handle: HANDLE) -> Option<u32> {
    let mut num = STORAGE_DEVICE_NUMBER::default();
    let mut returned = 0u32;
    // SAFETY: Valid `STORAGE_DEVICE_NUMBER` out buffer.
    let ok = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_STORAGE_GET_DEVICE_NUMBER,
            null(),
            0,
            (&raw mut num).cast(),
            size_of::<STORAGE_DEVICE_NUMBER>() as u32,
            &mut returned,
            null_mut(),
        )
    };
    if ok != 0 {
        Some(num.DeviceNumber)
    } else {
        None
    }
}

fn query_storage_device_property(handle: HANDLE) -> Option<(BusType, bool, String)> {
    let query = STORAGE_PROPERTY_QUERY {
        PropertyId: StorageDeviceProperty,
        QueryType: PropertyStandardQuery,
        AdditionalParameters: [0],
    };

    let mut buf = vec![0u8; 4096];
    let mut returned = 0u32;
    // SAFETY: Valid `STORAGE_PROPERTY_QUERY` input and 4 KiB output buffer.
    let ok = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_STORAGE_QUERY_PROPERTY,
            (&raw const query).cast(),
            size_of::<STORAGE_PROPERTY_QUERY>() as u32,
            buf.as_mut_ptr().cast(),
            buf.len() as u32,
            &mut returned,
            null_mut(),
        )
    };
    if ok == 0 || (returned as usize) < size_of::<STORAGE_DEVICE_DESCRIPTOR>() {
        return None;
    }

    let valid = &buf[..(returned as usize).min(buf.len())];
    // SAFETY: `valid.len() >= size_of::<STORAGE_DEVICE_DESCRIPTOR>()`.
    let desc = unsafe { &*(valid.as_ptr().cast::<STORAGE_DEVICE_DESCRIPTOR>()) };

    let bus_type = map_bus_type(desc.BusType);
    let is_removable = desc.RemovableMedia;

    let vendor = extract_ascii_cstr(valid, desc.VendorIdOffset);
    let product = extract_ascii_cstr(valid, desc.ProductIdOffset);
    let model = match (vendor, product) {
        (Some(v), Some(p)) if p.to_ascii_lowercase().starts_with(&v.to_ascii_lowercase()) => p,
        (Some(v), Some(p)) => format!("{v} {p}"),
        (Some(v), None) => v,
        (None, Some(p)) => p,
        (None, None) => String::new(),
    };

    Some((bus_type, is_removable, model))
}

pub(crate) fn query_access_alignment(handle: HANDLE) -> (u32, u32) {
    let query = STORAGE_PROPERTY_QUERY {
        PropertyId: StorageAccessAlignmentProperty,
        QueryType: PropertyStandardQuery,
        AdditionalParameters: [0],
    };

    let mut desc = STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR::default();
    let mut returned = 0u32;
    // SAFETY: Valid `STORAGE_PROPERTY_QUERY` input and `STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR` output.
    let ok = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_STORAGE_QUERY_PROPERTY,
            (&raw const query).cast(),
            size_of::<STORAGE_PROPERTY_QUERY>() as u32,
            (&raw mut desc).cast(),
            size_of::<STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR>() as u32,
            &mut returned,
            null_mut(),
        )
    };

    if ok != 0 && (returned as usize) >= size_of::<STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR>() {
        let logical = if desc.BytesPerLogicalSector > 0 {
            desc.BytesPerLogicalSector
        } else {
            512
        };
        let physical = if desc.BytesPerPhysicalSector > 0 {
            desc.BytesPerPhysicalSector
        } else {
            4096
        };
        (logical, physical)
    } else {
        (512, 4096)
    }
}

fn query_disk_size_bytes(path_w: &[u16], query_handle: HANDLE) -> u64 {
    if let Some(len_handle) = OwnedHandle::open_for_length(path_w) {
        let mut len_info = GET_LENGTH_INFORMATION::default();
        let mut returned = 0u32;
        // SAFETY: Valid `GET_LENGTH_INFORMATION` out buffer.
        let ok = unsafe {
            DeviceIoControl(
                len_handle.raw(),
                IOCTL_DISK_GET_LENGTH_INFO,
                null(),
                0,
                (&raw mut len_info).cast(),
                size_of::<GET_LENGTH_INFORMATION>() as u32,
                &mut returned,
                null_mut(),
            )
        };
        if ok != 0 && len_info.Length >= 0 {
            return len_info.Length as u64;
        }
    }

    let mut geom = DISK_GEOMETRY_EX::default();
    let mut returned = 0u32;
    // SAFETY: Valid `DISK_GEOMETRY_EX` out buffer; works on metadata query handle unprivileged.
    let ok = unsafe {
        DeviceIoControl(
            query_handle,
            IOCTL_DISK_GET_DRIVE_GEOMETRY_EX,
            null(),
            0,
            (&raw mut geom).cast(),
            size_of::<DISK_GEOMETRY_EX>() as u32,
            &mut returned,
            null_mut(),
        )
    };
    if ok != 0 && geom.DiskSize >= 0 {
        geom.DiskSize as u64
    } else {
        0
    }
}

fn enumerate_disk_interface_paths() -> Result<Vec<Vec<u16>>> {
    // SAFETY: `GUID_DEVINTERFACE_DISK` is a valid device interface class GUID.
    let dev_info = unsafe {
        SetupDiGetClassDevsW(
            &GUID_DEVINTERFACE_DISK,
            null(),
            null_mut(),
            DIGCF_PRESENT | DIGCF_DEVICEINTERFACE,
        )
    };
    if dev_info == INVALID_HANDLE_VALUE as isize {
        return Err(InstxError::Io(std::io::Error::last_os_error()));
    }
    let _dev_guard = OwnedDevInfo(dev_info);

    let mut paths = Vec::new();
    let mut index = 0u32;

    loop {
        let mut iface_data = SP_DEVICE_INTERFACE_DATA {
            cbSize: size_of::<SP_DEVICE_INTERFACE_DATA>() as u32,
            ..Default::default()
        };

        // SAFETY: `dev_info` is valid; `iface_data.cbSize` is initialized.
        let ok = unsafe {
            SetupDiEnumDeviceInterfaces(
                dev_info,
                null(),
                &GUID_DEVINTERFACE_DISK,
                index,
                &mut iface_data,
            )
        };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            if err == ERROR_NO_MORE_ITEMS {
                break;
            }
            return Err(InstxError::Io(std::io::Error::from_raw_os_error(
                err as i32,
            )));
        }

        let mut required_bytes = 0u32;
        // SAFETY: Querying required detail buffer length.
        unsafe {
            SetupDiGetDeviceInterfaceDetailW(
                dev_info,
                &iface_data,
                null_mut(),
                0,
                &mut required_bytes,
                null_mut(),
            );
        }
        let err = unsafe { GetLastError() };
        if err == ERROR_INSUFFICIENT_BUFFER
            && required_bytes >= size_of::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>() as u32
        {
            let mut detail_buf = vec![0u8; required_bytes as usize];
            // SAFETY: Buffer has `required_bytes` bytes; `cbSize` must equal struct size.
            let detail_ptr = detail_buf
                .as_mut_ptr()
                .cast::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>();
            unsafe {
                (*detail_ptr).cbSize = size_of::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>() as u32;
            }

            let detail_ok = unsafe {
                SetupDiGetDeviceInterfaceDetailW(
                    dev_info,
                    &iface_data,
                    detail_ptr,
                    required_bytes,
                    null_mut(),
                    null_mut(),
                )
            };
            if detail_ok != 0 {
                let path_offset =
                    std::mem::offset_of!(SP_DEVICE_INTERFACE_DETAIL_DATA_W, DevicePath);
                let u16_count = (detail_buf.len() - path_offset) / 2;
                let mut wide = Vec::with_capacity(u16_count);
                for i in 0..u16_count {
                    // SAFETY: Reading aligned/unaligned UTF-16 code units inside `detail_buf`.
                    let ch = unsafe {
                        ptr::read_unaligned(
                            detail_buf.as_ptr().add(path_offset + i * 2).cast::<u16>(),
                        )
                    };
                    wide.push(ch);
                    if ch == 0 {
                        break;
                    }
                }
                if !wide.is_empty() {
                    if *wide.last().unwrap_or(&0) != 0 {
                        wide.push(0);
                    }
                    paths.push(wide);
                }
            }
        }

        index += 1;
    }

    Ok(paths)
}

/// Enumerates all physical drives visible on Windows via SetupAPI and storage IOCTLs.
pub(super) fn list_all_drives() -> Result<Vec<DriveInfo>> {
    let volume_map = collect_volume_and_system_map();
    let iface_paths = enumerate_disk_interface_paths()?;

    let mut drives_by_num: BTreeMap<u32, DriveInfo> = BTreeMap::new();

    for iface_w in iface_paths {
        let Some(handle) = OwnedHandle::open_device_query(&iface_w) else {
            continue;
        };

        let Some(disk_num) = query_device_number(handle.raw()) else {
            continue;
        };

        if drives_by_num.contains_key(&disk_num) {
            continue;
        }

        let canonical_path = format!(r"\\.\PhysicalDrive{disk_num}");
        let canonical_w = to_wide_null(&canonical_path);

        let (bus_type, is_removable, raw_model) = query_storage_device_property(handle.raw())
            .unwrap_or((BusType::Unknown, false, String::new()));
        let model = if raw_model.is_empty() {
            format!("PhysicalDrive{disk_num}")
        } else {
            raw_model
        };

        let (logical_sector_size, physical_sector_size) = query_access_alignment(handle.raw());
        let size_bytes = query_disk_size_bytes(&canonical_w, handle.raw());

        let mount_points = volume_map
            .mount_points_by_disk
            .get(&disk_num)
            .map(|set| set.iter().cloned().collect())
            .unwrap_or_default();
        let is_system_disk = volume_map.system_disks.contains(&disk_num);

        drives_by_num.insert(
            disk_num,
            DriveInfo {
                id: format!("disk{disk_num}"),
                device_path: canonical_path,
                model,
                bus_type,
                size_bytes,
                logical_sector_size,
                physical_sector_size,
                is_removable,
                is_system_disk,
                mount_points,
            },
        );
    }

    Ok(drives_by_num.into_values().collect())
}

/// Inspects a single physical drive by device path and checks system-disk status.
pub(super) fn inspect_drive(device_path: &str) -> Result<DriveInfo> {
    let drives = list_all_drives()?;
    drives
        .into_iter()
        .find(|d| {
            d.device_path.eq_ignore_ascii_case(device_path)
                || d.id.eq_ignore_ascii_case(device_path)
        })
        .ok_or_else(|| InstxError::InvalidArgument {
            reason: format!("target drive '{device_path}' not found"),
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_paging_file_registry_entries() {
        assert_eq!(
            parse_paging_file_path(r"C:\pagefile.sys 0 0").as_deref(),
            Some(r"C:\pagefile.sys")
        );
        assert_eq!(
            parse_paging_file_path(r"\??\D:\swap\pagefile.sys").as_deref(),
            Some(r"D:\swap\pagefile.sys")
        );
        assert_eq!(parse_paging_file_path(r"?:\pagefile.sys"), None);
    }

    #[test]
    fn parses_multi_sz_wide_buffer() {
        let buf: Vec<u16> = OsStr::new("C:\\\0E:\\\0\0").encode_wide().collect();
        assert_eq!(parse_multi_sz(&buf), vec!["C:\\", "E:\\"]);
    }

    #[test]
    fn formats_restart_manager_process_hint() {
        assert_eq!(format_blocking_process_hint(&[]), None);
        assert_eq!(
            format_blocking_process_hint(&[BlockingProcess {
                pid: 4120,
                name: "explorer.exe".to_owned(),
            }])
            .as_deref(),
            Some("Close explorer.exe (PID 4120) and retry.")
        );
        assert_eq!(
            format_blocking_process_hint(&[
                BlockingProcess {
                    pid: 4120,
                    name: "explorer.exe".to_owned(),
                },
                BlockingProcess {
                    pid: 8104,
                    name: "notepad.exe".to_owned(),
                },
            ])
            .as_deref(),
            Some("Close explorer.exe (PID 4120), notepad.exe (PID 8104) and retry.")
        );
    }

    #[test]
    fn restart_manager_handles_empty_or_uncontested_paths_safely() {
        assert!(query_blocking_processes_for_paths(&[]).is_empty());
        let dir = std::env::temp_dir();
        let test_path = dir.join(format!("instx_rm_probe_{}.tmp", std::process::id()));
        std::fs::write(&test_path, b"probe").unwrap();
        let _ = query_blocking_processes_for_paths(&[test_path.to_string_lossy().into_owned()]);
        let _ = std::fs::remove_file(&test_path);
    }
}
