use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use crate::error::{InstxError, Result};
use crate::protocol::FlashEvent;

pub const CANCELLED_HINT: &str =
    "Replug the USB drive or use Restore USB if the partition table was partially written.";

/// Thread-safe cancellation handle passed into [`run_elevated_writer_cancellable`]
/// to terminate an active `instx-writer` job cleanly from another thread or IPC handler.
#[derive(Clone, Default)]
pub struct CancelHandle {
    inner: Arc<CancelInner>,
}

#[derive(Default)]
struct CancelInner {
    cancelled: AtomicBool,
    #[cfg(target_os = "windows")]
    active_targets: Mutex<Option<windows_impl::ActiveTargets>>,
    #[cfg(target_os = "linux")]
    child_pid: Mutex<Option<u32>>,
}

impl CancelHandle {
    /// Creates an active, uncancelled handle.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns a reference to the underlying atomic flag for pre-flight checks.
    pub fn flag(&self) -> &AtomicBool {
        &self.inner.cancelled
    }

    /// Returns `true` if cancellation has been requested.
    pub fn is_cancelled(&self) -> bool {
        self.inner.cancelled.load(Ordering::Acquire)
    }

    /// Requests cancellation of the active `instx-writer` operation, signals/terminates
    /// the child process if running, and unblocks any waiting IPC read loop.
    pub fn cancel(&self) -> bool {
        let already = self.inner.cancelled.swap(true, Ordering::SeqCst);

        #[cfg(target_os = "windows")]
        {
            if let Some(ref targets) = *self
                .inner
                .active_targets
                .lock()
                .unwrap_or_else(|e| e.into_inner())
            {
                targets.signal_cancel();
            }
        }

        #[cfg(target_os = "linux")]
        {
            if let Some(pid) = *self
                .inner
                .child_pid
                .lock()
                .unwrap_or_else(|e| e.into_inner())
            {
                linux_impl::signal_pid(pid, libc::SIGTERM);
            }
        }

        !already
    }
}

fn emit_cancelled_error<F: FnMut(FlashEvent)>(on_event: &mut F) {
    on_event(FlashEvent::Error {
        message: "Operation cancelled by user".to_owned(),
        hint: Some(CANCELLED_HINT.to_owned()),
    });
}

/// Resolves the privileged `instx-writer` helper binary next to the current
/// executable (`std::env::current_exe()`), falling back to `PATH` only if no
/// sibling executable exists.
pub fn resolve_writer_binary() -> PathBuf {
    let bin_name = if cfg!(windows) {
        "instx-writer.exe"
    } else {
        "instx-writer"
    };

    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let sibling = dir.join(bin_name);
            if sibling.is_file() {
                return sibling;
            }
        }
    }

    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join(bin_name);
            if candidate.is_file() {
                return candidate;
            }
        }
    }

    PathBuf::from(bin_name)
}

/// Launches `instx-writer` with OS privilege elevation (`ShellExecuteExW` `"runas"`
/// with an inbound Named Pipe on Windows; direct when root or `pkexec` on Linux)
/// and streams parsed [`FlashEvent`] JSON lines into `on_event`.
pub fn run_elevated_writer<F>(args: &[String], on_event: F) -> Result<()>
where
    F: FnMut(FlashEvent),
{
    run_elevated_writer_cancellable(args, None, on_event)
}

/// Launches `instx-writer` with OS privilege elevation and supports mid-operation
/// cancellation via an optional [`CancelHandle`].
pub fn run_elevated_writer_cancellable<F>(
    args: &[String],
    cancel: Option<&CancelHandle>,
    mut on_event: F,
) -> Result<()>
where
    F: FnMut(FlashEvent),
{
    let local_cancel;
    let cancel_ref = match cancel {
        Some(c) => c,
        None => {
            local_cancel = CancelHandle::new();
            &local_cancel
        }
    };

    if cancel_ref.is_cancelled() {
        emit_cancelled_error(&mut on_event);
        return Err(InstxError::OperationCancelled);
    }

    #[cfg(target_os = "windows")]
    {
        windows_impl::run_elevated(args, cancel_ref, &mut on_event)
    }

    #[cfg(target_os = "linux")]
    {
        linux_impl::run_elevated(args, cancel_ref, &mut on_event)
    }

    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        let _ = (args, cancel_ref, &mut on_event);
        Err(InstxError::UnsupportedFormat {
            detail: "elevated writer execution is only supported on Windows and Linux x64"
                .to_owned(),
        })
    }
}

/// Quotes a single Windows command-line argument according to `CommandLineToArgvW` rules.
#[cfg(any(target_os = "windows", test))]
fn quote_windows_arg(arg: &str) -> String {
    let needs_quotes = arg.is_empty()
        || arg
            .bytes()
            .any(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r' | b'"'));
    if !needs_quotes {
        return arg.to_owned();
    }

    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;

    for ch in arg.chars() {
        match ch {
            '\\' => backslashes += 1,
            '"' => {
                for _ in 0..(backslashes * 2 + 1) {
                    out.push('\\');
                }
                out.push('"');
                backslashes = 0;
            }
            _ => {
                for _ in 0..backslashes {
                    out.push('\\');
                }
                backslashes = 0;
                out.push(ch);
            }
        }
    }

    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

#[cfg(any(target_os = "windows", test))]
fn join_windows_args(args: &[String]) -> String {
    args.iter()
        .map(|a| quote_windows_arg(a))
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(target_os = "windows")]
mod windows_impl {
    use std::io::{BufRead, BufReader, Read};
    use std::mem::size_of;
    use std::ptr::{null, null_mut};
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::Arc;
    use std::time::{SystemTime, UNIX_EPOCH};

    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_BROKEN_PIPE, ERROR_CANCELLED, ERROR_NO_DATA,
        ERROR_OPERATION_ABORTED, ERROR_PIPE_CONNECTED, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        ReadFile, WriteFile, PIPE_ACCESS_INBOUND, PIPE_ACCESS_OUTBOUND,
    };
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE,
        PIPE_TYPE_BYTE, PIPE_WAIT,
    };
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, TerminateProcess, WaitForSingleObject, INFINITE,
    };
    use windows_sys::Win32::System::IO::CancelIoEx;
    use windows_sys::Win32::UI::Shell::{
        ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

    use super::*;
    use crate::drives::windows::{to_wide_null, OwnedHandle};
    use crate::error::InstxError;

    const PIPE_BUF_BYTES: u32 = 64 * 1024;

    struct OwnedPipeServer(HANDLE);

    impl OwnedPipeServer {
        fn raw(&self) -> HANDLE {
            self.0
        }
    }

    impl Drop for OwnedPipeServer {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                // SAFETY: `self.0` is an exclusively owned Named Pipe server handle.
                unsafe {
                    DisconnectNamedPipe(self.0);
                    CloseHandle(self.0);
                }
            }
        }
    }

    struct PipeReader(HANDLE);

    impl Read for PipeReader {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let to_read = u32::try_from(buf.len()).unwrap_or(u32::MAX);
            let mut bytes_read = 0u32;
            // SAFETY: `self.0` is a connected inbound Named Pipe handle; `buf` is valid.
            let ok = unsafe {
                ReadFile(
                    self.0,
                    buf.as_mut_ptr(),
                    to_read,
                    &mut bytes_read,
                    null_mut(),
                )
            };
            if ok != 0 {
                Ok(bytes_read as usize)
            } else {
                // SAFETY: Reading thread-local Win32 error code.
                let err = unsafe { GetLastError() };
                if err == ERROR_BROKEN_PIPE {
                    Ok(0)
                } else {
                    Err(std::io::Error::from_raw_os_error(err as i32))
                }
            }
        }
    }

    struct WatcherGuard {
        stop: Arc<AtomicBool>,
        handle: Option<std::thread::JoinHandle<()>>,
    }

    impl Drop for WatcherGuard {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            if let Some(h) = self.handle.take() {
                let _ = h.join();
            }
        }
    }

    fn unique_pipe_name() -> String {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        format!(r"\\.\pipe\instx-{pid}-{nanos}-{seq}")
    }

    pub(crate) struct ActiveTargets {
        event_pipe_raw: usize,
        cancel_pipe_raw: usize,
        cancel_pipe_connected: Arc<AtomicBool>,
    }

    impl ActiveTargets {
        pub(crate) fn signal_cancel(&self) {
            if self.cancel_pipe_connected.load(Ordering::Acquire) {
                let mut written = 0u32;
                let byte = *b"C";
                // SAFETY: `cancel_pipe_raw` remains open while stored in `ActiveTargets` and is only written here.
                unsafe {
                    WriteFile(
                        self.cancel_pipe_raw as HANDLE,
                        byte.as_ptr(),
                        1,
                        &mut written,
                        null_mut(),
                    );
                }
            }
            // SAFETY: Cancels blocking `ConnectNamedPipe` / `ReadFile` on the IPC pipe immediately.
            unsafe {
                CancelIoEx(self.event_pipe_raw as HANDLE, null());
                CancelIoEx(self.cancel_pipe_raw as HANDLE, null());
            }
        }
    }

    struct ActiveTargetsGuard<'a>(&'a CancelHandle);

    impl Drop for ActiveTargetsGuard<'_> {
        fn drop(&mut self) {
            *self
                .0
                .inner
                .active_targets
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = None;
        }
    }

    struct CancelConnectGuard {
        cancel_pipe_raw: usize,
        handle: Option<std::thread::JoinHandle<()>>,
    }

    impl Drop for CancelConnectGuard {
        fn drop(&mut self) {
            // SAFETY: Unblock pending `ConnectNamedPipe` on the control pipe before joining.
            unsafe {
                CancelIoEx(self.cancel_pipe_raw as HANDLE, null());
            }
            if let Some(h) = self.handle.take() {
                let _ = h.join();
            }
        }
    }

    fn finish_cancelled_process<F: FnMut(FlashEvent)>(
        process_handle: &OwnedHandle,
        on_event: &mut F,
    ) -> Result<()> {
        // Give `instx-writer.exe` a brief window to unwind RAII Drop guards (`AutomountGuard`),
        // then terminate forcefully if still alive.
        // SAFETY: `process_handle` is a valid Win32 process handle.
        let wait_res = unsafe { WaitForSingleObject(process_handle.raw(), 200) };
        if wait_res != WAIT_OBJECT_0 {
            // SAFETY: `TerminateProcess` terminates non-elevated/accessible child cleanly; ignored if UAC strips access.
            unsafe {
                TerminateProcess(process_handle.raw(), 1);
                WaitForSingleObject(process_handle.raw(), 200);
            }
        }
        emit_cancelled_error(on_event);
        Err(InstxError::OperationCancelled)
    }

    pub(super) fn run_elevated<F>(
        args: &[String],
        cancel: &CancelHandle,
        on_event: &mut F,
    ) -> Result<()>
    where
        F: FnMut(FlashEvent),
    {
        let pipe_name = unique_pipe_name();
        let cancel_pipe_name = format!("{pipe_name}-ctl");
        let pipe_name_w = to_wide_null(&pipe_name);
        let cancel_pipe_w = to_wide_null(&cancel_pipe_name);

        // SAFETY: Valid null-terminated UTF-16 pipe path (`\\.\pipe\instx-...`).
        let raw_pipe = unsafe {
            CreateNamedPipeW(
                pipe_name_w.as_ptr(),
                PIPE_ACCESS_INBOUND,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                1,
                0,
                PIPE_BUF_BYTES,
                0,
                null(),
            )
        };
        if raw_pipe == INVALID_HANDLE_VALUE {
            return Err(InstxError::Io(std::io::Error::last_os_error()));
        }
        let pipe_server = OwnedPipeServer(raw_pipe);

        // SAFETY: Valid null-terminated UTF-16 outbound control pipe path (`\\.\pipe\instx-...-ctl`).
        let raw_cancel_pipe = unsafe {
            CreateNamedPipeW(
                cancel_pipe_w.as_ptr(),
                PIPE_ACCESS_OUTBOUND,
                PIPE_TYPE_BYTE | PIPE_WAIT,
                1,
                64,
                0,
                0,
                null(),
            )
        };
        if raw_cancel_pipe == INVALID_HANDLE_VALUE {
            return Err(InstxError::Io(std::io::Error::last_os_error()));
        }
        let cancel_pipe_server = OwnedPipeServer(raw_cancel_pipe);

        let writer_path = resolve_writer_binary();
        let mut full_args = args.to_vec();
        full_args.push("--pipe".to_owned());
        full_args.push(pipe_name);
        full_args.push("--cancel-pipe".to_owned());
        full_args.push(cancel_pipe_name);

        let params_str = join_windows_args(&full_args);
        let verb_w = to_wide_null("runas");
        let file_w = to_wide_null(&writer_path.to_string_lossy());
        let params_w = to_wide_null(&params_str);

        let mut sei = SHELLEXECUTEINFOW {
            cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
            fMask: SEE_MASK_NOCLOSEPROCESS,
            hwnd: null_mut(),
            lpVerb: verb_w.as_ptr(),
            lpFile: file_w.as_ptr(),
            lpParameters: params_w.as_ptr(),
            lpDirectory: null(),
            nShow: SW_HIDE,
            ..Default::default()
        };

        // SAFETY: All string pointers in `sei` remain valid and null-terminated for this call.
        let launched = unsafe { ShellExecuteExW(&raw mut sei) };
        if launched == 0 {
            let err = unsafe { GetLastError() };
            if err == ERROR_CANCELLED {
                return Err(InstxError::ElevationCancelled(
                    "Elevation cancelled by user".to_owned(),
                ));
            }
            return Err(InstxError::Io(std::io::Error::from_raw_os_error(
                err as i32,
            )));
        }

        let process_handle =
            OwnedHandle::from_raw(sei.hProcess).ok_or_else(|| InstxError::WriterFailed {
                message: "ShellExecuteExW succeeded without returning a child process handle"
                    .to_owned(),
                hint: None,
                exit_code: None,
            })?;

        let cancel_connected = Arc::new(AtomicBool::new(false));
        let cancel_connected_c = Arc::clone(&cancel_connected);
        let cancel_pipe_usize = cancel_pipe_server.raw() as usize;
        let cancel_connect_thread = std::thread::spawn(move || {
            let h = cancel_pipe_usize as HANDLE;
            // SAFETY: `h` stays alive until `CancelConnectGuard` cancels and joins this thread.
            let ok = unsafe { ConnectNamedPipe(h, null_mut()) };
            let err = unsafe { GetLastError() };
            if ok != 0 || err == ERROR_PIPE_CONNECTED {
                cancel_connected_c.store(true, Ordering::Release);
            }
        });
        let _cancel_connect_guard = CancelConnectGuard {
            cancel_pipe_raw: cancel_pipe_server.raw() as usize,
            handle: Some(cancel_connect_thread),
        };

        // Guard against `instx-writer.exe` exiting before opening `--pipe`, preventing `ConnectNamedPipe` deadlock.
        let connected = Arc::new(AtomicBool::new(false));
        let stop_watcher = Arc::new(AtomicBool::new(false));

        let proc_usize = process_handle.raw() as usize;
        let pipe_usize = pipe_server.raw() as usize;
        let connected_c = Arc::clone(&connected);
        let stop_c = Arc::clone(&stop_watcher);

        let watcher_handle = std::thread::spawn(move || {
            let proc_h = proc_usize as HANDLE;
            let pipe_h = pipe_usize as HANDLE;
            while !stop_c.load(Ordering::Acquire) && !connected_c.load(Ordering::Acquire) {
                // SAFETY: `proc_h` remains valid until `WatcherGuard` joins this thread on drop.
                let wait_res = unsafe { WaitForSingleObject(proc_h, 50) };
                if wait_res == WAIT_OBJECT_0 {
                    // Child has exited; retry `CancelIoEx` until `ConnectNamedPipe` exits
                    // so fast-exiting children cannot leave `ConnectNamedPipe` blocked.
                    while !stop_c.load(Ordering::Acquire) && !connected_c.load(Ordering::Acquire) {
                        // SAFETY: `pipe_h` remains valid until `WatcherGuard` joins this thread.
                        unsafe {
                            CancelIoEx(pipe_h, null());
                        }
                        std::thread::sleep(std::time::Duration::from_millis(10));
                    }
                    break;
                }
            }
        });

        let mut watcher_guard = WatcherGuard {
            stop: stop_watcher,
            handle: Some(watcher_handle),
        };

        {
            let mut lock = cancel
                .inner
                .active_targets
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            *lock = Some(ActiveTargets {
                event_pipe_raw: pipe_usize,
                cancel_pipe_raw: cancel_pipe_server.raw() as usize,
                cancel_pipe_connected: Arc::clone(&cancel_connected),
            });
        }
        let active_guard = ActiveTargetsGuard(cancel);

        if cancel.is_cancelled() {
            if let Some(ref t) = *cancel
                .inner
                .active_targets
                .lock()
                .unwrap_or_else(|e| e.into_inner())
            {
                t.signal_cancel();
            }
            drop(active_guard);
            return finish_cancelled_process(&process_handle, on_event);
        }

        // SAFETY: `pipe_server` is a valid Named Pipe server handle.
        let conn_ok = unsafe { ConnectNamedPipe(pipe_server.raw(), null_mut()) };
        let conn_err = unsafe { GetLastError() };
        connected.store(true, Ordering::Release);
        watcher_guard.stop.store(true, Ordering::Release);
        if let Some(h) = watcher_guard.handle.take() {
            let _ = h.join();
        }

        if cancel.is_cancelled() {
            drop(active_guard);
            return finish_cancelled_process(&process_handle, on_event);
        }

        if conn_ok == 0 && conn_err != ERROR_PIPE_CONNECTED && conn_err != ERROR_NO_DATA {
            if conn_err == ERROR_OPERATION_ABORTED {
                let mut code = 1u32;
                // SAFETY: `process_handle` signaled exit before connecting.
                unsafe {
                    GetExitCodeProcess(process_handle.raw(), &mut code);
                }
                return Err(InstxError::WriterFailed {
                    message: format!(
                        "instx-writer exited before connecting to IPC pipe (exit code {code})"
                    ),
                    hint: Some(
                        "Verify instx-writer.exe exists beside the application binary and matches architecture."
                            .to_owned(),
                    ),
                    exit_code: Some(code as i32),
                });
            }
            return Err(InstxError::Io(std::io::Error::from_raw_os_error(
                conn_err as i32,
            )));
        }

        let mut last_error_event: Option<(String, Option<String>)> = None;
        let reader = BufReader::new(PipeReader(pipe_server.raw()));
        for line_res in reader.lines() {
            if cancel.is_cancelled() {
                break;
            }
            let line = match line_res {
                Ok(line) => line,
                Err(_) if cancel.is_cancelled() => break,
                Err(err) => return Err(InstxError::Io(err)),
            };
            if line.trim().is_empty() {
                continue;
            }
            if let Ok(event) = FlashEvent::from_json_line(&line) {
                if let FlashEvent::Error { message, hint } = &event {
                    last_error_event = Some((message.clone(), hint.clone()));
                }
                on_event(event);
            }
        }

        if cancel.is_cancelled() {
            drop(active_guard);
            return finish_cancelled_process(&process_handle, on_event);
        }

        drop(active_guard);
        drop(pipe_server);

        // SAFETY: Wait for elevated child to finish exiting and fetch exit code.
        unsafe {
            WaitForSingleObject(process_handle.raw(), INFINITE);
        }
        let mut exit_code = 0u32;
        // SAFETY: `process_handle` is valid.
        if unsafe { GetExitCodeProcess(process_handle.raw(), &mut exit_code) } == 0 {
            return Err(InstxError::Io(std::io::Error::last_os_error()));
        }

        if exit_code == 0 {
            Ok(())
        } else if let Some((message, hint)) = last_error_event {
            Err(InstxError::WriterFailed {
                message,
                hint,
                exit_code: Some(exit_code as i32),
            })
        } else {
            Err(InstxError::WriterFailed {
                message: format!("instx-writer exited with code {exit_code}"),
                hint: None,
                exit_code: Some(exit_code as i32),
            })
        }
    }
}

#[cfg(target_os = "linux")]
mod linux_impl {
    use std::io::Read;
    use std::os::fd::AsRawFd;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    use super::*;
    use crate::error::InstxError;

    pub(crate) fn signal_pid(pid: u32, sig: libc::c_int) {
        if let Ok(pid_i32) = libc::pid_t::try_from(pid) {
            if pid_i32 > 0 {
                // SAFETY: Valid positive PID and standard POSIX signal constant.
                unsafe {
                    libc::kill(pid_i32, sig);
                }
            }
        }
    }

    struct ActivePidGuard<'a>(&'a CancelHandle);

    impl Drop for ActivePidGuard<'_> {
        fn drop(&mut self) {
            *self
                .0
                .inner
                .child_pid
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = None;
        }
    }

    fn process_line<F: FnMut(FlashEvent)>(
        raw: &[u8],
        last_error_event: &mut Option<(String, Option<String>)>,
        on_event: &mut F,
    ) {
        let line = String::from_utf8_lossy(raw);
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return;
        }
        if let Ok(event) = FlashEvent::from_json_line(trimmed) {
            if let FlashEvent::Error { message, hint } = &event {
                *last_error_event = Some((message.clone(), hint.clone()));
            }
            on_event(event);
        }
    }

    pub(super) fn run_elevated<F>(
        args: &[String],
        cancel: &CancelHandle,
        on_event: &mut F,
    ) -> Result<()>
    where
        F: FnMut(FlashEvent),
    {
        let writer_path = resolve_writer_binary();
        // SAFETY: `geteuid` has no preconditions and always succeeds.
        let is_root = unsafe { libc::geteuid() == 0 };

        let mut cmd = if is_root {
            let mut c = Command::new(&writer_path);
            c.args(args);
            c
        } else {
            let mut c = Command::new("pkexec");
            c.arg(&writer_path);
            c.args(args);
            c
        };

        let mut child = cmd.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
        let child_pid = child.id();
        {
            *cancel
                .inner
                .child_pid
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = Some(child_pid);
        }
        let active_pid_guard = ActivePidGuard(cancel);

        let mut stdout = child
            .stdout
            .take()
            .ok_or_else(|| InstxError::WriterFailed {
                message: "failed to capture instx-writer stdout".to_owned(),
                hint: None,
                exit_code: None,
            })?;
        let mut stderr = child.stderr.take();

        let stderr_thread = std::thread::spawn(move || {
            let mut buf = String::new();
            if let Some(ref mut err_pipe) = stderr {
                let _ = err_pipe.read_to_string(&mut buf);
            }
            buf
        });

        let mut last_error_event: Option<(String, Option<String>)> = None;
        let stdout_fd = stdout.as_raw_fd();
        let mut pending = Vec::<u8>::with_capacity(4096);
        let mut chunk = [0u8; 4096];

        while !cancel.is_cancelled() {
            let mut pfd = libc::pollfd {
                fd: stdout_fd,
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: Valid single-element `pollfd` slice targeting `stdout_fd`.
            let rc = unsafe { libc::poll(&raw mut pfd, 1, 50) };
            if rc < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(InstxError::Io(err));
            }
            if rc == 0 {
                continue;
            }
            if (pfd.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0 {
                let n = stdout.read(&mut chunk)?;
                if n == 0 {
                    if !pending.is_empty() {
                        process_line(&pending, &mut last_error_event, on_event);
                        pending.clear();
                    }
                    break;
                }
                pending.extend_from_slice(&chunk[..n]);
                while let Some(pos) = pending.iter().position(|&b| b == b'\n') {
                    let line_bytes: Vec<u8> = pending.drain(..=pos).collect();
                    process_line(&line_bytes, &mut last_error_event, on_event);
                }
            }
        }

        if cancel.is_cancelled() {
            drop(stdout);
            signal_pid(child_pid, libc::SIGTERM);
            let deadline = Instant::now() + Duration::from_millis(200);
            let mut exited = false;
            while Instant::now() < deadline {
                if matches!(child.try_wait(), Ok(Some(_))) {
                    exited = true;
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            if !exited {
                signal_pid(child_pid, libc::SIGKILL);
                let _ = child.kill();
                let _ = child.wait();
            }
            drop(active_pid_guard);
            let _ = stderr_thread.join();
            emit_cancelled_error(on_event);
            return Err(InstxError::OperationCancelled);
        }

        drop(active_pid_guard);
        drop(stdout);
        let status = child.wait()?;
        let stderr_text = stderr_thread.join().unwrap_or_default();

        if status.success() {
            return Ok(());
        }

        let code = status.code();
        if !is_root && matches!(code, Some(126 | 127)) {
            return Err(InstxError::ElevationCancelled(
                "Elevation cancelled or polkit agent unavailable".to_owned(),
            ));
        }

        if let Some((message, hint)) = last_error_event {
            Err(InstxError::WriterFailed {
                message,
                hint,
                exit_code: code,
            })
        } else if !stderr_text.trim().is_empty() {
            Err(InstxError::WriterFailed {
                message: stderr_text.trim().to_owned(),
                hint: None,
                exit_code: code,
            })
        } else {
            Err(InstxError::WriterFailed {
                message: format!("instx-writer exited with status {status}"),
                hint: None,
                exit_code: code,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quotes_windows_arguments_with_spaces_and_quotes() {
        assert_eq!(quote_windows_arg("simple"), "simple");
        assert_eq!(quote_windows_arg(""), "\"\"");
        assert_eq!(
            quote_windows_arg(r"C:\My Images\ubuntu 24.04.iso"),
            r#""C:\My Images\ubuntu 24.04.iso""#
        );
        assert_eq!(
            quote_windows_arg(r#"C:\dir with space\"#),
            r#""C:\dir with space\\""#
        );
        assert_eq!(quote_windows_arg(r#"a"b"#), r#""a\"b""#);
    }

    #[test]
    fn resolved_writer_binary_has_expected_filename() {
        let bin = resolve_writer_binary();
        let name = bin.file_name().unwrap().to_string_lossy();
        if cfg!(windows) {
            assert_eq!(name, "instx-writer.exe");
        } else {
            assert_eq!(name, "instx-writer");
        }
    }

    #[test]
    fn cancel_handle_emits_error_when_cancelled_before_launch() {
        let handle = CancelHandle::new();
        assert!(!handle.is_cancelled());
        assert!(handle.cancel());
        assert!(handle.is_cancelled());
        assert!(!handle.cancel());

        let mut events = Vec::new();
        let res = run_elevated_writer_cancellable(&[], Some(&handle), |ev| events.push(ev));
        assert!(matches!(res, Err(InstxError::OperationCancelled)));
        assert_eq!(events.len(), 1);
        assert!(matches!(
            &events[0],
            FlashEvent::Error {
                message,
                hint: Some(_),
            } if message == "Operation cancelled by user"
        ));
    }
}
