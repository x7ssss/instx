use std::sync::atomic::{AtomicBool, Ordering};

use crate::error::{InstxError, Result};

static ABORT_REQUESTED: AtomicBool = AtomicBool::new(false);

/// Signals an in-progress block operation to unwind cleanly and run RAII `Drop` guards.
pub fn request_abort() {
    ABORT_REQUESTED.store(true, Ordering::SeqCst);
}

/// Resets the process-wide abort flag (intended for tests or reuse).
pub fn reset_abort() {
    ABORT_REQUESTED.store(false, Ordering::SeqCst);
}

/// Returns `true` if cancellation/termination has been requested.
pub fn is_abort_requested() -> bool {
    ABORT_REQUESTED.load(Ordering::Acquire)
}

/// Returns `Err(InstxError::OperationCancelled)` if cancellation has been requested.
pub fn check_abort() -> Result<()> {
    if is_abort_requested() {
        Err(InstxError::OperationCancelled)
    } else {
        Ok(())
    }
}

/// Installs OS signal/console handlers (`Ctrl+C`, `Ctrl+Break`, `Close` on Windows;
/// `SIGINT`, `SIGTERM` on Linux) so `instx-writer` unwinds stack frames cleanly and runs
/// RAII `Drop` guards (such as restoring Windows `AutomountGuard`) on termination.
pub fn install_signal_handlers() {
    #[cfg(target_os = "windows")]
    {
        use windows_sys::Win32::System::Console::{
            SetConsoleCtrlHandler, CTRL_BREAK_EVENT, CTRL_CLOSE_EVENT, CTRL_C_EVENT,
        };

        unsafe extern "system" fn handler(ctrl_type: u32) -> i32 {
            if matches!(
                ctrl_type,
                CTRL_C_EVENT | CTRL_BREAK_EVENT | CTRL_CLOSE_EVENT
            ) {
                request_abort();
                1
            } else {
                0
            }
        }

        // SAFETY: `handler` is a valid extern "system" callback with `'static` lifetime.
        unsafe {
            SetConsoleCtrlHandler(Some(handler), 1);
        }
    }

    #[cfg(target_os = "linux")]
    {
        extern "C" fn handler(_sig: libc::c_int) {
            ABORT_REQUESTED.store(true, Ordering::SeqCst);
        }

        // SAFETY: Setting standard signal handlers with zeroed `sigset_t` and `sa_flags = 0`
        // (no `SA_RESTART`) so blocking I/O can unwind cleanly on `SIGINT`/`SIGTERM`.
        unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = handler as *const () as libc::sighandler_t;
            libc::sigemptyset(&raw mut action.sa_mask);
            action.sa_flags = 0;
            libc::sigaction(libc::SIGINT, &raw const action, std::ptr::null_mut());
            libc::sigaction(libc::SIGTERM, &raw const action, std::ptr::null_mut());
        }
    }
}
