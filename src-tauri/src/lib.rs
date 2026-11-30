use std::panic::{self, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::{Arc, Mutex};

use instx_core::checksum::{self, VerifyResult};
use instx_core::drives::{self, DriveInfo};
use instx_core::elevate::{self, CancelHandle, CANCELLED_HINT};
use instx_core::error::InstxError;
use instx_core::inspect::{self, FlashMode, ImageInspection};
use instx_core::protocol::{FlashEvent, FlashStage, ProbeReport};
use instx_core::restore::{self, FilesystemKind};
use instx_core::unattend::{self, WindowsUnattendOptions};
use instx_core::winiso;
use tauri::Emitter;
use tauri_plugin_dialog::DialogExt;

const FLASH_EVENT_TOPIC: &str = "instx://flash-event";

#[derive(Clone, Default)]
struct ActiveJobState {
    active: Arc<Mutex<Option<CancelHandle>>>,
}

impl ActiveJobState {
    fn start_job(&self) -> Result<CancelHandle, String> {
        let mut guard = self
            .active
            .lock()
            .map_err(|_| "active job state poisoned".to_owned())?;
        if guard.is_some() {
            return Err("Another disk operation is already in progress".to_owned());
        }
        let handle = CancelHandle::new();
        *guard = Some(handle.clone());
        Ok(handle)
    }

    fn cancel_current(&self) -> bool {
        let guard = self.active.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ref handle) = *guard {
            handle.cancel()
        } else {
            false
        }
    }
}

struct ActiveJobGuard {
    state: ActiveJobState,
}

impl Drop for ActiveJobGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.state.active.lock() {
            *guard = None;
        }
    }
}

#[tauri::command]
async fn pick_image_file(app: tauri::AppHandle) -> Result<Option<String>, String> {
    let picked = app
        .dialog()
        .file()
        .set_title("Select OS Image")
        .add_filter(
            "OS Images",
            &["iso", "img", "raw", "gz", "xz", "zst", "zip"],
        )
        .add_filter("All Files", &["*"])
        .blocking_pick_file();

    Ok(picked
        .and_then(|fp| fp.into_path().ok())
        .map(|path| path.to_string_lossy().into_owned()))
}

#[tauri::command]
async fn pick_driver_dir(app: tauri::AppHandle) -> Result<Option<String>, String> {
    let picked = app
        .dialog()
        .file()
        .set_title("Select Driver Folder ($WinPEDriver$)")
        .blocking_pick_folder();

    Ok(picked
        .and_then(|fp| fp.into_path().ok())
        .map(|path| path.to_string_lossy().into_owned()))
}

#[tauri::command]
async fn list_drives() -> Result<Vec<DriveInfo>, String> {
    tauri::async_runtime::spawn_blocking(|| {
        match panic::catch_unwind(AssertUnwindSafe(drives::list_flashable_drives)) {
            Ok(Ok(list)) => Ok(list),
            Ok(Err(err)) => Err(err.to_string()),
            Err(payload) => Err(format_panic("Drive enumeration not yet wired", payload)),
        }
    })
    .await
    .map_err(|e| format!("drive enumeration task failed: {e}"))?
}

#[tauri::command]
async fn inspect_image(path: String) -> Result<ImageInspection, String> {
    tauri::async_runtime::spawn_blocking(move || {
        inspect::inspect_image(Path::new(&path)).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("image inspection task failed: {e}"))?
}

#[tauri::command]
async fn verify_image_checksum(
    path: String,
    expected_hash: String,
) -> Result<VerifyResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        checksum::verify_file(Path::new(&path), &expected_hash).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("checksum verification task failed: {e}"))?
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
async fn flash_image(
    app: tauri::AppHandle,
    state: tauri::State<'_, ActiveJobState>,
    image_path: String,
    target_device: String,
    verify: bool,
    checksum: Option<String>,
    unattend: Option<WindowsUnattendOptions>,
    driver_dir: Option<String>,
) -> Result<String, String> {
    let cancel = state.start_job()?;
    let _job_guard = ActiveJobGuard {
        state: state.inner().clone(),
    };

    tauri::async_runtime::spawn_blocking(move || {
        let img = PathBuf::from(&image_path);

        if let Some(expected) = checksum.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            let _ = app.emit(
                FLASH_EVENT_TOPIC,
                FlashEvent::Stage {
                    stage: FlashStage::Inspecting,
                    detail: Some("Verifying source image checksum...".to_owned()),
                },
            );
            match checksum::verify_file_cancellable(&img, expected, cancel.flag()) {
                Ok(_) => {}
                Err(InstxError::OperationCancelled) => {
                    let _ = app.emit(
                        FLASH_EVENT_TOPIC,
                        FlashEvent::Error {
                            message: "Operation cancelled by user".to_owned(),
                            hint: Some(CANCELLED_HINT.to_owned()),
                        },
                    );
                    return Err("Operation cancelled by user".to_owned());
                }
                Err(err) => return Err(err.to_string()),
            }
        }

        let report = inspect::inspect_image(&img).map_err(|e| e.to_string())?;
        match report.flash_mode {
            FlashMode::RawDd | FlashMode::RequiresFstV02 => {}
            FlashMode::Unsupported => {
                return Err(
                    "Unrecognized image header; refusing to flash without MBR/GPT/UDF signature."
                        .to_owned(),
                );
            }
        }

        let mut args = vec![
            "write".to_owned(),
            "--image".to_owned(),
            image_path,
            "--target".to_owned(),
            target_device,
        ];
        if verify {
            args.push("--verify".to_owned());
        }

        if report.flash_mode == FlashMode::RequiresFstV02 {
            let win_opts = unattend.unwrap_or_default();
            // Fail fast on malformed inputs, 24H2 CA 2023 blocks, or invalid driver dirs before elevation.
            unattend::generate_unattend_xml(&win_opts).map_err(|e| e.to_string())?;

            let use_ca_2023 = win_opts.ca_2023_bootloader;
            if use_ca_2023 {
                winiso::validate_ca_2023_iso(&img).map_err(|e| e.to_string())?;
            }

            let clean_driver_dir = driver_dir
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            if let Some(ref dir) = clean_driver_dir {
                winiso::collect_driver_files(Path::new(dir)).map_err(|e| e.to_string())?;
            }

            if let Some(user) = win_opts
                .local_username
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                args.push("--local-user".to_owned());
                args.push(user.to_owned());
            }
            if win_opts.disable_bitlocker {
                args.push("--disable-bitlocker".to_owned());
            }
            if win_opts.bypass_requirements {
                args.push("--bypass-win11".to_owned());
            }
            if win_opts.skip_privacy_prompts {
                args.push("--skip-privacy".to_owned());
            }
            if let Some(key) = win_opts
                .edition_key
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                args.push("--edition-key".to_owned());
                args.push(key.to_owned());
            }
            if use_ca_2023 {
                args.push("--ca-2023".to_owned());
            }
            if let Some(dir) = clean_driver_dir {
                args.push("--driver-dir".to_owned());
                args.push(dir);
            }
        }

        let outcome = run_writer_elevated(&app, &args, &cancel)?;
        Ok(outcome.done_sha)
    })
    .await
    .map_err(|e| format!("flash task failed: {e}"))?
}

#[tauri::command]
async fn restore_drive(
    app: tauri::AppHandle,
    state: tauri::State<'_, ActiveJobState>,
    target_device: String,
    filesystem: String,
    label: Option<String>,
) -> Result<(), String> {
    let cancel = state.start_job()?;
    let _job_guard = ActiveJobGuard {
        state: state.inner().clone(),
    };

    tauri::async_runtime::spawn_blocking(move || {
        let fs = FilesystemKind::from_str(&filesystem).map_err(|e| e.to_string())?;
        let cleaned_label = label
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|lbl| restore::validate_volume_label(lbl, fs))
            .transpose()
            .map_err(|e| e.to_string())?;

        let mut args = vec![
            "restore".to_owned(),
            "--target".to_owned(),
            target_device,
            "--fs".to_owned(),
            fs.as_str().to_owned(),
        ];
        if let Some(lbl) = cleaned_label {
            args.push("--label".to_owned());
            args.push(lbl);
        }

        let _ = run_writer_elevated(&app, &args, &cancel)?;
        Ok(())
    })
    .await
    .map_err(|e| format!("restore task failed: {e}"))?
}

#[tauri::command]
async fn probe_drive(
    app: tauri::AppHandle,
    state: tauri::State<'_, ActiveJobState>,
    target_device: String,
    non_destructive: bool,
) -> Result<ProbeReport, String> {
    let cancel = state.start_job()?;
    let _job_guard = ActiveJobGuard {
        state: state.inner().clone(),
    };

    tauri::async_runtime::spawn_blocking(move || {
        let mut args = vec!["probe".to_owned(), "--target".to_owned(), target_device];
        if non_destructive {
            args.push("--non-destructive".to_owned());
        }

        let outcome = run_writer_elevated(&app, &args, &cancel)?;
        outcome
            .probe_report
            .ok_or_else(|| "probe finished without emitting a capacity report".to_owned())
    })
    .await
    .map_err(|e| format!("probe task failed: {e}"))?
}

#[tauri::command]
async fn cancel_active_job(state: tauri::State<'_, ActiveJobState>) -> Result<bool, String> {
    Ok(state.cancel_current())
}

struct WriterOutcome {
    done_sha: String,
    probe_report: Option<ProbeReport>,
}

fn run_writer_elevated(
    app: &tauri::AppHandle,
    args: &[String],
    cancel: &CancelHandle,
) -> Result<WriterOutcome, String> {
    let mut done_sha = String::new();
    let mut probe_report = None;
    let res = elevate::run_elevated_writer_cancellable(args, Some(cancel), |event| {
        match &event {
            FlashEvent::Done { sha256 } => done_sha = sha256.clone(),
            FlashEvent::ProbeDone(report) => probe_report = Some(report.clone()),
            _ => {}
        }
        let _ = app.emit(FLASH_EVENT_TOPIC, &event);
    });

    match res {
        Ok(()) => Ok(WriterOutcome {
            done_sha,
            probe_report,
        }),
        Err(InstxError::WriterFailed {
            message,
            hint: Some(hint),
            ..
        }) => Err(format!("{message} ({hint})")),
        Err(err) => Err(err.to_string()),
    }
}

fn format_panic(prefix: &str, payload: Box<dyn std::any::Any + Send>) -> String {
    let detail = if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_owned()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "panic".to_owned()
    };
    format!("{prefix}: {detail}")
}

/// Runs the unprivileged Tauri desktop application.
#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .manage(ActiveJobState::default())
        .plugin(tauri_plugin_dialog::init())
        .invoke_handler(tauri::generate_handler![
            pick_image_file,
            pick_driver_dir,
            list_drives,
            inspect_image,
            verify_image_checksum,
            flash_image,
            restore_drive,
            probe_drive,
            cancel_active_job,
        ])
        .run(tauri::generate_context!())
        .expect("error while running instx");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writer_binary_name_matches_platform() {
        let bin = elevate::resolve_writer_binary();
        let name = bin.file_name().unwrap().to_string_lossy();
        if cfg!(windows) {
            assert_eq!(name, "instx-writer.exe");
        } else {
            assert_eq!(name, "instx-writer");
        }
    }

    #[test]
    fn active_job_state_tracks_exclusivity_and_cancellation() {
        let state = ActiveJobState::default();
        assert!(!state.cancel_current());

        let handle = state.start_job().expect("first job starts");
        assert!(state.start_job().is_err());

        {
            let _guard = ActiveJobGuard {
                state: state.clone(),
            };
            assert!(state.cancel_current());
            assert!(handle.is_cancelled());
            assert!(!state.cancel_current());
        }

        assert!(state.start_job().is_ok());
    }
}
