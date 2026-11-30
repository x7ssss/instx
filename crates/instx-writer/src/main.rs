use std::fs::{File, OpenOptions};
use std::io::{self, BufWriter, Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use instx_core::abort;
use instx_core::error::InstxError;
use instx_core::inspect::{self, ImageKind};
use instx_core::probe::{self, ProbeOptions};
use instx_core::protocol::FlashEvent;
use instx_core::restore::{self, FilesystemKind, RestoreOptions};
use instx_core::unattend::{WindowsArch, WindowsUnattendOptions};
use instx_core::winiso::{self, WindowsIsoOptions};
use instx_core::writer::{self, WriteOptions};

#[derive(Debug, Parser)]
#[command(
    name = "instx-writer",
    about = "Privileged raw block I/O helper for instx"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Flash an OS image to a physical target drive using aligned direct I/O.
    Write {
        #[arg(long)]
        image: PathBuf,
        #[arg(long)]
        target: String,
        #[arg(long)]
        verify: bool,
        #[arg(long)]
        local_user: Option<String>,
        #[arg(long)]
        disable_bitlocker: bool,
        #[arg(long)]
        bypass_win11: bool,
        #[arg(long)]
        skip_privacy: bool,
        #[arg(long)]
        edition_key: Option<String>,
        #[arg(long)]
        ca_2023: bool,
        #[arg(long)]
        driver_dir: Option<PathBuf>,
        #[arg(long)]
        pipe: Option<String>,
        #[arg(long, hide = true)]
        cancel_pipe: Option<String>,
    },
    /// Wipe headers and restore a drive to clean FAT32/exFAT storage.
    Restore {
        #[arg(long)]
        target: String,
        #[arg(long, value_enum)]
        fs: FsArg,
        #[arg(long)]
        label: Option<String>,
        #[arg(long)]
        pipe: Option<String>,
        #[arg(long, hide = true)]
        cancel_pipe: Option<String>,
    },
    /// Probe a physical USB drive to detect counterfeit capacity and integrity.
    Probe {
        #[arg(long)]
        target: String,
        #[arg(long)]
        non_destructive: bool,
        #[arg(long)]
        pipe: Option<String>,
        #[arg(long, hide = true)]
        cancel_pipe: Option<String>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum FsArg {
    Fat32,
    Exfat,
}

impl From<FsArg> for FilesystemKind {
    fn from(value: FsArg) -> Self {
        match value {
            FsArg::Fat32 => FilesystemKind::Fat32,
            FsArg::Exfat => FilesystemKind::Exfat,
        }
    }
}

enum EventSink {
    Stdout(BufWriter<io::Stdout>),
    Pipe(BufWriter<File>),
}

impl EventSink {
    fn open(pipe: Option<&str>) -> io::Result<Self> {
        match pipe {
            Some(name) => {
                let path = normalize_pipe_path(name);
                let file = OpenOptions::new().write(true).open(&path)?;
                Ok(Self::Pipe(BufWriter::new(file)))
            }
            None => Ok(Self::Stdout(BufWriter::new(io::stdout()))),
        }
    }

    fn emit(&mut self, event: &FlashEvent) {
        let res = match self {
            Self::Stdout(w) => event.write_json_line(w),
            Self::Pipe(w) => event.write_json_line(w),
        };
        if let Err(err) = res {
            if err.kind() == io::ErrorKind::BrokenPipe {
                abort::request_abort();
            } else {
                let _ = writeln!(io::stderr(), "failed to write FlashEvent: {err}");
            }
        }
    }
}

fn normalize_pipe_path(name: &str) -> String {
    #[cfg(target_os = "windows")]
    {
        if name.starts_with(r"\\.\pipe\") || name.starts_with(r"\\?\pipe\") {
            name.to_owned()
        } else {
            format!(r"\\.\pipe\{name}")
        }
    }

    #[cfg(not(target_os = "windows"))]
    {
        name.to_owned()
    }
}

fn hint_for_error(err: &InstxError) -> Option<String> {
    match err {
        InstxError::SystemDiskRejected { .. } => {
            Some("Choose a removable USB/SD target; system disks are hard-blocked.".to_owned())
        }
        InstxError::ControlledFolderAccessBlocked { hint, .. } => Some(hint.clone()),
        InstxError::VolumeLocked { hint, .. } => hint.clone(),
        InstxError::OperationCancelled => Some(
            "Replug the USB drive or use Restore USB if the partition table was partially written."
                .to_owned(),
        ),
        InstxError::UnsupportedImageMode { .. } => {
            Some("Inspect the image with `instx inspect` to check supported modes.".to_owned())
        }
        InstxError::Ca2023Unsupported { .. } => Some(
            "Use a Windows 11 25H2+ (build 26200+) ISO or disable the Windows UEFI CA 2023 bootloader option."
                .to_owned(),
        ),
        InstxError::ChecksumMismatch { .. } => {
            Some("Re-download or verify the source image before flashing.".to_owned())
        }
        InstxError::Io(io_err) if io_err.kind() == io::ErrorKind::PermissionDenied => Some(
            "Run instx-writer with administrator (Windows) or root/disk-group (Linux) privileges."
                .to_owned(),
        ),
        _ => None,
    }
}

fn spawn_cancel_pipe_watcher(cancel_pipe: &str) {
    let path = normalize_pipe_path(cancel_pipe);
    std::thread::spawn(move || {
        if let Ok(mut file) = OpenOptions::new().read(true).open(&path) {
            let mut buf = [0u8; 1];
            loop {
                match file.read(&mut buf) {
                    Ok(0) => {
                        abort::request_abort();
                        break;
                    }
                    Ok(_) if buf[0] == b'C' => {
                        abort::request_abort();
                        break;
                    }
                    Ok(_) => {}
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        }
    });
}

fn run() -> ExitCode {
    abort::install_signal_handlers();

    let cli = Cli::parse();
    let (pipe_arg, cancel_pipe_arg) = match &cli.command {
        Command::Write {
            pipe, cancel_pipe, ..
        }
        | Command::Restore {
            pipe, cancel_pipe, ..
        }
        | Command::Probe {
            pipe, cancel_pipe, ..
        } => (pipe.as_deref(), cancel_pipe.as_deref()),
    };

    if let Some(cancel_pipe) = cancel_pipe_arg {
        spawn_cancel_pipe_watcher(cancel_pipe);
    }

    let mut sink = match EventSink::open(pipe_arg) {
        Ok(sink) => sink,
        Err(err) => {
            let _ = writeln!(io::stderr(), "failed to open event stream: {err}");
            return ExitCode::FAILURE;
        }
    };

    let result = match cli.command {
        Command::Write {
            image,
            target,
            verify,
            local_user,
            disable_bitlocker,
            bypass_win11,
            skip_privacy,
            edition_key,
            ca_2023,
            driver_dir,
            pipe: _,
            cancel_pipe: _,
        } => match inspect::inspect_image(&image) {
            Ok(inspection) if inspection.kind == ImageKind::WindowsOptical => {
                let opts = WindowsIsoOptions {
                    iso_path: image,
                    target_device: target,
                    verify,
                    expected_sha256: None,
                    ca_2023_bootloader: ca_2023,
                    driver_dir,
                    unattend: WindowsUnattendOptions {
                        local_username: local_user,
                        disable_bitlocker,
                        bypass_requirements: bypass_win11,
                        skip_privacy_prompts: skip_privacy,
                        edition_key,
                        arch: WindowsArch::Amd64,
                        ca_2023_bootloader: ca_2023,
                    },
                };
                winiso::flash_windows_iso(&opts, |ev| sink.emit(&ev)).map(|res| {
                    sink.emit(&FlashEvent::Done {
                        sha256: res.boot_sha256,
                    });
                })
            }
            Ok(_) => {
                let opts = WriteOptions {
                    image_path: image,
                    target_device: target,
                    verify,
                    expected_sha256: None,
                };
                writer::flash_image(&opts, |ev| sink.emit(&ev)).map(|res| {
                    sink.emit(&FlashEvent::Done { sha256: res.sha256 });
                })
            }
            Err(err) => Err(err),
        },
        Command::Restore {
            target,
            fs,
            label,
            pipe: _,
            cancel_pipe: _,
        } => {
            let opts = RestoreOptions {
                target_device: target,
                filesystem: fs.into(),
                label,
            };
            restore::restore_drive(&opts, |ev| sink.emit(&ev))
        }
        Command::Probe {
            target,
            non_destructive,
            pipe: _,
            cancel_pipe: _,
        } => {
            let opts = ProbeOptions {
                target_device: target,
                non_destructive,
            };
            probe::probe_drive(&opts, |ev| sink.emit(&ev)).map(|_| ())
        }
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            sink.emit(&FlashEvent::Error {
                message: err.to_string(),
                hint: hint_for_error(&err),
            });
            ExitCode::FAILURE
        }
    }
}

fn main() -> ExitCode {
    run()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_write_subcommand() {
        let cli = Cli::try_parse_from([
            "instx-writer",
            "write",
            "--image",
            "ubuntu.iso",
            "--target",
            "/dev/sdb",
            "--verify",
            "--pipe",
            "instx-pipe-1",
        ])
        .unwrap();

        match cli.command {
            Command::Write {
                image,
                target,
                verify,
                pipe,
                ..
            } => {
                assert_eq!(image, PathBuf::from("ubuntu.iso"));
                assert_eq!(target, "/dev/sdb");
                assert!(verify);
                assert_eq!(pipe.as_deref(), Some("instx-pipe-1"));
            }
            _ => panic!("expected write subcommand"),
        }

        let win_cli = Cli::try_parse_from([
            "instx-writer",
            "write",
            "--image",
            "win11.iso",
            "--target",
            "\\\\.\\PhysicalDrive1",
            "--local-user",
            "admin",
            "--disable-bitlocker",
            "--bypass-win11",
            "--skip-privacy",
            "--edition-key",
            "VK7JG-NPHTM-C97JM-9MPGT-3V66T",
            "--ca-2023",
            "--driver-dir",
            "C:\\Drivers\\VMD",
        ])
        .unwrap();
        match win_cli.command {
            Command::Write {
                local_user,
                disable_bitlocker,
                bypass_win11,
                skip_privacy,
                edition_key,
                ca_2023,
                driver_dir,
                ..
            } => {
                assert_eq!(local_user.as_deref(), Some("admin"));
                assert!(disable_bitlocker);
                assert!(bypass_win11);
                assert!(skip_privacy);
                assert_eq!(
                    edition_key.as_deref(),
                    Some("VK7JG-NPHTM-C97JM-9MPGT-3V66T")
                );
                assert!(ca_2023);
                assert_eq!(driver_dir, Some(PathBuf::from("C:\\Drivers\\VMD")));
            }
            _ => panic!("expected write subcommand"),
        }
    }

    #[test]
    fn parses_restore_subcommand() {
        let cli = Cli::try_parse_from([
            "instx-writer",
            "restore",
            "--target",
            "\\\\.\\PhysicalDrive2",
            "--fs",
            "exfat",
            "--label",
            "CLEAN_USB",
        ])
        .unwrap();

        match cli.command {
            Command::Restore {
                target,
                fs,
                label,
                pipe,
                cancel_pipe: _,
            } => {
                assert_eq!(target, "\\\\.\\PhysicalDrive2");
                assert_eq!(fs, FsArg::Exfat);
                assert_eq!(label.as_deref(), Some("CLEAN_USB"));
                assert!(pipe.is_none());
            }
            _ => panic!("expected restore subcommand"),
        }
    }

    #[test]
    fn parses_probe_subcommand() {
        let cli = Cli::try_parse_from([
            "instx-writer",
            "probe",
            "--target",
            "\\\\.\\PhysicalDrive3",
            "--non-destructive",
            "--pipe",
            "instx-probe-1",
        ])
        .unwrap();

        match cli.command {
            Command::Probe {
                target,
                non_destructive,
                pipe,
                cancel_pipe: _,
            } => {
                assert_eq!(target, "\\\\.\\PhysicalDrive3");
                assert!(non_destructive);
                assert_eq!(pipe.as_deref(), Some("instx-probe-1"));
            }
            _ => panic!("expected probe subcommand"),
        }
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn normalizes_windows_pipe_names() {
        assert_eq!(normalize_pipe_path("instx-1"), r"\\.\pipe\instx-1");
        assert_eq!(
            normalize_pipe_path(r"\\.\pipe\already"),
            r"\\.\pipe\already"
        );
    }
}
