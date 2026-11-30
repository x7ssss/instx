use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use instx_core::checksum;
use instx_core::drives;
use instx_core::elevate;
use instx_core::error::InstxError;
use instx_core::inspect::{self, FlashMode};
use instx_core::protocol::FlashEvent;
use instx_core::winiso;

#[derive(Debug, Parser)]
#[command(
    name = "instx",
    version,
    about = "Offline-only, zero-telemetry OS image and USB flasher"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// List flashable drives (system/boot and non-USB/SD internal drives are excluded).
    List {
        /// Show all physical drives including locked-out system and internal fixed disks.
        #[arg(long)]
        all: bool,
    },
    /// Inspect an OS image header (raw or .gz/.xz/.zst/.zip) without unpacking to disk.
    Inspect { image: PathBuf },
    /// Verify an image file against an expected SHA-256 or SHA-512 hash.
    Verify { image: PathBuf, hash: String },
    /// Flash an OS image to a target drive via the privileged `instx-writer` helper.
    Write {
        image: PathBuf,
        target: String,
        #[arg(long)]
        verify: bool,
        #[arg(long)]
        checksum: Option<String>,
        /// Provision a local administrator account in autounattend.xml for Windows ISOs.
        #[arg(long)]
        local_user: Option<String>,
        /// Disable automatic BitLocker Device Encryption in autounattend.xml for Windows ISOs.
        #[arg(long)]
        disable_bitlocker: bool,
        /// Bypass TPM 2.0 / Secure Boot / 4 GiB RAM requirements for Windows 11 Setup.
        #[arg(long)]
        bypass_win11: bool,
        /// Skip OOBE privacy, EULA, and OEM registration prompts in autounattend.xml.
        #[arg(long)]
        skip_privacy: bool,
        /// Override motherboard OEM edition key during Windows Setup.
        #[arg(long)]
        edition_key: Option<String>,
        /// Swap EFI bootloaders with Windows UEFI CA 2023 binaries from boot.wim (25H2+ only).
        #[arg(long)]
        ca_2023: bool,
        /// Recursively inject a driver folder into /$WinPEDriver$ on the target Windows USB.
        #[arg(long)]
        driver_dir: Option<PathBuf>,
    },
    /// Restore a target USB drive to clean FAT32/exFAT storage via `instx-writer`.
    Restore {
        target: String,
        #[arg(long, value_enum, default_value_t = FsArg::Fat32)]
        fs: FsArg,
        #[arg(long)]
        label: Option<String>,
    },
    /// Probe a target USB drive to verify true storage capacity (detects counterfeit flash).
    Probe {
        target: String,
        /// Back up and restore touched 4 KiB blocks in RAM instead of destructive overwrite.
        #[arg(long)]
        non_destructive: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum FsArg {
    Fat32,
    Exfat,
}

impl FsArg {
    fn as_str(self) -> &'static str {
        match self {
            Self::Fat32 => "fat32",
            Self::Exfat => "exfat",
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<(), String> {
    match cli.command {
        Command::List { all } => {
            let drives = if all {
                drives::list_all_drives().map_err(|e| e.to_string())?
            } else {
                drives::list_flashable_drives().map_err(|e| e.to_string())?
            };
            if drives.is_empty() {
                println!("No flashable removable drives found.");
                return Ok(());
            }
            for d in drives {
                let mounts = if d.mount_points.is_empty() {
                    "-".to_owned()
                } else {
                    d.mount_points.join(", ")
                };
                let role = if d.is_system_disk {
                    "SYSTEM"
                } else if drives::is_flashable_drive(&d) {
                    "FLASHABLE"
                } else {
                    "INTERNAL"
                };
                println!(
                    "[{role}] {} | {} | {} | {} bytes | {}/{}B sectors | removable={} | mounts: {}",
                    d.device_path,
                    d.model,
                    d.bus_type,
                    d.size_bytes,
                    d.logical_sector_size,
                    d.physical_sector_size,
                    d.is_removable,
                    mounts
                );
            }
            Ok(())
        }
        Command::Inspect { image } => {
            let report = inspect::inspect_image(&image).map_err(|e| e.to_string())?;
            println!("Image:       {}", image.display());
            println!("Kind:        {}", report.kind);
            println!("Mode:        {}", report.recommended_mode);
            if let Some(pt) = &report.partition_table {
                println!("Partitions:  {pt}");
            }
            if let Some(lba) = report.first_usable_lba {
                let slack = if lba > 34 {
                    format!(" (bootloader slack LBA 34..{lba})")
                } else {
                    String::new()
                };
                println!("First LBA:   {lba}{slack}");
            }
            println!("Compression: {}", report.compression);
            if let Some(entry) = &report.archive_entry {
                println!("ZIP Entry:   {entry}");
            }
            if let Some(size) = report.uncompressed_size {
                println!("Size:        {size} bytes");
            }
            println!(
                "Signatures:  MBR={} GPT={} ISO9660={} UDF={} ({} bytes peeked)",
                report.signals.has_mbr,
                report.signals.has_gpt,
                report.signals.has_iso9660,
                report.signals.has_udf,
                report.peeked_bytes
            );
            Ok(())
        }
        Command::Verify { image, hash } => {
            let res = checksum::verify_file(&image, &hash).map_err(|e| e.to_string())?;
            println!(
                "OK ({}): {} ({} bytes)",
                res.algorithm, res.actual, res.bytes_hashed
            );
            Ok(())
        }
        Command::Write {
            image,
            target,
            verify,
            checksum: expected_hash,
            local_user,
            disable_bitlocker,
            bypass_win11,
            skip_privacy,
            edition_key,
            ca_2023,
            driver_dir,
        } => {
            if let Some(hash) = expected_hash {
                let res = checksum::verify_file(&image, &hash).map_err(|e| e.to_string())?;
                println!("Source checksum OK ({}): {}", res.algorithm, res.actual);
            }

            let report = inspect::inspect_image(&image).map_err(|e| e.to_string())?;
            match report.flash_mode {
                FlashMode::RawDd | FlashMode::RequiresFstV02 => {}
                FlashMode::Unsupported => {
                    return Err(
                        "Unrecognized image header; refusing to write without MBR/GPT/UDF signature"
                            .to_owned(),
                    );
                }
            }

            if report.flash_mode == FlashMode::RequiresFstV02 {
                if ca_2023 {
                    winiso::validate_ca_2023_iso(&image).map_err(|e| e.to_string())?;
                }
                if let Some(ref dir) = driver_dir {
                    winiso::collect_driver_files(dir).map_err(|e| e.to_string())?;
                }
            }

            let mut args = vec![
                "write".to_owned(),
                "--image".to_owned(),
                image.to_string_lossy().into_owned(),
                "--target".to_owned(),
                target,
            ];
            if verify {
                args.push("--verify".to_owned());
            }
            if report.flash_mode == FlashMode::RequiresFstV02 {
                if let Some(user) = local_user
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    args.push("--local-user".to_owned());
                    args.push(user.to_owned());
                }
                if disable_bitlocker {
                    args.push("--disable-bitlocker".to_owned());
                }
                if bypass_win11 {
                    args.push("--bypass-win11".to_owned());
                }
                if skip_privacy {
                    args.push("--skip-privacy".to_owned());
                }
                if let Some(key) = edition_key
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    args.push("--edition-key".to_owned());
                    args.push(key.to_owned());
                }
                if ca_2023 {
                    args.push("--ca-2023".to_owned());
                }
                if let Some(dir) = driver_dir {
                    args.push("--driver-dir".to_owned());
                    args.push(dir.to_string_lossy().into_owned());
                }
            }
            invoke_writer(&args)
        }
        Command::Restore { target, fs, label } => {
            let mut args = vec![
                "restore".to_owned(),
                "--target".to_owned(),
                target,
                "--fs".to_owned(),
                fs.as_str().to_owned(),
            ];
            if let Some(lbl) = label {
                args.push("--label".to_owned());
                args.push(lbl);
            }
            invoke_writer(&args)
        }
        Command::Probe {
            target,
            non_destructive,
        } => {
            let mut args = vec!["probe".to_owned(), "--target".to_owned(), target];
            if non_destructive {
                args.push("--non-destructive".to_owned());
            }
            invoke_writer(&args)
        }
    }
}

fn format_mib(bytes: u64) -> f64 {
    bytes as f64 / (1024.0 * 1024.0)
}

fn finish_inline_line(inline_active: &mut bool) {
    if *inline_active {
        println!();
        let _ = io::stdout().flush();
        *inline_active = false;
    }
}

fn invoke_writer(args: &[String]) -> Result<(), String> {
    let mut inline_active = false;
    let mut saw_error_event = false;

    let res = elevate::run_elevated_writer(args, |event| match event {
        FlashEvent::Stage { stage, detail } => {
            finish_inline_line(&mut inline_active);
            if let Some(detail) = detail {
                println!("[{stage}] {detail}");
            } else {
                println!("[{stage}]");
            }
        }
        FlashEvent::Progress {
            bytes_written,
            total_bytes,
            speed_bps,
        } => {
            if total_bytes > 0 {
                let pct = ((bytes_written as f64 / total_bytes as f64) * 100.0).min(100.0);
                print!(
                    "\rWriting: {pct:5.1}% ({:.1} / {:.1} MiB @ {:.2} MiB/s)   ",
                    format_mib(bytes_written),
                    format_mib(total_bytes),
                    format_mib(speed_bps)
                );
            } else {
                print!(
                    "\rWriting: {:.1} MiB ({:.2} MiB/s)   ",
                    format_mib(bytes_written),
                    format_mib(speed_bps)
                );
            }
            let _ = io::stdout().flush();
            inline_active = true;
        }
        FlashEvent::Verifying {
            bytes_checked,
            total_bytes,
        } => {
            if total_bytes > 0 {
                let pct = ((bytes_checked as f64 / total_bytes as f64) * 100.0).min(100.0);
                print!(
                    "\rVerifying: {pct:5.1}% ({:.1} / {:.1} MiB)   ",
                    format_mib(bytes_checked),
                    format_mib(total_bytes)
                );
            } else {
                print!("\rVerifying: {:.1} MiB   ", format_mib(bytes_checked));
            }
            let _ = io::stdout().flush();
            inline_active = true;
        }
        FlashEvent::Done { sha256 } => {
            finish_inline_line(&mut inline_active);
            if sha256.is_empty() {
                println!("Done.");
            } else {
                println!("Done. SHA-256: {sha256}");
            }
        }
        FlashEvent::ProbeDone(report) => {
            finish_inline_line(&mut inline_active);
            println!("Probe Complete ({} ms):", report.elapsed_ms);
            println!("  Status:          {}", report.status);
            println!(
                "  Declared Size:   {:.2} GiB ({} bytes)",
                report.declared_bytes as f64 / (1024.0 * 1024.0 * 1024.0),
                report.declared_bytes
            );
            println!(
                "  Verified Usable: {:.2} GiB ({} bytes)",
                report.verified_bytes as f64 / (1024.0 * 1024.0 * 1024.0),
                report.verified_bytes
            );
            if let Some(wrap_off) = report.wrap_offset_bytes {
                println!(
                    "  Wrap Offset:     {:.2} GiB ({wrap_off} bytes)",
                    wrap_off as f64 / (1024.0 * 1024.0 * 1024.0),
                );
            }
        }
        FlashEvent::Error { message, hint } => {
            finish_inline_line(&mut inline_active);
            saw_error_event = true;
            if let Some(hint) = hint {
                eprintln!("writer error: {message} (hint: {hint})");
            } else {
                eprintln!("writer error: {message}");
            }
        }
    });

    finish_inline_line(&mut inline_active);

    match res {
        Ok(()) => Ok(()),
        Err(InstxError::WriterFailed {
            message,
            hint,
            exit_code,
        }) => {
            if saw_error_event {
                Err(match exit_code {
                    Some(c) => format!("instx-writer failed (exit code {c})"),
                    None => "instx-writer failed".to_owned(),
                })
            } else if let Some(h) = hint {
                Err(format!("{message} ({h})"))
            } else {
                Err(message)
            }
        }
        Err(err) => Err(err.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_cli_subcommands() {
        assert!(matches!(
            Cli::try_parse_from(["instx", "list"]).unwrap().command,
            Command::List { all: false }
        ));
        assert!(matches!(
            Cli::try_parse_from(["instx", "list", "--all"])
                .unwrap()
                .command,
            Command::List { all: true }
        ));

        assert!(matches!(
            Cli::try_parse_from(["instx", "inspect", "arch.iso"])
                .unwrap()
                .command,
            Command::Inspect { .. }
        ));

        assert!(matches!(
            Cli::try_parse_from(["instx", "verify", "arch.iso", "deadbeef"])
                .unwrap()
                .command,
            Command::Verify { .. }
        ));

        let write_cmd = Cli::try_parse_from([
            "instx",
            "write",
            "arch.iso",
            "/dev/sdb",
            "--verify",
            "--checksum",
            "abcd",
            "--local-user",
            "alice",
            "--disable-bitlocker",
            "--bypass-win11",
            "--skip-privacy",
            "--ca-2023",
            "--driver-dir",
            "/tmp/drivers",
        ])
        .unwrap()
        .command;
        match write_cmd {
            Command::Write {
                image,
                target,
                verify,
                checksum,
                local_user,
                disable_bitlocker,
                bypass_win11,
                skip_privacy,
                ca_2023,
                driver_dir,
                ..
            } => {
                assert_eq!(image, PathBuf::from("arch.iso"));
                assert_eq!(target, "/dev/sdb");
                assert!(verify);
                assert_eq!(checksum.as_deref(), Some("abcd"));
                assert_eq!(local_user.as_deref(), Some("alice"));
                assert!(disable_bitlocker);
                assert!(bypass_win11);
                assert!(skip_privacy);
                assert!(ca_2023);
                assert_eq!(driver_dir, Some(PathBuf::from("/tmp/drivers")));
            }
            _ => panic!("expected write"),
        }

        let restore_cmd =
            Cli::try_parse_from(["instx", "restore", "\\\\.\\PhysicalDrive1", "--fs", "exfat"])
                .unwrap()
                .command;
        match restore_cmd {
            Command::Restore { target, fs, .. } => {
                assert_eq!(target, "\\\\.\\PhysicalDrive1");
                assert_eq!(fs, FsArg::Exfat);
            }
            _ => panic!("expected restore"),
        }

        let probe_cmd = Cli::try_parse_from([
            "instx",
            "probe",
            "\\\\.\\PhysicalDrive2",
            "--non-destructive",
        ])
        .unwrap()
        .command;
        match probe_cmd {
            Command::Probe {
                target,
                non_destructive,
            } => {
                assert_eq!(target, "\\\\.\\PhysicalDrive2");
                assert!(non_destructive);
            }
            _ => panic!("expected probe"),
        }
    }
}
