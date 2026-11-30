use std::io::Read;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

use crate::aligned::{round_up_to, AlignedBuf};
use crate::checksum;
pub use crate::direct_io::{compute_transfer_size, MAX_TRANSFER_BYTES};
use crate::direct_io::{zero_dual_ends, BlockDevice, DirectBlockDevice, DirectOpenOptions};
use crate::drives;
use crate::error::{InstxError, Result};
use crate::inspect::{self, FlashMode};
use crate::protocol::{FlashEvent, FlashStage};
use crate::stream;

const PROGRESS_THROTTLE: Duration = Duration::from_millis(100);
const HEADER_CAPTURE_BYTES: usize = 64 * 1024;

/// Configuration for flashing an OS image to a physical block device.
#[derive(Debug, Clone)]
pub struct WriteOptions {
    pub image_path: PathBuf,
    pub target_device: String,
    pub verify: bool,
    pub expected_sha256: Option<String>,
}

/// Summary returned after a successful flash (and optional cold-cache verification).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteResult {
    pub bytes_written: u64,
    pub sha256: String,
    pub verified: bool,
}

/// Zero-pads a partial trailing chunk in `buf` up to the next `sector_size`
/// boundary and returns the sector-aligned byte count ready for direct I/O.
pub fn pad_trailing_sector(
    buf: &mut AlignedBuf,
    valid_bytes: usize,
    sector_size: usize,
) -> Result<usize> {
    if valid_bytes > buf.len() {
        return Err(InstxError::InvalidLayout {
            reason: format!(
                "valid byte count ({valid_bytes}) exceeds AlignedBuf capacity ({})",
                buf.len()
            ),
        });
    }
    if sector_size == 0 || !sector_size.is_power_of_two() {
        return Err(InstxError::InvalidArgument {
            reason: format!("sector size must be a non-zero power of two, got {sector_size}"),
        });
    }

    let padded = round_up_to(valid_bytes, sector_size).ok_or(InstxError::InvalidLayout {
        reason: "trailing sector padding size overflow".to_owned(),
    })?;
    if padded > buf.len() {
        return Err(InstxError::InvalidLayout {
            reason: format!(
                "padded transfer length ({padded}) exceeds AlignedBuf capacity ({})",
                buf.len()
            ),
        });
    }

    buf.as_mut_slice()[valid_bytes..padded].fill(0);
    Ok(padded)
}

/// Single-writer bounded synchronous direct-I/O engine with optional cold-cache
/// unbuffered SHA-256 read-back verification.
pub fn flash_image<F>(opts: &WriteOptions, mut on_event: F) -> Result<WriteResult>
where
    F: FnMut(FlashEvent),
{
    let total_bytes = validate_raw_flash_source(opts, &mut on_event)?;

    let target = drives::validate_target_drive(&opts.target_device)?;
    // Hard invariant: re-verify `ensure_target_safe` right before opening any write handle.
    drives::ensure_target_safe(&target)?;

    let mut dev = DirectBlockDevice::open(
        &target,
        DirectOpenOptions { clear_layout: true },
        &mut on_event,
    )?;

    let (result, first_usable_lba) = write_and_verify_on_device(
        &mut dev,
        opts,
        &target.device_path,
        total_bytes,
        &mut on_event,
    )?;

    let skip_windows_update = first_usable_lba.is_some_and(|first_usable| first_usable > 34);
    let update_partitions = cfg!(target_os = "linux") || !skip_windows_update;
    dev.finish(update_partitions, false)?;

    Ok(result)
}

/// Runs the raw block flashing and optional cold-cache verification pipeline
/// directly against any [`BlockDevice`] (including virtual file-backed test disks).
pub fn flash_image_on_device<D: BlockDevice, F: FnMut(FlashEvent)>(
    dev: &mut D,
    opts: &WriteOptions,
    mut on_event: F,
) -> Result<WriteResult> {
    let total_bytes = validate_raw_flash_source(opts, &mut on_event)?;
    let label = if opts.target_device.trim().is_empty() {
        "virtual-disk"
    } else {
        opts.target_device.as_str()
    };
    let (res, _) = write_and_verify_on_device(dev, opts, label, total_bytes, &mut on_event)?;
    Ok(res)
}

fn validate_raw_flash_source<F: FnMut(FlashEvent)>(
    opts: &WriteOptions,
    on_event: &mut F,
) -> Result<Option<u64>> {
    on_event(FlashEvent::Stage {
        stage: FlashStage::Inspecting,
        detail: Some(format!("Inspecting {}", opts.image_path.display())),
    });

    if let Some(expected) = opts
        .expected_sha256
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        checksum::verify_file(&opts.image_path, expected)?;
    }

    let inspection = inspect::inspect_image(&opts.image_path)?;
    match inspection.flash_mode {
        FlashMode::RawDd => Ok(inspection.uncompressed_size),
        FlashMode::RequiresFstV02 => Err(InstxError::UnsupportedImageMode {
            kind: inspection.kind.to_string(),
            reason:
                "Windows UDF optical images require Windows ISO FST mode; Raw DD is unsupported"
                    .to_owned(),
        }),
        FlashMode::Unsupported => Err(InstxError::UnsupportedImageMode {
            kind: inspection.kind.to_string(),
            reason: "Image lacks recognizable MBR/GPT boot headers for Raw DD flashing".to_owned(),
        }),
    }
}

fn read_full_chunk(reader: &mut dyn Read, dst: &mut [u8]) -> Result<usize> {
    let mut filled = 0usize;
    while filled < dst.len() {
        let n = reader.read(&mut dst[filled..])?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    Ok(filled)
}

fn capture_leading_header(header_buf: &mut [u8], header_len: &mut usize, chunk: &[u8]) {
    if *header_len >= header_buf.len() {
        return;
    }
    let copy_len = (header_buf.len() - *header_len).min(chunk.len());
    header_buf[*header_len..*header_len + copy_len].copy_from_slice(&chunk[..copy_len]);
    *header_len += copy_len;
}

/// Inspects the captured leading 64 KiB for a GPT header (`EFI PART`) and
/// returns `FirstUsableLBA` (header offset 40..48) if present.
pub(crate) fn gpt_first_usable_lba(header: &[u8], sector_size: usize) -> Option<u64> {
    inspect::parse_gpt_first_usable_lba(header, &[sector_size])
}

fn compute_speed_bps(bytes: u64, elapsed: Duration) -> u64 {
    let secs = elapsed.as_secs_f64();
    if secs <= 0.001 {
        0
    } else {
        (bytes as f64 / secs) as u64
    }
}

fn write_and_verify_on_device<D: BlockDevice, F: FnMut(FlashEvent)>(
    dev: &mut D,
    opts: &WriteOptions,
    target_label: &str,
    total_bytes: Option<u64>,
    on_event: &mut F,
) -> Result<(WriteResult, Option<u64>)> {
    let sector_size = dev.sector_size().max(512);
    let chunk_size = dev.chunk_size().max(sector_size);
    let capacity_bytes = dev.capacity_bytes();
    let mut io_buf = AlignedBuf::new_sector_aligned(chunk_size, sector_size)?;

    on_event(FlashEvent::Stage {
        stage: FlashStage::Wiping,
        detail: Some("Zeroing leading 8 MiB and trailing 1 MiB".to_owned()),
    });
    zero_dual_ends(dev, &mut io_buf)?;

    on_event(FlashEvent::Stage {
        stage: FlashStage::Writing,
        detail: Some(format!("Writing image to {target_label}")),
    });

    let mut header_capture = [0u8; HEADER_CAPTURE_BYTES];
    let mut header_len = 0usize;

    let (bytes_written, written_sha256) = stream::with_image_stream(
        &opts.image_path,
        |reader, meta| {
            let expected_total = total_bytes.or(meta.uncompressed_size).unwrap_or(0);
            let mut hasher = Sha256::new();
            let mut written_total = 0u64;
            let start = Instant::now();
            let mut last_emit = Instant::now();

            loop {
                crate::abort::check_abort()?;
                let valid = read_full_chunk(reader, &mut io_buf.as_mut_slice()[..chunk_size])?;
                if valid == 0 {
                    break;
                }

                let end_pos = written_total.saturating_add(valid as u64);
                if capacity_bytes > 0 && end_pos > capacity_bytes {
                    return Err(InstxError::InvalidLayout {
                        reason: format!(
                            "image size ({end_pos} bytes) exceeds target capacity ({capacity_bytes} bytes)"
                        ),
                    });
                }

                capture_leading_header(
                    &mut header_capture,
                    &mut header_len,
                    &io_buf.as_slice()[..valid],
                );
                hasher.update(&io_buf.as_slice()[..valid]);

                let write_len = if valid < chunk_size {
                    pad_trailing_sector(&mut io_buf, valid, sector_size)?
                } else {
                    chunk_size
                };

                dev.write_at(written_total, &io_buf.as_slice()[..write_len])?;
                written_total = end_pos;

                if last_emit.elapsed() >= PROGRESS_THROTTLE {
                    on_event(FlashEvent::Progress {
                        bytes_written: written_total,
                        total_bytes: expected_total,
                        speed_bps: compute_speed_bps(written_total, start.elapsed()),
                    });
                    last_emit = Instant::now();
                }
            }

            on_event(FlashEvent::Progress {
                bytes_written: written_total,
                total_bytes: expected_total.max(written_total),
                speed_bps: compute_speed_bps(written_total, start.elapsed()),
            });

            Ok((
                written_total,
                checksum::encode_lower_hex(&hasher.finalize()),
            ))
        },
    )?;

    on_event(FlashEvent::Stage {
        stage: FlashStage::Syncing,
        detail: Some("Flushing device buffers".to_owned()),
    });
    dev.flush()?;

    if opts.verify {
        on_event(FlashEvent::Stage {
            stage: FlashStage::Verifying,
            detail: Some("Running cold-cache unbuffered SHA-256 read-back".to_owned()),
        });
        dev.flush_and_drop_cache()?;

        let mut verify_hasher = Sha256::new();
        let mut checked = 0u64;
        let mut last_emit = Instant::now();

        while checked < bytes_written {
            crate::abort::check_abort()?;
            let remaining = (bytes_written - checked) as usize;
            let valid = remaining.min(chunk_size);
            let read_len = round_up_to(valid, sector_size).ok_or(InstxError::InvalidLayout {
                reason: "aligned verification read overflow".to_owned(),
            })?;

            dev.read_at(checked, &mut io_buf.as_mut_slice()[..read_len])?;
            verify_hasher.update(&io_buf.as_slice()[..valid]);
            checked += valid as u64;

            if last_emit.elapsed() >= PROGRESS_THROTTLE {
                on_event(FlashEvent::Verifying {
                    bytes_checked: checked,
                    total_bytes: bytes_written,
                });
                last_emit = Instant::now();
            }
        }

        on_event(FlashEvent::Verifying {
            bytes_checked: checked,
            total_bytes: bytes_written,
        });

        let readback_sha256 = checksum::encode_lower_hex(&verify_hasher.finalize());
        if readback_sha256 != written_sha256 {
            return Err(InstxError::ChecksumMismatch {
                algorithm: "sha256",
                expected: written_sha256,
                actual: readback_sha256,
            });
        }
    }

    let first_usable = gpt_first_usable_lba(&header_capture[..header_len], sector_size);
    Ok((
        WriteResult {
            bytes_written,
            sha256: written_sha256,
            verified: opts.verify,
        },
        first_usable,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::direct_io::dual_end_wipe_ranges;

    #[test]
    fn transfer_size_respects_max_transfer_length_cap() {
        assert_eq!(compute_transfer_size(None, 512), MAX_TRANSFER_BYTES);
        assert_eq!(compute_transfer_size(Some(0), 512), MAX_TRANSFER_BYTES);
        assert_eq!(
            compute_transfer_size(Some(4 * 1024 * 1024), 512),
            MAX_TRANSFER_BYTES
        );
        assert_eq!(compute_transfer_size(Some(128 * 1024), 512), 128 * 1024);
        assert_eq!(compute_transfer_size(Some(130_000), 512), 126_976);
        assert_eq!(compute_transfer_size(Some(2048), 512), 2048);
    }

    #[test]
    fn trailing_sector_is_zero_padded_inside_aligned_buf() {
        let mut buf = AlignedBuf::new(4096).unwrap();
        buf.as_mut_slice()[..600].fill(0xAA);
        let padded = pad_trailing_sector(&mut buf, 513, 512).unwrap();
        assert_eq!(padded, 1024);
        assert!(buf.as_slice()[..513].iter().all(|&b| b == 0xAA));
        assert!(buf.as_slice()[513..1024].iter().all(|&b| b == 0x00));
    }

    #[test]
    fn parses_gpt_first_usable_lba() {
        let mut header = vec![0u8; 4096];
        header[512..520].copy_from_slice(b"EFI PART");
        header[512 + 40..512 + 48].copy_from_slice(&2048u64.to_le_bytes());
        assert_eq!(gpt_first_usable_lba(&header, 512), Some(2048));

        header[512 + 40..512 + 48].copy_from_slice(&34u64.to_le_bytes());
        assert_eq!(gpt_first_usable_lba(&header, 512), Some(34));
    }

    #[test]
    fn computes_dual_end_wipe_ranges() {
        let (head, tail_off, tail_len) = dual_end_wipe_ranges(64 * 1024 * 1024, 512);
        assert_eq!(head, 8 * 1024 * 1024);
        assert_eq!(tail_off, 63 * 1024 * 1024);
        assert_eq!(tail_len, 1024 * 1024);
    }
}
