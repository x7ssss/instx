use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::time::Instant;

use crate::aligned::AlignedBuf;
use crate::direct_io::{BlockDevice, DirectBlockDevice, DirectOpenOptions};
use crate::drives;
use crate::error::{InstxError, Result};
use crate::protocol::{FlashEvent, FlashStage, ProbeReport, ProbeStatus};

/// Size of each cryptographic probe block (4 KiB, aligned to `DIRECT_IO_ALIGN`).
pub const PROBE_BLOCK_SIZE: usize = 4096;
/// Number of stratified random offset bins across the drive in Phase B.
pub const PHASE_B_STRATA: usize = 1024;
/// Drive size threshold (`16 GiB`) above which destructive probes run a 64 MiB
/// sequential burst in the upper 25% to expose hidden controller SRAM caches.
pub const TAIL_BURST_MIN_DRIVE_BYTES: u64 = 16 * 1024 * 1024 * 1024;
/// Sequential tail burst length (`64 MiB`).
pub const TAIL_BURST_BYTES: u64 = 64 * 1024 * 1024;

const HEADER_LEN: usize = 28;
const MAC_OFFSET: usize = 4080;
const MAC_LEN: usize = 16;

/// Tags identifying which phase generated a [`ProbeBlock`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum PhaseTag {
    Anchor = u32::from_le_bytes(*b"ANCH"),
    Stratum = u32::from_le_bytes(*b"STRT"),
    TailBurst = u32::from_le_bytes(*b"BRST"),
    BinarySearch = u32::from_le_bytes(*b"BSRC"),
}

impl PhaseTag {
    fn from_u32(v: u32) -> Option<Self> {
        match v {
            x if x == Self::Anchor as u32 => Some(Self::Anchor),
            x if x == Self::Stratum as u32 => Some(Self::Stratum),
            x if x == Self::TailBurst as u32 => Some(Self::TailBurst),
            x if x == Self::BinarySearch as u32 => Some(Self::BinarySearch),
            _ => None,
        }
    }
}

/// Result of verifying a read-back 4 KiB [`ProbeBlock`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeBlockCheck {
    /// Block carries our `run_nonce`, valid MAC, valid XOF stream, and matches `expected_lba`.
    Valid,
    /// Block is authentically ours (`run_nonce` + MAC + XOF match `seen_lba`),
    /// proving controller modulo-wraparound / aliasing (`seen_lba != expected_lba`).
    Wraparound { seen_lba: u64 },
    /// Block failed authentication or contains zeros / `0xFF` / garbage (`Limbo` or corruption).
    InvalidOrLimbo,
}

/// Cryptographic key pair derived from a 16-byte CSPRNG `run_nonce`.
#[derive(Clone)]
pub struct ProbeKeys {
    pub run_nonce: [u8; 16],
    xof_key: [u8; 32],
    mac_key: [u8; 32],
}

impl ProbeKeys {
    /// Creates deterministic XOF and MAC subkeys from a CSPRNG `run_nonce`.
    pub fn from_nonce(run_nonce: [u8; 16]) -> Self {
        let xof_key = blake3::derive_key("instx-probe-xof-v1", &run_nonce);
        let mac_key = blake3::derive_key("instx-probe-mac-v1", &run_nonce);
        Self {
            run_nonce,
            xof_key,
            mac_key,
        }
    }

    /// Generates a fresh CSPRNG 16-byte nonce and derived probe keys.
    pub fn generate() -> Result<Self> {
        let mut nonce = [0u8; 16];
        getrandom::fill(&mut nonce).map_err(|e| InstxError::Io(io::Error::other(e.to_string())))?;
        Ok(Self::from_nonce(nonce))
    }

    /// Encodes a 4 KiB self-identifying [`ProbeBlock`] into `dst` (must be `>= 4096` bytes).
    ///
    /// Wire layout (`4096` bytes):
    /// - `[0..16]`: `run_nonce`
    /// - `[16..24]`: `target_lba` (4 KiB block index, little-endian)
    /// - `[24..28]`: `phase_tag` (little-endian `u32`)
    /// - `[28..4080]`: `BLAKE3-XOF` deterministic payload seeded by `(xof_key, target_lba, phase_tag)`
    /// - `[4080..4096]`: truncated 128-bit keyed BLAKE3 MAC over `[0..4080]`
    pub fn encode_block(&self, dst: &mut [u8], target_lba: u64, phase: PhaseTag) {
        assert!(dst.len() >= PROBE_BLOCK_SIZE);
        let block = &mut dst[..PROBE_BLOCK_SIZE];

        block[..16].copy_from_slice(&self.run_nonce);
        block[16..24].copy_from_slice(&target_lba.to_le_bytes());
        block[24..HEADER_LEN].copy_from_slice(&(phase as u32).to_le_bytes());

        let mut xof = blake3::Hasher::new_keyed(&self.xof_key);
        xof.update(&target_lba.to_le_bytes());
        xof.update(&(phase as u32).to_le_bytes());
        xof.finalize_xof().fill(&mut block[HEADER_LEN..MAC_OFFSET]);

        let tag = blake3::keyed_hash(&self.mac_key, &block[..MAC_OFFSET]);
        block[MAC_OFFSET..PROBE_BLOCK_SIZE].copy_from_slice(&tag.as_bytes()[..MAC_LEN]);
    }

    /// Verifies a read-back 4 KiB block read from `expected_lba`.
    pub fn verify_block(&self, src: &[u8], expected_lba: u64) -> ProbeBlockCheck {
        if src.len() < PROBE_BLOCK_SIZE {
            return ProbeBlockCheck::InvalidOrLimbo;
        }
        let block = &src[..PROBE_BLOCK_SIZE];

        if block[..16] != self.run_nonce {
            return ProbeBlockCheck::InvalidOrLimbo;
        }

        let expected_mac = blake3::keyed_hash(&self.mac_key, &block[..MAC_OFFSET]);
        if !constant_time_eq16(
            &block[MAC_OFFSET..PROBE_BLOCK_SIZE],
            &expected_mac.as_bytes()[..MAC_LEN],
        ) {
            return ProbeBlockCheck::InvalidOrLimbo;
        }

        let decoded_lba = u64::from_le_bytes(match block[16..24].try_into() {
            Ok(b) => b,
            Err(_) => return ProbeBlockCheck::InvalidOrLimbo,
        });
        let phase_raw = u32::from_le_bytes(match block[24..HEADER_LEN].try_into() {
            Ok(b) => b,
            Err(_) => return ProbeBlockCheck::InvalidOrLimbo,
        });
        if PhaseTag::from_u32(phase_raw).is_none() {
            return ProbeBlockCheck::InvalidOrLimbo;
        }

        if decoded_lba == expected_lba {
            ProbeBlockCheck::Valid
        } else {
            ProbeBlockCheck::Wraparound {
                seen_lba: decoded_lba,
            }
        }
    }
}

fn constant_time_eq16(a: &[u8], b: &[u8]) -> bool {
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Options for running the counterfeit-USB capacity probe.
#[derive(Debug, Clone)]
pub struct ProbeOptions {
    pub target_device: String,
    pub non_destructive: bool,
}

#[derive(Debug, Clone, Copy)]
struct ProbePlan {
    tail_burst_range: Option<(u64, u64)>,
}

fn build_probe_targets(
    disk_size_bytes: u64,
    non_destructive: bool,
    entropy_seed: &[u8; 32],
) -> Result<(ProbePlan, BTreeMap<u64, PhaseTag>)> {
    let usable_blocks = disk_size_bytes / PROBE_BLOCK_SIZE as u64;
    if usable_blocks == 0 {
        return Err(InstxError::InvalidLayout {
            reason: format!(
                "drive size ({disk_size_bytes} bytes) is smaller than 1 probe block ({PROBE_BLOCK_SIZE} bytes)"
            ),
        });
    }

    let tail_burst_range = if !non_destructive && disk_size_bytes >= TAIL_BURST_MIN_DRIVE_BYTES {
        let burst_blocks = TAIL_BURST_BYTES / PROBE_BLOCK_SIZE as u64;
        // Place the 64 MiB sequential burst cleanly inside the upper 25% of blocks.
        let start = (usable_blocks * 76) / 100;
        let end = (start + burst_blocks).min(usable_blocks.saturating_sub(1));
        if end > start {
            Some((start, end))
        } else {
            None
        }
    } else {
        None
    };

    let mut targets: BTreeMap<u64, PhaseTag> = BTreeMap::new();

    // Phase A: LBA 0, final 4 KiB block, and power-of-2 byte anchors from 1 MiB upward.
    targets.insert(0, PhaseTag::Anchor);
    let last_lba = usable_blocks - 1;
    targets.insert(last_lba, PhaseTag::Anchor);

    let mut anchor_blocks = (1024 * 1024 / PROBE_BLOCK_SIZE) as u64; // 1 MiB = 256 blocks
    while anchor_blocks < usable_blocks {
        if anchor_blocks != last_lba {
            targets.entry(anchor_blocks).or_insert(PhaseTag::Anchor);
        }
        anchor_blocks = match anchor_blocks.checked_mul(2) {
            Some(next) => next,
            None => break,
        };
    }

    // Remove Phase A anchors if any collide with the burst window (anchors outside remain,
    // and any burst blocks replace them with TailBurst cleanly).
    if let Some((b_start, b_end)) = tail_burst_range {
        targets.retain(|&lba, _| lba < b_start || lba >= b_end);
    }

    // Phase B: 1024-stratum stratified random offsets spanning the whole drive without duplicates.
    let num_strata = (PHASE_B_STRATA as u64).min(usable_blocks);
    let mut prng = blake3::Hasher::new_keyed(entropy_seed);
    prng.update(b"instx-strata-offsets-v1");
    let mut xof = prng.finalize_xof();

    for stratum in 0..num_strata {
        let s_start =
            ((u128::from(stratum) * u128::from(usable_blocks)) / u128::from(num_strata)) as u64;
        let s_end = (((u128::from(stratum) + 1) * u128::from(usable_blocks))
            / u128::from(num_strata)) as u64;
        let span = s_end.saturating_sub(s_start).max(1);

        let mut rng_buf = [0u8; 8];
        xof.fill(&mut rng_buf);
        let pick_offset = u64::from_le_bytes(rng_buf) % span;

        for attempt in 0..span.min(16) {
            let candidate = s_start + ((pick_offset + attempt) % span);
            if let Some((b_start, b_end)) = tail_burst_range {
                if candidate >= b_start && candidate < b_end {
                    continue;
                }
            }
            if let std::collections::btree_map::Entry::Vacant(slot) = targets.entry(candidate) {
                slot.insert(PhaseTag::Stratum);
                break;
            }
        }
    }

    Ok((ProbePlan { tail_burst_range }, targets))
}

/// RAII backup/restore manager for `--non-destructive` probes backed strictly
/// by a 4 KiB-aligned [`AlignedBuf`] slab (zero `Vec<u8>` raw block storage).
struct NonDestructiveBackup<'a, D: BlockDevice> {
    device: &'a mut D,
    slab: AlignedBuf,
    recorded: BTreeMap<u64, usize>,
    next_slot: usize,
    max_slots: usize,
    stage: AlignedBuf,
    active: bool,
    restored: bool,
}

impl<'a, D: BlockDevice> NonDestructiveBackup<'a, D> {
    fn new(device: &'a mut D, max_slots: usize, active: bool) -> Result<Self> {
        let slab_len = if active {
            max_slots.max(1) * PROBE_BLOCK_SIZE
        } else {
            PROBE_BLOCK_SIZE
        };
        Ok(Self {
            device,
            slab: AlignedBuf::new(slab_len)?,
            recorded: BTreeMap::new(),
            next_slot: 0,
            max_slots: if active { max_slots.max(1) } else { 0 },
            stage: AlignedBuf::new(PROBE_BLOCK_SIZE)?,
            active,
            restored: false,
        })
    }

    fn backup_lba_if_needed(&mut self, lba: u64) -> Result<()> {
        if !self.active || self.recorded.contains_key(&lba) {
            return Ok(());
        }
        if self.next_slot >= self.max_slots {
            return Err(InstxError::InvalidLayout {
                reason: "non-destructive backup slab capacity exhausted".to_owned(),
            });
        }
        let byte_off = lba * PROBE_BLOCK_SIZE as u64;
        self.device
            .read_at(byte_off, &mut self.stage.as_mut_slice()[..PROBE_BLOCK_SIZE])?;
        let slot_off = self.next_slot * PROBE_BLOCK_SIZE;
        self.slab.as_mut_slice()[slot_off..slot_off + PROBE_BLOCK_SIZE]
            .copy_from_slice(&self.stage.as_slice()[..PROBE_BLOCK_SIZE]);
        self.recorded.insert(lba, self.next_slot);
        self.next_slot += 1;
        Ok(())
    }

    fn restore_descending(&mut self) -> Result<()> {
        if !self.active || self.restored {
            return Ok(());
        }
        // Restore high -> low so low physical sectors (such as LBA 0) are restored last
        // and cannot be overwritten by aliased high offsets on wraparound drives.
        for (&lba, &slot) in self.recorded.iter().rev() {
            let slot_off = slot * PROBE_BLOCK_SIZE;
            self.stage.as_mut_slice()[..PROBE_BLOCK_SIZE]
                .copy_from_slice(&self.slab.as_slice()[slot_off..slot_off + PROBE_BLOCK_SIZE]);
            self.device.write_at(
                lba * PROBE_BLOCK_SIZE as u64,
                &self.stage.as_slice()[..PROBE_BLOCK_SIZE],
            )?;
        }
        self.restored = true;
        Ok(())
    }

    fn restore_and_reset(&mut self) -> Result<()> {
        self.restore_descending()?;
        self.recorded.clear();
        self.next_slot = 0;
        self.restored = false;
        Ok(())
    }
}

impl<D: BlockDevice> Drop for NonDestructiveBackup<'_, D> {
    fn drop(&mut self) {
        if self.active && !self.restored {
            let _ = self.restore_descending();
        }
    }
}

#[derive(Default)]
struct ScanState {
    blocks_tested: u64,
    wraparound_pair: Option<(u64, u64)>,
    first_fail: Option<(u64, ProbeBlockCheck)>,
    highest_pass_any: Option<u64>,
}

impl ScanState {
    fn record(&mut self, lba: u64, check: ProbeBlockCheck) {
        self.blocks_tested += 1;
        match check {
            ProbeBlockCheck::Valid => {
                self.highest_pass_any = Some(self.highest_pass_any.map_or(lba, |p| p.max(lba)));
            }
            ProbeBlockCheck::Wraparound { seen_lba } => {
                if self.wraparound_pair.is_none() {
                    self.wraparound_pair = Some((lba, seen_lba));
                }
                if self.first_fail.is_none_or(|(prev, _)| lba < prev) {
                    self.first_fail = Some((lba, check));
                }
            }
            fail => {
                if self.first_fail.is_none_or(|(prev, _)| lba < prev) {
                    self.first_fail = Some((lba, fail));
                }
            }
        }
    }
}

fn verify_sequential_burst<D: BlockDevice>(
    device: &mut D,
    keys: &ProbeKeys,
    io_buf: &mut AlignedBuf,
    burst_start: u64,
    burst_end: u64,
    scan: &mut ScanState,
) -> Result<()> {
    let chunk_blocks = (io_buf.len() / PROBE_BLOCK_SIZE).max(1) as u64;
    let mut cur = burst_start;
    while cur < burst_end {
        let count = (burst_end - cur).min(chunk_blocks);
        let read_bytes = (count as usize) * PROBE_BLOCK_SIZE;
        device.read_at(
            cur * PROBE_BLOCK_SIZE as u64,
            &mut io_buf.as_mut_slice()[..read_bytes],
        )?;
        for idx in 0..count {
            let lba = cur + idx;
            let off = (idx as usize) * PROBE_BLOCK_SIZE;
            let check = keys.verify_block(&io_buf.as_slice()[off..off + PROBE_BLOCK_SIZE], lba);
            scan.record(lba, check);
        }
        cur += count;
    }
    Ok(())
}

fn execute_probe<D: BlockDevice, F: FnMut(FlashEvent)>(
    device: &mut D,
    non_destructive: bool,
    keys: &ProbeKeys,
    on_event: &mut F,
) -> Result<ProbeReport> {
    let started = Instant::now();
    let declared_bytes = device.capacity_bytes();
    let (plan, targets) = build_probe_targets(declared_bytes, non_destructive, &keys.xof_key)?;

    // Allow room for all sparse targets + worst-case 64 binary-search steps.
    let max_backup_slots = targets.len() + 64;
    let mut backup = NonDestructiveBackup::new(device, max_backup_slots, non_destructive)?;

    let mut io_buf = AlignedBuf::new(backup.device.chunk_size().max(PROBE_BLOCK_SIZE))?;
    let total_sparse = targets.len() as u64;
    let total_burst = plan.tail_burst_range.map_or(0, |(s, e)| e - s);
    let total_blocks = total_sparse + total_burst;

    on_event(FlashEvent::Stage {
        stage: FlashStage::Probing,
        detail: Some(format!(
            "Writing {total_blocks} self-identifying 4 KiB probe blocks{}",
            if non_destructive {
                " (non-destructive backup active)"
            } else {
                ""
            }
        )),
    });

    if non_destructive {
        for &lba in targets.keys() {
            backup.backup_lba_if_needed(lba)?;
        }
    }

    // Write Phase C ordering (strictly high -> low):
    // 1. Any sparse targets above tail burst (descending)
    // 2. 64 MiB sequential tail burst in the upper 25% (when enabled)
    // 3. Remaining sparse targets below tail burst (descending, ending at LBA 0)
    let mut written_count = 0u64;
    let burst_end_threshold = plan.tail_burst_range.map_or(u64::MAX, |(_, end)| end);
    let mut burst_written = false;

    let write_tail_burst_fn = |dev: &mut D,
                               io_buf: &mut AlignedBuf,
                               s: u64,
                               e: u64,
                               written: &mut u64,
                               emit: &mut F|
     -> Result<()> {
        let chunk_blocks = (io_buf.len() / PROBE_BLOCK_SIZE).max(1) as u64;
        let mut cur = s;
        while cur < e {
            crate::abort::check_abort()?;
            let count = (e - cur).min(chunk_blocks);
            for idx in 0..count {
                let off = (idx as usize) * PROBE_BLOCK_SIZE;
                keys.encode_block(
                    &mut io_buf.as_mut_slice()[off..off + PROBE_BLOCK_SIZE],
                    cur + idx,
                    PhaseTag::TailBurst,
                );
            }
            let byte_len = (count as usize) * PROBE_BLOCK_SIZE;
            dev.write_at(
                cur * PROBE_BLOCK_SIZE as u64,
                &io_buf.as_slice()[..byte_len],
            )?;
            cur += count;
            *written += count;
            emit(FlashEvent::Progress {
                bytes_written: *written * PROBE_BLOCK_SIZE as u64,
                total_bytes: total_blocks * PROBE_BLOCK_SIZE as u64,
                speed_bps: 0,
            });
        }
        Ok(())
    };

    for (&lba, &phase) in targets.iter().rev() {
        crate::abort::check_abort()?;
        if !burst_written && lba < burst_end_threshold {
            if let Some((b_start, b_end)) = plan.tail_burst_range {
                write_tail_burst_fn(
                    backup.device,
                    &mut io_buf,
                    b_start,
                    b_end,
                    &mut written_count,
                    on_event,
                )?;
            }
            burst_written = true;
        }
        keys.encode_block(&mut io_buf.as_mut_slice()[..PROBE_BLOCK_SIZE], lba, phase);
        backup.device.write_at(
            lba * PROBE_BLOCK_SIZE as u64,
            &io_buf.as_slice()[..PROBE_BLOCK_SIZE],
        )?;
        written_count += 1;
        if written_count.is_multiple_of(64) || written_count == total_blocks {
            on_event(FlashEvent::Progress {
                bytes_written: written_count * PROBE_BLOCK_SIZE as u64,
                total_bytes: total_blocks * PROBE_BLOCK_SIZE as u64,
                speed_bps: 0,
            });
        }
    }

    if !burst_written {
        if let Some((b_start, b_end)) = plan.tail_burst_range {
            write_tail_burst_fn(
                backup.device,
                &mut io_buf,
                b_start,
                b_end,
                &mut written_count,
                on_event,
            )?;
        }
    }

    on_event(FlashEvent::Stage {
        stage: FlashStage::Probing,
        detail: Some("Flushing hardware buffers & invalidating OS page cache".to_owned()),
    });
    backup.device.flush_and_drop_cache()?;

    // Readback & classification across ascending targets + burst.
    let mut scan = ScanState::default();
    let mut burst_verified = false;

    for &lba in targets.keys() {
        if !burst_verified {
            if let Some((b_start, b_end)) = plan.tail_burst_range {
                if lba >= b_end {
                    verify_sequential_burst(
                        backup.device,
                        keys,
                        &mut io_buf,
                        b_start,
                        b_end,
                        &mut scan,
                    )?;
                    burst_verified = true;
                }
            }
        }

        backup.device.read_at(
            lba * PROBE_BLOCK_SIZE as u64,
            &mut io_buf.as_mut_slice()[..PROBE_BLOCK_SIZE],
        )?;
        let check = keys.verify_block(&io_buf.as_slice()[..PROBE_BLOCK_SIZE], lba);
        scan.record(lba, check);
        if scan.blocks_tested.is_multiple_of(64) || scan.blocks_tested == total_blocks {
            on_event(FlashEvent::Verifying {
                bytes_checked: scan.blocks_tested * PROBE_BLOCK_SIZE as u64,
                total_bytes: total_blocks * PROBE_BLOCK_SIZE as u64,
            });
        }
    }

    if !burst_verified {
        if let Some((b_start, b_end)) = plan.tail_burst_range {
            verify_sequential_burst(backup.device, keys, &mut io_buf, b_start, b_end, &mut scan)?;
        }
    }

    if let Some((f_lba, ProbeBlockCheck::Wraparound { seen_lba })) = scan.first_fail {
        if scan.wraparound_pair.is_none() {
            scan.wraparound_pair = Some((f_lba, seen_lba));
        }
    }

    let verified_bytes;
    let wrap_offset_bytes;
    let status;

    if let Some((a_lba, b_lba)) = scan.wraparound_pair {
        if non_destructive {
            // Restore all Phase A/B blocks first so candidate probes read clean original media.
            backup.restore_and_reset()?;
        }

        let mut test_aliases_zero = |candidate: u64| -> Result<bool> {
            if candidate == 0 {
                return Ok(false);
            }
            if non_destructive {
                backup.backup_lba_if_needed(candidate)?;
                backup.backup_lba_if_needed(0)?;
            }
            keys.encode_block(
                &mut io_buf.as_mut_slice()[..PROBE_BLOCK_SIZE],
                candidate,
                PhaseTag::BinarySearch,
            );
            backup.device.write_at(
                candidate * PROBE_BLOCK_SIZE as u64,
                &io_buf.as_slice()[..PROBE_BLOCK_SIZE],
            )?;
            keys.encode_block(
                &mut io_buf.as_mut_slice()[..PROBE_BLOCK_SIZE],
                0,
                PhaseTag::BinarySearch,
            );
            backup
                .device
                .write_at(0, &io_buf.as_slice()[..PROBE_BLOCK_SIZE])?;
            backup.device.flush_and_drop_cache()?;
            backup.device.read_at(
                candidate * PROBE_BLOCK_SIZE as u64,
                &mut io_buf.as_mut_slice()[..PROBE_BLOCK_SIZE],
            )?;
            let wrapped = matches!(
                keys.verify_block(&io_buf.as_slice()[..PROBE_BLOCK_SIZE], candidate),
                ProbeBlockCheck::Wraparound { seen_lba: 0 }
            );
            if non_destructive {
                backup.restore_and_reset()?;
            }
            Ok(wrapped)
        };

        // Modulo-wrapping drives satisfy `a_lba ≡ b_lba (mod period)`, so `period | |a_lba - b_lba|`.
        // Divide out prime factors while verifying `LBA candidate ≡ LBA 0` to isolate exact real capacity.
        let mut period = a_lba.abs_diff(b_lba).max(1);
        let mut remaining = period;
        let mut factor = 2u64;
        while factor * factor <= remaining {
            while remaining % factor == 0 {
                if test_aliases_zero(period / factor)? {
                    period /= factor;
                }
                remaining /= factor;
            }
            factor = if factor == 2 { 3 } else { factor + 2 };
        }
        if remaining > 1 && period > remaining && test_aliases_zero(period / remaining)? {
            period /= remaining;
        }

        verified_bytes = period * PROBE_BLOCK_SIZE as u64;
        wrap_offset_bytes = Some(verified_bytes);
        status = ProbeStatus::Wraparound;
    } else if let Some((fail_lba, _fail_kind)) = scan.first_fail {
        let pass_after_fail = scan.highest_pass_any.is_some_and(|hp| hp > fail_lba);
        wrap_offset_bytes = None;

        if fail_lba == 0 {
            verified_bytes = 0;
            status = ProbeStatus::Damaged;
        } else {
            let mut lo = targets
                .keys()
                .copied()
                .filter(|&k| k < fail_lba)
                .max()
                .unwrap_or(0);
            let mut hi = fail_lba;

            on_event(FlashEvent::Stage {
                stage: FlashStage::Probing,
                detail: Some(format!(
                    "Failure at LBA {fail_lba}; binary-searching boundary [{lo}..{hi}]"
                )),
            });

            let mut tested_bs = BTreeSet::new();
            while lo + 1 < hi {
                let mid = lo + (hi - lo) / 2;
                if !tested_bs.insert(mid) {
                    break;
                }
                backup.backup_lba_if_needed(mid)?;
                keys.encode_block(
                    &mut io_buf.as_mut_slice()[..PROBE_BLOCK_SIZE],
                    mid,
                    PhaseTag::BinarySearch,
                );
                backup.device.write_at(
                    mid * PROBE_BLOCK_SIZE as u64,
                    &io_buf.as_slice()[..PROBE_BLOCK_SIZE],
                )?;
                backup.device.flush_and_drop_cache()?;
                backup.device.read_at(
                    mid * PROBE_BLOCK_SIZE as u64,
                    &mut io_buf.as_mut_slice()[..PROBE_BLOCK_SIZE],
                )?;

                match keys.verify_block(&io_buf.as_slice()[..PROBE_BLOCK_SIZE], mid) {
                    ProbeBlockCheck::Valid => lo = mid,
                    ProbeBlockCheck::Wraparound { .. } | ProbeBlockCheck::InvalidOrLimbo => {
                        hi = mid;
                    }
                }
            }

            verified_bytes = (lo + 1) * PROBE_BLOCK_SIZE as u64;
            status = if pass_after_fail {
                ProbeStatus::Damaged
            } else {
                ProbeStatus::Limbo
            };
        }
    } else {
        verified_bytes = declared_bytes;
        wrap_offset_bytes = None;
        status = ProbeStatus::Genuine;
    }

    if non_destructive {
        on_event(FlashEvent::Stage {
            stage: FlashStage::Probing,
            detail: Some("Restoring original blocks (non-destructive mode)".to_owned()),
        });
        backup.restore_descending()?;
        backup.device.flush_and_drop_cache()?;
    }

    let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    Ok(ProbeReport {
        declared_bytes,
        verified_bytes,
        status,
        wrap_offset_bytes,
        elapsed_ms,
    })
}

pub fn probe_drive_on_device<D: BlockDevice, F: FnMut(FlashEvent)>(
    dev: &mut D,
    non_destructive: bool,
    mut on_event: F,
) -> Result<ProbeReport> {
    let keys = ProbeKeys::generate()?;
    let report = execute_probe(dev, non_destructive, &keys, &mut on_event)?;
    on_event(FlashEvent::ProbeDone(report.clone()));
    Ok(report)
}

/// Runs the counterfeit-USB capacity probe (ValiDrive / f3probe style) on `opts.target_device`.
///
/// Validates `ensure_target_safe` (hard-refusing system disks and internal buses),
/// quiesces volumes cleanly, executes aligned 4 KiB BLAKE3-XOF/MAC probes, binary-searches
/// any counterfeit cutoff to the nearest 4 KiB, and restores original sectors when
/// `opts.non_destructive == true`.
pub fn probe_drive<F>(opts: &ProbeOptions, mut on_event: F) -> Result<ProbeReport>
where
    F: FnMut(FlashEvent),
{
    let target = drives::validate_target_drive(&opts.target_device)?;
    // Hard invariant: re-verify `ensure_target_safe` right before opening any write handle.
    drives::ensure_target_safe(&target)?;

    let mut dev = DirectBlockDevice::open(
        &target,
        DirectOpenOptions {
            clear_layout: !opts.non_destructive,
        },
        &mut on_event,
    )?;

    let keys = ProbeKeys::generate()?;
    let report = execute_probe(&mut dev, opts.non_destructive, &keys, &mut on_event)?;

    on_event(FlashEvent::Stage {
        stage: FlashStage::Syncing,
        detail: Some("Finalizing probe and updating device state".to_owned()),
    });
    dev.finish(opts.non_destructive, opts.non_destructive)?;

    on_event(FlashEvent::ProbeDone(report.clone()));
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aligned::DIRECT_IO_ALIGN;

    #[derive(Clone, Copy)]
    enum FakeMediaBehavior {
        Genuine,
        /// Physical flash is only `real_bytes`, with modulo wraparound addressing.
        Wraparound {
            real_bytes: u64,
        },
        /// Writes `< real_bytes` persist; writes `>= real_bytes` are discarded and read back `0xFF`.
        Limbo {
            real_bytes: u64,
        },
    }

    struct SimProbeDevice {
        backing: AlignedBuf,
        advertised_bytes: u64,
        behavior: FakeMediaBehavior,
        sector_size: usize,
        chunk_size: usize,
    }

    impl SimProbeDevice {
        fn new(
            advertised_bytes: u64,
            behavior: FakeMediaBehavior,
            pattern_seed: Option<u8>,
        ) -> Self {
            let backing_bytes = match behavior {
                FakeMediaBehavior::Genuine => advertised_bytes as usize,
                FakeMediaBehavior::Wraparound { real_bytes }
                | FakeMediaBehavior::Limbo { real_bytes } => real_bytes as usize,
            };
            let mut backing = AlignedBuf::new(backing_bytes).unwrap();
            if let Some(seed) = pattern_seed {
                for (i, b) in backing.as_mut_slice().iter_mut().enumerate() {
                    *b = seed.wrapping_add((i >> 12) as u8).wrapping_mul(31);
                }
            }
            Self {
                backing,
                advertised_bytes,
                behavior,
                sector_size: 512,
                chunk_size: 1024 * 1024,
            }
        }
    }

    impl BlockDevice for SimProbeDevice {
        fn sector_size(&self) -> usize {
            self.sector_size
        }

        fn chunk_size(&self) -> usize {
            self.chunk_size
        }

        fn capacity_bytes(&self) -> u64 {
            self.advertised_bytes
        }

        fn read_at(&mut self, offset: u64, dst: &mut [u8]) -> Result<()> {
            assert_eq!(dst.as_ptr() as usize % DIRECT_IO_ALIGN, 0);
            assert_eq!(offset as usize % PROBE_BLOCK_SIZE, 0);
            assert_eq!(dst.len() % PROBE_BLOCK_SIZE, 0);

            match self.behavior {
                FakeMediaBehavior::Genuine => {
                    let off = offset as usize;
                    dst.copy_from_slice(&self.backing.as_slice()[off..off + dst.len()]);
                }
                FakeMediaBehavior::Wraparound { real_bytes } => {
                    let blocks = dst.len() / PROBE_BLOCK_SIZE;
                    for i in 0..blocks {
                        let phys = ((offset + (i * PROBE_BLOCK_SIZE) as u64) % real_bytes) as usize;
                        let out_off = i * PROBE_BLOCK_SIZE;
                        dst[out_off..out_off + PROBE_BLOCK_SIZE].copy_from_slice(
                            &self.backing.as_slice()[phys..phys + PROBE_BLOCK_SIZE],
                        );
                    }
                }
                FakeMediaBehavior::Limbo { real_bytes } => {
                    let blocks = dst.len() / PROBE_BLOCK_SIZE;
                    for i in 0..blocks {
                        let req = offset + (i * PROBE_BLOCK_SIZE) as u64;
                        let out_off = i * PROBE_BLOCK_SIZE;
                        if req + PROBE_BLOCK_SIZE as u64 <= real_bytes {
                            let phys = req as usize;
                            dst[out_off..out_off + PROBE_BLOCK_SIZE].copy_from_slice(
                                &self.backing.as_slice()[phys..phys + PROBE_BLOCK_SIZE],
                            );
                        } else {
                            dst[out_off..out_off + PROBE_BLOCK_SIZE].fill(0xFF);
                        }
                    }
                }
            }
            Ok(())
        }

        fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<()> {
            assert_eq!(data.as_ptr() as usize % DIRECT_IO_ALIGN, 0);
            assert_eq!(offset as usize % PROBE_BLOCK_SIZE, 0);
            assert_eq!(data.len() % PROBE_BLOCK_SIZE, 0);

            match self.behavior {
                FakeMediaBehavior::Genuine => {
                    let off = offset as usize;
                    self.backing.as_mut_slice()[off..off + data.len()].copy_from_slice(data);
                }
                FakeMediaBehavior::Wraparound { real_bytes } => {
                    let blocks = data.len() / PROBE_BLOCK_SIZE;
                    for i in 0..blocks {
                        let phys = ((offset + (i * PROBE_BLOCK_SIZE) as u64) % real_bytes) as usize;
                        let in_off = i * PROBE_BLOCK_SIZE;
                        self.backing.as_mut_slice()[phys..phys + PROBE_BLOCK_SIZE]
                            .copy_from_slice(&data[in_off..in_off + PROBE_BLOCK_SIZE]);
                    }
                }
                FakeMediaBehavior::Limbo { real_bytes } => {
                    let blocks = data.len() / PROBE_BLOCK_SIZE;
                    for i in 0..blocks {
                        let req = offset + (i * PROBE_BLOCK_SIZE) as u64;
                        if req + PROBE_BLOCK_SIZE as u64 <= real_bytes {
                            let phys = req as usize;
                            let in_off = i * PROBE_BLOCK_SIZE;
                            self.backing.as_mut_slice()[phys..phys + PROBE_BLOCK_SIZE]
                                .copy_from_slice(&data[in_off..in_off + PROBE_BLOCK_SIZE]);
                        }
                    }
                }
            }
            Ok(())
        }

        fn flush(&mut self) -> Result<()> {
            Ok(())
        }

        fn flush_and_drop_cache(&mut self) -> Result<()> {
            Ok(())
        }
    }

    #[test]
    fn probe_block_encodes_verifies_and_detects_tampering_and_wraparound() {
        let keys = ProbeKeys::from_nonce([0x42; 16]);
        let mut buf = AlignedBuf::new(PROBE_BLOCK_SIZE).unwrap();
        keys.encode_block(buf.as_mut_slice(), 12345, PhaseTag::Anchor);

        assert_eq!(
            keys.verify_block(buf.as_slice(), 12345),
            ProbeBlockCheck::Valid
        );
        assert_eq!(
            keys.verify_block(buf.as_slice(), 999),
            ProbeBlockCheck::Wraparound { seen_lba: 12345 }
        );

        let wrong_keys = ProbeKeys::from_nonce([0x99; 16]);
        assert_eq!(
            wrong_keys.verify_block(buf.as_slice(), 12345),
            ProbeBlockCheck::InvalidOrLimbo
        );

        buf.as_mut_slice()[1000] ^= 0xFF;
        assert_eq!(
            keys.verify_block(buf.as_slice(), 12345),
            ProbeBlockCheck::InvalidOrLimbo
        );
    }

    #[test]
    fn detects_genuine_flash_drive() {
        let cap = 16 * 1024 * 1024;
        let mut dev = SimProbeDevice::new(cap, FakeMediaBehavior::Genuine, None);
        let keys = ProbeKeys::from_nonce([0x11; 16]);
        let report = execute_probe(&mut dev, false, &keys, &mut |_| {}).unwrap();

        assert_eq!(report.status, ProbeStatus::Genuine);
        assert_eq!(report.declared_bytes, cap);
        assert_eq!(report.verified_bytes, cap);
        assert_eq!(report.wrap_offset_bytes, None);
    }

    #[test]
    fn detects_wraparound_counterfeit_drive_to_exact_capacity() {
        let real = 8 * 1024 * 1024;
        let fake = 64 * 1024 * 1024;
        let mut dev = SimProbeDevice::new(
            fake,
            FakeMediaBehavior::Wraparound { real_bytes: real },
            None,
        );
        let keys = ProbeKeys::from_nonce([0x22; 16]);
        let report = execute_probe(&mut dev, false, &keys, &mut |_| {}).unwrap();

        assert_eq!(report.status, ProbeStatus::Wraparound);
        assert_eq!(report.declared_bytes, fake);
        assert_eq!(report.verified_bytes, real);
        assert_eq!(report.wrap_offset_bytes, Some(real));
    }

    #[test]
    fn detects_limbo_blackhole_drive_to_4kib_precision() {
        // Non-power-of-two counterfeit boundary (e.g. 11.5 MiB + 12 KiB)
        let real = 11 * 1024 * 1024 + 512 * 1024 + 3 * PROBE_BLOCK_SIZE as u64;
        let fake = 64 * 1024 * 1024;
        let mut dev =
            SimProbeDevice::new(fake, FakeMediaBehavior::Limbo { real_bytes: real }, None);
        let keys = ProbeKeys::from_nonce([0x33; 16]);
        let report = execute_probe(&mut dev, false, &keys, &mut |_| {}).unwrap();

        assert_eq!(report.status, ProbeStatus::Limbo);
        assert_eq!(report.declared_bytes, fake);
        assert_eq!(report.verified_bytes, real);
        assert_eq!(report.wrap_offset_bytes, None);
    }

    #[test]
    fn non_destructive_probe_restores_original_bytes_on_genuine_and_wraparound() {
        let genuine_cap = 16 * 1024 * 1024;
        let mut dev_genuine =
            SimProbeDevice::new(genuine_cap, FakeMediaBehavior::Genuine, Some(0xA5));
        let original_genuine = dev_genuine.backing.as_slice().to_vec();

        let keys = ProbeKeys::from_nonce([0x44; 16]);
        let rep_gen = execute_probe(&mut dev_genuine, true, &keys, &mut |_| {}).unwrap();
        assert_eq!(rep_gen.status, ProbeStatus::Genuine);
        assert_eq!(rep_gen.verified_bytes, genuine_cap);
        assert_eq!(dev_genuine.backing.as_slice(), original_genuine.as_slice());

        // Also verify non-power-of-two wraparound (12 MiB physical behind 64 MiB declared).
        let wrap_real = 12 * 1024 * 1024;
        let wrap_fake = 64 * 1024 * 1024;
        let mut dev_wrap = SimProbeDevice::new(
            wrap_fake,
            FakeMediaBehavior::Wraparound {
                real_bytes: wrap_real,
            },
            Some(0x5A),
        );
        let original_wrap = dev_wrap.backing.as_slice().to_vec();

        let rep_wrap = execute_probe(&mut dev_wrap, true, &keys, &mut |_| {}).unwrap();
        assert_eq!(rep_wrap.status, ProbeStatus::Wraparound);
        assert_eq!(rep_wrap.verified_bytes, wrap_real);
        assert_eq!(rep_wrap.wrap_offset_bytes, Some(wrap_real));
        assert_eq!(dev_wrap.backing.as_slice(), original_wrap.as_slice());
    }
}
