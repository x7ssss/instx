use std::alloc::{alloc_zeroed, dealloc, Layout};
use std::num::NonZeroUsize;
use std::ops::{Deref, DerefMut};
use std::ptr::{self, NonNull};
use std::slice;

use crate::error::{InstxError, Result};

/// Required page/sector alignment for unbuffered direct block I/O
/// (`FILE_FLAG_NO_BUFFERING` on Windows, `O_DIRECT` on Linux).
pub const DIRECT_IO_ALIGN: usize = 4096;

/// Heap buffer aligned to 4096 bytes for direct raw block I/O.
///
/// Standard `Vec<u8>` allocations do not guarantee 4 KiB page alignment required
/// by `FILE_FLAG_NO_BUFFERING` and `O_DIRECT`. `AlignedBuf` allocates via
/// `std::alloc::alloc_zeroed` with an explicit 4096-byte `Layout` and frees
/// via `std::alloc::dealloc` on `Drop`.
pub struct AlignedBuf {
    ptr: NonNull<u8>,
    len: usize,
    layout: Layout,
}

// SAFETY: `AlignedBuf` uniquely owns its heap allocation, matching `Box<[u8]>`.
unsafe impl Send for AlignedBuf {}
// SAFETY: Shared references only allow `&[u8]` reads; mutations require `&mut self`.
unsafe impl Sync for AlignedBuf {}

impl AlignedBuf {
    /// Allocates a zero-initialized buffer of `len` bytes aligned to 4096 bytes.
    pub fn new(len: usize) -> Result<Self> {
        let layout = Layout::from_size_align(len, DIRECT_IO_ALIGN)?;
        if len == 0 {
            let align_nz = NonZeroUsize::new(DIRECT_IO_ALIGN).expect("alignment is non-zero");
            let dangling = ptr::without_provenance_mut::<u8>(align_nz.get());
            // SAFETY: `align_nz` is non-zero (4096).
            let ptr = unsafe { NonNull::new_unchecked(dangling) };
            return Ok(Self {
                ptr,
                len: 0,
                layout,
            });
        }

        // SAFETY: `layout` has non-zero size (`len > 0`) and power-of-two alignment (4096).
        let raw = unsafe { alloc_zeroed(layout) };
        let ptr = NonNull::new(raw).ok_or(InstxError::AllocationFailed {
            len,
            align: DIRECT_IO_ALIGN,
        })?;

        Ok(Self { ptr, len, layout })
    }

    /// Allocates a zero-initialized buffer whose size is rounded up to a
    /// multiple of `sector_size` (minimum `DIRECT_IO_ALIGN` if `round_to_page` is used,
    /// or exact sector multiple).
    pub fn new_sector_aligned(min_len: usize, sector_size: usize) -> Result<Self> {
        if sector_size == 0 || !sector_size.is_power_of_two() {
            return Err(InstxError::InvalidArgument {
                reason: format!("sector size must be a non-zero power of two, got {sector_size}"),
            });
        }
        let rounded = round_up_to(min_len, sector_size).ok_or(InstxError::InvalidLayout {
            reason: "aligned buffer size overflow".to_owned(),
        })?;
        Self::new(rounded)
    }

    /// Returns the length of the buffer in bytes.
    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if the buffer has zero length.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns the guaranteed byte alignment (4096).
    #[inline]
    pub fn alignment(&self) -> usize {
        DIRECT_IO_ALIGN
    }

    /// Returns a raw pointer to the aligned buffer.
    #[inline]
    pub fn as_ptr(&self) -> *const u8 {
        self.ptr.as_ptr()
    }

    /// Returns a mutable raw pointer to the aligned buffer.
    #[inline]
    pub fn as_mut_ptr(&mut self) -> *mut u8 {
        self.ptr.as_ptr()
    }

    /// Returns an immutable byte slice over the buffer.
    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        // SAFETY: `ptr` is aligned to 4096 and valid for `self.len` initialized bytes
        // for the lifetime of `self`. When `self.len == 0`, `ptr` is non-null and aligned.
        unsafe { slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
    }

    /// Returns a mutable byte slice over the buffer.
    #[inline]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: `ptr` is uniquely owned by `self`, aligned to 4096, and valid for
        // `self.len` initialized bytes.
        unsafe { slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len) }
    }

    /// Zeroes all bytes in the buffer.
    #[inline]
    pub fn zero(&mut self) {
        self.as_mut_slice().fill(0);
    }
}

impl Deref for AlignedBuf {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

impl DerefMut for AlignedBuf {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.as_mut_slice()
    }
}

impl Drop for AlignedBuf {
    fn drop(&mut self) {
        if self.layout.size() > 0 {
            // SAFETY: `self.ptr` was allocated via `std::alloc::alloc_zeroed(self.layout)`
            // with `self.layout.size() > 0`.
            unsafe {
                dealloc(self.ptr.as_ptr(), self.layout);
            }
        }
    }
}

impl std::fmt::Debug for AlignedBuf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AlignedBuf")
            .field("addr", &(self.ptr.as_ptr() as usize))
            .field("len", &self.len)
            .field("align", &DIRECT_IO_ALIGN)
            .finish()
    }
}

/// Rounds `value` up to the nearest multiple of power-of-two `align`.
#[inline]
pub fn round_up_to(value: usize, align: usize) -> Option<usize> {
    debug_assert!(align.is_power_of_two());
    let mask = align - 1;
    value.checked_add(mask).map(|v| v & !mask)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alignment_and_zero_initialization() {
        for &size in &[1, 512, 513, 4096, 65_536, 1024 * 1024] {
            let buf = AlignedBuf::new(size).expect("allocation should succeed");
            assert_eq!(buf.len(), size);
            assert!(!buf.is_empty());
            assert_eq!(buf.alignment(), DIRECT_IO_ALIGN);
            assert_eq!(
                (buf.as_ptr() as usize) % DIRECT_IO_ALIGN,
                0,
                "buffer of size {size} was not 4096-byte aligned"
            );
            assert!(buf.as_slice().iter().all(|&b| b == 0));
        }
    }

    #[test]
    fn mutation_and_zeroing() {
        let mut buf = AlignedBuf::new(8192).expect("allocation should succeed");
        buf.as_mut_slice()[0] = 0x55;
        buf.as_mut_slice()[510] = 0x55;
        buf.as_mut_slice()[511] = 0xAA;
        buf.as_mut_slice()[8191] = 0xFF;

        assert_eq!(buf.as_slice()[0], 0x55);
        assert_eq!(buf.as_slice()[510], 0x55);
        assert_eq!(buf.as_slice()[511], 0xAA);
        assert_eq!(buf.as_slice()[8191], 0xFF);

        buf.zero();
        assert!(buf.as_slice().iter().all(|&b| b == 0));
    }

    #[test]
    fn zero_length_buffer_is_safe_and_aligned() {
        let mut buf = AlignedBuf::new(0).expect("zero-length buffer should succeed");
        assert_eq!(buf.len(), 0);
        assert!(buf.is_empty());
        assert_eq!((buf.as_ptr() as usize) % DIRECT_IO_ALIGN, 0);
        assert!(buf.as_slice().is_empty());
        assert!(buf.as_mut_slice().is_empty());
    }

    #[test]
    fn overflow_layout_returns_error() {
        let err = AlignedBuf::new(usize::MAX).expect_err("overflow size must fail cleanly");
        assert!(matches!(err, InstxError::AllocationLayout(_)));
    }

    #[test]
    fn sector_aligned_rounding() {
        let buf = AlignedBuf::new_sector_aligned(513, 512).expect("allocation should succeed");
        assert_eq!(buf.len(), 1024);
        assert_eq!((buf.as_ptr() as usize) % DIRECT_IO_ALIGN, 0);
    }
}
