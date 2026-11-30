use thiserror::Error;

/// Unified error type for `instx-core`.
#[derive(Debug, Error)]
pub enum InstxError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("invalid buffer memory layout: {0}")]
    AllocationLayout(#[from] std::alloc::LayoutError),

    #[error("failed to allocate {len} bytes with {align}-byte alignment")]
    AllocationFailed { len: usize, align: usize },

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("ZIP archive error: {0}")]
    Zip(#[from] zip::result::ZipError),

    #[error("ZIP archive contains no image file entries")]
    EmptyArchive,

    #[error("unsupported image or compression format: {detail}")]
    UnsupportedFormat { detail: String },

    #[error("invalid checksum specification: {detail}")]
    InvalidChecksum { detail: String },

    #[error("{algorithm} checksum mismatch: expected {expected}, got {actual}")]
    ChecksumMismatch {
        algorithm: &'static str,
        expected: String,
        actual: String,
    },

    #[error("refusing to target system/boot disk: {device_path}")]
    SystemDiskRejected { device_path: String },

    #[error("{message}")]
    ControlledFolderAccessBlocked { message: String, hint: String },

    #[error("{message}")]
    VolumeLocked {
        message: String,
        hint: Option<String>,
    },

    #[error("{0}")]
    ElevationCancelled(String),

    #[error("Operation cancelled by user")]
    OperationCancelled,

    #[error("{message}")]
    WriterFailed {
        message: String,
        hint: Option<String>,
        exit_code: Option<i32>,
    },

    #[error("invalid volume label: {reason}")]
    InvalidVolumeLabel { reason: String },

    #[error("unsupported image mode ({kind}): {reason}")]
    UnsupportedImageMode { kind: String, reason: String },

    #[error("{reason}")]
    Ca2023Unsupported { reason: String },

    #[error("invalid disk or partition layout: {reason}")]
    InvalidLayout { reason: String },

    #[error("invalid argument: {reason}")]
    InvalidArgument { reason: String },
}

pub type Result<T> = std::result::Result<T, InstxError>;
