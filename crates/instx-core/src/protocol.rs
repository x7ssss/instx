use std::io::Write;

use serde::{Deserialize, Serialize};

/// High-level phase identifier emitted during write, restore, and probe operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlashStage {
    Inspecting,
    LockingTarget,
    Unmounting,
    Writing,
    Syncing,
    Verifying,
    Wiping,
    Partitioning,
    Formatting,
    Probing,
}

impl std::fmt::Display for FlashStage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let label = match self {
            Self::Inspecting => "inspecting",
            Self::LockingTarget => "locking_target",
            Self::Unmounting => "unmounting",
            Self::Writing => "writing",
            Self::Syncing => "syncing",
            Self::Verifying => "verifying",
            Self::Wiping => "wiping",
            Self::Partitioning => "partitioning",
            Self::Formatting => "formatting",
            Self::Probing => "probing",
        };
        f.write_str(label)
    }
}

/// Result classification of a fast counterfeit-USB capacity probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeStatus {
    Genuine,
    Limbo,
    Wraparound,
    Damaged,
}

impl std::fmt::Display for ProbeStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let label = match self {
            Self::Genuine => "Genuine",
            Self::Limbo => "Fake - Limbo",
            Self::Wraparound => "Fake - Wraparound",
            Self::Damaged => "Damaged",
        };
        f.write_str(label)
    }
}

/// Summary returned after a counterfeit-USB capacity probe completes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeReport {
    pub declared_bytes: u64,
    pub verified_bytes: u64,
    pub status: ProbeStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wrap_offset_bytes: Option<u64>,
    pub elapsed_ms: u64,
}

/// JSON-lines IPC event streamed by `instx-writer` to stdout (Linux) or a
/// Named Pipe (Windows).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum FlashEvent {
    Stage {
        stage: FlashStage,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        detail: Option<String>,
    },
    Progress {
        bytes_written: u64,
        total_bytes: u64,
        speed_bps: u64,
    },
    Verifying {
        bytes_checked: u64,
        total_bytes: u64,
    },
    Done {
        sha256: String,
    },
    ProbeDone(ProbeReport),
    Error {
        message: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        hint: Option<String>,
    },
}

impl FlashEvent {
    /// Serializes this event to a single JSON line (without trailing newline).
    pub fn to_json_line(&self) -> serde_json::Result<String> {
        serde_json::to_string(self)
    }

    /// Parses a single JSON line into a `FlashEvent`.
    pub fn from_json_line(line: &str) -> serde_json::Result<Self> {
        serde_json::from_str(line.trim())
    }

    /// Writes this event as a newline-terminated JSON line and flushes `writer`.
    pub fn write_json_line(&self, writer: &mut impl Write) -> std::io::Result<()> {
        serde_json::to_writer(&mut *writer, self).map_err(std::io::Error::other)?;
        writer.write_all(b"\n")?;
        writer.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_lines_roundtrip_all_variants() {
        let events = [
            FlashEvent::Stage {
                stage: FlashStage::Writing,
                detail: Some("Writing raw image to target".to_owned()),
            },
            FlashEvent::Progress {
                bytes_written: 1024 * 1024,
                total_bytes: 16 * 1024 * 1024,
                speed_bps: 120_000_000,
            },
            FlashEvent::Verifying {
                bytes_checked: 8 * 1024 * 1024,
                total_bytes: 16 * 1024 * 1024,
            },
            FlashEvent::Done {
                sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                    .to_owned(),
            },
            FlashEvent::ProbeDone(ProbeReport {
                declared_bytes: 64 * 1024 * 1024 * 1024,
                verified_bytes: 8 * 1024 * 1024 * 1024,
                status: ProbeStatus::Wraparound,
                wrap_offset_bytes: Some(8 * 1024 * 1024 * 1024),
                elapsed_ms: 1420,
            }),
            FlashEvent::Error {
                message: "target busy".to_owned(),
                hint: Some("Close open Explorer windows on this USB drive".to_owned()),
            },
        ];

        for event in events {
            let mut buf = Vec::new();
            event
                .write_json_line(&mut buf)
                .expect("write_json_line should succeed");
            let line = std::str::from_utf8(&buf).expect("valid UTF-8");
            assert!(line.ends_with('\n'));
            assert_eq!(line.lines().count(), 1);

            let decoded = FlashEvent::from_json_line(line).expect("should deserialize");
            assert_eq!(decoded, event);
        }
    }
}
