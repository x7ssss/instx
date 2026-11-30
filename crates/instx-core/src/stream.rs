use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::path::Path;

use flate2::read::{DeflateDecoder, MultiGzDecoder};
use serde::{Deserialize, Serialize};
use xz2::read::XzDecoder;
use zip::CompressionMethod;
use zip::ZipArchive;
use zstd::stream::read::Decoder as ZstdDecoder;

use crate::error::{InstxError, Result};

/// Supported container/compression format for OS images.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StreamFormat {
    Raw,
    Gzip,
    Xz,
    Zstd,
    Zip,
}

impl std::fmt::Display for StreamFormat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let name = match self {
            Self::Raw => "raw",
            Self::Gzip => "gzip",
            Self::Xz => "xz",
            Self::Zstd => "zstd",
            Self::Zip => "zip",
        };
        f.write_str(name)
    }
}

impl StreamFormat {
    /// Detects stream format from file extension, falling back to magic bytes
    /// when the extension is absent or unrecognized.
    pub fn detect(path: &Path) -> Result<Self> {
        if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
            match ext.to_ascii_lowercase().as_str() {
                "iso" | "img" | "raw" => return Ok(Self::Raw),
                "gz" | "gzip" => return Ok(Self::Gzip),
                "xz" => return Ok(Self::Xz),
                "zst" | "zstd" => return Ok(Self::Zstd),
                "zip" => return Ok(Self::Zip),
                _ => {}
            }
        }

        let mut file = File::open(path)?;
        let mut magic = [0u8; 6];
        let n = file.read(&mut magic)?;
        Ok(Self::from_magic(&magic[..n]))
    }

    fn from_magic(bytes: &[u8]) -> Self {
        if bytes.len() >= 6 && bytes[..6] == [0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00] {
            Self::Xz
        } else if bytes.len() >= 4 && bytes[..4] == [0x28, 0xB5, 0x2F, 0xFD] {
            Self::Zstd
        } else if bytes.len() >= 4
            && (bytes[..4] == [0x50, 0x4B, 0x03, 0x04] || bytes[..4] == [0x50, 0x4B, 0x05, 0x06])
        {
            Self::Zip
        } else if bytes.len() >= 2 && bytes[..2] == [0x1F, 0x8B] {
            Self::Gzip
        } else {
            Self::Raw
        }
    }
}

/// Metadata describing an opened image stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamMetadata {
    pub format: StreamFormat,
    pub uncompressed_size: Option<u64>,
    pub entry_name: Option<String>,
}

enum StreamInner {
    Raw(BufReader<File>),
    Gzip(MultiGzDecoder<BufReader<File>>),
    Xz(XzDecoder<BufReader<File>>),
    Zstd(ZstdDecoder<'static, BufReader<File>>),
    ZipStored(std::io::Take<BufReader<File>>),
    ZipDeflate(DeflateDecoder<std::io::Take<BufReader<File>>>),
    ZipXz(XzDecoder<std::io::Take<BufReader<File>>>),
    ZipZstd(ZstdDecoder<'static, BufReader<std::io::Take<BufReader<File>>>>),
}

/// Owned streaming reader over raw or compressed OS images without temp-disk unpacking.
pub struct ImageStream {
    inner: StreamInner,
    meta: StreamMetadata,
    bytes_read: u64,
}

impl ImageStream {
    /// Opens `path` as a streaming decompressed reader.
    ///
    /// For `.zip` archives, locates the largest image entry inside the central
    /// directory and streams directly from its compressed byte range without
    /// unpacking to temporary storage.
    pub fn open(path: &Path) -> Result<Self> {
        let format = StreamFormat::detect(path)?;
        let file = File::open(path)?;

        match format {
            StreamFormat::Raw => {
                let len = file.metadata()?.len();
                Ok(Self {
                    inner: StreamInner::Raw(BufReader::with_capacity(64 * 1024, file)),
                    meta: StreamMetadata {
                        format,
                        uncompressed_size: Some(len),
                        entry_name: None,
                    },
                    bytes_read: 0,
                })
            }
            StreamFormat::Gzip => Ok(Self {
                inner: StreamInner::Gzip(MultiGzDecoder::new(BufReader::with_capacity(
                    64 * 1024,
                    file,
                ))),
                meta: StreamMetadata {
                    format,
                    uncompressed_size: None,
                    entry_name: None,
                },
                bytes_read: 0,
            }),
            StreamFormat::Xz => Ok(Self {
                inner: StreamInner::Xz(XzDecoder::new(BufReader::with_capacity(64 * 1024, file))),
                meta: StreamMetadata {
                    format,
                    uncompressed_size: None,
                    entry_name: None,
                },
                bytes_read: 0,
            }),
            StreamFormat::Zstd => {
                let decoder = ZstdDecoder::new(file)?;
                Ok(Self {
                    inner: StreamInner::Zstd(decoder),
                    meta: StreamMetadata {
                        format,
                        uncompressed_size: None,
                        entry_name: None,
                    },
                    bytes_read: 0,
                })
            }
            StreamFormat::Zip => {
                let mut archive = ZipArchive::new(file)?;
                let selection = select_zip_image_entry(&archive)?;
                let (data_start, compressed_size, compression) = {
                    let entry = archive.by_index(selection.index)?;
                    let data_start =
                        entry
                            .data_start()
                            .ok_or_else(|| InstxError::UnsupportedFormat {
                                detail: format!(
                                    "unable to locate data offset for ZIP entry '{}'",
                                    selection.name
                                ),
                            })?;
                    (data_start, entry.compressed_size(), entry.compression())
                };

                let mut file = archive.into_inner();
                file.seek(SeekFrom::Start(data_start))?;
                let bounded = BufReader::with_capacity(64 * 1024, file).take(compressed_size);

                let inner = match compression {
                    CompressionMethod::Stored => StreamInner::ZipStored(bounded),
                    CompressionMethod::Deflated => {
                        StreamInner::ZipDeflate(DeflateDecoder::new(bounded))
                    }
                    CompressionMethod::Xz => StreamInner::ZipXz(XzDecoder::new(bounded)),
                    CompressionMethod::Zstd => StreamInner::ZipZstd(ZstdDecoder::new(bounded)?),
                    other => {
                        return Err(InstxError::UnsupportedFormat {
                            detail: format!(
                                "ZIP entry '{}' uses unsupported compression method {other:?} for owned stream (use with_image_stream)",
                                selection.name
                            ),
                        });
                    }
                };

                Ok(Self {
                    inner,
                    meta: StreamMetadata {
                        format,
                        uncompressed_size: Some(selection.uncompressed_size),
                        entry_name: Some(selection.name),
                    },
                    bytes_read: 0,
                })
            }
        }
    }

    /// Returns metadata about the opened image stream.
    pub fn metadata(&self) -> &StreamMetadata {
        &self.meta
    }

    /// Returns the detected stream/container format.
    pub fn format(&self) -> StreamFormat {
        self.meta.format
    }

    /// Returns the uncompressed size in bytes when known up front.
    pub fn uncompressed_size(&self) -> Option<u64> {
        self.meta.uncompressed_size
    }

    /// Returns the selected entry name when streaming from an archive.
    pub fn entry_name(&self) -> Option<&str> {
        self.meta.entry_name.as_deref()
    }

    /// Returns total uncompressed bytes read so far.
    pub fn bytes_read(&self) -> u64 {
        self.bytes_read
    }
}

impl Read for ImageStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = match &mut self.inner {
            StreamInner::Raw(r) => r.read(buf)?,
            StreamInner::Gzip(r) => r.read(buf)?,
            StreamInner::Xz(r) => r.read(buf)?,
            StreamInner::Zstd(r) => r.read(buf)?,
            StreamInner::ZipStored(r) => r.read(buf)?,
            StreamInner::ZipDeflate(r) => r.read(buf)?,
            StreamInner::ZipXz(r) => r.read(buf)?,
            StreamInner::ZipZstd(r) => r.read(buf)?,
        };
        self.bytes_read = self.bytes_read.saturating_add(n as u64);
        Ok(n)
    }
}

/// Opens `path` and invokes `f` with a streaming `Read` implementation and metadata.
///
/// For `.zip` archives, this delegates directly to `zip::ZipFile` so all ZIP
/// compression methods supported by `zip` (including Deflate64) and CRC-32
/// validation run inline without unpacking to temporary disk storage.
pub fn with_image_stream<F, T>(path: &Path, f: F) -> Result<T>
where
    F: FnOnce(&mut dyn Read, &StreamMetadata) -> Result<T>,
{
    let format = StreamFormat::detect(path)?;
    if format == StreamFormat::Zip {
        let file = File::open(path)?;
        let mut archive = ZipArchive::new(BufReader::with_capacity(64 * 1024, file))?;
        let selection = select_zip_image_entry(&archive)?;
        let meta = StreamMetadata {
            format,
            uncompressed_size: Some(selection.uncompressed_size),
            entry_name: Some(selection.name),
        };
        let mut entry = archive.by_index(selection.index)?;
        return f(&mut entry, &meta);
    }

    let mut stream = ImageStream::open(path)?;
    let meta = stream.metadata().clone();
    f(&mut stream, &meta)
}

struct ZipImageSelection {
    index: usize,
    name: String,
    uncompressed_size: u64,
}

fn select_zip_image_entry<R: Read + Seek>(archive: &ZipArchive<R>) -> Result<ZipImageSelection> {
    let mut best: Option<(bool, bool, u64, usize, String)> = None;

    for idx in 0..archive.len() {
        let entry = archive.by_index_data(idx)?;
        if !entry.is_file() {
            continue;
        }

        let name = entry
            .name()
            .map(std::borrow::Cow::into_owned)
            .unwrap_or_else(|_| String::from_utf8_lossy(entry.name_raw()).into_owned());

        let is_not_resource_fork = !name.starts_with("__MACOSX/");
        let is_image_ext = has_image_extension(&name);
        let size = entry.size();
        let rank = (is_not_resource_fork, is_image_ext, size);

        let replace = match &best {
            None => true,
            Some((best_fork, best_img, best_size, _, _)) => {
                rank > (*best_fork, *best_img, *best_size)
            }
        };
        if replace {
            best = Some((is_not_resource_fork, is_image_ext, size, idx, name));
        }
    }

    let (_, _, uncompressed_size, index, name) = best.ok_or(InstxError::EmptyArchive)?;
    Ok(ZipImageSelection {
        index,
        name,
        uncompressed_size,
    })
}

fn has_image_extension(name: &str) -> bool {
    Path::new(name)
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| {
            matches!(
                ext.to_ascii_lowercase().as_str(),
                "iso" | "img" | "raw" | "bin"
            )
        })
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use flate2::write::GzEncoder;
    use flate2::Compression;
    use xz2::write::XzEncoder;
    use zip::write::SimpleFileOptions;
    use zip::{CompressionMethod, ZipWriter};

    use super::*;

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(label: &str) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let id = COUNTER.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "instx_stream_test_{label}_{}_{}",
                std::process::id(),
                id
            ));
            std::fs::create_dir_all(&dir).expect("create temp dir");
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn sample_payload() -> Vec<u8> {
        let mut data = vec![0u8; 70_000];
        data[510] = 0x55;
        data[511] = 0xAA;
        data[32768] = 0x01;
        data[32769..32774].copy_from_slice(b"CD001");
        data[69_999] = 0x42;
        data
    }

    #[test]
    fn streams_raw_gz_xz_and_zst() {
        let tmp = TempDirGuard::new("compressed");
        let payload = sample_payload();

        // Raw .img
        let raw_path = tmp.path().join("disk.img");
        std::fs::write(&raw_path, &payload).unwrap();
        let mut s = ImageStream::open(&raw_path).unwrap();
        assert_eq!(s.format(), StreamFormat::Raw);
        assert_eq!(s.uncompressed_size(), Some(payload.len() as u64));
        let mut out = Vec::new();
        s.read_to_end(&mut out).unwrap();
        assert_eq!(out, payload);

        // .gz
        let gz_path = tmp.path().join("disk.img.gz");
        {
            let f = File::create(&gz_path).unwrap();
            let mut enc = GzEncoder::new(f, Compression::fast());
            enc.write_all(&payload).unwrap();
            enc.finish().unwrap();
        }
        let mut s = ImageStream::open(&gz_path).unwrap();
        assert_eq!(s.format(), StreamFormat::Gzip);
        out.clear();
        s.read_to_end(&mut out).unwrap();
        assert_eq!(out, payload);

        // .xz
        let xz_path = tmp.path().join("disk.img.xz");
        {
            let f = File::create(&xz_path).unwrap();
            let mut enc = XzEncoder::new(f, 1);
            enc.write_all(&payload).unwrap();
            enc.finish().unwrap();
        }
        let mut s = ImageStream::open(&xz_path).unwrap();
        assert_eq!(s.format(), StreamFormat::Xz);
        out.clear();
        s.read_to_end(&mut out).unwrap();
        assert_eq!(out, payload);

        // .zst
        let zst_path = tmp.path().join("disk.img.zst");
        {
            let f = File::create(&zst_path).unwrap();
            let mut enc = zstd::stream::write::Encoder::new(f, 1).unwrap();
            enc.write_all(&payload).unwrap();
            enc.finish().unwrap();
        }
        let mut s = ImageStream::open(&zst_path).unwrap();
        assert_eq!(s.format(), StreamFormat::Zstd);
        out.clear();
        s.read_to_end(&mut out).unwrap();
        assert_eq!(out, payload);
    }

    #[test]
    fn zip_selects_largest_image_entry_without_temp_unpack() {
        let tmp = TempDirGuard::new("zip");
        let zip_path = tmp.path().join("bundle.zip");
        let payload = sample_payload();

        {
            let f = File::create(&zip_path).unwrap();
            let mut zw = ZipWriter::new(f);
            let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);

            zw.add_directory("docs/", opts).unwrap();
            zw.start_file("docs/README.txt", opts).unwrap();
            zw.write_all(&vec![b'A'; 128_000]).unwrap();

            zw.start_file("small.img", opts).unwrap();
            zw.write_all(b"tiny").unwrap();

            zw.start_file("os-distro.img", opts).unwrap();
            zw.write_all(&payload).unwrap();

            zw.finish().unwrap();
        }

        let mut stream = ImageStream::open(&zip_path).unwrap();
        assert_eq!(stream.format(), StreamFormat::Zip);
        assert_eq!(stream.entry_name(), Some("os-distro.img"));
        assert_eq!(stream.uncompressed_size(), Some(payload.len() as u64));

        let mut out = Vec::new();
        stream.read_to_end(&mut out).unwrap();
        assert_eq!(out, payload);
    }
}
