//! Codex rolls older JSONL files into Zstandard frames. Decode on demand:
//! keep the real source path (and byte hash), never unpack into the store.
use serde::Deserialize;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read};
use std::path::Path;

pub(crate) fn compressed(path: &Path) -> bool {
    path.file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|s| s.ends_with(".jsonl.zst"))
}

pub(crate) fn candidate(path: &Path) -> bool {
    path.extension().is_some_and(|s| s == "jsonl") || compressed(path)
}

pub(crate) fn open(path: &Path) -> io::Result<Box<dyn Read>> {
    let f = File::open(path)?;
    if !compressed(path) {
        return Ok(Box::new(f));
    }
    let mut decoder = zstd::stream::read::Decoder::new(f)?;
    decoder.window_log_max(27)?;
    Ok(Box::new(decoder))
}

// Limit memory used for a single malformed or pathological record. A limit
// violation must surface as an error, never a successfully truncated record.
pub(crate) fn lines(path: &Path) -> io::Result<impl Iterator<Item = io::Result<String>>> {
    let mut reader = BufReader::new(open(path)?);
    Ok(std::iter::from_fn(move || {
        let mut line = String::new();
        const MAX_LINE: u64 = 128 * 1024 * 1024;
        match reader.by_ref().take(MAX_LINE + 1).read_line(&mut line) {
            Ok(0) => None,
            Ok(n) if n as u64 > MAX_LINE => Some(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Codex record exceeds 128 MiB",
            ))),
            Ok(_) => Some(Ok(line)),
            Err(e) => Some(Err(e)),
        }
    }))
}

#[derive(Deserialize)]
pub(crate) struct Metadata {
    pub id: String,
    pub cwd: Option<String>,
}

pub(crate) fn header(path: &Path) -> io::Result<Metadata> {
    #[derive(Deserialize)]
    struct Header {
        #[serde(rename = "type")]
        kind: String,
        payload: Metadata,
    }
    let bad = || {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "expected Codex session_meta with a nonempty id",
        )
    };
    for line in lines(path)? {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let h: Header = serde_json::from_str(&line).map_err(|_| bad())?;
        if h.kind != "session_meta" || h.payload.id.trim().is_empty() {
            return Err(bad());
        }
        return Ok(h.payload);
    }
    Err(bad())
}

/// Older registry entries may still point at the path before compression.
pub(crate) fn existing(path: &Path) -> Option<std::path::PathBuf> {
    if path.is_file() {
        return Some(path.to_owned());
    }
    let other = if compressed(path) {
        path.with_extension("")
    } else if path.extension().is_some_and(|e| e == "jsonl") {
        path.with_extension("jsonl.zst")
    } else {
        return None;
    };
    other.is_file().then_some(other)
}
