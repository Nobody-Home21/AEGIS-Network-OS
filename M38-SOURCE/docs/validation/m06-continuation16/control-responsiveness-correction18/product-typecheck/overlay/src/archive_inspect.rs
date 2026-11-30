//! Independent archive bounds for the complete-object broker. Native scanner
//! success does not prove that its archive limits did not skip an entry.
use super::Verdict;
use crate::utm::{AntivirusConfig, UtmPaths};
use flate2::{Crc, Decompress, FlushDecompress, Status};
use sha2::{Digest, Sha256};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::{
    collections::BTreeSet,
    fs::{self, File, OpenOptions},
    io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write},
    path::PathBuf,
    time::{Duration, Instant},
};

const MAX_NAME: usize = 1024;
const MAX_METADATA: usize = 4 * 1024 * 1024;

#[derive(Debug)]
pub(super) struct Failure {
    pub verdict: Verdict,
    pub reason: &'static str,
}
type Checked<T> = Result<T, Failure>;
impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.reason)
    }
}
impl std::error::Error for Failure {}
impl From<io::Error> for Failure {
    fn from(_: io::Error) -> Self {
        invalid("archive is truncated, corrupt, or unavailable")
    }
}
fn invalid(reason: &'static str) -> Failure {
    Failure {
        verdict: Verdict::Unscannable,
        reason,
    }
}
fn limit(reason: &'static str) -> Failure {
    Failure {
        verdict: Verdict::LimitExceeded,
        reason,
    }
}
fn require(condition: bool, reason: &'static str) -> Checked<()> {
    if condition {
        Ok(())
    } else {
        Err(invalid(reason))
    }
}
fn u16le(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}
fn u32le(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

/// Paths are private broker-created files. Closing the staging descriptor keeps
/// large entry counts from exhausting NOFILE; reopening rejects links and the
/// native stream verifies the recorded length and digest again.
pub(super) struct Member {
    path: PathBuf,
    file: Option<File>,
    pub bytes: u64,
    pub sha256: String,
    hash: Sha256,
    crc: Crc,
}
impl Member {
    fn new(paths: &UtmPaths) -> Checked<Self> {
        let path = paths
            .spool()
            .join(format!("object-{:032x}", rand::random::<u128>()));
        let mut options = OpenOptions::new();
        options.read(true).write(true).create_new(true);
        #[cfg(unix)]
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        let file = options.open(&path).map_err(|_| Failure {
            verdict: Verdict::ScannerUnavailable,
            reason: "private archive inspection storage is unavailable",
        })?;
        Ok(Self {
            path,
            file: Some(file),
            bytes: 0,
            sha256: String::new(),
            hash: Sha256::new(),
            crc: Crc::new(),
        })
    }
    fn append(&mut self, bytes: &[u8], budget: &mut Budget<'_>) -> Checked<()> {
        budget.check_time()?;
        let length = self
            .bytes
            .checked_add(bytes.len() as u64)
            .ok_or_else(|| limit("archive member length overflow"))?;
        if length > budget.config.max_object_bytes {
            return Err(limit(
                "expanded archive member exceeds the per-file inspection limit",
            ));
        }
        let expanded = budget
            .expanded
            .checked_add(bytes.len() as u64)
            .ok_or_else(|| limit("archive expansion length overflow"))?;
        if expanded > budget.config.max_expanded_bytes {
            return Err(limit("archive exceeds the aggregate expanded-byte limit"));
        }
        self.file
            .as_mut()
            .unwrap()
            .write_all(bytes)
            .map_err(|_| Failure {
                verdict: Verdict::ScannerUnavailable,
                reason: "private archive inspection storage is unavailable",
            })?;
        self.hash.update(bytes);
        self.crc.update(bytes);
        self.bytes = length;
        budget.expanded = expanded;
        Ok(())
    }
    pub fn open(&self) -> Checked<File> {
        let mut options = OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
        let file = options.open(&self.path)?;
        let metadata = file.metadata()?;
        require(
            metadata.is_file() && metadata.len() == self.bytes,
            "staged archive member changed",
        )?;
        #[cfg(unix)]
        require(
            metadata.uid() == unsafe { libc::geteuid() }
                && metadata.nlink() == 1
                && metadata.mode() & 0o077 == 0,
            "staged archive member ownership is unsafe",
        )?;
        Ok(file)
    }
    fn seal(&mut self) {
        self.sha256 = hex::encode(self.hash.clone().finalize());
        self.file.take();
    }
}
impl Drop for Member {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

pub(super) struct Inspection {
    pub members: Vec<Member>,
}
struct Budget<'a> {
    config: &'a AntivirusConfig,
    paths: &'a UtmPaths,
    deadline: Instant,
    expanded: u64,
    files: u32,
    metadata: usize,
    members: Vec<Member>,
}
impl Budget<'_> {
    fn check_time(&self) -> Checked<()> {
        if Instant::now() > self.deadline {
            Err(limit("archive inspection exceeded its time limit"))
        } else {
            Ok(())
        }
    }
    fn entry(&mut self) -> Checked<()> {
        self.check_time()?;
        self.files = self
            .files
            .checked_add(1)
            .ok_or_else(|| limit("archive file-count overflow"))?;
        if self.files > self.config.max_archive_files {
            return Err(limit("archive exceeds the file-count limit"));
        }
        Ok(())
    }
    fn metadata(&mut self, bytes: usize) -> Checked<()> {
        self.metadata = self
            .metadata
            .checked_add(bytes)
            .ok_or_else(|| limit("archive metadata overflow"))?;
        if self.metadata > MAX_METADATA {
            return Err(limit("archive metadata exceeds its inspection bound"));
        }
        Ok(())
    }
    fn finish_member(&mut self, mut member: Member, depth: u16) -> Checked<()> {
        inspect(member.file.as_mut().unwrap(), member.bytes, depth, self)?;
        member.seal();
        self.members.push(member);
        Ok(())
    }
}

pub(super) fn check(
    config: &AntivirusConfig,
    paths: &UtmPaths,
    mut file: File,
) -> Checked<Inspection> {
    let size = file.metadata()?.len();
    let mut budget = Budget {
        config,
        paths,
        deadline: Instant::now() + Duration::from_secs(u64::from(config.scan_timeout_seconds)),
        expanded: size,
        files: 1,
        metadata: 0,
        members: Vec::new(),
    };
    inspect(&mut file, size, 0, &mut budget)?;
    Ok(Inspection {
        members: budget.members,
    })
}

fn inspect(file: &mut File, size: u64, depth: u16, budget: &mut Budget<'_>) -> Checked<()> {
    budget.check_time()?;
    file.seek(SeekFrom::Start(0))?;
    let mut head = [0u8; 512];
    let amount = usize::try_from(size.min(head.len() as u64)).unwrap();
    file.read_exact(&mut head[..amount])?;
    let head = &head[..amount];
    let zip = head.starts_with(b"PK\x03\x04") || head.starts_with(b"PK\x05\x06");
    let gzip = head.starts_with(&[0x1f, 0x8b]);
    let tar = head.len() == 512 && &head[257..262] == b"ustar";
    if zip || gzip || tar {
        if depth >= budget.config.max_archive_depth {
            return Err(limit("archive exceeds its nesting-depth limit"));
        }
        if zip {
            inspect_zip(file, size, depth + 1, budget)
        } else if gzip {
            inspect_gzip(file, depth + 1, budget)
        } else {
            inspect_tar(file, size, depth + 1, budget)
        }
    } else {
        // These formats require an independently bounded decoder before they
        // may inherit a native OK. Do not silently delegate unsupported archive
        // bounds to the scanner that motivated this independent guard.
        let unsupported: &[&[u8]] = &[
            b"7z\xbc\xaf\x27\x1c",
            b"Rar!\x1a\x07",
            b"MSCF",
            b"xar!",
            b"BZh",
            b"\xfd7zXZ\0",
            b"\x28\xb5\x2f\xfd",
            b"LZIP",
            b"\x1f\x9d",
            b"!<arch>\n",
            b"070701",
            b"070702",
            b"070707",
            b"PK\x06\x06",
            b"PK\x06\x07",
            b"PK\x07\x08",
        ];
        if unsupported.iter().any(|magic| head.starts_with(magic))
            || (head.len() >= 2
                && head[0] == 0x78
                && (u16::from_be_bytes([head[0], head[1]]) % 31 == 0))
            || (head.len() == 512 && tar_checksum(head).is_ok())
        {
            return Err(invalid(
                "archive format is unsupported for complete bounded inspection",
            ));
        }
        // A self-extracting or prefixed ZIP can be recognized by its terminal
        // directory even though the original starts with executable/script
        // bytes. It must not escape the contiguous-layout ZIP checks.
        if size >= 22 {
            let tail_len = usize::try_from(size.min(65_557)).unwrap();
            let mut tail = vec![0u8; tail_len];
            file.seek(SeekFrom::Start(size - tail_len as u64))?;
            file.read_exact(&mut tail)?;
            if tail.windows(4).any(|b| b == b"PK\x05\x06") {
                return Err(invalid(
                    "embedded or prefixed archive cannot be inspected unambiguously",
                ));
            }
        }
        Ok(())
    }
}

fn safe_name(name: &[u8], seen: &mut BTreeSet<Vec<u8>>) -> Checked<()> {
    require(
        !name.is_empty()
            && name.len() <= MAX_NAME
            && !name.iter().any(|c| *c < 0x20 || *c == 0x7f || *c == b':'),
        "unsafe or oversized archive entry name",
    )?;
    let name = name
        .iter()
        .map(|c| {
            if *c == b'\\' {
                b'/'
            } else {
                c.to_ascii_lowercase()
            }
        })
        .collect::<Vec<_>>();
    require(
        !name.starts_with(b"/")
            && !name
                .split(|b| *b == b'/')
                .any(|part| part == b".." || part == b"."),
        "archive entry traverses outside its logical directory",
    )?;
    require(
        seen.insert(name),
        "archive has duplicate or ambiguous entry names",
    )
}
fn zip_extra(bytes: &[u8]) -> Checked<()> {
    let mut at = 0;
    while at < bytes.len() {
        require(bytes.len() - at >= 4, "truncated ZIP extra field")?;
        let kind = u16le(bytes, at);
        let length = usize::from(u16le(bytes, at + 2));
        at += 4;
        require(length <= bytes.len() - at, "truncated ZIP extra value")?;
        // Timestamp/UID/NTFS metadata do not alter names or decoding. ZIP64,
        // encryption and alternate-name records require different semantics.
        require(
            matches!(kind, 0x5455 | 0x7875 | 0x7855 | 0x5855 | 0x000a),
            "unsupported or ambiguous ZIP extra field",
        )?;
        at += length;
    }
    Ok(())
}
struct ZipEntry {
    offset: u64,
    flags: u16,
    method: u16,
    crc: u32,
    compressed: u64,
    expanded: u64,
    name: Vec<u8>,
    directory: bool,
}
fn inspect_zip(file: &mut File, size: u64, depth: u16, budget: &mut Budget<'_>) -> Checked<()> {
    require(size >= 22, "truncated ZIP directory")?;
    let length = usize::try_from(size.min(65_557)).unwrap();
    let start = size - length as u64;
    let mut tail = vec![0u8; length];
    file.seek(SeekFrom::Start(start))?;
    file.read_exact(&mut tail)?;
    let end = (0..=length - 22)
        .rev()
        .find(|at| {
            &tail[*at..*at + 4] == b"PK\x05\x06"
                && *at + 22 + usize::from(u16le(&tail, *at + 20)) == length
        })
        .ok_or_else(|| invalid("ZIP end record is missing or ambiguous"))?;
    let eocd = &tail[end..end + 22];
    require(
        u16le(eocd, 4) == 0 && u16le(eocd, 6) == 0 && u16le(eocd, 8) == u16le(eocd, 10),
        "multi-disk ZIP is unsupported",
    )?;
    let count = u16le(eocd, 10);
    let directory_size = u64::from(u32le(eocd, 12));
    let directory = u64::from(u32le(eocd, 16));
    require(
        count != u16::MAX
            && directory_size != u64::from(u32::MAX)
            && directory != u64::from(u32::MAX),
        "ZIP64 is unsupported for bounded inspection",
    )?;
    require(
        directory.checked_add(directory_size) == Some(start + end as u64),
        "ZIP directory layout contains hidden or overlapping data",
    )?;
    if u32::from(count) > budget.config.max_archive_files.saturating_sub(budget.files) {
        return Err(limit("archive exceeds the file-count limit"));
    }
    file.seek(SeekFrom::Start(directory))?;
    let mut entries = Vec::with_capacity(usize::from(count));
    let mut names = BTreeSet::new();
    for _ in 0..count {
        budget.entry()?;
        let mut header = [0u8; 46];
        file.read_exact(&mut header)?;
        require(&header[..4] == b"PK\x01\x02", "invalid ZIP central record")?;
        let flags = u16le(&header, 8);
        let method = u16le(&header, 10);
        require(
            flags & (1 | 0x40 | 0x2000) == 0,
            "encrypted ZIP cannot receive a complete clean verdict",
        )?;
        require(
            flags & !0x080e == 0 && matches!(method, 0 | 8),
            "unsupported ZIP flags or compression method",
        )?;
        require(method == 8 || flags & 6 == 0, "invalid stored ZIP flags")?;
        require(
            u16le(&header, 34) == 0 && u16le(&header, 6) <= 20,
            "unsupported ZIP version or disk",
        )?;
        let name_length = usize::from(u16le(&header, 28));
        let extra_length = usize::from(u16le(&header, 30));
        let comment_length = usize::from(u16le(&header, 32));
        require(
            name_length > 0 && name_length <= MAX_NAME,
            "oversized ZIP entry name",
        )?;
        budget.metadata(name_length + extra_length + comment_length + 46)?;
        let mut name = vec![0u8; name_length];
        file.read_exact(&mut name)?;
        safe_name(&name, &mut names)?;
        if flags & 0x0800 != 0 {
            require(std::str::from_utf8(&name).is_ok(), "invalid ZIP UTF-8 name")?;
        }
        let mut extra = vec![0u8; extra_length];
        file.read_exact(&mut extra)?;
        zip_extra(&extra)?;
        file.seek(SeekFrom::Current(comment_length as i64))?;
        let unix_type = (u32le(&header, 38) >> 16) & 0xf000;
        require(
            !matches!(unix_type, 0xa000 | 0x6000 | 0x2000 | 0x1000 | 0xc000),
            "ZIP links or special entries are unsupported",
        )?;
        let directory_entry = name.ends_with(b"/");
        let entry = ZipEntry {
            offset: u64::from(u32le(&header, 42)),
            flags,
            method,
            crc: u32le(&header, 16),
            compressed: u64::from(u32le(&header, 20)),
            expanded: u64::from(u32le(&header, 24)),
            name,
            directory: directory_entry,
        };
        require(
            entry.offset < directory
                && entry.compressed != u64::from(u32::MAX)
                && entry.expanded != u64::from(u32::MAX),
            "invalid or ZIP64 entry bounds",
        )?;
        entries.push(entry);
        require(
            file.stream_position()? <= directory + directory_size,
            "ZIP central record exceeds its directory",
        )?;
    }
    require(
        file.stream_position()? == directory + directory_size,
        "ZIP central directory has trailing records",
    )?;
    entries.sort_by_key(|entry| entry.offset);
    let mut next = 0u64;
    for entry in entries {
        require(
            entry.offset == next,
            "ZIP entries overlap or leave unaccounted data",
        )?;
        file.seek(SeekFrom::Start(next))?;
        let mut local = [0u8; 30];
        file.read_exact(&mut local)?;
        require(
            &local[..4] == b"PK\x03\x04"
                && u16le(&local, 4) <= 20
                && u16le(&local, 6) == entry.flags
                && u16le(&local, 8) == entry.method,
            "ZIP local and central headers disagree",
        )?;
        let name_length = usize::from(u16le(&local, 26));
        let extra_length = usize::from(u16le(&local, 28));
        require(name_length == entry.name.len(), "ZIP entry names disagree")?;
        budget.metadata(name_length + extra_length + 30)?;
        let mut name = vec![0u8; name_length];
        file.read_exact(&mut name)?;
        require(name == entry.name, "ZIP entry names disagree")?;
        let mut extra = vec![0u8; extra_length];
        file.read_exact(&mut extra)?;
        zip_extra(&extra)?;
        if entry.flags & 8 == 0 {
            require(
                u32le(&local, 14) == entry.crc
                    && u64::from(u32le(&local, 18)) == entry.compressed
                    && u64::from(u32le(&local, 22)) == entry.expanded,
                "ZIP entry sizes or checksums disagree",
            )?;
        } else {
            require(
                (u32le(&local, 14) == 0 || u32le(&local, 14) == entry.crc)
                    && (u32le(&local, 18) == 0 || u64::from(u32le(&local, 18)) == entry.compressed)
                    && (u32le(&local, 22) == 0 || u64::from(u32le(&local, 22)) == entry.expanded),
                "ZIP descriptor header is ambiguous",
            )?;
        }
        let data_start = file.stream_position()?;
        next = data_start
            .checked_add(entry.compressed)
            .ok_or_else(|| invalid("ZIP offset overflow"))?;
        require(
            next <= directory,
            "ZIP compressed member crosses the directory",
        )?;
        let mut member = Member::new(budget.paths)?;
        if entry.method == 0 {
            copy_bytes(file, entry.compressed, &mut member, budget)?;
        } else {
            let limited = Read::take(&mut *file, entry.compressed);
            let mut input = BufReader::new(limited);
            let consumed = inflate(&mut input, &mut member, budget)?;
            require(
                consumed == entry.compressed,
                "ZIP Deflate stream has trailing or missing compressed bytes",
            )?;
        }
        require(
            member.bytes == entry.expanded && member.crc.sum() == entry.crc,
            "ZIP actual expanded size or CRC does not match its records",
        )?;
        file.seek(SeekFrom::Start(next))?;
        if entry.flags & 8 != 0 {
            let mut first = [0u8; 4];
            file.read_exact(&mut first)?;
            let crc = if &first == b"PK\x07\x08" {
                let mut crc = [0u8; 4];
                file.read_exact(&mut crc)?;
                next += 4;
                u32le(&crc, 0)
            } else {
                u32le(&first, 0)
            };
            let mut sizes = [0u8; 8];
            file.read_exact(&mut sizes)?;
            next += 12;
            require(
                crc == entry.crc
                    && u64::from(u32le(&sizes, 0)) == entry.compressed
                    && u64::from(u32le(&sizes, 4)) == entry.expanded
                    && next <= directory,
                "invalid ZIP data descriptor",
            )?;
        }
        if entry.directory {
            require(member.bytes == 0, "ZIP directory contains data")?;
        } else {
            budget.finish_member(member, depth)?;
        }
    }
    require(next == directory, "ZIP contains unaccounted local data")
}

fn copy_bytes(
    input: &mut impl Read,
    mut count: u64,
    output: &mut Member,
    budget: &mut Budget<'_>,
) -> Checked<()> {
    let mut buffer = [0u8; 8192];
    while count != 0 {
        let amount = usize::try_from(count.min(buffer.len() as u64)).unwrap();
        input.read_exact(&mut buffer[..amount])?;
        output.append(&buffer[..amount], budget)?;
        count -= amount as u64;
    }
    Ok(())
}
fn inflate(input: &mut impl BufRead, output: &mut Member, budget: &mut Budget<'_>) -> Checked<u64> {
    let mut decoder = Decompress::new(false);
    let mut buffer = [0u8; 8192];
    loop {
        budget.check_time()?;
        let before_in = decoder.total_in();
        let before_out = decoder.total_out();
        let available = input.fill_buf()?;
        let flush = if available.is_empty() {
            FlushDecompress::Finish
        } else {
            FlushDecompress::None
        };
        let status = decoder
            .decompress(available, &mut buffer, flush)
            .map_err(|_| invalid("invalid Deflate stream"))?;
        let consumed = (decoder.total_in() - before_in) as usize;
        let produced = (decoder.total_out() - before_out) as usize;
        input.consume(consumed);
        output.append(&buffer[..produced], budget)?;
        if status == Status::StreamEnd {
            return Ok(decoder.total_in());
        }
        require(
            consumed != 0 || produced != 0,
            "Deflate decoder made no progress",
        )?;
    }
}

fn inspect_gzip(file: &mut File, depth: u16, budget: &mut Budget<'_>) -> Checked<()> {
    file.seek(SeekFrom::Start(0))?;
    let mut input = BufReader::new(file);
    let mut member = Member::new(budget.paths)?;
    while !input.fill_buf()?.is_empty() {
        budget.entry()?;
        let mut header = [0u8; 10];
        input.read_exact(&mut header)?;
        require(
            header[..3] == [0x1f, 0x8b, 8] && header[3] & 0xe0 == 0,
            "invalid or unsupported gzip header",
        )?;
        let mut header_crc = Crc::new();
        header_crc.update(&header);
        budget.metadata(10)?;
        if header[3] & 4 != 0 {
            let mut length = [0u8; 2];
            input.read_exact(&mut length)?;
            header_crc.update(&length);
            let length = usize::from(u16le(&length, 0));
            budget.metadata(length + 2)?;
            let mut extra = vec![0u8; length];
            input.read_exact(&mut extra)?;
            header_crc.update(&extra);
        }
        for flag in [8, 16] {
            if header[3] & flag != 0 {
                let mut count = 0;
                loop {
                    let mut byte = [0u8];
                    input.read_exact(&mut byte)?;
                    header_crc.update(&byte);
                    count += 1;
                    if count > MAX_NAME {
                        return Err(limit("gzip metadata exceeds its field bound"));
                    }
                    if byte[0] == 0 {
                        break;
                    }
                }
                budget.metadata(count)?;
            }
        }
        if header[3] & 2 != 0 {
            let mut expected = [0u8; 2];
            input.read_exact(&mut expected)?;
            require(
                u16le(&expected, 0) == header_crc.sum() as u16,
                "gzip header CRC mismatch",
            )?;
        }
        let before = member.bytes;
        // Each gzip member has its own checksum; the staged representation is
        // the concatenation that the receiver obtains from the whole stream.
        member.crc = Crc::new();
        inflate(&mut input, &mut member, budget)?;
        let mut trailer = [0u8; 8];
        input.read_exact(&mut trailer)?;
        require(
            u32le(&trailer, 0) == member.crc.sum()
                && u32le(&trailer, 4) == (member.bytes - before) as u32,
            "gzip body CRC or actual size mismatch",
        )?;
    }
    budget.finish_member(member, depth)
}

fn octal(bytes: &[u8]) -> Checked<u64> {
    require(
        !bytes.is_empty() && bytes[0] & 0x80 == 0,
        "unsupported TAR numeric encoding",
    )?;
    let text = std::str::from_utf8(bytes)
        .map_err(|_| invalid("invalid TAR numeric field"))?
        .trim_matches(['\0', ' ']);
    if text.is_empty() {
        return Ok(0);
    }
    require(
        text.bytes().all(|c| (b'0'..=b'7').contains(&c)),
        "invalid TAR octal field",
    )?;
    u64::from_str_radix(text, 8).map_err(|_| invalid("TAR numeric overflow"))
}
fn tar_checksum(header: &[u8]) -> Checked<()> {
    require(header.len() == 512, "truncated TAR header")?;
    let sum: u64 = header
        .iter()
        .enumerate()
        .map(|(index, byte)| {
            if (148..156).contains(&index) {
                32
            } else {
                u64::from(*byte)
            }
        })
        .sum();
    require(
        octal(&header[148..156])? == sum,
        "TAR header checksum mismatch",
    )
}
fn nul_text(bytes: &[u8]) -> Checked<&[u8]> {
    let length = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
    require(
        bytes[length..].iter().all(|b| *b == 0),
        "ambiguous TAR text field",
    )?;
    Ok(&bytes[..length])
}
fn inspect_tar(file: &mut File, size: u64, depth: u16, budget: &mut Budget<'_>) -> Checked<()> {
    require(size % 512 == 0, "TAR does not end on a record boundary")?;
    let mut offset = 0u64;
    let mut names = BTreeSet::new();
    loop {
        require(
            offset.checked_add(512).is_some_and(|end| end <= size),
            "TAR lacks its terminating records",
        )?;
        file.seek(SeekFrom::Start(offset))?;
        let mut header = [0u8; 512];
        file.read_exact(&mut header)?;
        offset += 512;
        if header.iter().all(|b| *b == 0) {
            require(
                offset + 512 <= size,
                "TAR requires two terminating zero records",
            )?;
            let mut remaining = size - offset;
            let mut buffer = [0u8; 8192];
            while remaining != 0 {
                budget.check_time()?;
                let length = usize::try_from(remaining.min(buffer.len() as u64)).unwrap();
                file.read_exact(&mut buffer[..length])?;
                require(
                    buffer[..length].iter().all(|b| *b == 0),
                    "TAR has hidden trailing data",
                )?;
                remaining -= length as u64;
            }
            return Ok(());
        }
        budget.entry()?;
        budget.metadata(512)?;
        tar_checksum(&header)?;
        require(
            &header[257..263] == b"ustar\0" && &header[263..265] == b"00",
            "unsupported TAR header variant",
        )?;
        require(
            matches!(header[156], 0 | b'0' | b'5'),
            "TAR links, sparse files and extended headers require unsupported interpretation",
        )?;
        let mut name = nul_text(&header[345..500])?.to_vec();
        if !name.is_empty() {
            name.push(b'/');
        }
        name.extend_from_slice(nul_text(&header[..100])?);
        safe_name(&name, &mut names)?;
        let length = octal(&header[124..136])?;
        let padded = length
            .checked_add(511)
            .map(|n| n / 512 * 512)
            .ok_or_else(|| invalid("TAR size overflow"))?;
        require(
            offset.checked_add(padded).is_some_and(|end| end <= size),
            "TAR member exceeds the complete object",
        )?;
        if header[156] == b'5' {
            require(length == 0, "TAR directory contains data")?;
        } else {
            let mut member = Member::new(budget.paths)?;
            copy_bytes(file, length, &mut member, budget)?;
            budget.finish_member(member, depth)?;
        }
        let padding =
            usize::try_from(padded - length).map_err(|_| invalid("TAR padding overflow"))?;
        let mut padding_bytes = [0u8; 511];
        file.read_exact(&mut padding_bytes[..padding])?;
        require(
            padding_bytes[..padding].iter().all(|b| *b == 0),
            "TAR padding contains hidden data",
        )?;
        offset += padded;
    }
}

#[cfg(test)]
#[path = "archive_inspect_tests.rs"]
mod tests;
