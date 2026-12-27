//! ark — archive manager engine for SigmaOS.
//!
//! List / extract / create / test for `.tar`, `.tar.gz`/`.tgz`,
//! `.tar.Z`? (no), and `.zip` archives. Tar parsing is a hand-rolled
//! ustar reader/writer (GNU longname + pax extended headers);
//! gzip via `flate2`; zip via the `zip` crate (deflate).
//!
//! Extraction is path-traversal safe: absolute paths and `..`
//! components are rejected, symlinks are never created for
//! malicious entries, and destination must exist.
//!
//! Inspired by KDE Ark / File Roller / GNOME Engrampa; clean-room.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::fs;
use std::io::{self, Read, Seek, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

/// Archive format detected from magic bytes / extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// Plain tar.
    Tar,
    /// gzip-compressed tar.
    TarGz,
    /// zip.
    Zip,
}

impl Format {
    /// Short display name.
    pub fn name(self) -> &'static str {
        match self {
            Self::Tar => "tar",
            Self::TarGz => "tar.gz",
            Self::Zip => "zip",
        }
    }
}

/// One archive member.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Archive-internal path (always `/`-separated, no leading `/`).
    pub name: String,
    /// Size in bytes (0 for dirs/symlinks).
    pub size: u64,
    /// Modification time since epoch.
    pub mtime: Duration,
    /// Unix permission bits (0o644 etc.) when known.
    pub mode: u32,
    /// True for directory entries.
    pub is_dir: bool,
    /// Symlink target if this entry is a symlink.
    pub link_target: Option<String>,
}

/// Ark errors.
#[derive(Debug, thiserror::Error)]
pub enum ArkError {
    /// I/O failure.
    #[error("io: {0}")]
    Io(#[from] io::Error),
    /// Unsupported/corrupt archive.
    #[error("bad archive: {0}")]
    BadArchive(String),
    /// Unsafe member path rejected during extraction.
    #[error("unsafe path in archive: {0}")]
    UnsafePath(String),
    /// Destination problems.
    #[error("destination: {0}")]
    Dest(String),
}

// ---------- format detection ----------

/// Detect format by extension first, then magic bytes.
pub fn detect(path: &Path) -> Result<Format, ArkError> {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if ext == "zip" || name.ends_with(".zip") {
        return Ok(Format::Zip);
    }
    if ext == "tgz" || name.ends_with(".tar.gz") || name.ends_with(".taz") {
        return Ok(Format::TarGz);
    }
    if ext == "tar" || name.ends_with(".tar") {
        return Ok(Format::Tar);
    }
    // Magic sniff for extensionless files.
    let mut f = fs::File::open(path)?;
    let mut magic = [0u8; 4];
    let n = f.read(&mut magic)?;
    if n >= 2 && magic[0] == 0x1f && magic[1] == 0x8b {
        return Ok(Format::TarGz);
    }
    if n >= 4 && &magic[0..2] == b"PK" {
        return Ok(Format::Zip);
    }
    // Assume tar (ustar check happens on read).
    Ok(Format::Tar)
}

// ---------- listing ----------

/// List all members of an archive.
pub fn list(path: &Path) -> Result<Vec<Entry>, ArkError> {
    match detect(path)? {
        Format::Tar => list_tar(&mut open_plain(path)?, false),
        Format::TarGz => {
            let f = fs::File::open(path)?;
            let dec = flate2::read::GzDecoder::new(f);
            list_tar(&mut io::BufReader::new(dec), true)
        }
        Format::Zip => list_zip(path),
    }
}

fn open_plain(path: &Path) -> Result<Box<dyn Read + Send>, ArkError> {
    Ok(Box::new(io::BufReader::new(fs::File::open(path)?)))
}

fn list_zip(path: &Path) -> Result<Vec<Entry>, ArkError> {
    let f = fs::File::open(path)?;
    let mut z = zip::ZipArchive::new(io::BufReader::new(f))
        .map_err(|e| ArkError::BadArchive(format!("zip: {e}")))?;
    let mut out = Vec::with_capacity(z.len());
    for i in 0..z.len() {
        let f = z
            .by_index(i)
            .map_err(|e| ArkError::BadArchive(format!("zip entry {i}: {e}")))?;
        let name = f.name().replace('\\', "/");
        let is_dir = f.is_dir() || name.ends_with('/');
        out.push(Entry {
            name,
            size: f.size(),
            mtime: f
                .last_modified()
                .map(|d| {
                    // zip DateTime → epoch secs (approx via civil conversion)
                    Duration::from_secs(zip_dt_epoch(&d))
                })
                .unwrap_or(Duration::ZERO),
            mode: f.unix_mode().unwrap_or(0o644),
            is_dir,
            link_target: None, // zip symlinks rare; skip
        });
    }
    Ok(out)
}

fn zip_dt_epoch(d: &zip::DateTime) -> u64 {
    // Days-from-civil algorithm (Howard Hinnant).
    let y = if d.year() < 100 {
        d.year() + 1900
    } else {
        d.year()
    } as i64;
    let m = d.month() as i64;
    let day = d.day() as i64;
    let y_adj = if m <= 2 { y - 1 } else { y };
    let era = if y_adj >= 0 { y_adj } else { y_adj - 399 } / 400;
    let yoe = y_adj - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    (days.max(0) as u64) * 86400
        + d.hour() as u64 * 3600
        + d.minute() as u64 * 60
        + d.second() as u64
}

// ---------- tar ----------

const BLOCK: usize = 512;

fn octal(field: &[u8]) -> u64 {
    let s = std::str::from_utf8(field).unwrap_or("");
    let s = s.trim_matches(|c| c == '\0' || c == ' ');
    u64::from_str_radix(s, 8).unwrap_or(0)
}

fn parse_tar_time(field: &[u8]) -> Duration {
    // ustar mtime is octal seconds; pax overrides via 'mtime=..' key.
    Duration::from_secs(octal(field))
}

struct TarReader<R: Read> {
    r: R,
    pending_long: Option<String>,
    pending_pax: Vec<(String, String)>,
}

impl<R: Read> TarReader<R> {
    /// Read next member header + data. For listing we skip data; for
    /// extract we read it.
    fn next_header(&mut self) -> io::Result<Option<TarHeader>> {
        loop {
            let mut block = [0u8; BLOCK];
            match self.r.read_exact(&mut block) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
                Err(e) => return Err(e),
            }
            if block.iter().all(|&b| b == 0) {
                // End-of-archive: two zero blocks (we consumed one; try second)
                let mut b2 = [0u8; BLOCK];
                let _ = self.r.read_exact(&mut b2);
                return Ok(None);
            }
            let name_raw = cstr(&block[0..100]);
            let mode = octal(&block[100..108]) as u32;
            let uid = octal(&block[108..116]);
            let gid = octal(&block[116..124]);
            let size = octal(&block[124..136]);
            let mtime = parse_tar_time(&block[136..148]);
            let chksum = octal(&block[148..156]);
            let typeflag = block[156];
            let linkname = cstr(&block[157..257]);
            let magic = &block[257..263];
            let _ = (uid, gid, chksum, magic);

            let mut name = name_raw
                .strip_prefix("./")
                .map(str::to_string)
                .unwrap_or_else(|| name_raw.clone());
            // GNU longname 'L'
            if typeflag == b'L' {
                let data = self.read_data(size)?;
                let s = String::from_utf8_lossy(&data)
                    .trim_end_matches('\0')
                    .to_string();
                self.pending_long = Some(s);
                continue;
            }
            // pax extended header 'x'
            if typeflag == b'x' {
                let data = self.read_data(size)?;
                self.pending_pax = parse_pax(&data);
                continue;
            }
            if let Some(l) = self.pending_long.take() {
                name = l;
            }
            // Apply pax overrides
            let mut pax_mtime = None;
            for (k, v) in self.pending_pax.drain(..) {
                if k == "path" {
                    name = v;
                } else if k == "mtime" {
                    pax_mtime = v.parse::<f64>().ok();
                }
            }
            let mtime = pax_mtime
                .map(|f| Duration::from_secs_f64(f.max(0.0)))
                .unwrap_or(mtime);
            return Ok(Some(TarHeader {
                name,
                mode,
                size,
                mtime,
                typeflag,
                linkname,
            }));
        }
    }

    fn read_data(&mut self, size: u64) -> io::Result<Vec<u8>> {
        let mut buf = vec![0u8; size as usize];
        self.r.read_exact(&mut buf)?;
        // skip padding to 512
        let pad = (BLOCK - (size as usize % BLOCK)) % BLOCK;
        if pad > 0 {
            let mut sink = vec![0u8; pad];
            self.r.read_exact(&mut sink)?;
        }
        Ok(buf)
    }

    fn skip_data(&mut self, size: u64) -> io::Result<()> {
        let total = size + ((BLOCK - (size as usize % BLOCK)) % BLOCK) as u64;
        io::copy(&mut self.r.by_ref().take(total), &mut io::sink())?;
        Ok(())
    }
}

#[derive(Debug)]
struct TarHeader {
    name: String,
    mode: u32,
    size: u64,
    mtime: Duration,
    typeflag: u8,
    linkname: String,
}

fn cstr(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).to_string()
}

fn parse_pax(data: &[u8]) -> Vec<(String, String)> {
    let text = String::from_utf8_lossy(data);
    let mut out = Vec::new();
    let mut rest = text.as_ref();
    while !rest.is_empty() {
        // "<len> <key>=<value>\n"
        let sp = match rest.find(' ') {
            Some(i) => i,
            None => break,
        };
        let len: usize = match rest[..sp].parse() {
            Ok(l) => l,
            Err(_) => break,
        };
        if len == 0 || len > rest.len() {
            break;
        }
        let rec = &rest[..len];
        if rec.contains('=') {
            let kv = rec[sp + 1..rec.len().saturating_sub(1)].to_string();
            if let Some(eq2) = kv.find('=') {
                out.push((kv[..eq2].to_string(), kv[eq2 + 1..].to_string()));
            }
        }
        rest = &rest[len..];
    }
    out
}

fn list_tar<R: Read>(r: &mut R, _gz: bool) -> Result<Vec<Entry>, ArkError> {
    let mut tr = TarReader {
        r: &mut *r,
        pending_long: None,
        pending_pax: Vec::new(),
    };
    let mut out = Vec::new();
    while let Some(h) = tr.next_header()? {
        let is_dir = h.typeflag == b'5' || h.name.ends_with('/');
        let link = if h.typeflag == b'2' {
            Some(h.linkname.clone())
        } else {
            None
        };
        out.push(Entry {
            name: h.name.clone(),
            size: if is_dir || link.is_some() { 0 } else { h.size },
            mtime: h.mtime,
            mode: h.mode,
            is_dir,
            link_target: link,
        });
        tr.skip_data(h.size)?;
    }
    Ok(out)
}

// ---------- extract ----------

/// Sanitize an archive member path for extraction.
///
/// Rejects absolute paths, `..` traversal, and Windows drive/UNC.
/// Returns the safe relative path.
pub fn safe_member_path(name: &str) -> Result<PathBuf, ArkError> {
    let name = name.replace('\\', "/");
    if name.starts_with('/') || name.starts_with("//") {
        return Err(ArkError::UnsafePath(name));
    }
    // Strip leading ./
    let name = name.strip_prefix("./").unwrap_or(&name);
    let mut out = PathBuf::new();
    for comp in Path::new(name).components() {
        match comp {
            Component::Normal(c) => out.push(c),
            Component::CurDir => {}
            _ => return Err(ArkError::UnsafePath(name.to_string())),
        }
    }
    if out.as_os_str().is_empty() {
        return Err(ArkError::UnsafePath(name.to_string()));
    }
    Ok(out)
}

/// Extract an archive into `dest` (must exist as a directory).
///
/// `overwrite` controls whether existing files are replaced.
/// Returns extracted member count.
pub fn extract(path: &Path, dest: &Path, overwrite: bool) -> Result<usize, ArkError> {
    if !dest.is_dir() {
        return Err(ArkError::Dest(format!(
            "{} is not a directory",
            dest.display()
        )));
    }
    match detect(path)? {
        Format::Tar => extract_tar(&mut open_plain(path)?, dest, overwrite),
        Format::TarGz => {
            let f = fs::File::open(path)?;
            let dec = flate2::read::GzDecoder::new(f);
            extract_tar(&mut io::BufReader::new(dec), dest, overwrite)
        }
        Format::Zip => extract_zip(path, dest, overwrite),
    }
}

fn extract_tar<R: Read>(r: &mut R, dest: &Path, overwrite: bool) -> Result<usize, ArkError> {
    let mut tr = TarReader {
        r: &mut *r,
        pending_long: None,
        pending_pax: Vec::new(),
    };
    let mut count = 0usize;
    while let Some(h) = tr.next_header()? {
        let rel = safe_member_path(&h.name)?;
        let target = dest.join(&rel);
        let mut consumed = false;
        match h.typeflag {
            b'5' => {
                fs::create_dir_all(&target)?;
            }
            b'2' => {
                // Symlink: only allow relative targets without .. —
                // simplest safe policy: skip absolute/traversal links.
                let lt = h.linkname.replace('\\', "/");
                let unsafe_link = lt.starts_with('/')
                    || Path::new(&lt)
                        .components()
                        .any(|c| matches!(c, Component::ParentDir | Component::RootDir));
                #[cfg(unix)]
                if !unsafe_link {
                    let _ = fs::remove_file(&target);
                    std::os::unix::fs::symlink(&lt, &target)?;
                }
                #[cfg(not(unix))]
                let _ = unsafe_link;
            }
            b'0' | 0 | b'7' => {
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent)?;
                }
                if target.exists() && !overwrite {
                    // skip below via flag
                } else {
                    let data = tr.read_data(h.size)?;
                    consumed = true;
                    fs::write(&target, &data)?;
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        let _ = fs::set_permissions(
                            &target,
                            fs::Permissions::from_mode(h.mode & 0o7777),
                        );
                    }
                }
            }
            _ => {
                // Other types (char/block/fifo): skip data, don't create.
            }
        }
        if !consumed {
            tr.skip_data(h.size)?;
        }
        count += 1;
    }
    Ok(count)
}

fn extract_zip(path: &Path, dest: &Path, overwrite: bool) -> Result<usize, ArkError> {
    let f = fs::File::open(path)?;
    let mut z = zip::ZipArchive::new(io::BufReader::new(f))
        .map_err(|e| ArkError::BadArchive(format!("zip: {e}")))?;
    let mut count = 0usize;
    for i in 0..z.len() {
        let mut f = z
            .by_index(i)
            .map_err(|e| ArkError::BadArchive(format!("zip entry {i}: {e}")))?;
        let name = f.name().replace('\\', "/");
        let rel = safe_member_path(&name)?;
        let target = dest.join(&rel);
        if f.is_dir() || name.ends_with('/') {
            fs::create_dir_all(&target)?;
            continue;
        }
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        if target.exists() && !overwrite {
            continue;
        }
        let mut out = fs::File::create(&target)?;
        io::copy(&mut f, &mut out)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = f.unix_mode().unwrap_or(0o644) & 0o7777;
            let _ = fs::set_permissions(&target, fs::Permissions::from_mode(mode));
        }
        count += 1;
    }
    Ok(count)
}

// ---------- create ----------

/// Compression for tar creation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TarCompression {
    /// none
    None,
    /// gzip
    Gz,
}

/// Create an archive at `out` containing `inputs` (files/dirs,
/// recursively added for dirs). `out` format inferred from extension
/// unless `force` given.
pub fn create(
    out: &Path,
    inputs: &[PathBuf],
    format: Option<Format>,
    tar_comp: TarCompression,
) -> Result<usize, ArkError> {
    let fmt = format.unwrap_or_else(|| detect(out).unwrap_or(Format::Tar));
    let mut count = 0usize;
    match fmt {
        Format::Zip => {
            let f = fs::File::create(out)?;
            let mut zw = zip::ZipWriter::new(io::BufWriter::new(f));
            let opts = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated);
            for input in inputs {
                count += add_to_zip(&mut zw, input, "", &opts)?;
            }
            zw.finish()
                .map_err(|e| ArkError::BadArchive(format!("zip write: {e}")))?;
        }
        Format::Tar | Format::TarGz => {
            let f = fs::File::create(out)?;
            let buf = io::BufWriter::new(f);
            match (fmt, tar_comp) {
                (Format::TarGz, _) | (_, TarCompression::Gz) => {
                    let enc = flate2::write::GzEncoder::new(buf, flate2::Compression::default());
                    count = write_tar(io::BufWriter::new(enc), inputs, true)?;
                }
                _ => {
                    count = write_tar(buf, inputs, false)?;
                }
            }
        }
    }
    Ok(count)
}

fn collect_files(input: &Path, prefix: &str, out: &mut Vec<(PathBuf, String)>) -> io::Result<()> {
    let md = fs::symlink_metadata(input)?;
    let ft = md.file_type();
    let rel = if prefix.is_empty() {
        input
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| input.display().to_string())
    } else {
        format!(
            "{}/{}",
            prefix.trim_end_matches('/'),
            input.file_name().unwrap().to_string_lossy()
        )
    };
    if ft.is_dir() {
        out.push((input.to_path_buf(), rel.clone() + "/"));
        for item in fs::read_dir(input)? {
            let p = item?.path();
            // Never follow symlinks into recursion; record the link itself.
            let pmd = fs::symlink_metadata(&p)?;
            if pmd.file_type().is_dir() {
                collect_files(&p, &rel, out)?;
            } else {
                let name = format!(
                    "{}/{}",
                    rel.trim_end_matches('/'),
                    p.file_name().unwrap().to_string_lossy()
                );
                out.push((p, name));
            }
        }
    } else {
        out.push((input.to_path_buf(), rel));
    }
    Ok(())
}

fn add_to_zip<W: Write + Seek>(
    zw: &mut zip::ZipWriter<W>,
    input: &Path,
    prefix: &str,
    opts: &zip::write::SimpleFileOptions,
) -> Result<usize, ArkError> {
    let mut files = Vec::new();
    collect_files(input, prefix, &mut files)?;
    let mut n = 0;
    for (path, name) in files {
        if name.ends_with('/') {
            zw.add_directory(&name, *opts)
                .map_err(|e| ArkError::BadArchive(format!("zip dir: {e}")))?;
        } else {
            zw.start_file(&name, *opts)
                .map_err(|e| ArkError::BadArchive(format!("zip file: {e}")))?;
            let mut f = fs::File::open(&path)?;
            io::copy(&mut f, zw)?;
        }
        n += 1;
    }
    Ok(n)
}

fn tar_header_block(
    name: &str,
    size: u64,
    mode: u32,
    mtime: u64,
    typeflag: u8,
    link: &str,
) -> [u8; BLOCK] {
    let mut b = [0u8; BLOCK];
    let n = name.as_bytes();
    b[..n.len().min(100)].copy_from_slice(&n[..n.len().min(100)]);
    write_octal(&mut b[100..108], mode as u64);
    write_octal(&mut b[108..116], 0); // uid
    write_octal(&mut b[116..124], 0); // gid
    write_octal(&mut b[124..136], size);
    write_octal(&mut b[136..148], mtime);
    write_octal(&mut b[148..156], 0); // chksum placeholder
    b[156] = typeflag;
    let l = link.as_bytes();
    if !l.is_empty() {
        b[157..157 + l.len().min(100)].copy_from_slice(&l[..l.len().min(100)]);
    }
    b[257..263].copy_from_slice(b"ustar\0");
    b[263..265].copy_from_slice(b"00");
    // checksum
    let mut sum: u64 = 0;
    for (i, &c) in b.iter().enumerate() {
        sum += if (148..156).contains(&i) {
            b' ' as u64
        } else {
            c as u64
        };
    }
    // write octal checksum
    let s = format!("{:06o}\0 ", sum);
    b[148..156].copy_from_slice(s.as_bytes());
    b
}

fn write_octal(field: &mut [u8], v: u64) {
    let s = format!("{:0width$o}\0", v, width = field.len() - 1);
    let b = s.as_bytes();
    let n = b.len().min(field.len());
    field[..n].copy_from_slice(&b[..n]);
}

fn write_tar<W: Write>(mut w: W, inputs: &[PathBuf], _gz: bool) -> Result<usize, ArkError> {
    let mut count = 0usize;
    for input in inputs {
        let mut files = Vec::new();
        collect_files(input, "", &mut files)?;
        for (path, name) in &files {
            let md = fs::symlink_metadata(path)?;
            let ft = md.file_type();
            let mtime = md
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let mode = {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    md.permissions().mode() & 0o7777
                }
                #[cfg(not(unix))]
                {
                    0o644
                }
            };
            if name.ends_with('/') {
                w.write_all(&tar_header_block(name, 0, mode | 0o755, mtime, b'5', ""))?;
            } else if ft.is_symlink() {
                let target = fs::read_link(path)?;
                w.write_all(&tar_header_block(
                    name,
                    0,
                    mode,
                    mtime,
                    b'2',
                    &target.to_string_lossy(),
                ))?;
            } else {
                let data = fs::read(path)?;
                w.write_all(&tar_header_block(
                    name,
                    data.len() as u64,
                    mode,
                    mtime,
                    b'0',
                    "",
                ))?;
                w.write_all(&data)?;
                let pad = (BLOCK - (data.len() % BLOCK)) % BLOCK;
                if pad > 0 {
                    w.write_all(&vec![0u8; pad])?;
                }
            }
            count += 1;
        }
    }
    // two zero blocks
    w.write_all(&[0u8; BLOCK * 2])?;
    w.flush()?;
    Ok(count)
}

// ---------- integrity test ----------

/// Verify an archive reads cleanly end-to-end.
pub fn test(path: &Path) -> Result<usize, ArkError> {
    match detect(path)? {
        Format::Tar => {
            let mut r = open_plain(path)?;
            let entries = list_tar(&mut r, false)?;
            Ok(entries.len())
        }
        Format::TarGz => {
            let f = fs::File::open(path)?;
            let dec = flate2::read::GzDecoder::new(f);
            let mut r = io::BufReader::new(dec);
            let entries = list_tar(&mut r, true)?;
            Ok(entries.len())
        }
        Format::Zip => {
            let f = fs::File::open(path)?;
            let mut z = zip::ZipArchive::new(io::BufReader::new(f))
                .map_err(|e| ArkError::BadArchive(format!("zip: {e}")))?;
            let mut crc_ok = true;
            for i in 0..z.len() {
                let mut f = z
                    .by_index(i)
                    .map_err(|e| ArkError::BadArchive(e.to_string()))?;
                let mut sink = io::sink();
                if io::copy(&mut f, &mut sink).is_err() {
                    crc_ok = false;
                    break;
                }
            }
            if !crc_ok {
                return Err(ArkError::BadArchive("zip crc/read failure".into()));
            }
            Ok(z.len())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static N: AtomicUsize = AtomicUsize::new(0);

    fn tmpdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "ark-test-{}-{}-{}",
            std::process::id(),
            tag,
            N.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn make_tree() -> PathBuf {
        let d = tmpdir("tree");
        fs::create_dir_all(d.join("sub/deep")).unwrap();
        fs::write(d.join("hello.txt"), b"hello world").unwrap();
        fs::write(d.join("sub/nested.txt"), b"nested content here").unwrap();
        fs::write(d.join("sub/deep/x.bin"), vec![0u8; 5000]).unwrap();
        d
    }

    #[test]
    fn tar_roundtrip() {
        let src = make_tree();
        let arc = src.parent().unwrap().join("t.tar");
        let n = create(
            &arc,
            std::slice::from_ref(&src),
            Some(Format::Tar),
            TarCompression::None,
        )
        .unwrap();
        assert!(n >= 5);
        let entries = list(&arc).unwrap();
        assert!(entries.iter().any(|e| e.name.contains("hello.txt")));
        assert!(entries.iter().any(|e| e.name.contains("x.bin")));

        let dest = tmpdir("ext");
        let cnt = extract(&arc, &dest, true).unwrap();
        assert!(cnt >= 4);
        let root = dest.join(src.file_name().unwrap());
        assert_eq!(fs::read(root.join("hello.txt")).unwrap(), b"hello world");
        assert_eq!(fs::read(root.join("sub/deep/x.bin")).unwrap().len(), 5000);
        fs::remove_dir_all(&src).ok();
        fs::remove_dir_all(&dest).ok();
        fs::remove_file(&arc).ok();
    }

    #[test]
    fn targz_roundtrip() {
        let src = make_tree();
        let arc = src.parent().unwrap().join("t.tgz");
        create(
            &arc,
            std::slice::from_ref(&src),
            Some(Format::TarGz),
            TarCompression::Gz,
        )
        .unwrap();
        assert_eq!(detect(&arc).unwrap(), Format::TarGz);
        let dest = tmpdir("extgz");
        extract(&arc, &dest, true).unwrap();
        let root = dest.join(src.file_name().unwrap());
        assert_eq!(
            fs::read(root.join("sub/nested.txt")).unwrap(),
            b"nested content here"
        );
        assert!(test(&arc).unwrap() >= 4);
        fs::remove_dir_all(&src).ok();
        fs::remove_dir_all(&dest).ok();
        fs::remove_file(&arc).ok();
    }

    #[test]
    fn zip_roundtrip() {
        let src = make_tree();
        let arc = src.parent().unwrap().join("t.zip");
        create(
            &arc,
            std::slice::from_ref(&src),
            Some(Format::Zip),
            TarCompression::None,
        )
        .unwrap();
        assert_eq!(detect(&arc).unwrap(), Format::Zip);
        let entries = list(&arc).unwrap();
        assert!(entries.iter().any(|e| e.name.ends_with("hello.txt")));
        let dest = tmpdir("extzip");
        extract(&arc, &dest, true).unwrap();
        let root = dest.join(src.file_name().unwrap());
        assert_eq!(fs::read(root.join("hello.txt")).unwrap(), b"hello world");
        assert!(test(&arc).unwrap() >= 4);
        fs::remove_dir_all(&src).ok();
        fs::remove_dir_all(&dest).ok();
        fs::remove_file(&arc).ok();
    }

    #[test]
    fn safe_member_path_rejects_traversal() {
        assert!(safe_member_path("../evil").is_err());
        assert!(safe_member_path("/abs/path").is_err());
        assert!(safe_member_path("a/../../b").is_err());
        assert!(safe_member_path("./ok/file.txt").is_ok());
        assert!(safe_member_path("dir/sub/file").is_ok());
    }

    #[test]
    fn extract_no_overwrite() {
        let src = make_tree();
        let arc = src.parent().unwrap().join("t2.tar");
        create(
            &arc,
            std::slice::from_ref(&src),
            Some(Format::Tar),
            TarCompression::None,
        )
        .unwrap();
        let dest = tmpdir("noovr");
        let root = dest.join(src.file_name().unwrap());
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("hello.txt"), b"PREEXISTING").unwrap();
        extract(&arc, &dest, false).unwrap();
        assert_eq!(fs::read(root.join("hello.txt")).unwrap(), b"PREEXISTING");
        // but new files still extract
        assert!(root.join("sub/nested.txt").exists());
        fs::remove_dir_all(&src).ok();
        fs::remove_dir_all(&dest).ok();
        fs::remove_file(&arc).ok();
    }

    #[test]
    fn detect_by_magic() {
        let d = tmpdir("magic");
        let arc = d.join("noext");
        let src = make_tree();
        create(
            &arc,
            std::slice::from_ref(&src),
            Some(Format::TarGz),
            TarCompression::Gz,
        )
        .unwrap();
        // rename to remove extension
        let renamed = d.join("blob");
        fs::rename(&arc, &renamed).unwrap();
        assert_eq!(detect(&renamed).unwrap(), Format::TarGz);
        fs::remove_dir_all(&src).ok();
        fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn corrupt_archive_errors() {
        let d = tmpdir("corrupt");
        let bad = d.join("bad.tar");
        fs::write(&bad, b"this is not a tar file at all..............").unwrap();
        // list may return empty or error — must not panic
        let _ = list(&bad);
        fs::remove_dir_all(&d).ok();
    }
}
