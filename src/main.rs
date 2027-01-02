#![forbid(unsafe_code)]

//! sigmaos-ark — archive manager CLI.
//!
//! Commands:
//!   list <archive>           list members
//!   extract <archive> <dir>  extract (safe paths only)
//!   create <out> <inputs…>   create archive (format from extension)
//!   test <archive>           integrity check
//!   info <archive>           summary stats
//!   formats                  supported formats

use sigmaos_ark_lib::{self as ark, ArkError, Format, TarCompression};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

fn human(n: u64) -> String {
    const U: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i < U.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{} {}", n, U[0])
    } else {
        format!("{:.1} {}", v, U[i])
    }
}

fn fmt_mode(mode: u32) -> String {
    let mut s = String::with_capacity(10);
    s.push(if mode & 0o400 != 0 { 'r' } else { '-' });
    s.push(if mode & 0o200 != 0 { 'w' } else { '-' });
    s.push(if mode & 0o100 != 0 { 'x' } else { '-' });
    s.push(if mode & 0o040 != 0 { 'r' } else { '-' });
    s.push(if mode & 0o020 != 0 { 'w' } else { '-' });
    s.push(if mode & 0o010 != 0 { 'x' } else { '-' });
    s.push(if mode & 0o004 != 0 { 'r' } else { '-' });
    s.push(if mode & 0o002 != 0 { 'w' } else { '-' });
    s.push(if mode & 0o001 != 0 { 'x' } else { '-' });
    s
}

fn fmt_time(d: std::time::Duration) -> String {
    // civil-from-days (Howard Hinnant) → YYYY-MM-DD HH:MM UTC
    let secs = d.as_secs();
    let days = (secs / 86400) as i64;
    let rem = secs % 86400;
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}",
        year,
        month,
        day,
        rem / 3600,
        (rem % 3600) / 60
    )
}

fn need<'a>(rest: &'a [String], what: &str) -> Result<&'a str, ArkError> {
    rest.first()
        .map(|s| s.as_str())
        .ok_or_else(|| ArkError::Dest(format!("missing {what}")))
}

fn cmd_list(rest: &[String]) -> Result<(), ArkError> {
    let archive = need(rest, "<archive>")?;
    let entries = ark::list(Path::new(archive))?;
    let mut total = 0u64;
    for e in &entries {
        let kind = if e.is_dir { "d" } else { "-" };
        println!(
            "{} {:>10} {} {} {}",
            kind,
            human(e.size),
            fmt_mode(e.mode),
            fmt_time(e.mtime),
            e.name
        );
        total += e.size;
    }
    eprintln!("{} entries, {} uncompressed", entries.len(), human(total));
    Ok(())
}

fn cmd_extract(rest: &[String]) -> Result<(), ArkError> {
    if rest.len() < 2 {
        return Err(ArkError::Dest("extract needs <archive> <dest-dir>".into()));
    }
    let archive = Path::new(&rest[0]);
    let dest = Path::new(&rest[1]);
    let overwrite = rest.iter().any(|a| a == "--force" || a == "-f");
    let n = ark::extract(archive, dest, overwrite)?;
    println!("extracted {} members to {}", n, dest.display());
    Ok(())
}

fn cmd_create(rest: &[String]) -> Result<(), ArkError> {
    if rest.len() < 2 {
        return Err(ArkError::Dest("create needs <out-archive> <input…>".into()));
    }
    let out = PathBuf::from(&rest[0]);
    let inputs: Vec<PathBuf> = rest[1..].iter().map(PathBuf::from).collect();
    let format = match out.extension().and_then(|e| e.to_str()).unwrap_or("") {
        "zip" => Some(Format::Zip),
        "tar" => Some(Format::Tar),
        "tgz" | "gz" => Some(Format::TarGz),
        _ => None,
    };
    let comp = if format == Some(Format::Tar) && rest.iter().any(|a| a == "-z" || a == "--gzip") {
        TarCompression::Gz
    } else {
        TarCompression::None
    };
    let n = ark::create(&out, &inputs, format, comp)?;
    println!("created {} ({} members)", out.display(), n);
    Ok(())
}

fn cmd_test(rest: &[String]) -> Result<(), ArkError> {
    let archive = need(rest, "<archive>")?;
    let n = ark::test(Path::new(archive))?;
    println!("{}: OK ({} members)", archive, n);
    Ok(())
}

fn cmd_info(rest: &[String]) -> Result<(), ArkError> {
    let archive = need(rest, "<archive>")?;
    let fmt = ark::detect(Path::new(archive))?;
    let entries = ark::list(Path::new(archive))?;
    let files = entries.iter().filter(|e| !e.is_dir).count();
    let dirs = entries.len() - files;
    let total: u64 = entries.iter().map(|e| e.size).sum();
    println!("archive:  {}", archive);
    println!("format:   {}", fmt.name());
    println!(
        "members:  {} ({} files, {} dirs)",
        entries.len(),
        files,
        dirs
    );
    println!("payload:  {}", human(total));
    println!("file:     {}", human(std::fs::metadata(archive)?.len()));
    Ok(())
}

fn cmd_formats() -> Result<(), ArkError> {
    println!("supported formats:");
    println!("  tar          plain ustar (read+write)");
    println!("  tar.gz/.tgz  gzip-compressed tar (read+write)");
    println!("  zip          deflate zip (read+write)");
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        eprintln!("usage: sigmaos-ark <list|extract|create|test|info|formats> …");
        return ExitCode::from(2);
    }
    let cmd = args[0].as_str();
    let rest = &args[1..];

    let r = match cmd {
        "list" | "ls" => cmd_list(rest),
        "extract" | "x" => cmd_extract(rest),
        "create" | "c" => cmd_create(rest),
        "test" | "t" => cmd_test(rest),
        "info" | "i" => cmd_info(rest),
        "formats" => cmd_formats(),
        other => {
            eprintln!("unknown command: {other}");
            eprintln!("usage: sigmaos-ark <list|extract|create|test|info|formats> …");
            return ExitCode::from(2);
        }
    };

    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("ark: {e}");
            ExitCode::from(1)
        }
    }
}
