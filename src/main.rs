#![forbid(unsafe_code)]
//! Read-only Linux residual file investigation.
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::{BTreeMap, BTreeSet}, env, fs::{self, File, OpenOptions, Metadata}, io::{self, BufRead, BufReader, Read, Write}, os::unix::fs::{MetadataExt, OpenOptionsExt}, path::{Path, PathBuf}, time::{Duration, SystemTime, UNIX_EPOCH}};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const VERSION: &str = "0.1.0";
const MAX_HASH: u64 = 128 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Reference {
    pid: u32,
    start_ticks: u64,
    process: String,
    uid: Option<u32>,
    mount_namespace: String,
    cgroup: String,
    source: String,
    target: String,
    executable: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Residual {
    device: u64,
    inode: u64,
    logical_bytes: u64,
    allocated_bytes: u64,
    sha256: Option<String>,
    references: Vec<Reference>,
}
#[derive(Debug, Serialize, Deserialize)]
struct Report {
    version: String,
    boot_id: String,
    timestamp: u64,
    processes: usize,
    skipped_processes: usize,
    collection_errors: usize,
    objects: Vec<Residual>,
    unresolved: Vec<Reference>,
}
#[derive(Default)]
struct Options {
    command: String,
    pid: Option<u32>,
    json: bool,
    hash: bool,
    interval: u64,
    count: u64,
    output: Option<PathBuf>,
    baseline: Option<PathBuf>,
}
fn help() {
    println!("Ashtrace {VERSION} — Linux residual file forensics\n\n  ashtrace scan|audit [--json] [--hash]\n  ashtrace inspect PID [--json] [--hash]\n  ashtrace watch [--interval SECONDS] [--count N] [--json]\n  ashtrace baseline --output FILE [--hash]\n  ashtrace compare FILE [--json]\n\nHashing is opt-in, limited to 128 MiB per object. Watch JSON is JSON Lines.");
}
fn options() -> Result<Options> {
    let mut args = env::args().skip(1);
    let mut opt = Options { command: args.next().unwrap_or_else(|| "help".into()), interval: 5, ..Default::default() };
    match opt.command.as_str() {
        "inspect" => { let pid: u32 = args.next().ok_or("missing PID")?.parse()?; if pid == 0 { return Err("PID must be positive".into()); } opt.pid = Some(pid); }
        "compare" => opt.baseline = Some(args.next().ok_or("missing baseline")?.into()),
        "scan" | "audit" | "watch" | "baseline" | "help" | "--help" | "--version" => (),
        _ => return Err("unknown command; see --help".into()),
    }
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--json" => opt.json = true,
            "--hash" => opt.hash = true,
            "--interval" => opt.interval = args.next().ok_or("missing interval")?.trim_end_matches('s').parse()?,
            "--count" => opt.count = args.next().ok_or("missing count")?.parse()?,
            "--output" => opt.output = Some(args.next().ok_or("missing output")?.into()),
            _ => return Err(format!("unknown option {arg}").into()),
        }
    }
    if opt.interval == 0 { return Err("interval must be positive".into()); }
    if opt.command == "baseline" && opt.output.is_none() { return Err("baseline requires --output".into()); }
    Ok(opt)
}
fn read_small(path: &Path) -> io::Result<String> {
    let mut bytes = Vec::new();
    File::open(path)?.take(1024 * 1024 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > 1024 * 1024 { return Err(io::Error::other("metadata exceeds limit")); }
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}
fn start_ticks(stat: &str) -> Option<u64> {
    stat.rsplit_once(')')?.1.split_whitespace().nth(19)?.parse().ok()
}
fn process_start(root: &Path) -> io::Result<u64> {
    start_ticks(&read_small(&root.join("stat"))?).ok_or_else(|| io::Error::other("invalid process stat"))
}
fn safe_text(text: &str) -> String {
    text.chars().flat_map(|c| if c.is_control() { c.escape_default().collect::<Vec<_>>() } else { vec![c] }).collect()
}
fn is_unlinked(meta: &Metadata) -> bool { meta.is_file() && meta.nlink() == 0 }
fn same_file(a: &Metadata, b: &Metadata) -> bool {
    a.dev() == b.dev() && a.ino() == b.ino() && a.size() == b.size() && a.mtime() == b.mtime() && a.mtime_nsec() == b.mtime_nsec() && a.ctime() == b.ctime() && a.ctime_nsec() == b.ctime_nsec() && b.nlink() == 0
}
fn fingerprint(path: &Path, expected: &Metadata) -> io::Result<String> {
    if expected.size() > MAX_HASH { return Err(io::Error::other("hash size limit")); }
    // O_NONBLOCK avoids blocking on a FIFO if the descriptor changes.
    let file = OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY).open(path)?;
    let before = file.metadata()?;
    if !is_unlinked(&before) || !same_file(expected, &before) { return Err(io::Error::other("reference changed")); }
    let mut reader = (&file).take(MAX_HASH + 1);
    let mut hash = Sha256::new();
    let mut buffer = [0u8; 65536];
    let mut total = 0u64;
    loop { let n = reader.read(&mut buffer)?; if n == 0 { break; } total += n as u64; hash.update(&buffer[..n]); }
    if total != before.size() || total > MAX_HASH || !same_file(&before, &file.metadata()?) { return Err(io::Error::other("file changed during hashing")); }
    Ok(format!("{:x}", hash.finalize()))
}
fn collect_reference(path: &Path, mut reference: Reference, hash: bool, objects: &mut BTreeMap<(u64,u64), Residual>, unresolved: &mut Vec<Reference>, errors: &mut usize) {
    let target = match fs::read_link(path) { Ok(v) => v.to_string_lossy().into_owned(), Err(_) => { *errors += 1; return; } };
    reference.target = target;
    let meta = match fs::metadata(path) {
        Ok(v) => v,
        Err(_) => { *errors += 1; if reference.target.ends_with(" (deleted)") { unresolved.push(reference); } return; }
    };
    if !is_unlinked(&meta) { return; }
    let entry = objects.entry((meta.dev(), meta.ino())).or_insert_with(|| Residual { device: meta.dev(), inode: meta.ino(), logical_bytes: meta.size(), allocated_bytes: meta.blocks().saturating_mul(512), sha256: None, references: Vec::new() });
    if hash && entry.sha256.is_none() { match fingerprint(path, &meta) { Ok(v) => entry.sha256 = Some(v), Err(_) => *errors += 1 } }
    entry.references.push(reference);
}
fn inspect_process(pid: u32, hash: bool, report: &mut Report, all: &mut BTreeMap<(u64,u64), Residual>) -> io::Result<()> {
    let root = PathBuf::from(format!("/proc/{pid}"));
    let start = process_start(&root)?;
    let status = read_small(&root.join("status"))?;
    let process = status.lines().find_map(|l| l.strip_prefix("Name:")).unwrap_or("unknown").trim().to_owned();
    let uid = status.lines().find_map(|l| l.strip_prefix("Uid:")).and_then(|v| v.split_whitespace().next()).and_then(|v| v.parse().ok());
    let namespace = fs::read_link(root.join("ns/mnt")).map(|v| v.to_string_lossy().into_owned()).unwrap_or_default();
    let cgroup = read_small(&root.join("cgroup")).unwrap_or_default();
    let base = Reference { pid, start_ticks: start, process, uid, mount_namespace: namespace, cgroup, source: String::new(), target: String::new(), executable: false };
    let mut local = BTreeMap::new();
    let mut unresolved = Vec::new();
    let mut errors = 0;
    let mut exe = base.clone(); exe.source = "exe".into(); exe.executable = true;
    collect_reference(&root.join("exe"), exe, hash, &mut local, &mut unresolved, &mut errors);
    match fs::read_dir(root.join("fd")) {
        Ok(entries) => for entry in entries { match entry { Ok(e) => { let mut r = base.clone(); r.source = format!("fd/{}", e.file_name().to_string_lossy()); collect_reference(&e.path(), r, hash, &mut local, &mut unresolved, &mut errors); }, Err(_) => errors += 1 } },
        Err(_) => errors += 1,
    }
    // maps is evidence of a mapping; map_files supplies verifiable inode metadata when permitted.
    match File::open(root.join("maps")) {
        Ok(file) => for line in BufReader::new(file).lines() {
            let line = match line { Ok(v) => v, Err(_) => { errors += 1; break; } };
            if !line.ends_with(" (deleted)") { continue; }
            let fields: Vec<_> = line.split_whitespace().collect();
            if fields.len() < 6 { continue; }
            let mut r = base.clone(); r.source = format!("map_files/{}", fields[0]); r.executable = fields[1].contains('x'); r.target = fields[5..].join(" ");
            let path = root.join(&r.source);
            if fs::read_link(&path).is_err() { unresolved.push(r); errors += 1; } else { collect_reference(&path, r, hash, &mut local, &mut unresolved, &mut errors); }
        },
        Err(_) => errors += 1,
    }
    if process_start(&root)? != start { return Err(io::Error::other("PID reused during collection")); }
    for (key, mut object) in local {
        if let Some(existing) = all.get_mut(&key) { existing.references.append(&mut object.references); if existing.sha256.is_none() { existing.sha256 = object.sha256; } }
        else { all.insert(key, object); }
    }
    report.unresolved.extend(unresolved); report.collection_errors += errors; Ok(())
}
fn scan(opt: &Options) -> Result<Report> {
    let boot_id = read_small(Path::new("/proc/sys/kernel/random/boot_id"))?.trim().to_owned();
    let mut report = Report { version: VERSION.into(), boot_id, timestamp: SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(), processes: 0, skipped_processes: 0, collection_errors: 0, objects: Vec::new(), unresolved: Vec::new() };
    let mut pids = Vec::new();
    if let Some(pid) = opt.pid { pids.push(pid); } else { for entry in fs::read_dir("/proc")? { match entry { Ok(e) => if let Ok(pid) = e.file_name().to_string_lossy().parse::<u32>() { pids.push(pid); }, Err(_) => report.collection_errors += 1 } } }
    pids.sort_unstable();
    let mut objects = BTreeMap::new();
    for pid in pids { match inspect_process(pid, opt.hash, &mut report, &mut objects) { Ok(()) => report.processes += 1, Err(e) => { if opt.pid.is_some() { return Err(e.into()); } report.skipped_processes += 1; } } }
    report.objects = objects.into_values().collect(); Ok(report)
}
fn bytes(n: u64) -> String { format!("{:.2} MiB", n as f64 / 1048576.0) }
fn render(report: &Report, json: bool, compact: bool) -> Result<()> {
    if json { if compact { println!("{}", serde_json::to_string(report)?); } else { println!("{}", serde_json::to_string_pretty(report)?); } return Ok(()); }
    println!("\nA S H T R A C E  /  {VERSION}\nLinux residual file forensics\n{}", "─".repeat(64));
    println!("Processes inspected: {}   Skipped: {}\nConfirmed objects: {}   Unresolved references: {}\nCollection errors: {}", report.processes, report.skipped_processes, report.objects.len(), report.unresolved.len(), report.collection_errors);
    let logical = report.objects.iter().fold(0u64, |sum, o| sum.saturating_add(o.logical_bytes));
    let allocated = report.objects.iter().fold(0u64, |sum, o| sum.saturating_add(o.allocated_bytes));
    println!("Logical size: {}   Allocated estimate: {}", bytes(logical), bytes(allocated));
    for object in &report.objects {
        let executable = object.references.iter().any(|r| r.executable);
        println!("\n[{}] dev={} inode={} size={}", if executable { "REVIEW: EXECUTABLE" } else { "UNLINKED" }, object.device, object.inode, bytes(object.logical_bytes));
        if let Some(hash) = &object.sha256 { println!("  SHA256 {hash}"); }
        for r in &object.references { println!("  PID {:<7} {:<18} {:<18} {}", r.pid, safe_text(&r.process), safe_text(&r.source), safe_text(&r.target)); }
    }
    for r in &report.unresolved { println!("[UNVERIFIED] PID {} {} {}", r.pid, safe_text(&r.source), safe_text(&r.target)); }
    println!("\nRead-only inspection; deleted files are not proof of compromise."); Ok(())
}
fn save(path: &Path, report: &Report) -> Result<()> {
    // Create-only avoids clobbering existing evidence or following symlinks.
    let mut file = OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?;
    serde_json::to_writer_pretty(&mut file, report)?; file.write_all(b"\n")?; file.sync_all()?; Ok(())
}
fn compare(old: &Report, new: &Report, json: bool) -> Result<()> {
    if old.boot_id != new.boot_id { return Err("baseline boot ID differs; inode identity cannot be correlated safely".into()); }
    let keys = |r: &Report| r.objects.iter().map(|o| (o.device,o.inode)).collect::<BTreeSet<_>>();
    let a = keys(old); let b = keys(new);
    let added: Vec<_> = b.difference(&a).copied().collect(); let missing: Vec<_> = a.difference(&b).copied().collect();
    let mut changed = Vec::new();
    let previous: BTreeMap<_,_> = old.objects.iter().map(|o| ((o.device,o.inode),o)).collect();
    for o in &new.objects { if let Some(p) = previous.get(&(o.device,o.inode)) { if p.logical_bytes != o.logical_bytes || p.allocated_bytes != o.allocated_bytes || matches!((&p.sha256,&o.sha256),(Some(a),Some(b)) if a != b) { changed.push((o.device,o.inode)); } } }
    if json { println!("{}", serde_json::json!({"new":added,"not_observed":missing,"changed":changed,"collection_errors":new.collection_errors,"skipped_processes":new.skipped_processes})); }
    else { println!("New objects: {added:?}\nNot observed: {missing:?}\nChanged size or hash: {changed:?}\nMissing observations do not prove deletion; inode reuse is possible."); }
    Ok(())
}
fn run() -> Result<()> {
    let mut opt = options()?;
    match opt.command.as_str() {
        "help" | "--help" => help(),
        "--version" => println!("ashtrace {VERSION}"),
        "baseline" => { let report = scan(&opt)?; save(opt.output.as_ref().unwrap(), &report)?; println!("Baseline saved."); },
        "compare" => { let old: Report = serde_json::from_reader(BufReader::new(File::open(opt.baseline.as_ref().unwrap())?))?; opt.hash |= old.objects.iter().any(|o| o.sha256.is_some()); compare(&old, &scan(&opt)?, opt.json)?; },
        "watch" => { let mut samples = 0; loop { render(&scan(&opt)?, opt.json, true)?; samples += 1; if opt.count != 0 && samples >= opt.count { break; } std::thread::sleep(Duration::from_secs(opt.interval)); } },
        _ => render(&scan(&opt)?, opt.json, false)?,
    } Ok(())
}
fn main() { if let Err(error) = run() { eprintln!("ashtrace: {error}"); std::process::exit(1); } }
#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn stat_with_parentheses() { let stat = format!("12 (a ) b) S {} 987", vec!["0";18].join(" ")); assert_eq!(start_ticks(&stat), Some(987)); }
    #[test] fn malformed_stat() { assert_eq!(start_ticks("invalid"), None); }
    #[test] fn terminal_escape() { assert_eq!(safe_text("a\nb"), "a\\nb"); }
    #[test] fn size_format() { assert_eq!(bytes(1048576), "1.00 MiB"); }
}
