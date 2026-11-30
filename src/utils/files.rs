use anyhow::{Context, Result, bail};
use memmap2::Mmap;
use rayon::prelude::*;
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::sync::OnceLock;
use std::sync::{Arc, LazyLock, Mutex, Weak};
use walkdir::WalkDir;

use crate::formats::payload::ZIP_SLICE_MAGIC;

/// The process umask, captured once without mutating process state.
///
/// On Linux `/proc/self/status` exposes the umask directly, which avoids the
/// racy `umask(2)` get-and-restore dance when called from worker threads.
#[cfg(unix)]
static UMASK: OnceLock<u32> = OnceLock::new();

#[cfg(unix)]
pub fn current_umask() -> u32 {
    *UMASK.get_or_init(|| {
        if let Ok(status) = fs::read_to_string("/proc/self/status") {
            for line in status.lines() {
                if let Some(value) = line.strip_prefix("Umask:")
                    && let Ok(mask) = u32::from_str_radix(value.trim(), 8)
                {
                    return mask;
                }
            }
        }
        unsafe extern "C" {
            fn umask(mask: u32) -> u32;
        }
        // Fallback for non-Linux unixes. This runs at most once at startup.
        unsafe {
            let mask = umask(0);
            umask(mask);
            mask
        }
    })
}

/// Create a file with the archive's mode applied at creation time.
///
/// `open(O_CREAT, mode)` already applies `& ~umask` in the kernel, so the extra
/// `chmod` syscall is only necessary when the umask would strip bits the
/// archive requires. Avoiding that syscall matters: extracting an Android
/// firmware creates over ten thousand files, and each separate `chmod` forces
/// an additional metadata/journal mutation on ext4.
#[cfg(unix)]
pub fn create_file_with_mode(path: &Path, mode: u32) -> std::io::Result<File> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    let effective = mode & !current_umask();
    let file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(effective)
        .open(path)?;
    if effective != mode {
        file.set_permissions(fs::Permissions::from_mode(mode))?;
    }
    Ok(file)
}

/// Create a directory with the archive's mode applied at creation time.
#[cfg(unix)]
pub fn create_dir_with_mode(path: &Path, mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    let effective = mode & !current_umask();
    fs::DirBuilder::new()
        .mode(effective)
        .recursive(true)
        .create(path)?;
    if effective != mode {
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    }
    Ok(())
}

static BACKING_MMAPS: LazyLock<Mutex<HashMap<PathBuf, Weak<Mmap>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static IN_MEM_IMAGES: LazyLock<Mutex<HashMap<PathBuf, Arc<Mmap>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static EARLY_EXTRACTED: LazyLock<Mutex<HashSet<PathBuf>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));
static ALLOW_EARLY_EXTRACT: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

pub fn set_allow_early_extract(allow: bool) {
    ALLOW_EARLY_EXTRACT.store(allow, std::sync::atomic::Ordering::Relaxed);
}

pub fn is_early_extract_allowed() -> bool {
    ALLOW_EARLY_EXTRACT.load(std::sync::atomic::Ordering::Relaxed)
}

pub fn mark_early_extracted(dir: PathBuf) {
    EARLY_EXTRACTED.lock().unwrap().insert(dir);
}

pub fn was_early_extracted(dir: &Path) -> bool {
    EARLY_EXTRACTED.lock().unwrap().contains(dir)
}

pub fn available_ram_bytes() -> u64 {
    if let Ok(meminfo) = fs::read_to_string("/proc/meminfo") {
        for line in meminfo.lines() {
            if let Some(rest) = line.strip_prefix("MemAvailable:") {
                let kb_str = rest.split_whitespace().next().unwrap_or("0");
                if let Ok(kb) = kb_str.parse::<u64>() {
                    return kb * 1024;
                }
            }
        }
    }
    0
}

pub fn can_use_anon_mmap(needed_bytes: u64) -> bool {
    if needed_bytes < 4096 {
        return false;
    }
    let avail = available_ram_bytes();
    avail > needed_bytes.saturating_add(4 * 1024 * 1024 * 1024)
}

/// Choose a default Rayon worker count that leaves CPU headroom for the host OS
/// and desktop UI so bulk extraction does not starve interactive tasks.
pub fn default_worker_threads() -> usize {
    let cpus = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    if cpus >= 4 {
        cpus - 2
    } else if cpus >= 2 {
        cpus - 1
    } else {
        1
    }
}

/// Configure Rayon's global thread pool with desktop-friendly headroom unless
/// the caller explicitly set `RAYON_NUM_THREADS`.
pub fn configure_rayon_pool() {
    if std::env::var_os("RAYON_NUM_THREADS").is_some() {
        return;
    }
    let _ = rayon::ThreadPoolBuilder::new()
        .num_threads(default_worker_threads())
        .build_global();
}

/// Lower CPU niceness and (on Linux) I/O scheduling priority so bulk firmware
/// extraction yields to interactive desktop workloads without sacrificing
/// throughput on an idle machine.
pub fn configure_process_nice_and_ioprio() {
    #[cfg(unix)]
    {
        unsafe extern "C" {
            fn setpriority(which: i32, who: u32, prio: i32) -> i32;
        }
        const PRIO_PROCESS: i32 = 0;
        unsafe {
            let _ = setpriority(PRIO_PROCESS, 0, 10);
        }
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    {
        unsafe extern "C" {
            fn syscall(num: core::ffi::c_long, ...) -> core::ffi::c_long;
        }
        #[cfg(target_arch = "x86_64")]
        const SYS_IOPRIO_SET: core::ffi::c_long = 251;
        #[cfg(target_arch = "aarch64")]
        const SYS_IOPRIO_SET: core::ffi::c_long = 30;
        const IOPRIO_WHO_PROCESS: i32 = 1;
        // Best-effort class (2), lowest priority (7).
        const IOPRIO_BE_LOWEST: i32 = (2 << 13) | 7;
        unsafe {
            let _ = syscall(SYS_IOPRIO_SET, IOPRIO_WHO_PROCESS, 0i32, IOPRIO_BE_LOWEST);
        }
    }
}

/// Hint the kernel to drop page-cache pages for a newly written output file
/// once clean, so multi-GiB extractions do not evict desktop applications into
/// swap. Non-blocking: does not force synchronous writeback.
#[cfg(target_os = "linux")]
pub fn advise_written_file(file: &File, bytes_written: u64) {
    const MIN_ADVISE_BYTES: u64 = 1024 * 1024;
    if bytes_written < MIN_ADVISE_BYTES {
        return;
    }
    use std::os::unix::io::AsRawFd;
    unsafe extern "C" {
        fn posix_fadvise(fd: i32, offset: i64, len: i64, advice: i32) -> i32;
    }
    const POSIX_FADV_DONTNEED: i32 = 4;
    unsafe {
        let _ = posix_fadvise(file.as_raw_fd(), 0, 0, POSIX_FADV_DONTNEED);
    }
}

#[cfg(not(target_os = "linux"))]
pub fn advise_written_file(_file: &File, _bytes_written: u64) {}

pub fn register_in_memory_image(key: PathBuf, mmap: Arc<Mmap>) {
    IN_MEM_IMAGES.lock().unwrap().insert(key, mmap);
}

pub fn clear_in_memory_images() {
    IN_MEM_IMAGES.lock().unwrap().clear();
    BACKING_MMAPS.lock().unwrap().clear();
    EARLY_EXTRACTED.lock().unwrap().clear();
}

pub fn logical_image_size(path: &Path) -> Option<u64> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    let len = meta.len();
    if (32..4096).contains(&len) {
        let mut f = File::open(path).ok()?;
        let mut header = [0u8; 32];
        if f.read_exact(&mut header).is_ok() && &header[..16] == ZIP_SLICE_MAGIC {
            return Some(u64::from_le_bytes(header[24..32].try_into().unwrap()));
        }
    }
    Some(len)
}

pub fn resolve_image_mmap_with_backing(path: &Path) -> Result<(Arc<Mmap>, usize, usize, PathBuf)> {
    let file = File::open(path).with_context(|| format!("Failed to open {}", path.display()))?;
    let mmap = unsafe { Mmap::map(&file) }
        .with_context(|| format!("Failed to mmap {}", path.display()))?;
    if mmap.len() >= 32 && &mmap[..16] == ZIP_SLICE_MAGIC {
        let start = u64::from_le_bytes(mmap[16..24].try_into().unwrap()) as usize;
        let len = u64::from_le_bytes(mmap[24..32].try_into().unwrap()) as usize;
        let backing_str =
            std::str::from_utf8(&mmap[32..]).context("Invalid UTF-8 in image slice reference")?;
        let backing_path = PathBuf::from(backing_str);
        if let Some(in_mem) = IN_MEM_IMAGES.lock().unwrap().get(&backing_path).cloned() {
            let end = start.saturating_add(len);
            if end > in_mem.len() {
                bail!("Slice {}..{} exceeds in-memory image size", start, end);
            }
            return Ok((in_mem, start, end, backing_path));
        }
        let backing_mmap = {
            let mut cache = BACKING_MMAPS.lock().unwrap();
            if let Some(weak) = cache.get(&backing_path)
                && let Some(existing) = weak.upgrade()
            {
                existing
            } else {
                let bf = File::open(&backing_path).with_context(|| {
                    format!("Failed to open backing image {}", backing_path.display())
                })?;
                let bm = Arc::new(unsafe { Mmap::map(&bf) }.with_context(|| {
                    format!("Failed to mmap backing image {}", backing_path.display())
                })?);
                cache.insert(backing_path.clone(), Arc::downgrade(&bm));
                bm
            }
        };
        let end = start.saturating_add(len);
        if end > backing_mmap.len() {
            bail!("Slice {}..{} exceeds backing image size", start, end);
        }
        return Ok((backing_mmap, start, end, backing_path));
    }
    let len = mmap.len();
    let abs_path = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    Ok((Arc::new(mmap), 0, len, abs_path))
}

pub fn resolve_image_mmap(path: &Path) -> Result<(Arc<Mmap>, usize, usize)> {
    let (mmap, start, end, _) = resolve_image_mmap_with_backing(path)?;
    Ok((mmap, start, end))
}
pub fn get_recursive_files_list(dir: &Path, relative: bool) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let walker = WalkDir::new(dir).into_iter().filter_entry(|e| {
        if e.depth() == 1 && e.file_type().is_dir() {
            let name = e.file_name();
            name != "temp_extracted_archive" && name != "temp_raw_images"
        } else {
            true
        }
    });
    for entry in walker.filter_map(|e| e.ok()) {
        if entry.file_type().is_file() {
            let path = entry.path();
            if relative {
                if let Ok(rel) = path.strip_prefix(dir) {
                    files.push(rel.to_path_buf());
                }
            } else {
                files.push(path.to_path_buf());
            }
        }
    }
    files
}

pub fn sort_files(files: &mut [PathBuf]) {
    files.par_sort_unstable_by(|a, b| {
        let mut a_comps = a.components();
        let mut b_comps = b.components();
        loop {
            match (a_comps.next(), b_comps.next()) {
                (Some(ca), Some(cb)) => {
                    let ord = ca.as_os_str().cmp(cb.as_os_str());
                    if ord != std::cmp::Ordering::Equal {
                        return ord;
                    }
                }
                (None, None) => return std::cmp::Ordering::Equal,
                (None, Some(_)) => return std::cmp::Ordering::Less,
                (Some(_), None) => return std::cmp::Ordering::Greater,
            }
        }
    });
}

pub fn move_or_copy(src: &Path, dst: &Path) -> Result<()> {
    if src == dst {
        return Ok(());
    }
    if fs::rename(src, dst).is_ok() {
        return Ok(());
    }
    fs::copy(src, dst)
        .with_context(|| format!("Failed to copy {} to {}", src.display(), dst.display()))?;
    let _ = fs::remove_file(src);
    Ok(())
}

pub fn hardlink_or_copy(src: &Path, dst: &Path) -> Result<()> {
    if src == dst {
        return Ok(());
    }
    if dst.exists() {
        let _ = fs::remove_file(dst);
    }
    if let Ok(meta) = fs::metadata(src)
        && (32..4096).contains(&meta.len())
        && let Ok((mmap, start, end)) = resolve_image_mmap(src)
        && (start > 0 || end != meta.len() as usize)
    {
        fs::write(dst, &mmap[start..end])
            .with_context(|| format!("Failed to write slice to {}", dst.display()))?;
        return Ok(());
    }
    if fs::hard_link(src, dst).is_ok() {
        return Ok(());
    }
    fs::copy(src, dst)
        .with_context(|| format!("Failed to copy {} to {}", src.display(), dst.display()))?;
    Ok(())
}
pub fn rmtree_recursive(dir: &Path) -> Result<()> {
    if !dir.exists() {
        return Ok(());
    }

    // Try normal remove_dir_all first
    if fs::remove_dir_all(dir).is_ok() {
        return Ok(());
    }

    // If permission error, make all writable first
    for entry in WalkDir::new(dir).into_iter().filter_map(|e| e.ok()) {
        let p = entry.path();
        if let Ok(meta) = fs::metadata(p) {
            let mut perms = meta.permissions();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                perms.set_mode(0o755);
                let _ = fs::set_permissions(p, perms);
            }
            #[cfg(not(unix))]
            {
                perms.set_readonly(false);
                let _ = fs::set_permissions(p, perms);
            }
        }
    }

    fs::remove_dir_all(dir).with_context(|| format!("Failed to remove directory {}", dir.display()))
}

pub fn flatten_dir(dir: &Path) -> Result<()> {
    let all_files = get_recursive_files_list(dir, false);
    for file in all_files {
        let file_name = match file.file_name() {
            Some(name) => name,
            None => continue,
        };
        let target = dir.join(file_name);
        if file != target {
            if target.exists() {
                let _ = fs::remove_file(&target);
            }
            fs::rename(&file, &target).with_context(|| {
                format!(
                    "Failed to rename {} to {}",
                    file.display(),
                    target.display()
                )
            })?;
        }
    }

    // Remove empty subdirectories
    let mut dirs_to_remove: Vec<PathBuf> = WalkDir::new(dir)
        .min_depth(1)
        .into_iter()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_dir())
        .map(|e| e.path().to_path_buf())
        .collect();

    // Sort descending by path length so leaf directories are removed first
    dirs_to_remove.sort_by_key(|b| std::cmp::Reverse(b.as_os_str().len()));
    for d in dirs_to_remove {
        let _ = fs::remove_dir(&d);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn default_worker_threads_leaves_headroom_when_possible() {
        let workers = default_worker_threads();
        let cpus = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1);
        assert!(workers >= 1);
        if cpus >= 4 {
            assert_eq!(workers, cpus - 2);
        } else if cpus >= 2 {
            assert_eq!(workers, cpus - 1);
        } else {
            assert_eq!(workers, 1);
        }
    }

    #[test]
    fn advise_written_helpers_handle_empty_small_and_large_files() {
        let dir = std::env::temp_dir().join(format!("dumprs_advise_test_{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let path = dir.join("sample.bin");

        let mut f = File::create(&path).unwrap();
        advise_written_file(&f, 0);

        let data = vec![0xABu8; 2 * 1024 * 1024];
        f.write_all(&data).unwrap();
        f.flush().unwrap();
        advise_written_file(&f, data.len() as u64);

        let _ = fs::remove_dir_all(&dir);
    }
}
