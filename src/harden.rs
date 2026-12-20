//! Process hardening. `init` must run before any secret enters the process.

use std::fs;

use crate::secret;

fn tracer_pid() -> Option<u32> {
    let status = fs::read_to_string("/proc/self/status").ok()?;
    status.lines().find_map(|l| l.strip_prefix("TracerPid:"))?.trim().parse().ok()
}

/// Returns warnings to show to the user. An `Err` means: do not start.
pub fn init() -> Result<Vec<String>, String> {
    unsafe {
        // Other processes of this user can no longer ptrace us or read
        // /proc/<pid>/mem, and no core dump is written.
        if libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) != 0 {
            return Err("cannot make the process non-dumpable".into());
        }
        let none = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        if libc::setrlimit(libc::RLIMIT_CORE, &none) != 0 {
            return Err("cannot turn off core dumps".into());
        }
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            return Err("cannot prevent privilege escalation".into());
        }
    }
    // A tracer that was attached before the call above still has full access.
    if tracer_pid() != Some(0) {
        return Err("a debugger or tracer is attached to this process".into());
    }
    // Injected libraries are already loaded at this point, so this only
    // detects them. It cannot undo them.
    for var in ["LD_PRELOAD", "LD_AUDIT"] {
        if std::env::var_os(var).is_some_and(|v| !v.is_empty()) {
            return Err(format!("{var} is set; refusing to run with injected libraries"));
        }
    }

    let mut warnings = Vec::new();
    if fs::read_to_string("/proc/sys/kernel/yama/ptrace_scope").is_ok_and(|s| s.trim() == "0") {
        warnings.push("kernel.yama.ptrace_scope is 0; set it to 1 or higher".into());
    }
    // Keep the entire process locked across prompts, KDF and decrypt when the
    // kernel permits it. A finite limit plus MCL_FUTURE can abort ordinary allocations.
    let mut lim = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    if unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut lim) } != 0 {
        return Err("cannot read the memory lock limits".into());
    }
    if lim.rlim_max == libc::RLIM_INFINITY && lim.rlim_cur != lim.rlim_max {
        let raised = libc::rlimit { rlim_cur: lim.rlim_max, rlim_max: lim.rlim_max };
        if unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &raised) } == 0 {
            lim = raised;
        }
    }
    if !(lim.rlim_cur == libc::RLIM_INFINITY && unsafe { libc::mlockall(libc::MCL_CURRENT | libc::MCL_FUTURE) } == 0) {
        let swaps = fs::read_to_string("/proc/swaps").map_err(|_| "cannot verify swap status")?;
        let disk: Vec<_> = swaps
            .lines()
            .skip(1)
            .filter_map(|line| {
                let mut fields = line.split_whitespace();
                let device = fields.next().unwrap_or("(unknown)");
                let kind = fields.next().unwrap_or("unknown type");
                (!ram_only(device, std::path::Path::new("/sys/block")))
                    .then(|| format!("{} ({})", crate::term::clean(device), crate::term::clean(kind)))
            })
            .collect();
        if !disk.is_empty() {
            let limit = |v| {
                if v == libc::RLIM_INFINITY { "unlimited".into() } else { format!("{:.2} MiB", v as f64 / 1_048_576.0) }
            };
            return Err(format!(
                "cannot start safely. Memory could not be locked. Active disk or unverified swap:\n{}\nMemory lock limits: {} soft, {} hard.\n{}",
                disk.join("\n"),
                limit(lim.rlim_cur),
                limit(lim.rlim_max),
                include_str!("memlock-help.txt")
            ));
        }
        warnings.push(
            "Memory lock limit is finite or mlockall failed. Keep swap disabled or RAM-only while the vault is open."
                .into(),
        );
    }
    if !secret::uses_secretmem() {
        warnings.push("memfd_secret is not available; keys are in a locked normal page".into());
    }
    Ok(warnings)
}

fn ram_only(device: &str, sys: &std::path::Path) -> bool {
    let Some(id) = device.strip_prefix("/dev/zram") else { return false };
    if id.is_empty() || !id.bytes().all(|c| c.is_ascii_digit()) {
        return false;
    }
    let block = sys.join(format!("zram{id}"));
    // disksize identifies a zram device when the kernel omits optional writeback support.
    match fs::read_to_string(block.join("backing_dev")) {
        Ok(value) => value.trim() == "none",
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => block.join("disksize").is_file(),
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ram_swap_requires_a_verified_zram_device_without_writeback() {
        let root = crate::session::tests::temp_dir("zram");
        assert!(!ram_only("/dev/zram0", &root));
        let device = root.join("zram0");
        fs::create_dir(&device).unwrap();
        fs::write(device.join("disksize"), "4096").unwrap();
        assert!(ram_only("/dev/zram0", &root));
        assert!(!ram_only("/dev/sda", &root));
        fs::write(device.join("backing_dev"), "/dev/sda").unwrap();
        assert!(!ram_only("/dev/zram0", &root));
        fs::write(device.join("backing_dev"), "none").unwrap();
        assert!(ram_only("/dev/zram0", &root));
        fs::remove_dir_all(root).unwrap();
    }
}
