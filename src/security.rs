/// Early process hardening called at the very start of `main()`.
///
/// Disables core dumps and installs a sanitized panic hook without breaking
/// `xdg-desktop-portal` D-Bus `/proc/<pid>/root` verification during GTK init.
pub fn harden_early() {
    // 1. Disable core dumps completely.
    let zero_limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: setrlimit with RLIMIT_CORE and a valid rlimit struct pointer is safe.
    unsafe {
        libc::setrlimit(libc::RLIMIT_CORE, &zero_limit);
    }

    // 2. Install a sanitized panic hook so unexpected panics never leak
    //    internal state or backtraces containing sensitive buffers.
    std::panic::set_hook(Box::new(|info| {
        let location = info
            .location()
            .map(|l| format!("{}:{}", l.file(), l.line()))
            .unwrap_or_else(|| "unknown".to_string());
        eprintln!("senentry: internal error at {location}");
    }));
}

/// Locks down `/proc/<pid>/mem` and blocks `ptrace` attachment by setting
/// `PR_SET_DUMPABLE = 0`.
///
/// Called right after GTK/portal settings have been loaded (or immediately
/// before reading from TTY in headless mode), so portal theme detection works
/// cleanly while still protecting secrets in memory.
pub fn harden_dumpable() {
    #[cfg(target_os = "linux")]
    unsafe {
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
    }
}
