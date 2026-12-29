use std::path::PathBuf;
use std::process::Command;

use log::{error, info};
use signal_hook::consts::SIGHUP;
use signal_hook::iterator::Signals;

/// Takes over SIGHUP, which kills a process that does not handle it. Called
/// first thing at startup; a signal that arrives before
/// [`start_reload_listener`] waits for it.
pub fn register() -> std::io::Result<Signals> {
    Signals::new([SIGHUP])
}

/// Listen for SIGHUP and perform a graceful upgrade:
/// 1. Check the configuration, and keep running if it is not usable
/// 2. Spawn new process with `--upgrade` flag
/// 3. Send SIGQUIT to ourselves to trigger pingora's FD transfer
/// 4. Pingora sends listening sockets to new process, then drains and exits
pub fn start_reload_listener(mut signals: Signals, config_path: PathBuf) {
    std::thread::spawn(move || {
        info!("Send SIGHUP to reload (graceful upgrade)");

        let exe = std::env::current_exe().expect("Failed to get current executable path");
        let command = || {
            let mut command = Command::new(&exe);
            command.arg("--config").arg(&config_path);
            command
        };

        for _ in signals.forever() {
            // Once we signal ourselves there is no way back, so let the new
            // process prove first that it can start.
            info!("SIGHUP received, checking the configuration...");
            match command().arg("--test").status() {
                Ok(status) if status.success() => {}
                Ok(status) => {
                    error!("Not reloading: the configuration check failed ({status})");
                    continue;
                }
                Err(e) => {
                    error!("Not reloading: failed to run the configuration check: {e}");
                    continue;
                }
            }

            info!("Starting graceful upgrade...");
            match command().arg("--upgrade").spawn() {
                Ok(child) => {
                    info!(
                        "New process spawned (pid={}), sending SIGQUIT to self",
                        child.id()
                    );
                    // Tell pingora to transfer FDs and gracefully shut down
                    unsafe {
                        libc::kill(std::process::id() as i32, libc::SIGQUIT);
                    }
                }
                Err(e) => error!("Failed to spawn upgrade process: {}", e),
            }
        }
    });
}
