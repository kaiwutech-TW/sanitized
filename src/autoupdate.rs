//! Keeps the antivirus rules current while the app runs, also when its window is closed and
//! only the menu-bar item is left:
//! - online rules (this project's list on GitHub): every 6 hours;
//! - MalwareBazaar fingerprints: once a day, when the person saved a free abuse.ch key;
//! - Apple XProtect: macOS downloads new versions by itself; when the version on disk
//!   changes, the rules are compiled again so the new version is used without a restart.
//!
//! New rules go into the shared slot that the app and real-time protection read from.

use crate::av::RuleSet;
use crate::sources;
use crate::util;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// How often the updater wakes up to see whether something is due.
const TICK_SECS: u64 = 60;
/// After a failed download, wait this long before trying again.
const RETRY_SECS: u64 = 3600;
/// How often the XProtect version on disk is compared with the one in use.
const XPROTECT_CHECK_SECS: u64 = 600;

#[derive(Default, Clone)]
pub struct UpdateState {
    /// A download or rule reload is running.
    pub busy: bool,
    /// Result of the last MalwareBazaar download (success messages start with "✓ ").
    pub mb_msg: Option<String>,
    /// Result of the last online-rules download.
    pub feed_msg: Option<String>,
    /// When the rules were last reloaded because something new arrived.
    pub reloaded: u64,
}

#[derive(Clone)]
pub struct Updater {
    pub state: Arc<Mutex<UpdateState>>,
    /// Automatic updates on or off (manual "update now" works either way).
    pub enabled: Arc<AtomicBool>,
    /// Ask for every source to be checked now.
    force: Arc<AtomicBool>,
}

impl Updater {
    pub fn update_now(&self) {
        self.force.store(true, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> UpdateState {
        self.state.lock().unwrap().clone()
    }
}

/// Start the updater thread. `rules` is the slot the app and the monitor read from.
pub fn start(rules: Arc<Mutex<Arc<RuleSet>>>, enabled: bool) -> Updater {
    let u = Updater { state: Arc::new(Mutex::new(UpdateState::default())), enabled: Arc::new(AtomicBool::new(enabled)), force: Arc::new(AtomicBool::new(false)) };
    let uu = u.clone();
    std::thread::spawn(move || {
        // Let the app finish starting (it compiles the full rules itself) before going online.
        let mut wait = 20u64;
        let (mut next_mb, mut next_feed, mut next_xp) = (0u64, 0u64, 0u64);
        loop {
            for _ in 0..wait {
                if uu.force.load(Ordering::Relaxed) {
                    break;
                }
                std::thread::sleep(Duration::from_secs(1));
            }
            wait = TICK_SECS;
            let forced = uu.force.swap(false, Ordering::Relaxed);
            let auto = uu.enabled.load(Ordering::Relaxed);
            if !forced && !auto {
                continue;
            }
            let now = util::now_secs();
            let mut reload = false;

            // Online rules.
            if forced || (now >= next_feed && sources::feed_due()) {
                uu.state.lock().unwrap().busy = true;
                let msg = match sources::update_feed() {
                    Ok(changed) => {
                        reload |= changed;
                        next_feed = 0;
                        format!("✓ {}", if changed { t!("已下載新的線上規則") } else { t!("線上規則已是最新") })
                    }
                    Err(e) => {
                        next_feed = now + RETRY_SECS;
                        e
                    }
                };
                uu.state.lock().unwrap().feed_msg = Some(msg);
            }

            // MalwareBazaar (only with a key).
            if forced || (now >= next_mb && sources::mb_due()) {
                if let Some(key) = sources::mb_key() {
                    uu.state.lock().unwrap().busy = true;
                    let msg = match sources::update_malwarebazaar(&key) {
                        Ok(n) => {
                            reload = true;
                            next_mb = 0;
                            format!("✓ {}", tf!("已從 MalwareBazaar 下載 {} 筆 Mac 惡意軟體指紋", n))
                        }
                        Err(e) => {
                            next_mb = now + RETRY_SECS;
                            e
                        }
                    };
                    uu.state.lock().unwrap().mb_msg = Some(msg);
                }
            }

            // Apple XProtect: macOS updated it since the rules were compiled.
            if forced || now >= next_xp {
                next_xp = now + XPROTECT_CHECK_SECS;
                let in_use = rules.lock().unwrap().xprotect.as_ref().map(|x| x.version.clone());
                if let (Some(in_use), Some((_, on_disk))) = (in_use, sources::xprotect_bundle()) {
                    if in_use != on_disk.to_string() {
                        reload = true;
                    }
                }
            }

            if reload {
                uu.state.lock().unwrap().busy = true;
                let fresh = Arc::new(RuleSet::load());
                *rules.lock().unwrap() = fresh;
                uu.state.lock().unwrap().reloaded = util::now_secs();
            }
            uu.state.lock().unwrap().busy = false;
        }
    });
    u
}
