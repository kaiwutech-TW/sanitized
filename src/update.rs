//! New-version check and the "update now" button.
//!
//! The check asks GitHub which release is the latest; nothing about the Mac or the person is
//! sent. Nothing is downloaded until the person presses "update now". Then the release DMG is
//! downloaded, and installed only if it is signed by this project's Developer ID team and
//! notarized by Apple; the old app goes to the Trash and the new one is opened.
//!
//! It reads where github.com/…/releases/latest redirects to (…/releases/tag/v0.1.3) instead of
//! calling api.github.com, whose 60-requests-an-hour limit per IP runs out quickly behind
//! shared addresses (VPNs, offices).

/// Redirects to the newest release's page; also the page the "new version" notice opens.
pub const RELEASES_PAGE: &str = "https://github.com/kaiwutech-TW/sanitized/releases/latest";
/// Automatic checks run at launch and then this often while the app is open.
pub const CHECK_EVERY_SECS: u64 = 6 * 3600;
/// Release files are downloaded from here: …/download/v<version>/Sanitized-<version>-arm64.dmg.
const DOWNLOAD_BASE: &str = "https://github.com/kaiwutech-TW/sanitized/releases/download";
/// The Apple Developer team that signs Sanitized. An update signed by anyone else is refused.
pub const TEAM_ID: &str = "6K8DY4FKSW";

pub fn current_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// Version number of the newest release, e.g. "0.1.3".
pub fn fetch_latest() -> Result<String, String> {
    let out = std::process::Command::new("curl")
        .args(["-sS", "-o", "/dev/null", "--max-time", "15", "-w", "%{http_code} %{redirect_url}", RELEASES_PAGE])
        .output()
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    version_from_redirect(&text).ok_or_else(|| format!("GitHub: {}", text.trim()))
}

/// "302 https://github.com/o/r/releases/tag/v0.1.3" → "0.1.3".
pub fn version_from_redirect(s: &str) -> Option<String> {
    let tag = s.trim().rsplit("/releases/tag/").next().filter(|_| s.contains("/releases/tag/"))?;
    let v = tag.trim().trim_start_matches('v');
    (!v.is_empty() && v.chars().next().is_some_and(|c| c.is_ascii_digit())).then(|| v.to_string())
}

/// True when `latest` is a higher version than this build.
pub fn is_newer(latest: &str) -> bool {
    crate::vuln::cmp_ver(latest, current_version()).is_gt()
}

// ---------------------------------------------------------------- installing an update

use std::path::{Path, PathBuf};
use std::process::Command;

/// The .app bundle this program runs from, if it runs from one.
pub fn running_bundle() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?.canonicalize().ok()?;
    let bundle = exe.parent()?.parent()?.parent()?.to_path_buf(); // …/X.app/Contents/MacOS/x
    bundle.extension().is_some_and(|e| e == "app").then_some(bundle)
}

/// Why this copy cannot replace itself, if it cannot.
pub fn cannot_install_reason() -> Option<String> {
    let Some(bundle) = running_bundle() else {
        return Some(t!("只有安裝好的 Sanitized.app 才能自動更新").into());
    };
    let s = bundle.to_string_lossy();
    if s.contains("/AppTranslocation/") || s.starts_with("/Volumes/") {
        return Some(t!("請先把 Sanitized 拖到「應用程式」資料夾再更新").into());
    }
    let parent = bundle.parent()?;
    let probe = parent.join(format!(".sanitized-write-test-{}", std::process::id()));
    match std::fs::write(&probe, b"") {
        Ok(()) => {
            let _ = std::fs::remove_file(&probe);
            None
        }
        Err(_) => Some(tf!("沒有權限寫入 {}，請改用手動下載", parent.display())),
    }
}

fn run(cmd: &str, args: &[&str]) -> Result<String, String> {
    let out = Command::new(cmd).args(args).output().map_err(|e| e.to_string())?;
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    if out.status.success() { Ok(text) } else { Err(text.trim().to_string()) }
}

/// Checks a downloaded app before it may replace this one: a valid signature from `TEAM_ID`,
/// accepted by Gatekeeper as notarized, and the expected version.
pub fn verify_app(app: &Path, version: &str) -> Result<(), String> {
    let a = app.to_string_lossy();
    run("codesign", &["--verify", "--deep", "--strict", &a]).map_err(|e| tf!("簽章無效：{}", e))?;
    let info = run("codesign", &["-dv", "--verbose=2", &a]).map_err(|e| tf!("簽章無效：{}", e))?;
    let team = info.lines().find_map(|l| l.strip_prefix("TeamIdentifier=")).unwrap_or("").trim().to_string();
    if team != TEAM_ID {
        return Err(tf!("簽署者不符（{}）", if team.is_empty() { "-" } else { &team }));
    }
    let gk = run("spctl", &["--assess", "--type", "execute", "-vv", &a]).map_err(|e| tf!("未通過 Apple 公證檢查：{}", e))?;
    if !gk.contains("Notarized Developer ID") {
        return Err(tf!("未通過 Apple 公證檢查：{}", gk.trim()));
    }
    let plist = plist::Value::from_file(app.join("Contents/Info.plist")).map_err(|e| e.to_string())?;
    let v = plist.as_dictionary().and_then(|d| d.get("CFBundleShortVersionString")).and_then(|v| v.as_string()).unwrap_or("");
    if v != version {
        return Err(tf!("版本不符：下載到的是 {}", v));
    }
    Ok(())
}

/// Download version `version`, verify it and put it in place of the running app. The old app
/// goes to the Trash. Afterwards call `relaunch` and quit.
pub fn install(version: &str, status: &std::sync::Mutex<String>) -> Result<PathBuf, String> {
    if let Some(why) = cannot_install_reason() {
        return Err(why);
    }
    let bundle = running_bundle().ok_or("bundle")?;
    let parent = bundle.parent().ok_or("parent")?.to_path_buf();
    let work = crate::util::data_dir().join("update");
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(&work).map_err(|e| e.to_string())?;
    let result = install_in(version, status, &bundle, &parent, &work);
    let _ = std::fs::remove_dir_all(&work);
    result.map(|()| bundle)
}

pub(crate) fn install_in(version: &str, status: &std::sync::Mutex<String>, bundle: &Path, parent: &Path, work: &Path) -> Result<(), String> {
    let set = |s: &str| *status.lock().unwrap() = s.to_string();
    let url = format!("{DOWNLOAD_BASE}/v{version}/Sanitized-{version}-{}.dmg", std::env::consts::ARCH.replace("aarch64", "arm64"));
    let dmg = work.join("Sanitized.dmg");
    set(&tf!("正在下載 v{}…", version));
    run("curl", &["-fsSL", "--max-time", "900", "-o", &dmg.to_string_lossy(), &url]).map_err(|e| tf!("下載失敗：{}", e))?;

    set(t!("正在檢查簽章與 Apple 公證…"));
    let mnt = work.join("mnt");
    std::fs::create_dir_all(&mnt).map_err(|e| e.to_string())?;
    run("hdiutil", &["attach", "-nobrowse", "-readonly", "-noautoopen", "-mountpoint", &mnt.to_string_lossy(), &dmg.to_string_lossy()]).map_err(|e| tf!("無法開啟下載的磁碟映像檔：{}", e))?;
    let staged = parent.join(".Sanitized-update.app");
    let copied = (|| {
        let app = mnt.join("Sanitized.app");
        verify_app(&app, version)?;
        set(t!("正在安裝…"));
        let _ = std::fs::remove_dir_all(&staged);
        // ditto keeps the signature, extended attributes and the notarization ticket.
        run("ditto", &[&app.to_string_lossy(), &staged.to_string_lossy()]).map_err(|e| tf!("無法複製新版本：{}", e))?;
        verify_app(&staged, version)
    })();
    let _ = run("hdiutil", &["detach", "-force", &mnt.to_string_lossy()]);
    if let Err(e) = copied {
        let _ = std::fs::remove_dir_all(&staged);
        return Err(e);
    }

    // Swap: old → beside it, new → in place, old → Trash. Put the old one back on failure.
    let old = parent.join(".Sanitized-previous.app");
    let _ = std::fs::remove_dir_all(&old);
    std::fs::rename(bundle, &old).map_err(|e| {
        let _ = std::fs::remove_dir_all(&staged);
        tf!("無法替換應用程式：{}", e)
    })?;
    if let Err(e) = std::fs::rename(&staged, bundle) {
        let _ = std::fs::rename(&old, bundle);
        let _ = std::fs::remove_dir_all(&staged);
        return Err(tf!("無法替換應用程式：{}", e));
    }
    // Visible name in the Trash, so the previous version can be put back by hand.
    let named = parent.join(format!("Sanitized v{}.app", current_version()));
    let to_trash = if std::fs::symlink_metadata(&named).is_err() && std::fs::rename(&old, &named).is_ok() { named } else { old };
    if crate::util::move_to_trash(&to_trash).is_err() {
        let _ = std::fs::remove_dir_all(&to_trash);
    }
    Ok(())
}

/// Open `bundle` again once this process has quit.
pub fn relaunch(bundle: &Path) {
    let pid = std::process::id().to_string();
    let _ = Command::new("/bin/sh")
        .args(["-c", "while kill -0 \"$1\" 2>/dev/null; do sleep 0.2; done; open \"$2\"", "sh", &pid, &bundle.to_string_lossy()])
        .spawn();
}
