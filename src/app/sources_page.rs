//! "病毒碼來源": what each antivirus rule source is, how current it is, and links to it,
//! so the person knows where the data comes from.

use super::{card, pill, MacApp};
use crate::av::RuleSet;
use crate::clean::Job;
use crate::sources::{self, Source};
use crate::theme::{FAINT, GOOD, SUBTLE, WARN};
use crate::util;
use egui::{Align, Color32, Layout, RichText};

const LINK: Color32 = Color32::from_rgb(160, 210, 255);

impl MacApp {
    pub(super) fn prot_sources(&mut self, ui: &mut egui::Ui) {
        let count = |s: Source| self.rules.per_source.get(&s).copied().unwrap_or(0);
        self.header(ui, t!("病毒碼來源"), &tf!("共 {} 條規則", self.rules.count));
        ui.label(RichText::new(t!("掃描時會同時使用以下來源。每個掃描結果都會註明是哪一個來源抓到的。")).color(SUBTLE));
        ui.add_space(4.0);
        let mut save_key = false;
        let mut update_now = false;
        let mut clear_key = false;
        let mut open_sig = false;
        let up = self.updater.snapshot();
        let mut toggle_auto: Option<bool> = None;
        egui::ScrollArea::vertical().auto_shrink([false; 2]).show(ui, |ui| {
            // ---- automatic updates
            card(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(t!("自動更新")).size(17.0).strong());
                    if up.busy {
                        pill(ui, t!("更新中…"), WARN);
                    } else if self.prefs.auto_update_rules {
                        pill(ui, t!("已開啟"), GOOD);
                    } else {
                        pill(ui, t!("已關閉"), WARN);
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.add_enabled(!up.busy, egui::Button::new(t!("立即檢查全部"))).clicked() {
                            update_now = true;
                        }
                    });
                });
                let mut on = self.prefs.auto_update_rules;
                if ui.checkbox(&mut on, t!("在背景自動更新病毒碼（視窗關閉、只剩選單列圖示時也會更新）")).changed() {
                    toggle_auto = Some(on);
                }
                ui.label(RichText::new(t!("每 6 小時下載一次線上規則；有 MalwareBazaar 金鑰時每天更新一次指紋；macOS 更新 XProtect 後 10 分鐘內自動套用，不必重新開啟本程式。")).size(12.0).color(SUBTLE));
                if up.reloaded > 0 {
                    ui.label(RichText::new(tf!("上次套用新規則：{}", util::clock(up.reloaded))).size(11.5).color(FAINT));
                }
            });

            // ---- online rules
            card(ui, |ui| {
                let meta = sources::feed_meta();
                ui.horizontal(|ui| {
                    ui.label(RichText::new(t!("線上規則")).size(17.0).strong());
                    if meta.checked > 0 {
                        pill(ui, t!("已啟用"), GOOD);
                    } else {
                        pill(ui, t!("尚未下載"), WARN);
                    }
                });
                ui.label(RichText::new(t!("本專案在 GitHub 上維護的病毒碼清單（格式與自訂病毒碼相同）。新發現的威脅加進清單後，所有使用者會在幾小時內自動收到，不必等新版本。不需要金鑰，也不會傳送任何關於這台 Mac 的資料。")).size(12.5).color(SUBTLE));
                ui.label(RichText::new(t!("安全設計：會誤中一般檔案（例如應用程式、文件、常見的啟動項目）的位置規則會被拒絕，避免清單出錯時誤隔離。")).size(12.0).color(FAINT));
                if meta.checked > 0 {
                    ui.label(RichText::new(tf!("目前有 {} 條規則 · 上次下載 {} · 內容更新於 {}", count(Source::Online), util::date(meta.checked), util::date(meta.changed))).size(12.5));
                }
                if let Some(s) = &up.feed_msg {
                    ui.label(RichText::new(crate::i18n::tr(s)).size(12.5).color(if s.starts_with('✓') { GOOD } else { WARN }));
                }
                ui.hyperlink_to(RichText::new(t!("在 GitHub 查看線上規則")).size(12.5).color(LINK), Source::Online.url());
            });

            // ---- Apple XProtect
            card(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Apple XProtect").size(17.0).strong());
                    match (&self.rules.xprotect, self.rules_job.is_some()) {
                        (Some(_), _) => pill(ui, t!("已啟用"), GOOD),
                        (None, true) => pill(ui, t!("載入中…"), WARN),
                        (None, false) => pill(ui, t!("這台 Mac 找不到"), WARN),
                    }
                });
                ui.label(RichText::new(t!("macOS 內建、由 Apple 自動更新的惡意軟體特徵規則（YARA 格式）。本程式直接讀取這台 Mac 上的規則，用來檢查已經在電腦裡的程式與腳本。")).size(12.5).color(SUBTLE));
                match &self.rules.xprotect {
                    Some(x) => {
                        let mut t = tf!("版本 {} · 已載入 {} 條規則 · 規則檔更新於 {}", x.version, x.loaded, util::date(x.updated));
                        if x.skipped > 0 {
                            t.push_str(&tf!(" · {} 條無法使用", x.skipped));
                        }
                        ui.label(RichText::new(t).size(12.5));
                        ui.label(RichText::new(tf!("位置：{}", x.bundle.display())).size(11.5).color(FAINT));
                    }
                    None if self.rules_job.is_some() => {
                        ui.label(RichText::new(t!("正在編譯規則，約需幾秒鐘…")).size(12.5));
                    }
                    None => {}
                }
                ui.hyperlink_to(RichText::new(t!("Apple 說明：防範惡意軟體")).size(12.5).color(LINK), Source::XProtect.url());
            });

            // ---- MalwareBazaar
            card(ui, |ui| {
                let meta = sources::mb_meta();
                ui.horizontal(|ui| {
                    ui.label(RichText::new(t!("MalwareBazaar（abuse.ch）")).size(17.0).strong());
                    if up.busy && self.mb_has_key {
                        pill(ui, t!("更新中…"), WARN);
                    } else if count(Source::MalwareBazaar) > 0 {
                        pill(ui, t!("已啟用"), GOOD);
                    } else if self.mb_has_key {
                        pill(ui, t!("尚未下載"), WARN);
                    } else {
                        pill(ui, t!("需要免費金鑰"), WARN);
                    }
                });
                ui.label(RichText::new(tf!(
                    "瑞士非營利組織 abuse.ch 的公開惡意軟體樣本資料庫（CC0 公眾領域授權）。本程式會下載最新的 Mac 惡意軟體檔案指紋（Mach-O 程式、DMG、PKG 各最多 {} 筆），並每天自動更新一次。",
                    sources::MB_LIMIT
                )).size(12.5).color(SUBTLE));
                ui.label(RichText::new(t!("限制：檔案指紋只抓得到一模一樣的檔案，惡意軟體稍微修改過就抓不到。")).size(12.0).color(FAINT));
                if count(Source::MalwareBazaar) > 0 {
                    ui.label(RichText::new(tf!("目前有 {} 筆指紋 · 更新於 {}", count(Source::MalwareBazaar), util::date(meta.updated))).size(12.5));
                }
                if let Some(s) = up.mb_msg.as_ref().or(self.mb_status.as_ref()) {
                    ui.label(RichText::new(crate::i18n::tr(s)).size(12.5).color(if s.starts_with('✓') { GOOD } else { WARN }));
                }
                ui.horizontal(|ui| {
                    ui.label(t!("Auth-Key："));
                    let hint = if self.mb_has_key { t!("已儲存在鑰匙圈（輸入新的可取代）") } else { t!("貼上您的免費金鑰") };
                    ui.add(egui::TextEdit::singleline(&mut self.mb_key_input).password(true).hint_text(hint).desired_width(300.0));
                    if ui.button(t!("儲存並更新")).clicked() {
                        save_key = true;
                    }
                });
                ui.horizontal(|ui| {
                    if self.mb_has_key && !up.busy && ui.button(t!("立即更新")).clicked() {
                        update_now = true;
                    }
                    if self.mb_has_key && ui.button(t!("清除金鑰")).clicked() {
                        clear_key = true;
                    }
                    ui.hyperlink_to(RichText::new(t!("取得免費金鑰")).size(12.5).color(LINK), "https://auth.abuse.ch/");
                    ui.hyperlink_to(RichText::new(t!("MalwareBazaar 網站")).size(12.5).color(LINK), Source::MalwareBazaar.url());
                });
                ui.label(RichText::new(t!("金鑰只存在這台 Mac 的鑰匙圈，只會傳給 abuse.ch。")).size(11.5).color(FAINT));
            });

            // ---- Objective-See
            card(ui, |ui| {
                let fams = sources::objective_see_families();
                let with_rules: Vec<&str> = {
                    let mut v: Vec<&str> = sources::OBJECTIVE_SEE_ARTIFACTS.iter().map(|(_, f, _)| *f).collect();
                    v.dedup();
                    v
                };
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Objective-See").size(17.0).strong());
                    pill(ui, t!("已啟用"), GOOD);
                });
                ui.label(RichText::new(tf!(
                    "專門研究 Mac 惡意軟體的非營利組織，公開收錄了 {} 個 Mac 惡意軟體家族。本程式依公開的分析報告，整理其中 {} 個家族會安裝的檔案位置，作為 {} 條規則。",
                    fams.len(),
                    with_rules.len(),
                    count(Source::ObjectiveSee)
                )).size(12.5).color(SUBTLE));
                ui.label(RichText::new(t!("家族名稱本身不直接當作規則，因為有些是常見單字（例如 Dummy、Snake），會造成誤判。這份清單由人工整理，隨新版本更新；新發現的位置會先加進「線上規則」。")).size(12.0).color(FAINT));
                ui.label(RichText::new(t!("已有規則的家族")).size(12.5).strong());
                ui.label(RichText::new(with_rules.join(t!("、"))).size(12.5));
                egui::CollapsingHeader::new(RichText::new(tf!("收錄的 {} 個家族名稱", fams.len())).size(12.5)).id_salt("os_fams").show(ui, |ui| {
                    ui.label(RichText::new(fams.join(t!("、"))).size(12.0).color(SUBTLE));
                });
                ui.hyperlink_to(RichText::new(t!("Objective-See 惡意軟體清單")).size(12.5).color(LINK), Source::ObjectiveSee.url());
            });

            // ---- built-in and own rules
            card(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(t!("內建規則")).size(17.0).strong());
                    pill(ui, t!("已啟用"), GOOD);
                });
                ui.label(RichText::new(tf!(
                    "{} 條：EICAR 防毒測試檔指紋（EICAR 組織公布的標準測試檔）、資安研究公開報導的 Mac 廣告軟體家族名稱，以及本程式自己寫的可疑行為特徵（例如下載後直接執行的腳本、假冒密碼視窗）。",
                    count(Source::Builtin)
                )).size(12.5).color(SUBTLE));
            });
            card(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(t!("自訂病毒碼")).size(17.0).strong());
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.button(t!("打開病毒碼檔案")).clicked() {
                            open_sig = true;
                        }
                    });
                });
                ui.label(RichText::new(tf!("{} 條。您自己加入的規則，每行一條：「SHA-256 大小 名稱」、「path 規則 名稱」或「ext 擴充功能ID 名稱」。", count(Source::User))).size(12.5).color(SUBTLE));
            });
        });

        if save_key {
            let key = self.mb_key_input.trim().to_string();
            if key.is_empty() {
                self.say(ui.ctx(), t!("請先貼上金鑰"));
            } else {
                match sources::set_mb_key(&key) {
                    Ok(()) => {
                        self.mb_has_key = true;
                        self.mb_key_input.clear();
                        update_now = true;
                    }
                    Err(e) => self.say(ui.ctx(), tf!("無法儲存金鑰：{}", e)),
                }
            }
        }
        if let Some(on) = toggle_auto {
            self.prefs.auto_update_rules = on;
            self.prefs.save();
            self.updater.enabled.store(on, std::sync::atomic::Ordering::Relaxed);
        }
        if update_now {
            self.mb_status = None;
            self.updater.update_now();
            self.say(ui.ctx(), t!("正在檢查病毒碼更新…"));
        }
        if clear_key {
            let _ = sources::set_mb_key("");
            let _ = std::fs::remove_file(sources::mb_file());
            self.mb_has_key = false;
            self.mb_status = Some(t!("已清除金鑰與下載的指紋").into());
            self.updater.state.lock().unwrap().mb_msg = None;
            if self.rules_job.is_none() {
                self.rules_job = Some(Job::spawn(|_| RuleSet::load()));
            }
        }
        if open_sig {
            let f = crate::av::signatures_file();
            if !f.exists() {
                let _ = std::fs::write(&f, t!("# 每行一條：<sha256> <大小> <名稱> | path <規則> <名稱> | ext <擴充功能ID> <名稱>\n"));
            }
            let _ = std::process::Command::new("open").arg("-t").arg(&f).spawn();
        }
    }
}
