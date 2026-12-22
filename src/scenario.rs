//! Scripted PCs for the tests and the window tests: a customer's PC after a "Microsoft called
//! me" scam (`scam_pc`), and a quiet one (`quiet_pc`). Everything the scanner and `Machine` read
//! is in memory; the browsers' profiles are real files in the `Tree` the caller owns. In the
//! library (not `cfg(test)`) so the window tests can use them; LTO drops them from the exe.

use crate::autostart::fake::sz;
use crate::autostart::pc::{Lnk, Service, TaskRaw};
use crate::autostart::{Hive, SignInfo, Signer, dates};
use crate::browsers::testdata::{self, Tree};
use crate::fake::FakeMachine;
use crate::machine::{Admin, Mark};
use crate::recent::UNINSTALL;

/// 2026-10-22 12:00:00 UTC (the scanner's fake clock).
pub const NOW: i64 = 1_792_670_400;

/// Tests only: an arbitrary definition digest, for what never reaches a PC (the wire's round
/// trips).
pub const D: crate::autostart::def::Def = crate::autostart::def::Def([0x5A; 32]);

/// Tests only: `c` bound to the entry as `m` reads it now, as the list would have read it (an off
/// to which entry it is, an on to all of what it runs: `def::Fresh::bound`); an entry that is not
/// there or cannot be read keeps `D` (the change is then refused on its own read).
pub fn bound_now(m: &dyn crate::autostart::pc::Pc, c: crate::actions::Change) -> crate::actions::Change {
    use crate::actions::Change;
    let svc = |name: &str| crate::actions::service_now(m, name).ok().map(|x| x.1);
    match c {
        Change::Switch(r) => {
            let on = r.new.on() != Some(false);
            let def = crate::autostart::def::read(m, r.location, &r.ident).ok().flatten().map_or(D, |f| f.bound(on));
            Change::Switch(crate::autostart::switch::Request { def, ..r })
        }
        Change::ServiceDisable { name, old_start, old_delayed, ran, .. } => Change::ServiceDisable { def: svc(&name).map_or(D, |f| f.core), name, old_start, old_delayed, ran },
        Change::ServiceRestore { name, start, delayed, start_now, .. } => Change::ServiceRestore { def: svc(&name).map_or(D, |f| f.def), name, start, delayed, start_now },
        c => c,
    }
}

pub fn days_ago(d: i64) -> u64 {
    dates::filetime_from_unix(NOW - d * 86_400)
}

pub fn chrome_days_ago(d: i64) -> String {
    crate::browsers::chrome_time_string(NOW - d * 86_400)
}

fn signed(m: &FakeMachine, path: &str, s: Signer, company: Option<&str>) {
    m.pc.set_sign(path, SignInfo { signer: s, company: company.map(str::to_string) });
}

pub fn svc(name: &str, display: &str, start: u32, binary: &str, state: u32) -> Service {
    Service { name: name.into(), display: display.into(), kind: 0x10, start, delayed: false, binary: binary.into(), account: "LocalSystem".into(), state }
}

pub const RUN_U: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
pub const ANYDESK: &str = r"C:\Program Files (x86)\AnyDesk\AnyDesk.exe";

/// Folders for the browsers inside `tree`, set on `m`.
pub fn browser_roots(m: &FakeMachine, tree: &Tree) -> (std::path::PathBuf, std::path::PathBuf) {
    let local = tree.path("Local");
    let roaming = tree.path("Roaming");
    std::fs::create_dir_all(&local).unwrap();
    std::fs::create_dir_all(&roaming).unwrap();
    let mut f = m.folders.lock().unwrap();
    f.local_appdata = Some(local.clone());
    f.appdata = Some(roaming.clone());
    (local, roaming)
}

/// A customer's PC after a scam call: AnyDesk installed, running, unattended, starting with
/// Windows, a renamed copy and a broken one in Downloads; Quick Assist installed; programs,
/// a service, a hidden Run value, a task and scripts added this week; Chrome with a forced
/// extension, one from outside the store and three sites allowed to notify, a second profile
/// whose Preferences is garbled; Edge with one site; Firefox with an add-on from outside the
/// store and two sites; Remote Desktop on, a proxy, a hosts line, an administrator who never
/// signed in, and the antivirus snoozed.
pub fn scam_pc(tree: &Tree) -> FakeMachine {
    let m = FakeMachine::new();
    *m.pc.tz.lock().unwrap() = 7200;
    let wow = UNINSTALL[1].1;
    // AnyDesk, every way.
    m.add_uninstall(Hive::Machine, wow, "AnyDesk", &[("DisplayName", "AnyDesk"), ("Publisher", "AnyDesk Software GmbH"), ("DisplayVersion", "ad 9.6.9"), ("UninstallString", &format!("\"{ANYDESK}\" --uninstall")), ("DisplayIcon", &format!("\"{ANYDESK}\""))], days_ago(1));
    m.uninstaller_removes(&format!("{ANYDESK} --uninstall"), Hive::Machine, wow, "AnyDesk");
    m.pc.add_file_at(ANYDESK, days_ago(1));
    signed(&m, ANYDESK, Signer::SignedBy("AnyDesk Software GmbH".into()), Some("AnyDesk Software GmbH"));
    m.pc.add_service(svc("AnyDesk", "AnyDesk Service", 2, &format!("\"{ANYDESK}\" --service"), 4));
    m.add_proc(7032, ANYDESK, false);
    m.add_proc(7040, ANYDESK, true);
    m.put_text(r"C:\ProgramData\AnyDesk\system.conf", "ad.anynet.id=123456789\nad.security.permission_profiles._unattended_access.pwd=0f1e2d3c\nad.security.permission_profiles._unattended_access.salt=aa\n", days_ago(1));
    // A renamed copy (by its signer) and a broken one (by its name), downloaded.
    let mark = Mark { zone: Some(3), host_url: Some("https://download.anydesk.com/AnyDesk.exe".into()), referrer_url: Some("https://anydesk.com/en/downloads/windows".into()) }; // offpc-ok: a URL as test data
    m.add_saved(r"C:\Users\ted\Downloads\SupportTool.exe", days_ago(1), Ok(Some(mark.clone())));
    signed(&m, r"C:\Users\ted\Downloads\SupportTool.exe", Signer::SignedBy("AnyDesk Software GmbH".into()), Some("AnyDesk Software GmbH"));
    m.add_saved(r"C:\Users\ted\Downloads\AnyDesk (1).exe", days_ago(1), Ok(Some(mark)));
    signed(&m, r"C:\Users\ted\Downloads\AnyDesk (1).exe", Signer::Broken("the file was changed after it was signed".into()), None);
    // Quick Assist installed, not running.
    m.add_subkey(Hive::User, crate::remote::quickassist::PACKAGES, "MicrosoftCorporationII.QuickAssist_2.0.32.0_x64__8wekyb3d8bbwe");
    // Installed this week: an unsigned "PDF converter"; Chrome (Microsoft-installer, signed by
    // Google); an old program; an entry whose uninstaller is gone; an MSI whose key is no GUID.
    let hklm = UNINSTALL[0].1;
    m.add_uninstall(Hive::Machine, hklm, "PdfConvert", &[("DisplayName", "PDF Converter Pro"), ("Publisher", "PDF Tools Ltd"), ("InstallDate", "20261019"), ("DisplayIcon", r"C:\Program Files\PdfConvert\pdfconv.exe,0"), ("UninstallString", r"C:\Program Files\PdfConvert\unins000.exe")], 0);
    m.pc.add_file_at(r"C:\Program Files\PdfConvert\pdfconv.exe", days_ago(3));
    m.pc.add_file(r"C:\Program Files\PdfConvert\unins000.exe");
    m.add_uninstall(Hive::Machine, hklm, "{CB0DD49F-5FA4-3FF9-B44A-FCC7A19D2687}", &[("DisplayName", "Google Chrome"), ("Publisher", "Google LLC"), ("InstallDate", "20261020"), ("WindowsInstaller", "1"), ("DisplayIcon", r"C:\Program Files\Google\Chrome\Application\chrome.exe,0")], 0);
    m.pc.add_file(r"C:\Program Files\Google\Chrome\Application\chrome.exe");
    signed(&m, r"C:\Program Files\Google\Chrome\Application\chrome.exe", Signer::SignedBy("Google LLC".into()), Some("Google LLC"));
    m.add_uninstall(Hive::Machine, hklm, "OldApp", &[("DisplayName", "Old App"), ("InstallDate", "20240101")], 0);
    m.add_uninstall(Hive::User, UNINSTALL[2].1, "GoneTool", &[("DisplayName", "Gone Tool"), ("InstallDate", "20261021"), ("UninstallString", r"C:\Users\ted\AppData\Local\GoneTool\uninstall.exe")], 0);
    m.add_dir(r"C:\Users\ted\AppData\Local");
    m.add_uninstall(Hive::Machine, hklm, "OddMsi", &[("DisplayName", "Odd MSI Tool"), ("InstallDate", "20261018"), ("WindowsInstaller", "1"), ("UninstallString", r"C:\OddMsi\remove.exe /quiet")], 0);
    m.pc.add_file(r"C:\OddMsi\remove.exe");
    // A service added this week (unsigned), Microsoft's own (counted).
    m.pc.add_service(svc("PrintHelpSvc", "PrintHelp Service", 2, r"C:\Program Files\PrintHelp\phsvc.exe -run", 4));
    m.pc.add_file_at(r"C:\Program Files\PrintHelp\phsvc.exe", days_ago(4));
    // A service is dated by its key's last write (its program file's creation says nothing).
    m.pc.reg_key_time(Hive::Machine, &format!(r"{}\PrintHelpSvc", crate::autostart::services::SERVICES_KEY), days_ago(4));
    m.pc.add_service(svc("WaaSMedicSvc", "Windows Update Medic Service", 2, r"C:\Windows\System32\WaaSMedicAgent.exe", 4));
    m.pc.add_file_at(r"C:\Windows\System32\WaaSMedicAgent.exe", days_ago(2));
    m.pc.reg_key_time(Hive::Machine, &format!(r"{}\WaaSMedicSvc", crate::autostart::services::SERVICES_KEY), days_ago(2));
    signed(&m, r"C:\Windows\System32\WaaSMedicAgent.exe", Signer::Microsoft, Some("Microsoft Corporation"));
    // A hidden PowerShell in the Run key (the key changed 2 days ago).
    m.pc.set_reg_sz(Hive::User, RUN_U, "WindowsHelper", r"powershell.exe -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA");
    m.pc.add_file(r"C:\Windows\System32\powershell.exe");
    signed(&m, r"C:\Windows\System32\powershell.exe", Signer::Microsoft, Some("Microsoft Corporation"));
    m.pc.reg_key_time(Hive::User, RUN_U, days_ago(2));
    // AnyDesk in the common startup folder too.
    m.pc.set_lnk(r"C:\ProgramData\Startup\AnyDesk.lnk", Ok(Lnk { path: ANYDESK.into(), args: "--control".into() }));
    // A daily task with an unsigned program in AppData, registered three days ago.
    m.pc.add_task(TaskRaw { path: r"\Microsoft Update Check".into(), enabled: true, state: 3, last_run: 0.0, last_result: 0x41303, file_created: None, xml: r#"<Task><RegistrationInfo><Date>2026-10-19T10:00:00</Date><Author>DESK\ted</Author></RegistrationInfo><Triggers><TimeTrigger/></Triggers><Actions><Exec><Command>C:\Users\ted\AppData\Roaming\upd\updchk.exe</Command></Exec></Actions></Task>"#.into() }); // offpc-ok: a time
    m.pc.add_file_at(r"C:\Users\ted\AppData\Roaming\upd\updchk.exe", days_ago(3));
    // Saved this week: a script, a signed installer, a Microsoft tool.
    m.add_saved(r"C:\Users\ted\Downloads\invoice.pdf.js", days_ago(1), Ok(None));
    m.add_saved(r"C:\Users\ted\Desktop\AcroRdrDC_setup.exe", days_ago(5), Ok(None));
    signed(&m, r"C:\Users\ted\Desktop\AcroRdrDC_setup.exe", Signer::SignedBy("Adobe Inc.".into()), Some("Adobe Inc."));
    m.add_saved(r"C:\Users\ted\Downloads\MicrosoftEdgeSetup.exe", days_ago(2), Ok(None));
    signed(&m, r"C:\Users\ted\Downloads\MicrosoftEdgeSetup.exe", Signer::Microsoft, None);
    // System signs.
    m.pc.reg_put(Hive::Machine, crate::system::TS_KEY, "fDenyTSConnections", 4, 0u32.to_le_bytes().to_vec());
    m.pc.reg_put(Hive::User, crate::system::INET_KEY, "ProxyEnable", 4, 1u32.to_le_bytes().to_vec());
    m.pc.set_reg_sz(Hive::User, crate::system::INET_KEY, "ProxyServer", "203.0.113.9:8080"); // offpc-ok: a proxy setting in the fake registry, never dialled
    m.put_text(r"C:\Windows\System32\drivers\etc\hosts", "# Copyright (c) 1993-2009 Microsoft Corp.\r\n127.0.0.1 localhost\r\n0.0.0.0 www.virustotal.com\r\n", days_ago(1));
    *m.admins.lock().unwrap() = Ok(vec![
        Admin { name: r"DESK\ted".into(), sid: "S-1-5-21-1-2-3-1001".into(), local_user: true, disabled: false, password_age: None },
        Admin { name: r"DESK\support".into(), sid: "S-1-5-21-1-2-3-1002".into(), local_user: true, disabled: false, password_age: None },
    ]);
    m.pc.reg_put(Hive::Machine, &format!(r"{}\S-1-5-21-1-2-3-1001", crate::system::PROFILE_LIST), "ProfileImagePath", 2, sz(r"C:\Users\ted"));
    *m.av.lock().unwrap() = Ok(3);
    // Browsers.
    let (local, roaming) = browser_roots(&m, tree);
    chrome(&local);
    edge(&local);
    firefox(&roaming);
    let id = "kkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkk";
    m.pc.set_reg_sz(Hive::Machine, &crate::browsers::policies::forcelist_key(crate::browsers::Kind::Chrome, Hive::Machine), "1", &format!("{id};https://search-helper.example/update.xml")); // offpc-ok: a URL as test data
    m
}

fn chrome(local: &std::path::Path) {
    let ud = local.join(r"Google\Chrome\User Data");
    testdata::local_state(&ud, &[("Default", "Ola", Some("ola@example.com")), ("Profile 1", "Kari", None)]);
    let ublock = "cjpalhdlnbpafiamejdnhcphjbkeiagm";
    let pdf = "pppppppppppppppppppppppppppppppp";
    let forced = "kkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkk";
    let mut prefs = testdata::notification_prefs(&[("https://news-alerts.example:443,*", 1, &chrome_days_ago(3)), ("https://prize-winner.example:443,*", 1, &chrome_days_ago(2)), ("https://video-stream.example:443,*", 1, &chrome_days_ago(40)), ("https://mail.example:443,*", 2, &chrome_days_ago(100))], None); // offpc-ok: a URL as test data
    prefs["extensions"] = serde_json::json!({"settings": {
        ublock: {"location": 1, "from_webstore": true, "install_time": chrome_days_ago(400), "manifest": {"name": "uBlock Origin"}},
        pdf: {"location": 4, "install_time": chrome_days_ago(2), "manifest": {"name": "PDF Helper Pro"}},
        forced: {"location": 7, "install_time": chrome_days_ago(2), "manifest": {"name": "Search Helper", "update_url": "https://search-helper.example/update.xml"}} // offpc-ok: a URL as test data
    }});
    testdata::chromium_prefs(&ud.join("Default"), &prefs, true);
    std::fs::create_dir_all(ud.join("Profile 1")).unwrap();
    std::fs::write(ud.join("Profile 1").join("Preferences"), b"{\"profile\":{\"content_settings\":").unwrap(); // offpc-ok: JSON
}

fn edge(local: &std::path::Path) {
    let ud = local.join(r"Microsoft\Edge\User Data");
    testdata::local_state(&ud, &[("Default", "Profile 1", None)]);
    let prefs = testdata::notification_prefs(&[("https://your-pc-is-infected.example:443,*", 1, &chrome_days_ago(1))], None); // offpc-ok: a URL as test data
    testdata::chromium_prefs(&ud.join("Default"), &prefs, true);
}

fn firefox(roaming: &std::path::Path) {
    let root = roaming.join(r"Mozilla\Firefox");
    testdata::firefox_ini(&root, &[("default-release", "Profiles/abcd1234.default-release")]);
    let p = root.join(r"Profiles\abcd1234.default-release");
    let pt = crate::browsers::firefox::PERM_TYPE;
    testdata::firefox_permissions(&p, &[("https://free-prizes.example", pt, 1, (NOW - 86_400) * 1000), ("https://weather.example", pt, 1, (NOW - 50 * 86_400) * 1000)]); // offpc-ok: a URL as test data
    testdata::firefox_extensions(&p, &[serde_json::json!({"id": "helper@coupons.example", "type": "extension", "location": "app-profile", "defaultLocale": {"name": "Coupon Helper"}, "installDate": (NOW - 86_400) * 1000, "active": true, "signedState": 0, "sourceURI": "https://coupons.example/helper.xpi"})]); // offpc-ok: a URL as test data
}

/// A tidy PC: nothing from the remote list, nothing added, every place readable.
pub fn quiet_pc(tree: &Tree) -> FakeMachine {
    let m = FakeMachine::new();
    *m.pc.tz.lock().unwrap() = 7200;
    m.add_uninstall(Hive::Machine, UNINSTALL[0].1, "OldApp", &[("DisplayName", "Old App"), ("InstallDate", "20240101")], 0);
    m.put_text(r"C:\Windows\System32\drivers\etc\hosts", "127.0.0.1 localhost\r\n", days_ago(400));
    m.pc.reg_put(Hive::Machine, crate::system::TS_KEY, "fDenyTSConnections", 4, 1u32.to_le_bytes().to_vec());
    m.pc.reg_put(Hive::Machine, &format!(r"{}\S-1-5-21-1-2-3-1001", crate::system::PROFILE_LIST), "ProfileImagePath", 2, sz(r"C:\Users\ted"));
    let (local, _) = browser_roots(&m, tree);
    let ud = local.join(r"Google\Chrome\User Data");
    testdata::local_state(&ud, &[("Default", "Ola", None)]);
    testdata::chromium_prefs(&ud.join("Default"), &serde_json::json!({}), true);
    m
}
