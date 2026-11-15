//! Fake browser profiles for the tests and the window tests: real files in a throwaway folder,
//! in the shape the browsers write them (Chromium's compact JSON with its big numbers and
//! floats; Firefox's profiles.ini, extensions.json, permissions.sqlite, prefs.js). Never a real
//! profile. In the library (not `cfg(test)`) so the window tests can build them; LTO drops it.

use std::path::{Path, PathBuf};

/// A throwaway folder, removed when dropped (a failed test too).
pub struct Tree(pub PathBuf);

impl Tree {
    pub fn new(tag: &str) -> Tree {
        let d = std::env::temp_dir().join(format!("vibescamcheck-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        Tree(d)
    }

    pub fn path(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
}

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// `Local State` naming the profiles: (folder, display name, email).
pub fn local_state(ud: &Path, profiles: &[(&str, &str, Option<&str>)]) {
    std::fs::create_dir_all(ud).unwrap();
    let mut cache = serde_json::Map::new();
    for (f, n, e) in profiles {
        let mut o = serde_json::json!({"name": n, "active_time": 1792670000.123456, "avatar_icon": "chrome://theme/IDR_PROFILE_AVATAR_26"}); // offpc-ok: JSON
        if let Some(e) = e {
            o["user_name"] = serde_json::Value::String(e.to_string());
        }
        cache.insert(f.to_string(), o);
    }
    let ls = serde_json::json!({"browser": {"last_redirect_origin": ""}, "profile": {"info_cache": cache, "last_used": "Default"}});
    std::fs::write(ud.join("Local State"), serde_json::to_vec(&ls).unwrap()).unwrap();
}

/// A profile folder with `Preferences` (the shape of a real one, with `extra` merged on top) and,
/// with `secure`, a `Secure Preferences`.
pub fn chromium_prefs(pdir: &Path, extra: &serde_json::Value, secure: bool) {
    std::fs::create_dir_all(pdir).unwrap();
    let mut base: serde_json::Value = serde_json::from_str(CHROME_PREFS).unwrap();
    merge(&mut base, extra);
    std::fs::write(pdir.join("Preferences"), serde_json::to_vec(&base).unwrap()).unwrap();
    if secure {
        std::fs::write(pdir.join("Secure Preferences"), SECURE_PREFS).unwrap();
    }
}

/// Write `prefs` text as a profile's Preferences (a fixture as it is, byte for byte).
pub fn raw_prefs(pdir: &Path, prefs: &str) {
    std::fs::create_dir_all(pdir).unwrap();
    std::fs::write(pdir.join("Preferences"), prefs).unwrap();
    std::fs::write(pdir.join("Secure Preferences"), SECURE_PREFS).unwrap();
}

fn merge(a: &mut serde_json::Value, b: &serde_json::Value) {
    match (a, b) {
        (serde_json::Value::Object(x), serde_json::Value::Object(y)) => {
            for (k, v) in y {
                merge(x.entry(k.clone()).or_insert(serde_json::Value::Null), v);
            }
        }
        (a, b) => *a = b.clone(),
    }
}

/// Notification exceptions as Chromium writes them: (origin key, setting, last_modified).
pub fn notification_prefs(sites: &[(&str, i64, &str)], default: Option<i64>) -> serde_json::Value {
    let mut m = serde_json::Map::new();
    for (k, s, t) in sites {
        m.insert(k.to_string(), serde_json::json!({"last_modified": t, "setting": s}));
    }
    let mut v = serde_json::json!({"profile": {"content_settings": {"exceptions": {"notifications": m}}}});
    if let Some(d) = default {
        v["profile"]["default_content_setting_values"] = serde_json::json!({"notifications": d});
    }
    v
}

/// Chrome's Preferences, in the shape Chrome writes it (compact, keys in its order, numbers
/// as written: big integers as strings and numbers, floats, nested settings); personal data
/// replaced. Hand-made from the structure of Chrome 13x files (no real profile was copied).
pub const CHROME_PREFS: &str = r#"{"account_tracker_service_last_update":"13404567890123456","autocomplete":{"retention_policy_last_version":141},"browser":{"has_seen_welcome_page":true,"window_placement":{"bottom":1040,"left":10,"maximized":true,"right":1290,"top":10,"work_area_bottom":1040,"work_area_left":0,"work_area_right":1920,"work_area_top":0}},"countryid_at_install":20047,"default_search_provider":{"guid":""},"extensions":{"alerts":{"initialized":true},"chrome_url_overrides":{},"last_chrome_version":"141.0.7390.123","settings":{}},"gaia_cookie":{"changed_time":1792600000.123456,"hash":"2jmj7l5rSw0yVb/vlWAYkK/YBwk=","last_list_accounts_data":"[\"gaia.l.a.r\",[]]"},"intl":{"selected_languages":"nb,no,en-US,en"},"media":{"engagement":{"schema_version":5}},"profile":{"avatar_index":26,"content_settings":{"exceptions":{"cookies":{},"notifications":{},"sound":{"https://www.example.com:443,*":{"last_modified":"13404000000000000","setting":2}},"site_engagement":{"https://www.example.com:443,*":{"last_modified":"13404567000000000","setting":{"lastEngagementTime":1.3404567e+16,"lastShortcutLaunchTime":0.0,"pointsAddedToday":4.2,"rawScore":12.345678901234567}}}},"pref_version":1},"created_by_version":"141.0.7390.123","creation_time":"13404000000000000","exit_type":"Normal","last_engagement_time":"13404567000000000","managed_user_id":"","name":"Person 1","were_old_google_logins_removed":true},"protection":{"macs":{}},"safebrowsing":{"enhanced":false,"metrics_last_log_time":"13404567"},"sessions":{"event_log":[{"crashed":false,"time":"13404560000000000","type":0},{"did_schedule_command":true,"first_session_service":true,"tab_count":3,"time":"13404561000000000","type":2,"window_count":1}],"session_data_status":3},"signin":{"allowed":true},"translate_site_blacklist_with_time":{},"zerosuggest":{"cachedresults":"{}"}}"#; // offpc-ok: a URL as test data

/// Edge's, in its shape (fewer keys, Edge's own sections).
pub const EDGE_PREFS: &str = r#"{"browser":{"available_dark_theme_options":"All","edge_sidebar_visibility":{"_game_assist_":{"order":{"8ac719c5-140b-4bf2-a0b7-c71617f1f377":2147483647}}},"has_seen_welcome_page":false},"edge":{"bookmarks":{"last_dup_info_record_time":"13404000000000000"},"profile_sso_info":{"aad_sso_algo_state":1,"is_first_profile":true},"services":{"signin_scoped_device_id":"6d2c9f7e-0000-4000-8000-000000000000"}},"extensions":{"settings":{}},"fsd":{"retention_policy_last_version":141},"profile":{"content_settings":{"exceptions":{"notifications":{},"media_engagement":{"https://www.msn.com:443,*":{"expiration":"13412000000000000","last_modified":"13404000000000000","model":2,"setting":{"hasHighScore":false,"lastMediaPlaybackTime":0.0,"mediaPlaybacks":0,"visits":3}}}}},"created_by_version":"141.0.3537.71","creation_time":"13404000000000000","exit_type":"Normal","name":"Profile 1"},"sessions":{"event_log":[{"crashed":false,"time":"13404560000000000","type":0}]},"user_experience_metrics":{"personalization_data_consent_enabled_last_known_value":false}}"#; // offpc-ok: a URL as test data

/// Brave's, in its shape (brave's own section, rewards and shields).
pub const BRAVE_PREFS: &str = r#"{"brave":{"brave_ads":{"enabled":false},"rewards":{"badge_text":"","enabled":false},"shields":{"advanced_view_enabled":false,"stats_reset_time":"13404000000000000"},"stats":{"ads_blocked":"4821","bandwidth_saved_bytes":"88123456","httpsupgrades":"0","javascript_blocked":"0"},"today":{"opted_in":false},"wallet":{"keyrings":{}}},"extensions":{"settings":{}},"profile":{"content_settings":{"exceptions":{"notifications":{},"braveShields":{"https://www.example.com:443,*":{"last_modified":"13404000000000000","setting":1}}}},"created_by_version":"141.1.83.112","exit_type":"Normal","name":"Personal"},"search":{"suggest_enabled":true}}"#; // offpc-ok: a URL as test data

/// A Secure Preferences with its MACs (content settings are not among them).
pub const SECURE_PREFS: &str = r#"{"extensions":{"settings":{}},"protection":{"macs":{"browser":{"show_home_button":"904452986128BBEE5D1ED68E4B8D5E4B4E6E1F5F0E6C6A8E06E6E3E2E8D06E8E"},"default_search_provider_data":{"template_url_data":"575D258E47F940C7A7B3A1E5D59A8E5A8E2E5E0C5E7E5E8E2E5E0C5E7E5E8E2E"},"extensions":{"settings":{}},"homepage":"B1E2E6E3D4C5B6A79888776655443322110099887766554433221100FFEEDDCC"},"super_mac":"0F9E8D7C6B5A49382716150413121110FFEEDDCCBBAA99887766554433221100"}}"#; // offpc-ok: JSON

// ---------- Firefox ----------

/// A Firefox data folder with `profiles.ini` naming `profiles` (name, relative path) and two
/// installs.
pub fn firefox_ini(root: &Path, profiles: &[(&str, &str)]) {
    std::fs::create_dir_all(root).unwrap();
    let mut ini = String::from("[Install308046B0AF4A39CB]\r\nDefault=Profiles/abcd1234.default-release\r\nLocked=1\r\n\r\n[Install6F193CCC56814779]\r\nDefault=Profiles/zzzz9999.dev\r\n\r\n");
    for (i, (name, path)) in profiles.iter().enumerate() {
        ini.push_str(&format!("[Profile{i}]\r\nName={name}\r\nIsRelative=1\r\nPath={path}\r\n\r\n"));
        std::fs::create_dir_all(root.join(path.replace('/', "\\"))).unwrap();
    }
    ini.push_str("[General]\r\nStartWithLastProfile=1\r\nVersion=2\r\n");
    std::fs::write(root.join("profiles.ini"), ini).unwrap();
}

/// A `permissions.sqlite` with Firefox's `moz_perms` table and these rows (origin, type,
/// permission, modificationTime in ms).
pub fn firefox_permissions(pdir: &Path, rows: &[(&str, &str, i64, i64)]) {
    let c = rusqlite::Connection::open(pdir.join("permissions.sqlite")).unwrap();
    c.execute_batch("PRAGMA user_version = 12; CREATE TABLE moz_perms (id INTEGER PRIMARY KEY, origin TEXT, type TEXT, permission INTEGER, expireType INTEGER, expireTime INTEGER, modificationTime INTEGER); CREATE TABLE moz_hosts (id INTEGER PRIMARY KEY, host TEXT, type TEXT, permission INTEGER, expireType INTEGER, expireTime INTEGER, modificationTime INTEGER, isInBrowserElement INTEGER);").unwrap();
    for (o, t, p, m) in rows {
        c.execute("INSERT INTO moz_perms (origin, type, permission, expireType, expireTime, modificationTime) VALUES (?1, ?2, ?3, 0, 0, ?4)", rusqlite::params![o, t, p, m]).unwrap();
    }
}

/// An `extensions.json` with these add-ons (as JSON objects).
pub fn firefox_extensions(pdir: &Path, addons: &[serde_json::Value]) {
    let v = serde_json::json!({"schemaVersion": 36, "addons": addons});
    std::fs::write(pdir.join("extensions.json"), serde_json::to_vec(&v).unwrap()).unwrap();
}
