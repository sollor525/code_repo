//! 软件有效期限制：自**编译之日**起 6 个日历月（可用构建环境变量
//! `CT_LICENSE_MONTHS` 调整，范围 1..=120）。过期或检测到系统时间回拨后，
//! 内嵌服务对所有请求返回「已停用」页面。
//!
//! 编译时间由 `build.rs` 通过 `CT_BUILD_EPOCH`（Unix 秒）注入；有效期长度通过
//! `CT_LICENSE_MONTHS` 注入。日期计算为纯函数（`evaluate`），便于测试。
//!
//! 时间锁是本地客户端约束，无法对拥有本机管理员权限、可修改二进制/系统时钟的
//! 攻击者做到绝对强制；这里在半年编译期到期之外增加「最近运行时间」标记：
//! - 标记使用硬编码盐 + MD5 校验，能发现简单的文件篡改；
//! - 若系统时间比上次运行回拨超过 24 小时，按授权失败处理；
//! - 标记文件被删除仍可重置（本地防篡改的固有限制）。

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use chrono::{DateTime, Months, TimeZone, Utc};

/// 获取新版本的联系邮箱
pub const CONTACT_EMAIL: &str = "sollor525@hotmail.com";

/// 默认有效期：编译日起 6 个日历月（半年）
const DEFAULT_VALID_MONTHS: u32 = 6;
/// 允许的时钟回拨容差（秒）：仅用于吸收 NTP 校时/时区切换带来的小偏差。
const CLOCK_ROLLBACK_TOLERANCE_SECS: i64 = 24 * 60 * 60;
/// 标记文件最多每小时刷新一次，避免每个静态资源请求都写盘。
const STATE_REFRESH_SECS: i64 = 60 * 60;
/// 标记文件校验盐。不防有管理员权限的攻击者，只防误编辑/简单篡改。
const STATE_SALT: &str = "common_tools_license_state_v1";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LicenseIssue {
    None,
    /// 编译时间无效/缺失（fail closed）
    InvalidBuildTime,
    /// 超过有效期
    Expired,
    /// 系统时间明显回拨，或本地授权标记无法校验
    ClockRollback,
}

impl LicenseIssue {
    fn is_expired(self) -> bool {
        !matches!(self, LicenseIssue::None)
    }
}

#[derive(Clone, Copy)]
pub struct LicenseStatus {
    pub build_date: DateTime<Utc>,
    pub expiry_date: DateTime<Utc>,
    pub expired: bool,
    /// 距到期天数；已过期为负。运行时不展示有效期信息（仅测试/诊断用）。
    #[allow(dead_code)]
    pub days_left: i64,
    pub issue: LicenseIssue,
}

impl LicenseStatus {
    pub fn build_ymd(&self) -> String {
        self.build_date.format("%Y-%m-%d").to_string()
    }
    pub fn expiry_ymd(&self) -> String {
        self.expiry_date.format("%Y-%m-%d").to_string()
    }
}

/// 编译时间（Unix 秒），由 build.rs 注入；缺失/非法时返回 0（fail closed）。
fn build_epoch() -> i64 {
    env!("CT_BUILD_EPOCH")
        .parse::<i64>()
        .ok()
        .filter(|&value| value > 0)
        .unwrap_or(0)
}

/// 构建期配置的有效期月数；默认 6 个月。
pub fn valid_months() -> u32 {
    option_env!("CT_LICENSE_MONTHS")
        .and_then(|value| value.trim().parse::<u32>().ok())
        .filter(|months| (1..=120).contains(months))
        .unwrap_or(DEFAULT_VALID_MONTHS)
}

/// 纯函数：由编译秒、当前时刻与有效期月数得出授权状态（便于单测）。
pub fn evaluate_with_months(build_epoch: i64, now: DateTime<Utc>, months: u32) -> LicenseStatus {
    let build_date = Utc
        .timestamp_opt(build_epoch, 0)
        .single()
        .unwrap_or_else(|| Utc.timestamp_opt(0, 0).unwrap());
    let expiry_date = build_date
        .checked_add_months(Months::new(months.clamp(1, 120)))
        .unwrap_or(build_date);
    let issue = if build_epoch <= 0 {
        LicenseIssue::InvalidBuildTime
    } else if now + chrono::Duration::seconds(CLOCK_ROLLBACK_TOLERANCE_SECS) < build_date {
        // 当前时钟明显早于编译时间：可能是时钟回拨，按 fail-closed 处理。
        LicenseIssue::ClockRollback
    } else if now >= expiry_date {
        LicenseIssue::Expired
    } else {
        LicenseIssue::None
    };
    LicenseStatus {
        build_date,
        expiry_date,
        expired: issue.is_expired(),
        days_left: (expiry_date - now).num_days(),
        issue,
    }
}

/// 纯函数：使用构建期配置的有效期月数。
pub fn evaluate(build_epoch: i64, now: DateTime<Utc>) -> LicenseStatus {
    evaluate_with_months(build_epoch, now, valid_months())
}

/// 不读取/写入本地标记的当前状态（用于展示和测试）。
pub fn status() -> LicenseStatus {
    evaluate(build_epoch(), Utc::now())
}

fn marker_path() -> PathBuf {
    if let Some(path) = std::env::var_os("CT_LICENSE_STATE_PATH") {
        if !path.is_empty() {
            return PathBuf::from(path);
        }
    }
    if cfg!(windows) {
        if let Some(base) = std::env::var_os("LOCALAPPDATA").or_else(|| std::env::var_os("APPDATA"))
        {
            return PathBuf::from(base)
                .join("DevelopmentAssistanceTool")
                .join("license.state");
        }
    } else {
        if let Some(base) = std::env::var_os("XDG_STATE_HOME") {
            return PathBuf::from(base)
                .join("development-assistance-tool")
                .join("license.state");
        }
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home)
                .join(".local")
                .join("state")
                .join("development-assistance-tool")
                .join("license.state");
        }
    }
    std::env::temp_dir().join("common_tools_license.state")
}

fn marker_mac(build_epoch: i64, last_seen: i64) -> String {
    let digest = md5::compute(format!("{STATE_SALT}|{build_epoch}|{last_seen}"));
    format!("{digest:x}")
}

fn read_marker(path: &Path) -> Result<Option<(i64, i64)>, ()> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(()),
    };
    let mut build = None;
    let mut last_seen = None;
    let mut mac = None;
    for line in text.lines() {
        if let Some(value) = line.strip_prefix("build=") {
            build = value.trim().parse::<i64>().ok();
        } else if let Some(value) = line.strip_prefix("last_seen=") {
            last_seen = value.trim().parse::<i64>().ok();
        } else if let Some(value) = line.strip_prefix("mac=") {
            mac = Some(value.trim().to_string());
        }
    }
    let (build, last_seen, mac) = match (build, last_seen, mac) {
        (Some(build), Some(last_seen), Some(mac)) => (build, last_seen, mac),
        _ => return Err(()),
    };
    if mac != marker_mac(build, last_seen) {
        return Err(());
    }
    Ok(Some((build, last_seen)))
}

/// 标记文件写入序号：避免并发请求复用同一个临时文件名。
static STATE_WRITE_SEQ: AtomicU64 = AtomicU64::new(0);

fn write_marker(path: &Path, build_epoch: i64, last_seen: i64) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let body = format!(
        "version=1\nbuild={build_epoch}\nlast_seen={last_seen}\nmac={}\n",
        marker_mac(build_epoch, last_seen)
    );
    let sequence = STATE_WRITE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = path.with_extension(format!("tmp{}_{}", std::process::id(), sequence));
    {
        let mut file = std::fs::File::create(&tmp)?;
        file.write_all(body.as_bytes())?;
        file.sync_all()?;
    }
    std::fs::rename(&tmp, path)
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

fn check_marker(path: &Path, build_epoch: i64, now_epoch: i64) -> Result<(), LicenseIssue> {
    let marker = match read_marker(path) {
        Ok(marker) => marker,
        Err(()) => return Err(LicenseIssue::ClockRollback),
    };
    let Some((marker_build, mut last_seen)) = marker else {
        // 首次运行（或标记被删除）：写入当前状态，无法追溯是否回拨。
        if let Err(error) = write_marker(path, build_epoch, now_epoch) {
            eprintln!("授权状态标记写入失败（不影响本次启动）: {error}");
        }
        return Ok(());
    };

    // 新版本/重新编译后重置标记，以新的编译时间为授权锚点。
    if marker_build != build_epoch {
        if let Err(error) = write_marker(path, build_epoch, now_epoch) {
            eprintln!("授权状态标记写入失败（不影响本次启动）: {error}");
        }
        return Ok(());
    }

    if now_epoch + CLOCK_ROLLBACK_TOLERANCE_SECS < last_seen {
        return Err(LicenseIssue::ClockRollback);
    }
    if now_epoch + CLOCK_ROLLBACK_TOLERANCE_SECS < build_epoch {
        return Err(LicenseIssue::ClockRollback);
    }

    if now_epoch > last_seen + STATE_REFRESH_SECS {
        last_seen = now_epoch;
        if let Err(error) = write_marker(path, build_epoch, last_seen) {
            eprintln!("授权状态标记写入失败（不影响本次启动）: {error}");
        }
    }
    Ok(())
}

/// 运行时授权状态：在纯日期计算之外加入本地最近运行时间校验。
pub fn guard_status() -> LicenseStatus {
    let now = Utc::now();
    let mut status = evaluate(build_epoch(), now);
    if status.expired {
        return status;
    }
    if let Err(issue) = check_marker(&marker_path(), build_epoch(), unix_now()) {
        status.expired = true;
        status.issue = issue;
    }
    status
}

/// 是否已过期/被时间校验拦截
#[allow(dead_code)]
pub fn is_expired() -> bool {
    guard_status().expired
}

fn expired_page_with(s: &LicenseStatus) -> String {
    let validity = validity_text();
    let reason = match s.issue {
        LicenseIssue::ClockRollback => {
            "检测到系统时间回拨或授权状态异常，请恢复正确的系统时间后重新启动。".to_string()
        }
        LicenseIssue::InvalidBuildTime => "构建时间无效，软件无法校验使用期限。".to_string(),
        _ => format!("本软件自编译之日起有效期为 {validity}，现已到期停用。"),
    };
    format!(
        r#"<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>软件已停用 — 开发辅助工具</title>
<style>
  html,body{{height:100%;margin:0}}
  body{{display:flex;align-items:center;justify-content:center;
    background:#0A0D12;color:#C7D0DE;
    font-family:'Chakra Petch','IBM Plex Sans',-apple-system,'Segoe UI',Roboto,'PingFang SC','Microsoft YaHei',sans-serif;}}
  .box{{max-width:520px;width:88%;background:#0F141D;border:1px solid #1E2735;
    border-left:3px solid #E5484D;border-radius:14px;padding:34px 32px;
    box-shadow:0 18px 50px rgba(0,0,0,.45);}}
  .tag{{font-family:ui-monospace,'IBM Plex Mono',monospace;font-size:.72rem;
    letter-spacing:.16em;text-transform:uppercase;color:#E5484D;margin-bottom:14px;}}
  h1{{font-size:1.5rem;margin:0 0 12px;color:#F2F5FA;font-weight:700;}}
  p{{line-height:1.7;margin:0 0 12px;color:#93A0B5;}}
  .meta{{font-family:ui-monospace,'IBM Plex Mono',monospace;font-size:.82rem;
    color:#6B7787;margin-top:18px;padding-top:14px;border-top:1px solid #1E2735;}}
  a{{color:#4FD0E0;text-decoration:none;font-weight:600;}}
  a:hover{{text-decoration:underline;}}
</style></head>
<body><div class="box">
  <div class="tag">● DEACTIVATED · 软件已停用</div>
  <h1>本软件已停止使用</h1>
  <p>{reason}</p>
  <p>如需获取新版本，请联系 <a href="mailto:{email}">{email}</a>。</p>
  <div class="meta">编译日期：{build}　·　有效期至：{expiry}</div>
</div></body></html>"#,
        reason = reason,
        email = CONTACT_EMAIL,
        build = s.build_ymd(),
        expiry = s.expiry_ymd(),
    )
}

/// 「已停用」页面（使用纯日期状态；供测试/静态展示）。
#[allow(dead_code)]
pub fn expired_html() -> String {
    expired_page_with(&status())
}

/// 中间件使用的停用页面：包含时间回拨/标记异常的具体原因。
pub fn expired_html_for(s: &LicenseStatus) -> String {
    expired_page_with(s)
}

/// 有效期描述（用于页面/文档；不泄露精确构建时间到正常页面）。
pub fn validity_text() -> String {
    format!("{} 个日历月", valid_months())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    fn ts(y: i32, m: u32, d: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(y, m, d, 12, 0, 0).unwrap()
    }

    fn temp_state(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!(
            "ct_license_test_{}_{}_{}",
            std::process::id(),
            tag,
            nanos
        ))
    }

    #[test]
    fn half_year_window_from_build_date() {
        let build = ts(2026, 7, 10);
        let s = evaluate_with_months(build.timestamp(), build, 6);
        assert_eq!(s.build_ymd(), "2026-07-10");
        assert_eq!(s.expiry_ymd(), "2027-01-10");
        assert!(!s.expired);
        assert_eq!(s.issue, LicenseIssue::None);
    }

    #[test]
    fn active_just_before_expiry() {
        let build = ts(2026, 7, 10);
        let now = ts(2027, 1, 9);
        let s = evaluate_with_months(build.timestamp(), now, 6);
        assert!(!s.expired);
        assert_eq!(s.days_left, 1);
    }

    #[test]
    fn expired_at_and_after_the_boundary() {
        let build = ts(2026, 7, 10);
        let at = evaluate_with_months(build.timestamp(), ts(2027, 1, 10), 6);
        assert!(at.expired);
        assert_eq!(at.issue, LicenseIssue::Expired);
        let after = evaluate_with_months(build.timestamp(), ts(2027, 2, 10), 6);
        assert!(after.expired);
        assert!(after.days_left < 0);
    }

    #[test]
    fn expiry_uses_calendar_months_and_clamps_leap_day() {
        let build = ts(2024, 8, 31);
        let s = evaluate_with_months(build.timestamp(), build, 6);
        assert_eq!(s.expiry_ymd(), "2025-02-28");
    }

    #[test]
    fn mid_window_reports_positive_days_left() {
        let build = ts(2026, 7, 10);
        let now = build + Duration::days(100);
        let s = evaluate_with_months(build.timestamp(), now, 6);
        assert!(!s.expired);
        assert!(s.days_left > 75 && s.days_left < 90);
    }

    #[test]
    fn invalid_build_epoch_fails_closed() {
        let s = evaluate_with_months(0, ts(2026, 7, 10), 6);
        assert!(s.expired);
        assert_eq!(s.issue, LicenseIssue::InvalidBuildTime);
    }

    #[test]
    fn marker_detects_clock_rollback_and_refreshes() {
        let path = temp_state("rollback");
        let _ = std::fs::remove_file(&path);
        let build = 1_700_000_000;
        assert_eq!(check_marker(&path, build, build + 1000), Ok(()));
        // 回拨 2 天：超过 24h 容差，必须失败
        assert_eq!(
            check_marker(&path, build, build + 1000 - 2 * 86_400),
            Err(LicenseIssue::ClockRollback)
        );
        // 正常前进：按小时节流刷新，但不应报错
        assert_eq!(check_marker(&path, build, build + 1000 + 3600), Ok(()));
        // 篡改标记 → 校验失败
        std::fs::write(&path, "version=1\nbuild=1\nlast_seen=1\nmac=bad\n").unwrap();
        assert_eq!(
            check_marker(&path, build, build + 10_000),
            Err(LicenseIssue::ClockRollback)
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn new_build_resets_marker() {
        let path = temp_state("newbuild");
        let _ = std::fs::remove_file(&path);
        assert_eq!(check_marker(&path, 1_700_000_000, 1_700_000_000), Ok(()));
        assert_eq!(check_marker(&path, 1_800_000_000, 1_800_000_000), Ok(()));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn expired_page_carries_contact_dates_and_reason() {
        let s = evaluate_with_months(0, ts(2026, 7, 10), 6);
        let html = expired_html_for(&s);
        assert!(html.contains(CONTACT_EMAIL));
        assert!(html.contains("有效期至"));
        assert!(html.contains("构建时间无效"));
    }

    #[test]
    fn default_validity_is_half_year() {
        assert_eq!(DEFAULT_VALID_MONTHS, 6);
        assert!((1..=120).contains(&valid_months()));
    }
}
