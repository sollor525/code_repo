//! Crontab 时间计算：解析 5-7 字段的 CRON 表达式，给出中文解释与未来若干次执行
//! 时间；并支持把「每周 / 每天 / 每小时 / 每 N 分钟 / 每 N 秒」等选项转换为 CRON 配置。
//!
//! 纯逻辑，不依赖外部 cron crate：手写字段解析 + 按天推进（日内枚举时/分/秒）计算
//! 后续执行时间，覆盖 `*`、范围 `a-b`、步长 `*/n`、`a-b/n`、列表 `a,b,c`、
//! 月份/星期名称，以及 `@yearly/@monthly/@weekly/@daily/@hourly/@reboot` 宏。
//! 不支持 Quartz 的 `L / W / #` 等高级语法（遇到时报错，但 WED / JUL 这类名称
//! 不误判）。

use chrono::{DateTime, Datelike, Local, LocalResult, NaiveDate, NaiveTime, TimeZone};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Clone, Copy, PartialEq)]
enum FieldKind {
    Second,
    Minute,
    Hour,
    Dom,
    Month,
    Dow,
    Year,
}

/// 解析后的调度表
struct CronSchedule {
    secs: Vec<u32>,
    mins: Vec<u32>,
    hours: Vec<u32>,
    doms: Vec<u32>,
    months: Vec<u32>,
    dows: Vec<u32>, // 0=周日 .. 6=周六
    years: Option<Vec<i32>>,
    dom_restricted: bool,
    dow_restricted: bool,
    /// 展示顺序的 (字段名, 原始片段, 中文说明)
    fields: Vec<CronField>,
}

// =============================  DTO  =============================

#[derive(Deserialize)]
pub struct CronExplainRequest {
    pub expression: String,
    #[serde(default)]
    pub count: Option<usize>,
}

#[derive(Serialize, Clone)]
pub struct CronField {
    pub label: String,
    pub value: String,
    pub desc: String,
}

#[derive(Serialize)]
pub struct CronExplainResponse {
    pub expression: String,
    pub normalized: String,
    pub field_count: usize,
    pub description: String,
    pub fields: Vec<CronField>,
    pub next_times: Vec<String>,
    pub note: Option<String>,
}

#[derive(Deserialize)]
pub struct CronBuildRequest {
    /// every_n_seconds | every_n_minutes | hourly | daily | weekly | monthly
    pub mode: String,
    #[serde(default)]
    pub n: Option<u32>,
    #[serde(default)]
    pub minute: Option<u32>,
    #[serde(default)]
    pub hour: Option<u32>,
    #[serde(default)]
    pub day_of_week: Option<u32>,
    #[serde(default)]
    pub day_of_month: Option<u32>,
}

#[derive(Serialize)]
pub struct CronBuildResponse {
    pub expression: String,
    pub description: String,
}

// =============================  宏展开  =============================

/// 返回 (展开后的表达式, 是否为 @reboot)
fn expand_macro(expr: &str) -> (String, bool) {
    match expr.trim().to_ascii_lowercase().as_str() {
        "@yearly" | "@annually" => ("0 0 1 1 *".to_string(), false),
        "@monthly" => ("0 0 1 * *".to_string(), false),
        "@weekly" => ("0 0 * * 0".to_string(), false),
        "@daily" | "@midnight" => ("0 0 * * *".to_string(), false),
        "@hourly" => ("0 * * * *".to_string(), false),
        "@reboot" => ("@reboot".to_string(), true),
        _ => (expr.split_whitespace().collect::<Vec<_>>().join(" "), false),
    }
}

// =============================  字段解析  =============================

fn name_to_num(tok: &str, kind: FieldKind) -> Option<u32> {
    let t = tok.to_ascii_lowercase();
    match kind {
        FieldKind::Month => match t.as_str() {
            "jan" => Some(1),
            "feb" => Some(2),
            "mar" => Some(3),
            "apr" => Some(4),
            "may" => Some(5),
            "jun" => Some(6),
            "jul" => Some(7),
            "aug" => Some(8),
            "sep" => Some(9),
            "oct" => Some(10),
            "nov" => Some(11),
            "dec" => Some(12),
            _ => None,
        },
        FieldKind::Dow => match t.as_str() {
            "sun" => Some(0),
            "mon" => Some(1),
            "tue" => Some(2),
            "wed" => Some(3),
            "thu" => Some(4),
            "fri" => Some(5),
            "sat" => Some(6),
            _ => None,
        },
        _ => None,
    }
}

fn resolve(tok: &str, kind: FieldKind, min: u32, max: u32) -> Result<u32, String> {
    let tok = tok.trim();
    let v = if let Some(n) = name_to_num(tok, kind) {
        // 名称优先：WED / JUL 等合法名称不能因为含 L / W 被当成高级语法
        n
    } else {
        match tok.parse::<u32>() {
            Ok(n) => n,
            Err(_) => {
                // 只有走到数值解析失败这一步，才把 L / W / # 判为不支持的高级语法
                if tok
                    .chars()
                    .any(|c| matches!(c, 'L' | 'l' | 'W' | 'w' | '#'))
                {
                    return Err(format!("暂不支持 L / W / # 等高级语法：{tok}"));
                }
                return Err(format!("无法识别的取值「{tok}」"));
            }
        }
    };
    if v < min || v > max {
        return Err(format!("取值「{tok}」超出有效范围 {min}-{max}"));
    }
    Ok(v)
}

fn parse_field(spec: &str, min: u32, max: u32, kind: FieldKind) -> Result<Vec<u32>, String> {
    let spec = spec.trim();
    if spec.is_empty() {
        return Err("存在空字段".to_string());
    }
    if spec == "*" || spec == "?" {
        return Ok((min..=max).collect());
    }
    let mut out: BTreeSet<u32> = BTreeSet::new();
    for term in spec.split(',') {
        let term = term.trim();
        if term.is_empty() {
            return Err("列表中存在空项".to_string());
        }
        // 步长
        let (range_part, step) = match term.split_once('/') {
            Some((r, s)) => {
                let step = s
                    .trim()
                    .parse::<u32>()
                    .map_err(|_| format!("无效的步长「{s}」"))?;
                if step == 0 {
                    return Err("步长不能为 0".to_string());
                }
                (r.trim(), Some(step))
            }
            None => (term, None),
        };
        // 范围
        let (lo, hi) = if range_part == "*" {
            (min, max)
        } else if let Some((a, b)) = range_part.split_once('-') {
            (resolve(a, kind, min, max)?, resolve(b, kind, min, max)?)
        } else {
            let v = resolve(range_part, kind, min, max)?;
            // "a/step" 表示从 a 到上界按步长；单值则就是 a
            if step.is_some() {
                (v, max)
            } else {
                (v, v)
            }
        };
        if lo > hi {
            return Err(format!("范围起点大于终点：{term}"));
        }
        let st = step.unwrap_or(1);
        let mut v = lo;
        // checked_add：超大步长（如 */4294967295）在 u32 上溢出时直接结束，
        // 不能 panic，也不能回绕成死循环
        loop {
            out.insert(v);
            match v.checked_add(st) {
                Some(next) if next <= hi => v = next,
                _ => break,
            }
        }
    }
    if out.is_empty() {
        return Err(format!("字段「{spec}」未匹配到任何取值"));
    }
    Ok(out.into_iter().collect())
}

fn parse_expression(normalized: &str) -> Result<CronSchedule, String> {
    let f: Vec<&str> = normalized.split_whitespace().collect();
    // 按字段数确定语义：5=标准；6=秒+标准；7=秒+标准+年
    let (sec, min, hour, dom, month, dow, year): (
        &str,
        &str,
        &str,
        &str,
        &str,
        &str,
        Option<&str>,
    ) = match f.len() {
        5 => ("0", f[0], f[1], f[2], f[3], f[4], None),
        6 => (f[0], f[1], f[2], f[3], f[4], f[5], None),
        7 => (f[0], f[1], f[2], f[3], f[4], f[5], Some(f[6])),
        n => {
            return Err(format!(
                "CRON 表达式需为 5-7 个字段（当前 {n} 个）。5=分时日月周，6=加秒，7=加年"
            ))
        }
    };

    let secs = parse_field(sec, 0, 59, FieldKind::Second)?;
    let mins = parse_field(min, 0, 59, FieldKind::Minute)?;
    let hours = parse_field(hour, 0, 23, FieldKind::Hour)?;
    let doms = parse_field(dom, 1, 31, FieldKind::Dom)?;
    let months = parse_field(month, 1, 12, FieldKind::Month)?;
    // 星期允许 7（=周日），解析后归一到 0-6
    let dows_raw = parse_field(dow, 0, 7, FieldKind::Dow)?;
    let dows: Vec<u32> = {
        let mut s: BTreeSet<u32> = BTreeSet::new();
        for d in dows_raw {
            s.insert(if d == 7 { 0 } else { d });
        }
        s.into_iter().collect()
    };
    let years = match year {
        Some(y) => Some(
            parse_field(y, 1970, 2099, FieldKind::Year)?
                .into_iter()
                .map(|v| v as i32)
                .collect(),
        ),
        None => None,
    };

    let is_any = |s: &str| s == "*" || s == "?";
    let dom_restricted = !is_any(dom);
    let dow_restricted = !is_any(dow);

    // 展示字段（含中文说明）
    let mut fields = Vec::new();
    if f.len() >= 6 {
        fields.push(CronField {
            label: "秒".into(),
            value: sec.into(),
            desc: describe_field(sec, FieldKind::Second),
        });
    }
    fields.push(CronField {
        label: "分".into(),
        value: min.into(),
        desc: describe_field(min, FieldKind::Minute),
    });
    fields.push(CronField {
        label: "时".into(),
        value: hour.into(),
        desc: describe_field(hour, FieldKind::Hour),
    });
    fields.push(CronField {
        label: "日".into(),
        value: dom.into(),
        desc: describe_field(dom, FieldKind::Dom),
    });
    fields.push(CronField {
        label: "月".into(),
        value: month.into(),
        desc: describe_field(month, FieldKind::Month),
    });
    fields.push(CronField {
        label: "周".into(),
        value: dow.into(),
        desc: describe_field(dow, FieldKind::Dow),
    });
    if let Some(y) = year {
        fields.push(CronField {
            label: "年".into(),
            value: y.into(),
            desc: describe_field(y, FieldKind::Year),
        });
    }

    Ok(CronSchedule {
        secs,
        mins,
        hours,
        doms,
        months,
        dows,
        years,
        dom_restricted,
        dow_restricted,
        fields,
    })
}

// =============================  中文描述  =============================

fn unit_word(kind: FieldKind) -> &'static str {
    match kind {
        FieldKind::Second => "秒",
        FieldKind::Minute => "分",
        FieldKind::Hour => "时",
        FieldKind::Dom => "日",
        FieldKind::Month => "月",
        FieldKind::Dow => "周",
        FieldKind::Year => "年",
    }
}

fn every_word(kind: FieldKind) -> &'static str {
    match kind {
        FieldKind::Second => "每秒",
        FieldKind::Minute => "每分钟",
        FieldKind::Hour => "每小时",
        FieldKind::Dom => "每天",
        FieldKind::Month => "每月",
        FieldKind::Dow => "不限星期几",
        FieldKind::Year => "每年",
    }
}

fn zh_dow(n: u32) -> String {
    let names = ["日", "一", "二", "三", "四", "五", "六"];
    let idx = (if n == 7 { 0 } else { n }) as usize;
    format!("周{}", names.get(idx).copied().unwrap_or("?"))
}

/// 单个取值的展示（星期/月份用更友好的名称）
fn value_label(v: &str, kind: FieldKind) -> String {
    let num = name_to_num(v, kind).map(|n| n.to_string());
    match kind {
        FieldKind::Dow => {
            let n = num
                .as_deref()
                .or(Some(v))
                .and_then(|s| s.parse::<u32>().ok());
            match n {
                Some(n) => zh_dow(n),
                None => v.to_string(),
            }
        }
        FieldKind::Month => {
            let n = num
                .as_deref()
                .or(Some(v))
                .and_then(|s| s.parse::<u32>().ok());
            match n {
                Some(n) => format!("{n} 月"),
                None => v.to_string(),
            }
        }
        _ => format!("{v} {}", unit_word(kind)),
    }
}

fn describe_term(term: &str, kind: FieldKind) -> String {
    let (range_part, step) = match term.split_once('/') {
        Some((r, s)) => (r.trim(), Some(s.trim())),
        None => (term, None),
    };
    let unit = unit_word(kind);
    if range_part == "*" {
        return match step {
            Some(s) => format!("每 {s} {unit}"),
            None => every_word(kind).to_string(),
        };
    }
    if let Some((a, b)) = range_part.split_once('-') {
        let base = format!("{} 到 {}", value_label(a, kind), value_label(b, kind));
        return match step {
            Some(s) => format!("{base} 间每 {s} {unit}"),
            None => base,
        };
    }
    match step {
        Some(s) => format!("自 {} 起每 {s} {unit}", value_label(range_part, kind)),
        None => value_label(range_part, kind),
    }
}

fn describe_field(spec: &str, kind: FieldKind) -> String {
    let spec = spec.trim();
    if spec == "*" || spec == "?" {
        return every_word(kind).to_string();
    }
    spec.split(',')
        .map(|t| describe_term(t.trim(), kind))
        .collect::<Vec<_>>()
        .join("、")
}

impl CronSchedule {
    /// 一句话描述
    fn description(&self) -> String {
        let mut clauses: Vec<String> = Vec::new();
        for fld in &self.fields {
            if fld.value == "*" || fld.value == "?" {
                continue;
            }
            clauses.push(format!("{}：{}", fld.label, fld.desc));
        }
        if clauses.is_empty() {
            // 全 * —— 按最小粒度
            let has_sec = self.fields.iter().any(|f| f.label == "秒");
            return if has_sec {
                "每秒执行".to_string()
            } else {
                "每分钟执行".to_string()
            };
        }
        if self.dom_restricted && self.dow_restricted {
            clauses.push("（日、周均限定时，满足任一即触发）".to_string());
        }
        format!("{} 执行", clauses.join("，"))
    }

    /// 判断某一天是否满足「月 / 日 / 周 / 年」条件（时、分、秒在日内枚举）。
    fn day_matches(&self, date: NaiveDate) -> bool {
        if !self.months.contains(&date.month()) {
            return false;
        }
        if let Some(years) = &self.years {
            if !years.contains(&date.year()) {
                return false;
            }
        }
        let dom_ok = self.doms.contains(&date.day());
        let dow_ok = self.dows.contains(&date.weekday().num_days_from_sunday());
        if self.dom_restricted && self.dow_restricted {
            dom_ok || dow_ok
        } else {
            dom_ok && dow_ok
        }
    }

    /// 计算 `now` 之后的若干次执行时间。
    ///
    /// 采用「按天推进 + 日内枚举时/分/秒」而不是逐分钟暴力扫描：稀疏表达式（每年 /
    /// 闰日 / 7 字段年字段）也能在有限步内完成，不会出现每分钟循环数百万次的放大。
    /// 若在向后 200 年内一次都找不到（例如 2 月 30 日），返回清晰错误。
    fn next_times(
        &self,
        now: DateTime<Local>,
        count: usize,
    ) -> Result<(Vec<DateTime<Local>>, Option<String>), String> {
        // 最多向后查找的天数（200 年，覆盖 7 字段年字段 1970-2099）
        const MAX_DAYS: u32 = 366 * 200;

        let mut results: Vec<DateTime<Local>> = Vec::new();
        let mut date = now.date_naive();
        let mut days = 0u32;

        while results.len() < count && days < MAX_DAYS {
            if self.day_matches(date) {
                'day: for &h in &self.hours {
                    for &m in &self.mins {
                        for &s in &self.secs {
                            if let Some(cand) = local_datetime(date, h, m, s) {
                                if cand > now {
                                    results.push(cand);
                                    if results.len() >= count {
                                        break 'day;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            let Some(next) = date.succ_opt() else { break };
            date = next;
            days += 1;
        }

        if results.is_empty() {
            return Err(
                "在向后 200 年内未找到匹配的执行时间，请检查表达式（例如 2 月 30 日永远不会触发）"
                    .to_string(),
            );
        }
        let note = if results.len() < count {
            Some(format!(
                "在向后 200 年内仅找到 {} 次执行时间（表达式较稀疏）",
                results.len()
            ))
        } else {
            None
        };
        Ok((results, note))
    }
}

/// 把「日期 + 时分秒」组合成本地时间；夏令时跳过的时刻返回 `None`。
fn local_datetime(date: NaiveDate, h: u32, m: u32, s: u32) -> Option<DateTime<Local>> {
    let time = NaiveTime::from_hms_opt(h, m, s)?;
    match Local.from_local_datetime(&date.and_time(time)) {
        LocalResult::Single(t) => Some(t),
        // 夏令时回拨造成的重复时刻取较早的一次
        LocalResult::Ambiguous(earliest, _) => Some(earliest),
        LocalResult::None => None,
    }
}

// =============================  对外接口  =============================

pub fn explain(expr: &str, count: usize) -> Result<CronExplainResponse, String> {
    let trimmed = expr.trim();
    if trimmed.is_empty() {
        return Err("请输入 CRON 表达式".to_string());
    }
    let (normalized, is_reboot) = expand_macro(trimmed);
    if is_reboot {
        return Ok(CronExplainResponse {
            expression: trimmed.to_string(),
            normalized: "@reboot".to_string(),
            field_count: 0,
            description: "系统启动时执行一次".to_string(),
            fields: vec![],
            next_times: vec![],
            note: Some("@reboot 在系统启动时触发，无法计算具体时间".to_string()),
        });
    }

    let sched = parse_expression(&normalized)?;
    let field_count = normalized.split_whitespace().count();
    let count = count.clamp(1, 50);
    let (times, note) = sched.next_times(Local::now(), count)?;
    let next_times = times
        .iter()
        .map(|t| {
            format!(
                "{} {}",
                t.format("%Y-%m-%d %H:%M:%S"),
                zh_dow(t.weekday().num_days_from_sunday())
            )
        })
        .collect();

    Ok(CronExplainResponse {
        expression: trimmed.to_string(),
        normalized,
        field_count,
        description: sched.description(),
        fields: sched.fields.clone(),
        next_times,
        note,
    })
}

pub fn build(req: &CronBuildRequest) -> Result<CronBuildResponse, String> {
    let minute = req.minute.unwrap_or(0);
    let hour = req.hour.unwrap_or(0);
    if minute > 59 {
        return Err("分钟需在 0-59 之间".to_string());
    }
    if hour > 23 {
        return Err("小时需在 0-23 之间".to_string());
    }

    let (expression, description) = match req.mode.as_str() {
        "every_n_seconds" => {
            let n = req.n.unwrap_or(0);
            if !(1..=59).contains(&n) {
                return Err("秒间隔需在 1-59 之间".to_string());
            }
            (format!("*/{n} * * * * *"), format!("每 {n} 秒执行一次"))
        }
        "every_n_minutes" => {
            let n = req.n.unwrap_or(0);
            if !(1..=59).contains(&n) {
                return Err("分钟间隔需在 1-59 之间".to_string());
            }
            (format!("*/{n} * * * *"), format!("每 {n} 分钟执行一次"))
        }
        "hourly" => (
            format!("{minute} * * * *"),
            format!("每小时的第 {minute} 分钟执行"),
        ),
        "daily" => (
            format!("{minute} {hour} * * *"),
            format!("每天 {hour:02}:{minute:02} 执行"),
        ),
        "weekly" => {
            let dow = req.day_of_week.unwrap_or(1);
            if dow > 6 {
                return Err("星期需在 0-6 之间（0=周日）".to_string());
            }
            (
                format!("{minute} {hour} * * {dow}"),
                format!("每{} {hour:02}:{minute:02} 执行", zh_dow(dow)),
            )
        }
        "monthly" => {
            let dom = req.day_of_month.unwrap_or(1);
            if !(1..=31).contains(&dom) {
                return Err("日期需在 1-31 之间".to_string());
            }
            (
                format!("{minute} {hour} {dom} * *"),
                format!("每月 {dom} 日 {hour:02}:{minute:02} 执行"),
            )
        }
        other => return Err(format!("未知的生成模式：{other}")),
    };

    Ok(CronBuildResponse {
        expression,
        description,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_five_fields_and_counts() {
        let r = explain("*/15 9-17 * * 1-5", 7).unwrap();
        assert_eq!(r.field_count, 5);
        assert_eq!(r.next_times.len(), 7);
        assert!(r.fields.iter().any(|f| f.label == "分"));
    }

    #[test]
    fn supports_seconds_and_year_fields() {
        assert_eq!(explain("0 0 12 * * *", 3).unwrap().field_count, 6);
        let r = explain("0 0 0 1 1 * 2030", 1).unwrap();
        assert_eq!(r.field_count, 7);
        assert!(r.next_times[0].starts_with("2030-01-01 00:00:00"));
    }

    #[test]
    fn expands_macros_and_reboot() {
        assert_eq!(explain("@daily", 1).unwrap().normalized, "0 0 * * *");
        let rb = explain("@reboot", 7).unwrap();
        assert!(rb.next_times.is_empty());
        assert!(rb.note.is_some());
    }

    #[test]
    fn names_and_steps() {
        // 周一到周五、每月、JAN-DEC
        let r = explain("0 8 * JAN-MAR MON-FRI", 5).unwrap();
        assert_eq!(r.next_times.len(), 5);
    }

    #[test]
    fn rejects_bad_input() {
        assert!(explain("* * *", 7).is_err()); // 字段过少
        assert!(explain("99 * * * *", 7).is_err()); // 越界
        assert!(explain("0 0 L * *", 7).is_err()); // 不支持 L
    }

    #[test]
    fn build_modes() {
        let req = CronBuildRequest {
            mode: "every_n_minutes".into(),
            n: Some(5),
            minute: None,
            hour: None,
            day_of_week: None,
            day_of_month: None,
        };
        assert_eq!(build(&req).unwrap().expression, "*/5 * * * *");

        let req = CronBuildRequest {
            mode: "weekly".into(),
            n: None,
            minute: Some(30),
            hour: Some(9),
            day_of_week: Some(1),
            day_of_month: None,
        };
        assert_eq!(build(&req).unwrap().expression, "30 9 * * 1");
    }

    /// `explain` 的错误类型没有 Debug（响应结构只需要 Serialize），测试里用这个辅助函数
    fn explain_err(expr: &str) -> String {
        match explain(expr, 1) {
            Ok(_) => panic!("期望表达式报错：{expr}"),
            Err(e) => e,
        }
    }

    #[test]
    fn weekday_and_month_names_are_valid_not_advanced_syntax() {
        // WED 含 W、JUL 含 L：旧实现的字段级 L/W 预检会把它们误判为 Quartz 语法
        let r = explain("0 0 * * WED", 2).unwrap();
        assert_eq!(r.field_count, 5);
        assert_eq!(r.next_times.len(), 2);
        for t in &r.next_times {
            assert!(t.contains("周三"), "应为周三：{t}");
        }

        let r = explain("0 0 1 JUL *", 1).unwrap();
        let month_desc = r
            .fields
            .iter()
            .find(|f| f.label == "月")
            .map(|f| f.desc.clone())
            .unwrap();
        assert_eq!(month_desc, "7 月");
        assert!(r.next_times[0].contains("-07-01 "), "{:?}", r.next_times);
    }

    #[test]
    fn advanced_syntax_still_rejected() {
        // 真正的高级语法（数值解析路径上的 L / W / #）仍要报错
        for expr in ["0 0 L * *", "0 0 15W * *", "0 0 * * MON#2", "0 0 LW * *"] {
            let err = explain_err(expr);
            assert!(
                err.contains("L / W / #") || err.contains("无法识别"),
                "{expr}: {err}"
            );
        }
    }

    #[test]
    fn huge_steps_do_not_panic_or_hang() {
        // 步长接近 u32::MAX：旧实现 `v += st` 会溢出 panic / 回绕死循环
        let r = explain("*/4294967295 * * * *", 2).unwrap();
        assert_eq!(r.next_times.len(), 2);

        // 年字段的超大步长同样不能 panic；只剩 1970 → 已过去，应返回清晰错误
        let err = explain_err("0 0 0 1 1 * */4294967295");
        assert!(err.contains("未找到"), "{err}");
    }

    #[test]
    fn sparse_expressions_are_bounded_and_correct() {
        // 闰日：按天推进应快速返回 3 次，且都是 2 月 29 日
        let r = explain("0 0 29 2 *", 3).unwrap();
        assert_eq!(r.next_times.len(), 3);
        for t in &r.next_times {
            assert!(t.contains("-02-29 "), "应为闰日：{t}");
        }

        // 永远不会触发的表达式：返回明确错误而不是空列表
        let err = explain_err("0 0 31 2 *");
        assert!(err.contains("未找到"), "{err}");

        // 稀疏年字段（2095）也应在有限步内找到
        let r = explain("0 0 0 1 1 * 2095", 1).unwrap();
        assert!(
            r.next_times[0].starts_with("2095-01-01"),
            "{:?}",
            r.next_times
        );

        // 能找到但次数不足时保留 note（不报错）
        let r = explain("0 0 0 1 1 * 2090-2091", 5).unwrap();
        assert_eq!(r.next_times.len(), 2);
        assert!(r.note.unwrap().contains("仅找到 2 次"));
    }
}
