//! 正则匹配工具。
//!
//! 在完整测试字符串上用 `captures_iter` 一次遍历完成「匹配 + 捕获组」收集：
//! 旧实现先用 `find_iter` 找出每个匹配、再把匹配子串当成新输入跑 `captures`，
//! 既慢（O(n²)）又会因锚点 / `\b` 等上下文相关语法在子串上重新求值而得到错误的
//! 捕获组。为防灾难性输入放大，单次最多收集 [`MAX_MATCHES`] 条并返回 `truncated`；
//! 正则非法返回 `Err`（由 `web_api` 映射为 400）。

use regex;

/// 单次匹配最多收集的匹配条数
pub const MAX_MATCHES: usize = 10_000;

/// 匹配结果：`((start, end), matched_text, groups)`
pub type MatchResults = Vec<((usize, usize), String, Vec<String>)>;

/// 一次匹配的完整结果
#[derive(Debug, Clone)]
pub struct RegexMatchOutcome {
    /// 匹配列表（最多 [`MAX_MATCHES`] 条）
    pub matches: MatchResults,
    /// 是否因为超过 [`MAX_MATCHES`] 而被截断
    pub truncated: bool,
}

impl RegexMatchOutcome {
    fn empty() -> Self {
        Self {
            matches: Vec::new(),
            truncated: false,
        }
    }
}

pub struct RegexMatcher {
    regex_pattern: String,
    test_string: String,
    is_case_sensitive: bool,
    is_multi_line: bool,
    is_dot_all: bool,
}

impl RegexMatcher {
    pub fn new() -> Self {
        Self {
            regex_pattern: String::new(),
            test_string: String::new(),
            is_case_sensitive: true,
            is_multi_line: false,
            is_dot_all: false,
        }
    }

    pub fn set_pattern(&mut self, pattern: &str) {
        self.regex_pattern = pattern.to_string();
    }

    pub fn set_test_string(&mut self, test_string: &str) {
        self.test_string = test_string.to_string();
    }

    pub fn set_case_sensitive(&mut self, case_sensitive: bool) {
        self.is_case_sensitive = case_sensitive;
    }

    pub fn set_multi_line(&mut self, multi_line: bool) {
        self.is_multi_line = multi_line;
    }

    pub fn set_dot_all(&mut self, dot_all: bool) {
        self.is_dot_all = dot_all;
    }

    /// 执行匹配。
    ///
    /// - 正则非法：`Err`（供 API 返回 400，而不是静默返回空结果）
    /// - 匹配数超过 [`MAX_MATCHES`]：`matches` 截断到上限，`truncated = true`
    /// - pattern / test_string 为空：返回空结果
    pub fn try_perform_match(&self) -> Result<RegexMatchOutcome, String> {
        if self.regex_pattern.is_empty() || self.test_string.is_empty() {
            return Ok(RegexMatchOutcome::empty());
        }

        let mut builder = regex::RegexBuilder::new(&self.regex_pattern);
        builder
            .case_insensitive(!self.is_case_sensitive)
            .multi_line(self.is_multi_line)
            .dot_matches_new_line(self.is_dot_all);
        let regex = builder
            .build()
            .map_err(|e| format!("无效的正则表达式: {e}"))?;

        let mut matches: MatchResults = Vec::new();
        let mut truncated = false;
        // 在完整输入上迭代，捕获组与匹配来自同一次匹配，不需要也不允许重跑子串
        for caps in regex.captures_iter(&self.test_string) {
            if matches.len() >= MAX_MATCHES {
                truncated = true;
                break;
            }
            let Some(m) = caps.get(0) else { continue };
            let groups = caps
                .iter()
                .skip(1) // 跳过第 0 组（整个匹配）
                .map(|group| group.map(|g| g.as_str().to_string()).unwrap_or_default())
                .collect();
            matches.push(((m.start(), m.end()), m.as_str().to_string(), groups));
        }

        Ok(RegexMatchOutcome { matches, truncated })
    }

    /// 兼容旧接口：只看匹配列表，正则非法时返回空列表。
    ///
    /// 新代码应使用 [`RegexMatcher::try_perform_match`]，以便区分「没有匹配」和
    /// 「正则非法」并把后者返回给用户。
    #[allow(dead_code)]
    pub fn perform_match(&self) -> MatchResults {
        self.try_perform_match()
            .map(|outcome| outcome.matches)
            .unwrap_or_default()
    }
}

impl Default for RegexMatcher {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn matcher(pattern: &str, text: &str) -> RegexMatcher {
        let mut m = RegexMatcher::new();
        m.set_pattern(pattern);
        m.set_test_string(text);
        m
    }

    #[test]
    fn invalid_regex_returns_err() {
        let m = matcher("(", "abc");
        let err = m.try_perform_match().unwrap_err();
        assert!(err.contains("无效的正则表达式"), "{err}");
        // 旧接口仍可用，只是退化为空结果
        assert!(m.perform_match().is_empty());
    }

    #[test]
    fn empty_pattern_or_text_yields_empty() {
        assert!(matcher("", "abc")
            .try_perform_match()
            .unwrap()
            .matches
            .is_empty());
        assert!(matcher("a", "")
            .try_perform_match()
            .unwrap()
            .matches
            .is_empty());
    }

    #[test]
    fn groups_come_from_captures_iter_on_full_input() {
        // `\B` 依赖前一个字符：若把匹配子串当新输入重跑 captures，位置 0 处
        // 变成单词边界，捕获组会丢失。captures_iter 必须直接在完整输入上跑。
        let m = matcher(r"\B(a)", "aa");
        let out = m.try_perform_match().unwrap();
        assert_eq!(out.matches.len(), 1);
        assert_eq!(out.matches[0].0, (1, 2));
        assert_eq!(out.matches[0].1, "a");
        assert_eq!(out.matches[0].2, vec!["a".to_string()]);
    }

    #[test]
    fn multiple_groups_are_reported_per_match() {
        let out = matcher(r"(\d+)-(\d+)", "10-20 x 3-4")
            .try_perform_match()
            .unwrap();
        assert_eq!(out.matches.len(), 2);
        assert_eq!(out.matches[0].2, vec!["10".to_string(), "20".to_string()]);
        assert_eq!(out.matches[1].0, (8, 11));
        assert_eq!(out.matches[1].2, vec!["3".to_string(), "4".to_string()]);
    }

    #[test]
    fn match_count_is_capped_and_flagged() {
        let text = "a".repeat(MAX_MATCHES + 5);
        let out = matcher("a", &text).try_perform_match().unwrap();
        assert_eq!(out.matches.len(), MAX_MATCHES);
        assert!(out.truncated);

        // 恰好等于上限不算截断
        let text = "a".repeat(MAX_MATCHES);
        let out = matcher("a", &text).try_perform_match().unwrap();
        assert_eq!(out.matches.len(), MAX_MATCHES);
        assert!(!out.truncated);
    }

    #[test]
    fn optional_groups_keep_positions() {
        let out = matcher(r"(a)(b)?", "a ab").try_perform_match().unwrap();
        assert_eq!(out.matches.len(), 2);
        // 未参与匹配的组用空串占位，后续组的下标不会前移
        assert_eq!(out.matches[0].2, vec!["a".to_string(), String::new()]);
        assert_eq!(out.matches[1].2, vec!["a".to_string(), "b".to_string()]);
    }

    #[test]
    fn flags_are_applied() {
        // 大小写
        let mut m = matcher("abc", "ABC");
        assert!(m.try_perform_match().unwrap().matches.is_empty());
        m.set_case_sensitive(false);
        assert_eq!(m.try_perform_match().unwrap().matches.len(), 1);

        // 多行
        let mut m = matcher("^b", "a\nb");
        assert!(m.try_perform_match().unwrap().matches.is_empty());
        m.set_multi_line(true);
        assert_eq!(m.try_perform_match().unwrap().matches.len(), 1);

        // dotAll
        let mut m = matcher("a.b", "a\nb");
        assert!(m.try_perform_match().unwrap().matches.is_empty());
        m.set_dot_all(true);
        assert_eq!(m.try_perform_match().unwrap().matches.len(), 1);
    }
}
