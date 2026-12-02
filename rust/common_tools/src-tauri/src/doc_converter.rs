//! 文档转换：把 Markdown 或 HTML 文档转成可直接粘贴到飞书文档 / Confluence 的格式。
//!
//! 核心思路：先把两种输入统一解析为一份轻量文档 AST（块级 + 行内），再从 AST 渲染出
//! 各目标格式。这样 Markdown 与 HTML 两种来源共享同一套输出逻辑，转换结果一致：
//!
//! - `markdown`：标准 GFM，纯文本复制。飞书文档与 Confluence Cloud 都会把粘贴的
//!   Markdown 自动转成各自的富文本块（飞书偶尔需要 Ctrl+Shift+V「粘贴并匹配样式」）。
//! - `wiki`：Confluence Server/Data Center 的 Wiki 标记，用于「插入 → 标记」。
//! - `storage`：Confluence 存储格式 XHTML（带 `ac:` / `ri:` 宏），用于 REST API 发布，
//!   是唯一能生成真正代码块宏的格式。
//! - `html`：语义化富文本 HTML 片段，作为富文本剪贴板的兜底（飞书/Confluence 的
//!   text/html 粘贴会丢掉部分样式，但结构、标题、表格、代码可保留）。
//! - `plain_text`：纯文本兜底。
//!
//! 解析器说明：Markdown 使用 pulldown-cmark（CommonMark + GFM 表格/删除线/任务列表/脚注），
//! HTML 使用 scraper（html5ever）做容错 DOM 解析，脚本/样式/iframe 等一律剔除。

use std::collections::BTreeMap;

use ego_tree::NodeRef;
use pulldown_cmark::{Alignment, CodeBlockKind, Event, HeadingLevel, Options, Parser, Tag, TagEnd};
use scraper::node::Element;
use scraper::{Html, Node};
use serde::Serialize;

/// 输入内容的声明格式（auto 时自动识别）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputFormat {
    Auto,
    Markdown,
    Html,
}

impl InputFormat {
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "markdown" | "md" => Self::Markdown,
            "html" => Self::Html,
            _ => Self::Auto,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Markdown => "markdown",
            Self::Html => "html",
        }
    }
}

/// 表格列对齐。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Align {
    None,
    Left,
    Center,
    Right,
}

/// 统一的文档 AST（块级）。
#[derive(Debug, Clone, PartialEq)]
pub enum Block {
    Heading {
        level: u8,
        content: Vec<Inline>,
    },
    Paragraph(Vec<Inline>),
    CodeBlock {
        language: Option<String>,
        code: String,
    },
    BlockQuote(Vec<Block>),
    List {
        ordered: bool,
        start: u64,
        items: Vec<ListItem>,
    },
    Table {
        alignments: Vec<Align>,
        header: Vec<Vec<Inline>>,
        rows: Vec<Vec<Vec<Inline>>>,
    },
    Rule,
}

/// 列表项：`checkbox` 为 Some 时表示任务列表项（true = 已完成）。
#[derive(Debug, Clone, PartialEq)]
pub struct ListItem {
    pub blocks: Vec<Block>,
    pub checkbox: Option<bool>,
}

/// 统一的行内 AST。
#[derive(Debug, Clone, PartialEq)]
pub enum Inline {
    Text(String),
    Code(String),
    Strong(Vec<Inline>),
    Emphasis(Vec<Inline>),
    Strikethrough(Vec<Inline>),
    Link {
        url: String,
        title: String,
        content: Vec<Inline>,
    },
    Image {
        url: String,
        title: String,
        alt: String,
    },
    SoftBreak,
    HardBreak,
    /// 任务列表勾选框（解析期临时标记；渲染前会从列表项里取出，一般不出现在成品 AST 中）。
    TaskMarker(bool),
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Document {
    pub blocks: Vec<Block>,
}

/// 一次转换的全部输出。
#[derive(Debug, Clone, Serialize)]
pub struct DocOutputs {
    /// GFM Markdown（飞书文档 / Confluence Cloud 直接粘贴）
    pub markdown: String,
    /// Confluence Wiki 标记（Server/DC「插入 → 标记」或 Ctrl+Shift+D）
    pub wiki: String,
    /// Confluence 存储格式 XHTML（REST API `body.storage`）
    pub storage: String,
    /// 语义化 HTML 片段（富文本剪贴板兜底）
    pub html: String,
    /// 纯文本
    pub plain_text: String,
}

/// 文档结构统计。
#[derive(Debug, Clone, Default, Serialize)]
pub struct DocStats {
    pub chars: usize,
    pub words: usize,
    pub blocks: usize,
    pub headings: usize,
    pub paragraphs: usize,
    pub list_items: usize,
    pub tables: usize,
    pub code_blocks: usize,
    pub links: usize,
    pub images: usize,
}

/// 转换结果。
#[derive(Debug, Clone, Serialize)]
pub struct DocConvertResult {
    /// 自动识别出的输入格式（"markdown" / "html"）
    pub detected_format: String,
    /// 实际用于解析的格式（用户显式选择时可能覆盖识别结果）
    pub input_format: String,
    pub stats: DocStats,
    pub warnings: Vec<String>,
    pub outputs: DocOutputs,
}

// ============================================================================
//  入口
// ============================================================================

/// 解析/渲染允许的最大嵌套深度：防止恶意或异常文档把递归栈打爆（tokio worker 栈约 2MB）。
const MAX_NESTING_DEPTH: usize = 128;

/// 把 `content`（Markdown 或 HTML）转换为各目标格式。
///
/// `input_format` 取 `auto` / `markdown` / `html`；无法解析或内容为空时返回中文错误。
pub fn convert(content: &str, input_format: &str) -> Result<DocConvertResult, String> {
    if content.trim().is_empty() {
        return Err("内容为空，请先输入 Markdown 或 HTML 文档".to_string());
    }

    let requested = InputFormat::parse(input_format);
    let detected = detect_format(content);
    let effective = match requested {
        InputFormat::Auto => detected,
        other => other,
    };

    let mut ctx = ConvertCtx::default();
    let document = match effective {
        InputFormat::Markdown => markdown_to_document(content, &mut ctx),
        InputFormat::Html => html_to_document(content, &mut ctx),
        InputFormat::Auto => unreachable!(),
    };

    if document.blocks.is_empty() {
        return Err("未能从输入中解析出可转换的内容，请检查文档格式是否正确".to_string());
    }

    let outputs = DocOutputs {
        markdown: render_markdown(&document),
        wiki: render_wiki(&document),
        storage: render_storage(&document),
        html: render_html(&document),
        plain_text: render_plain_text(&document),
    };

    let mut stats = collect_stats(content, &document);
    stats.words = outputs.plain_text.split_whitespace().count();

    if stats.images > 0 {
        ctx.warn(format!(
            "检测到 {} 张图片：飞书/Confluence 粘贴外链图片可能无法直接显示，建议先上传图片再插入引用。",
            stats.images
        ));
    }
    if requested != InputFormat::Auto && requested != detected {
        ctx.warn(format!(
            "内容看起来更像 {}，但已按你选择的「{}」解析；如结果异常请切换输入格式。",
            detected.label(),
            requested.label()
        ));
    }

    Ok(DocConvertResult {
        detected_format: detected.label().to_string(),
        input_format: effective.label().to_string(),
        stats,
        warnings: ctx.finish_warnings(),
        outputs,
    })
}

/// 简单启发式识别输入是 HTML 还是 Markdown。
fn detect_format(content: &str) -> InputFormat {
    let trimmed = content.trim_start_matches('\u{feff}').trim_start();
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("<!doctype") || lower.starts_with("<html") || lower.starts_with("<body") {
        return InputFormat::Html;
    }

    // 只在看起来像「标签开头」时统计 HTML 结构标签，避免把 Markdown 里的 `<` 误判成 HTML
    let html_tags = [
        "<p>",
        "<p ",
        "<div",
        "<section",
        "<article",
        "<header",
        "<footer",
        "<main",
        "<h1",
        "<h2",
        "<h3",
        "<h4",
        "<h5",
        "<h6",
        "<table",
        "<thead",
        "<tbody",
        "<tr",
        "<ul",
        "<ol",
        "<li",
        "<pre",
        "<blockquote",
        "<span",
        "<strong",
        "<b>",
        "<em",
        "<i>",
        "<a href",
        "<img",
        "<br",
        "<hr",
    ];
    let html_score = html_tags.iter().filter(|t| lower.contains(*t)).count();

    // Markdown 的块级特征
    let md_start = lower.starts_with("# ")
        || lower.starts_with("## ")
        || lower.starts_with("```")
        || lower.starts_with("- ")
        || lower.starts_with("* ")
        || lower.starts_with("> ");

    // 只有「以标签开头」才强判 HTML；正文里夹几个标签示例的 Markdown 不能整篇误判成 HTML。
    if trimmed.starts_with('<')
        && !lower.starts_with("<http")
        && (html_score >= 1 || lower.contains("</"))
    {
        // 以标签开头的片段（<p>…</p>、<div>…）按 HTML 处理
        InputFormat::Html
    } else if md_start {
        InputFormat::Markdown
    } else {
        InputFormat::Markdown
    }
}

// ============================================================================
//  转换上下文（告警 / 统计）
// ============================================================================

#[derive(Default)]
struct ConvertCtx {
    warnings: Vec<String>,
    ignored_tags: BTreeMap<String, usize>,
    styled_elements: usize,
    raw_html_blocks: usize,
    unsafe_urls: usize,
    data_images: usize,
    relative_urls: usize,
    merged_cells: usize,
    footnotes: usize,
}

impl ConvertCtx {
    fn warn(&mut self, message: impl Into<String>) {
        let message = message.into();
        if !self.warnings.iter().any(|w| w == &message) {
            self.warnings.push(message);
        }
    }

    fn ignore_tag(&mut self, tag: &str) {
        *self.ignored_tags.entry(tag.to_string()).or_insert(0) += 1;
    }

    fn finish_warnings(mut self) -> Vec<String> {
        if self.styled_elements > 0 {
            self.warn(format!(
                "已移除 {} 处内联样式（颜色/字体/间距等）：飞书与 Confluence 粘贴时会按自己的主题重排版。",
                self.styled_elements
            ));
        }
        if !self.ignored_tags.is_empty() {
            let total: usize = self.ignored_tags.values().sum();
            let detail = self
                .ignored_tags
                .iter()
                .map(|(tag, count)| format!("{}×{}", tag, count))
                .collect::<Vec<_>>()
                .join("、");
            self.warn(format!("已忽略 {} 个不支持的标签：{}", total, detail));
        }
        if self.raw_html_blocks > 0 {
            self.warn(format!(
                "Markdown 中包含 {} 处原始 HTML，已按语义解析并转换。",
                self.raw_html_blocks
            ));
        }
        if self.unsafe_urls > 0 {
            self.warn(format!(
                "已移除 {} 个不安全的链接地址（javascript:/vbscript: 等）。",
                self.unsafe_urls
            ));
        }
        if self.data_images > 0 {
            self.warn(format!(
                "已忽略 {} 张内嵌 data: 图片（base64 数据无法跨编辑器粘贴）。",
                self.data_images
            ));
        }
        if self.relative_urls > 0 {
            self.warn(format!(
                "含 {} 个相对链接/图片地址，粘贴到飞书或 Confluence 后可能失效，建议改为完整 URL。",
                self.relative_urls
            ));
        }
        if self.merged_cells > 0 {
            self.warn(format!(
                "表格中的 {} 处合并单元格（rowspan/colspan）已简化为普通单元格：飞书/Confluence 粘贴格式不支持合并。",
                self.merged_cells
            ));
        }
        if self.footnotes > 0 {
            self.warn("脚注已按普通文本处理（粘贴目标不支持交互式脚注）。".to_string());
        }
        self.warnings
    }
}

/// 归一化 URL：拒绝危险协议；图片额外拒绝 data:/blob:。
fn sanitize_url(raw: &str, is_image: bool, ctx: &mut ConvertCtx) -> Option<String> {
    // 先剔除控制字符（浏览器解析 URL 时会删掉 tab/换行，攻击者可借此绕过 javascript: 检测）
    let url: String = raw.trim().chars().filter(|c| !c.is_control()).collect();
    if url.is_empty() {
        return None;
    }
    let normalized: String = url
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect::<String>()
        .to_ascii_lowercase();
    if normalized.starts_with("javascript:") || normalized.starts_with("vbscript:") {
        ctx.unsafe_urls += 1;
        return None;
    }
    if normalized.starts_with("data:") || normalized.starts_with("blob:") {
        if is_image {
            ctx.data_images += 1;
        } else {
            ctx.unsafe_urls += 1;
        }
        return None;
    }
    if is_relative_url(&url) {
        ctx.relative_urls += 1;
    }
    Some(url)
}

fn is_relative_url(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    !(lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("mailto:")
        || lower.starts_with("tel:")
        || lower.starts_with("ftp://")
        || lower.starts_with("sms:")
        || lower.starts_with("//"))
}

/// 清洗代码块语言标识，避免把 `<`、空格等带进输出。
fn clean_language(raw: &str) -> Option<String> {
    let first = raw.split_whitespace().next().unwrap_or("");
    let cleaned: String = first
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '+' | '#' | '.'))
        .take(32)
        .collect();
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

// ============================================================================
//  Markdown 解析（pulldown-cmark 事件 → AST）
// ============================================================================

fn markdown_to_document(content: &str, ctx: &mut ConvertCtx) -> Document {
    let content = strip_frontmatter(content, ctx);
    let options = Options::ENABLE_TABLES
        | Options::ENABLE_STRIKETHROUGH
        | Options::ENABLE_TASKLISTS
        | Options::ENABLE_FOOTNOTES;
    let events: Vec<Event<'_>> = Parser::new_ext(content, options).collect();
    let mut parser = MdParser {
        events,
        pos: 0,
        depth: 0,
        ctx,
    };
    Document {
        blocks: parser.parse_blocks(Stop::TopLevel),
    }
}

/// 去掉开头的 YAML frontmatter（`---` 包裹的元数据）。
///
/// 注意要保守：很多笔记用 `---` 作为普通分隔线，不能把正文误当元数据吞掉。
/// 仅当同时满足下列条件时才认为是 frontmatter：
/// 1. 首行是 `---`，且第一行非空内容看起来像 YAML（含 `:` / 以 `- ` 或 `#` 开头）；
/// 2. 结束标记在开头 100 行以内，且独占一行。
fn strip_frontmatter<'a>(content: &'a str, ctx: &mut ConvertCtx) -> &'a str {
    let text = content.trim_start_matches('\u{feff}');
    if !(text.starts_with("---\n") || text.starts_with("---\r\n")) {
        return text;
    }
    let mut offset = text.find('\n').map(|index| index + 1).unwrap_or(text.len());
    let mut first_content: Option<&str> = None;
    let mut line_no = 0usize;
    for line in text[offset..].split_inclusive('\n') {
        line_no += 1;
        if line_no > 100 {
            return text;
        }
        let marker = line.trim_end_matches(['\r', '\n']);
        if marker == "---" || marker == "..." {
            let looks_like_yaml = first_content
                .map(|line| {
                    let line = line.trim();
                    !line.is_empty()
                        && (line.contains(':') || line.starts_with("- ") || line.starts_with('#'))
                })
                .unwrap_or(false);
            if !looks_like_yaml {
                return text;
            }
            ctx.warn("已忽略文档开头的 YAML frontmatter 元数据。".to_string());
            return &text[offset + line.len()..];
        }
        if first_content.is_none() && !marker.trim().is_empty() {
            first_content = Some(marker);
        }
        offset += line.len();
    }
    text
}

/// 解析块级内容时的停止条件。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stop {
    TopLevel,
    BlockQuote,
    Item,
    FootnoteDefinition,
    DefinitionList,
}

fn stop_matches(stop: Stop, end: &TagEnd) -> bool {
    matches!(
        (stop, end),
        (Stop::BlockQuote, TagEnd::BlockQuote(_))
            | (Stop::Item, TagEnd::Item)
            | (Stop::FootnoteDefinition, TagEnd::FootnoteDefinition)
            | (Stop::DefinitionList, TagEnd::DefinitionList)
    )
}

/// 判断事件结束标签是否与期望变体一致（忽略内部字段差异）。
fn end_is(end: &TagEnd, expected: &TagEnd) -> bool {
    std::mem::discriminant(end) == std::mem::discriminant(expected)
}

/// 行内事件（可出现在紧凑列表项里、没有 Paragraph 包裹）。
fn is_inline_event(event: &Event<'_>) -> bool {
    matches!(
        event,
        Event::Text(_)
            | Event::Code(_)
            | Event::InlineMath(_)
            | Event::DisplayMath(_)
            | Event::SoftBreak
            | Event::HardBreak
            | Event::InlineHtml(_)
            | Event::FootnoteReference(_)
            | Event::TaskListMarker(_)
            | Event::Start(Tag::Emphasis)
            | Event::Start(Tag::Strong)
            | Event::Start(Tag::Strikethrough)
            | Event::Start(Tag::Superscript)
            | Event::Start(Tag::Subscript)
            | Event::Start(Tag::Link { .. })
            | Event::Start(Tag::Image { .. })
    )
}

struct MdParser<'e, 'c> {
    events: Vec<Event<'e>>,
    pos: usize,
    depth: usize,
    ctx: &'c mut ConvertCtx,
}

impl<'e, 'c> MdParser<'e, 'c> {
    fn peek(&self) -> Option<Event<'e>> {
        self.events.get(self.pos).cloned()
    }

    fn parse_blocks(&mut self, stop: Stop) -> Vec<Block> {
        if self.depth >= MAX_NESTING_DEPTH {
            self.ctx
                .warn("文档嵌套层级过深，超出部分已忽略。".to_string());
            return Vec::new();
        }
        self.depth += 1;
        let blocks = self.parse_blocks_inner(stop);
        self.depth -= 1;
        blocks
    }

    fn parse_blocks_inner(&mut self, stop: Stop) -> Vec<Block> {
        let mut blocks = Vec::new();
        loop {
            match self.peek() {
                None => break,
                Some(Event::End(end)) => {
                    self.pos += 1;
                    if stop_matches(stop, &end) {
                        break;
                    }
                    // 不属于本层的结束标签：容错跳过
                }
                Some(event) => {
                    // 紧凑列表（tight list）里 pulldown-cmark 不发出 Paragraph 包裹事件，
                    // 行内事件直接出现在 Item 层；这里聚合成一个段落，否则粗体/链接/图片会丢。
                    if stop == Stop::Item && is_inline_event(&event) {
                        let mut content = self.parse_tight_inline();
                        normalize_inlines(&mut content);
                        if !content.is_empty() {
                            blocks.push(Block::Paragraph(content));
                        }
                    } else {
                        self.parse_block_event(event, &mut blocks);
                    }
                }
            }
        }
        blocks
    }

    /// 收集紧凑列表项顶部连续的、无 Paragraph 包裹的行内事件。
    ///
    /// 做法：先按行内标签配对扫描出这一段事件区间（遇到块级开始或 End(Item) 停止），
    /// 再把区间交给一个临时解析器解析成 Vec<Inline>，避免与外层块解析状态互相干扰。
    fn parse_tight_inline(&mut self) -> Vec<Inline> {
        let start = self.pos;
        let mut end = start;
        let mut depth = 0usize;
        while end < self.events.len() {
            let event = &self.events[end];
            match event {
                Event::End(_) => {
                    if depth == 0 {
                        break;
                    }
                    depth -= 1;
                    end += 1;
                }
                _ if is_inline_event(event) => {
                    if matches!(event, Event::Start(_)) {
                        depth += 1;
                    }
                    end += 1;
                }
                _ => break,
            }
        }
        if end == start {
            return Vec::new();
        }
        let events: Vec<Event<'e>> = self.events[start..end].to_vec();
        self.pos = end;
        let depth = self.depth + 1;
        let mut sub = MdParser {
            events,
            pos: 0,
            depth,
            ctx: &mut *self.ctx,
        };
        sub.parse_inlines(TagEnd::Item)
    }

    fn parse_block_event(&mut self, event: Event<'e>, blocks: &mut Vec<Block>) {
        match event {
            Event::Start(Tag::Paragraph) => {
                self.pos += 1;
                let content = self.parse_inlines(TagEnd::Paragraph);
                blocks.push(Block::Paragraph(content));
            }
            Event::Start(Tag::Heading { level, .. }) => {
                self.pos += 1;
                let content = self.parse_inlines(TagEnd::Heading(level));
                blocks.push(Block::Heading {
                    level: heading_level(level),
                    content,
                });
            }
            Event::Start(Tag::BlockQuote(_)) => {
                self.pos += 1;
                blocks.push(Block::BlockQuote(self.parse_blocks(Stop::BlockQuote)));
            }
            Event::Start(Tag::CodeBlock(kind)) => {
                self.pos += 1;
                blocks.push(self.parse_code_block(kind));
            }
            Event::Start(Tag::List(start)) => {
                self.pos += 1;
                blocks.push(self.parse_list(start));
            }
            Event::Start(Tag::Table(alignments)) => {
                self.pos += 1;
                blocks.push(self.parse_table(alignments));
            }
            Event::Start(Tag::FootnoteDefinition(name)) => {
                self.pos += 1;
                self.ctx.footnotes += 1;
                let mut inner = self.parse_blocks(Stop::FootnoteDefinition);
                if let Some(Block::Paragraph(inlines)) = inner.first_mut() {
                    inlines.insert(0, Inline::Text(format!("[^{}] ", name)));
                }
                blocks.extend(inner);
            }
            Event::Start(Tag::DefinitionList) => {
                self.pos += 1;
                blocks.extend(self.parse_blocks(Stop::DefinitionList));
            }
            Event::Start(Tag::DefinitionListTitle) => {
                self.pos += 1;
                let content = self.parse_inlines(TagEnd::DefinitionListTitle);
                blocks.push(Block::Paragraph(vec![Inline::Strong(content)]));
            }
            Event::Start(Tag::DefinitionListDefinition) => {
                self.pos += 1;
                blocks.extend(self.parse_blocks(Stop::DefinitionList));
            }
            Event::Start(Tag::HtmlBlock) => {
                self.pos += 1;
                let mut html = String::new();
                loop {
                    match self.peek() {
                        Some(Event::Html(text)) | Some(Event::Text(text)) => {
                            html.push_str(&text);
                            self.pos += 1;
                        }
                        Some(Event::End(TagEnd::HtmlBlock)) => {
                            self.pos += 1;
                            break;
                        }
                        Some(_) => self.pos += 1,
                        None => break,
                    }
                }
                self.ctx.raw_html_blocks += 1;
                blocks.extend(fragment_blocks(self.ctx, &html));
            }
            Event::Html(html) | Event::InlineHtml(html) => {
                self.pos += 1;
                self.ctx.raw_html_blocks += 1;
                blocks.extend(fragment_blocks(self.ctx, &html));
            }
            Event::Rule => {
                self.pos += 1;
                blocks.push(Block::Rule);
            }
            Event::Text(text) => {
                self.pos += 1;
                blocks.push(Block::Paragraph(vec![Inline::Text(text.into_string())]));
            }
            Event::SoftBreak | Event::HardBreak => self.pos += 1,
            _ => self.pos += 1,
        }
    }

    fn parse_code_block(&mut self, kind: CodeBlockKind<'_>) -> Block {
        let language = match kind {
            CodeBlockKind::Fenced(info) => clean_language(&info),
            CodeBlockKind::Indented => None,
        };
        let mut code = String::new();
        loop {
            match self.peek() {
                Some(Event::Text(text)) => {
                    code.push_str(&text);
                    self.pos += 1;
                }
                Some(Event::End(TagEnd::CodeBlock)) => {
                    self.pos += 1;
                    break;
                }
                Some(_) => self.pos += 1,
                None => break,
            }
        }
        // pulldown-cmark 的代码文本带结尾换行；去掉一个，便于各渲染器统一格式
        if code.ends_with('\n') {
            code.pop();
            if code.ends_with('\r') {
                code.pop();
            }
        }
        Block::CodeBlock { language, code }
    }

    fn parse_list(&mut self, start: Option<u64>) -> Block {
        let mut items = Vec::new();
        loop {
            match self.peek() {
                Some(Event::Start(Tag::Item)) => {
                    self.pos += 1;
                    // 任务列表的勾选框事件可能出现在段落之前，也可能出现在段落内部，两处都兜住
                    let mut checkbox = None;
                    if let Some(Event::TaskListMarker(checked)) = self.peek() {
                        checkbox = Some(checked);
                        self.pos += 1;
                    }
                    let mut blocks = self.parse_blocks(Stop::Item);
                    let paragraph_marker = take_task_marker(&mut blocks);
                    if checkbox.is_none() {
                        checkbox = paragraph_marker;
                    }
                    items.push(ListItem { blocks, checkbox });
                }
                Some(Event::End(TagEnd::List(_))) => {
                    self.pos += 1;
                    break;
                }
                Some(_) => self.pos += 1,
                None => break,
            }
        }
        Block::List {
            ordered: start.is_some(),
            start: start.unwrap_or(1),
            items,
        }
    }

    fn parse_table(&mut self, alignments: Vec<Alignment>) -> Block {
        let mut header: Vec<Vec<Inline>> = Vec::new();
        let mut rows: Vec<Vec<Vec<Inline>>> = Vec::new();
        let mut current_row: Option<Vec<Vec<Inline>>> = None;
        let mut in_head = false;
        loop {
            match self.peek() {
                Some(Event::Start(Tag::TableHead)) => {
                    in_head = true;
                    // 有些版本把表头单元格直接挂在 TableHead 下（没有 TableRow）
                    if current_row.is_none() {
                        current_row = Some(Vec::new());
                    }
                    self.pos += 1;
                }
                Some(Event::End(TagEnd::TableHead)) => {
                    if let Some(row) = current_row.take() {
                        if header.is_empty() {
                            header = row;
                        } else {
                            rows.push(row);
                        }
                    }
                    in_head = false;
                    self.pos += 1;
                }
                Some(Event::Start(Tag::TableRow)) => {
                    if current_row.is_none() {
                        current_row = Some(Vec::new());
                    }
                    self.pos += 1;
                }
                Some(Event::End(TagEnd::TableRow)) => {
                    if let Some(row) = current_row.take() {
                        if in_head && header.is_empty() {
                            header = row;
                        } else {
                            rows.push(row);
                        }
                    }
                    self.pos += 1;
                }
                Some(Event::Start(Tag::TableCell)) => {
                    self.pos += 1;
                    let cell = self.parse_inlines(TagEnd::TableCell);
                    if let Some(row) = current_row.as_mut() {
                        row.push(cell);
                    }
                }
                Some(Event::End(TagEnd::Table)) => {
                    self.pos += 1;
                    break;
                }
                Some(_) => self.pos += 1,
                None => break,
            }
        }
        Block::Table {
            alignments: alignments.into_iter().map(map_alignment).collect(),
            header,
            rows,
        }
    }

    fn parse_inlines(&mut self, expected_end: TagEnd) -> Vec<Inline> {
        if self.depth >= MAX_NESTING_DEPTH {
            self.ctx
                .warn("行内嵌套层级过深，超出部分已忽略。".to_string());
            // 跳过剩余事件直到匹配的结束标签，保证外层状态不错位
            while let Some(event) = self.peek() {
                self.pos += 1;
                if let Event::End(end) = event {
                    if end_is(&end, &expected_end) {
                        break;
                    }
                }
            }
            return Vec::new();
        }
        self.depth += 1;
        let mut inlines = Vec::new();
        loop {
            match self.peek() {
                None => break,
                Some(Event::End(end)) => {
                    self.pos += 1;
                    if end_is(&end, &expected_end) {
                        break;
                    }
                }
                Some(Event::Start(Tag::Emphasis)) => {
                    self.pos += 1;
                    inlines.push(Inline::Emphasis(self.parse_inlines(TagEnd::Emphasis)));
                }
                Some(Event::Start(Tag::Strong)) => {
                    self.pos += 1;
                    inlines.push(Inline::Strong(self.parse_inlines(TagEnd::Strong)));
                }
                Some(Event::Start(Tag::Strikethrough)) => {
                    self.pos += 1;
                    inlines.push(Inline::Strikethrough(
                        self.parse_inlines(TagEnd::Strikethrough),
                    ));
                }
                Some(Event::Start(Tag::Superscript)) => {
                    self.pos += 1;
                    inlines.extend(self.parse_inlines(TagEnd::Superscript));
                }
                Some(Event::Start(Tag::Subscript)) => {
                    self.pos += 1;
                    inlines.extend(self.parse_inlines(TagEnd::Subscript));
                }
                Some(Event::Start(Tag::Link {
                    dest_url, title, ..
                })) => {
                    self.pos += 1;
                    let content = self.parse_inlines(TagEnd::Link);
                    let url = sanitize_url(&dest_url, false, self.ctx).unwrap_or_default();
                    inlines.push(Inline::Link {
                        url,
                        title: title.into_string(),
                        content,
                    });
                }
                Some(Event::Start(Tag::Image {
                    dest_url, title, ..
                })) => {
                    self.pos += 1;
                    let alt_inlines = self.parse_inlines(TagEnd::Image);
                    let alt = inline_plain(&alt_inlines);
                    match sanitize_url(&dest_url, true, self.ctx) {
                        Some(url) => inlines.push(Inline::Image {
                            url,
                            title: title.into_string(),
                            alt,
                        }),
                        None => {
                            if !alt.is_empty() {
                                inlines.push(Inline::Text(format!("[图片: {}]", alt)));
                            }
                        }
                    }
                }
                Some(Event::Code(code)) => {
                    self.pos += 1;
                    inlines.push(Inline::Code(code.into_string()));
                }
                Some(Event::Text(text)) => {
                    self.pos += 1;
                    inlines.push(Inline::Text(text.into_string()));
                }
                Some(Event::InlineHtml(html)) | Some(Event::Html(html)) => {
                    self.pos += 1;
                    self.ctx.raw_html_blocks += 1;
                    inlines.extend(fragment_inlines(self.ctx, &html));
                }
                Some(Event::FootnoteReference(name)) => {
                    self.pos += 1;
                    self.ctx.footnotes += 1;
                    inlines.push(Inline::Text(format!("[^{}]", name)));
                }
                Some(Event::SoftBreak) => {
                    self.pos += 1;
                    inlines.push(Inline::SoftBreak);
                }
                Some(Event::HardBreak) => {
                    self.pos += 1;
                    inlines.push(Inline::HardBreak);
                }
                Some(Event::TaskListMarker(checked)) => {
                    self.pos += 1;
                    inlines.push(Inline::TaskMarker(checked));
                }
                Some(_) => self.pos += 1,
            }
        }
        self.depth -= 1;
        inlines
    }
}

fn heading_level(level: HeadingLevel) -> u8 {
    match level {
        HeadingLevel::H1 => 1,
        HeadingLevel::H2 => 2,
        HeadingLevel::H3 => 3,
        HeadingLevel::H4 => 4,
        HeadingLevel::H5 => 5,
        HeadingLevel::H6 => 6,
    }
}

fn map_alignment(alignment: Alignment) -> Align {
    match alignment {
        Alignment::None => Align::None,
        Alignment::Left => Align::Left,
        Alignment::Center => Align::Center,
        Alignment::Right => Align::Right,
    }
}

/// 从列表项块中取出任务标记，返回是否勾选。
fn take_task_marker(blocks: &mut [Block]) -> Option<bool> {
    for block in blocks.iter_mut() {
        match block {
            Block::Paragraph(inlines) => {
                let found = inlines
                    .iter()
                    .position(|i| matches!(i, Inline::TaskMarker(_)));
                if let Some(index) = found {
                    let checked = match inlines.remove(index) {
                        Inline::TaskMarker(checked) => checked,
                        _ => false,
                    };
                    normalize_inlines(inlines);
                    return Some(checked);
                }
                // 只检查第一个段落
                return None;
            }
            Block::BlockQuote(inner) => {
                if let Some(checked) = take_task_marker(inner) {
                    return Some(checked);
                }
            }
            _ => {}
        }
        if !matches!(block, Block::Paragraph(_)) {
            break;
        }
    }
    None
}

// ============================================================================
//  HTML 解析（scraper DOM → AST）
// ============================================================================

fn html_to_document(html: &str, ctx: &mut ConvertCtx) -> Document {
    let parsed = Html::parse_document(html);
    let root = find_body(parsed.tree.root()).unwrap_or_else(|| parsed.tree.root());
    let mut converter = HtmlConverter { ctx, depth: 0 };
    Document {
        blocks: converter.blocks_from_children(root),
    }
}

fn fragment_blocks(ctx: &mut ConvertCtx, html: &str) -> Vec<Block> {
    let parsed = Html::parse_fragment(html);
    let mut converter = HtmlConverter { ctx, depth: 0 };
    converter.blocks_from_children(parsed.tree.root())
}

fn fragment_inlines(ctx: &mut ConvertCtx, html: &str) -> Vec<Inline> {
    let parsed = Html::parse_fragment(html);
    let mut converter = HtmlConverter { ctx, depth: 0 };
    let mut inlines = converter.inlines_from_children(parsed.tree.root());
    normalize_inlines(&mut inlines);
    inlines
}

/// 迭代查找 body，避免深层嵌套 HTML 在递归搜索时爆栈。
fn find_body<'a>(root: NodeRef<'a, Node>) -> Option<NodeRef<'a, Node>> {
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        for child in node.children() {
            if let Node::Element(el) = child.value() {
                if el.name().eq_ignore_ascii_case("body") {
                    return Some(child);
                }
            }
            stack.push(child);
        }
    }
    None
}

struct HtmlConverter<'c> {
    ctx: &'c mut ConvertCtx,
    depth: usize,
}

impl HtmlConverter<'_> {
    /// 进入一层 DOM 递归；超过深度上限时告警并返回 false（调用方直接跳过该子树）。
    fn enter(&mut self) -> bool {
        self.depth += 1;
        if self.depth > MAX_NESTING_DEPTH {
            self.depth -= 1;
            self.ctx
                .warn("HTML 嵌套层级过深，超出部分已忽略。".to_string());
            false
        } else {
            true
        }
    }

    fn leave(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    /// 遍历一个节点的子节点，块级元素落成 Block，行内内容聚合成段落。
    fn blocks_from_children(&mut self, parent: NodeRef<'_, Node>) -> Vec<Block> {
        if !self.enter() {
            return Vec::new();
        }
        let blocks = self.blocks_from_children_inner(parent);
        self.leave();
        blocks
    }

    fn blocks_from_children_inner(&mut self, parent: NodeRef<'_, Node>) -> Vec<Block> {
        let mut blocks = Vec::new();
        let mut pending: Vec<Inline> = Vec::new();
        for child in parent.children() {
            self.consume_block_node(child, &mut blocks, &mut pending);
        }
        self.flush_paragraph(&mut blocks, &mut pending);
        blocks
    }

    fn flush_paragraph(&mut self, blocks: &mut Vec<Block>, pending: &mut Vec<Inline>) {
        if pending.is_empty() {
            return;
        }
        let mut inlines = std::mem::take(pending);
        normalize_inlines(&mut inlines);
        if !inlines.is_empty() {
            blocks.push(Block::Paragraph(inlines));
        }
    }

    fn consume_block_node(
        &mut self,
        node: NodeRef<'_, Node>,
        blocks: &mut Vec<Block>,
        pending: &mut Vec<Inline>,
    ) {
        match node.value() {
            Node::Text(text) => {
                let raw = text.text.to_string();
                if raw.trim().is_empty() {
                    if !pending.is_empty() {
                        pending.push(Inline::Text(" ".to_string()));
                    }
                } else {
                    pending.push(Inline::Text(normalize_html_text(&raw)));
                }
            }
            Node::Element(el) => {
                let tag = el.name().to_ascii_lowercase();
                if ignored_tag(&tag) {
                    self.ctx.ignore_tag(&tag);
                    return;
                }
                if tag == "br" {
                    pending.push(Inline::HardBreak);
                    return;
                }
                if tag == "input" {
                    self.consume_input(el, pending);
                    return;
                }
                if let Some(style) = el.attr("style") {
                    if !style.trim().is_empty() {
                        self.ctx.styled_elements += 1;
                    }
                }
                if is_block_tag(&tag) {
                    self.flush_paragraph(blocks, pending);
                    self.block_element(&tag, el, node, blocks);
                } else {
                    let inlines = self.inlines_from_element(&tag, el, node);
                    pending.extend(inlines);
                }
            }
            _ => {}
        }
    }

    fn block_element(
        &mut self,
        tag: &str,
        el: &Element,
        node: NodeRef<'_, Node>,
        blocks: &mut Vec<Block>,
    ) {
        match tag {
            "p" => {
                let inlines = self.inlines_from_children(node);
                if !inlines.is_empty() {
                    blocks.push(Block::Paragraph(inlines));
                }
            }
            "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => {
                let inlines = self.inlines_from_children(node);
                if !inlines.is_empty() {
                    let level = tag[1..].parse::<u8>().unwrap_or(1).clamp(1, 6);
                    blocks.push(Block::Heading {
                        level,
                        content: inlines,
                    });
                }
            }
            "pre" => {
                let block = self.pre_code_block(el, node);
                if let Block::CodeBlock { code, .. } = &block {
                    if !code.trim().is_empty() {
                        blocks.push(block);
                    }
                }
            }
            "blockquote" => {
                let inner = self.blocks_from_children(node);
                if !inner.is_empty() {
                    blocks.push(Block::BlockQuote(inner));
                }
            }
            "ul" | "ol" => {
                if let Some(list) = self.list_from_node(tag == "ol", el, node) {
                    blocks.push(list);
                }
            }
            "table" => {
                if let Some(table) = self.table_from_node(node) {
                    blocks.push(table);
                }
            }
            "hr" => blocks.push(Block::Rule),
            "dl" => self.definition_list(node, blocks),
            "img" => {
                if let Some(inline) = self.image_inline(el) {
                    blocks.push(Block::Paragraph(vec![inline]));
                }
            }
            "body" | "html" | "div" | "section" | "article" | "main" | "header" | "footer"
            | "aside" | "nav" | "center" | "figure" | "figcaption" | "details" | "summary"
            | "address" | "fieldset" | "legend" | "dialog" | "hgroup" | "menu" | "search"
            | "form" | "li" | "tr" | "td" | "th" | "thead" | "tbody" | "tfoot" | "caption"
            | "dt" | "dd" => {
                blocks.extend(self.blocks_from_children(node));
            }
            _ => {
                blocks.extend(self.blocks_from_children(node));
            }
        }
    }

    fn definition_list(&mut self, node: NodeRef<'_, Node>, blocks: &mut Vec<Block>) {
        for child in node.children() {
            if let Node::Element(el) = child.value() {
                let tag = el.name().to_ascii_lowercase();
                let inlines = self.inlines_from_children(child);
                if inlines.is_empty() {
                    continue;
                }
                match tag.as_str() {
                    "dt" => blocks.push(Block::Paragraph(vec![Inline::Strong(inlines)])),
                    "dd" => blocks.push(Block::Paragraph(inlines)),
                    _ => blocks.extend(self.blocks_from_children(child)),
                }
            }
        }
    }

    fn list_from_node(
        &mut self,
        ordered: bool,
        el: &Element,
        node: NodeRef<'_, Node>,
    ) -> Option<Block> {
        let mut items = Vec::new();
        for child in node.children() {
            if let Node::Element(child_el) = child.value() {
                let tag = child_el.name().to_ascii_lowercase();
                if tag == "li" {
                    let mut item_blocks = self.blocks_from_children(child);
                    let checkbox = take_task_marker(&mut item_blocks);
                    items.push(ListItem {
                        blocks: item_blocks,
                        checkbox,
                    });
                } else if tag == "ul" || tag == "ol" {
                    // 非法结构：列表直接嵌套列表时容错处理
                    if let Some(list) = self.list_from_node(tag == "ol", child_el, child) {
                        items.push(ListItem {
                            blocks: vec![list],
                            checkbox: None,
                        });
                    }
                }
            }
        }
        if items.is_empty() {
            return None;
        }
        let start = el
            .attr("start")
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(1);
        Some(Block::List {
            ordered,
            start,
            items,
        })
    }

    fn table_from_node(&mut self, node: NodeRef<'_, Node>) -> Option<Block> {
        let mut rows = Vec::new();
        collect_table_rows(self, node, &mut rows);
        if rows.is_empty() {
            return None;
        }
        let header_row = rows.remove(0);
        let header = header_row.cells;
        let alignments = header_row.alignments;
        if !header_row.is_header {
            self.ctx.warn(
                "表格没有表头，已把第一行作为表头（Markdown/飞书表格必须有表头）。".to_string(),
            );
        }
        Some(Block::Table {
            alignments,
            header,
            rows: rows.into_iter().map(|row| row.cells).collect(),
        })
    }

    fn pre_code_block(&mut self, el: &Element, node: NodeRef<'_, Node>) -> Block {
        let mut language = detect_language(el);
        if language.is_none() {
            for child in node.children() {
                if let Node::Element(child_el) = child.value() {
                    if child_el.name().eq_ignore_ascii_case("code") {
                        language = detect_language(child_el);
                        break;
                    }
                }
            }
        }
        let mut code = collect_raw_text(node);
        code = code.replace("\r\n", "\n").replace('\r', "\n");
        if let Some(stripped) = code.strip_prefix('\n') {
            code = stripped.to_string();
        }
        let code = code.trim_end_matches('\n').to_string();
        Block::CodeBlock { language, code }
    }

    fn inlines_from_children(&mut self, parent: NodeRef<'_, Node>) -> Vec<Inline> {
        if !self.enter() {
            return Vec::new();
        }
        let inlines = self.inlines_from_children_inner(parent);
        self.leave();
        inlines
    }

    fn inlines_from_children_inner(&mut self, parent: NodeRef<'_, Node>) -> Vec<Inline> {
        let mut inlines = Vec::new();
        for child in parent.children() {
            self.consume_inline_node(child, &mut inlines);
        }
        normalize_inlines(&mut inlines);
        inlines
    }

    fn consume_inline_node(&mut self, node: NodeRef<'_, Node>, inlines: &mut Vec<Inline>) {
        match node.value() {
            Node::Text(text) => {
                let normalized = normalize_html_text(&text.text.to_string());
                if !normalized.is_empty() {
                    inlines.push(Inline::Text(normalized));
                }
            }
            Node::Element(el) => {
                let tag = el.name().to_ascii_lowercase();
                if ignored_tag(&tag) {
                    self.ctx.ignore_tag(&tag);
                    return;
                }
                if tag == "br" {
                    inlines.push(Inline::HardBreak);
                    return;
                }
                if tag == "input" {
                    self.consume_input(el, inlines);
                    return;
                }
                if let Some(attr) = el.attr("style") {
                    if !attr.trim().is_empty() {
                        self.ctx.styled_elements += 1;
                    }
                }
                if is_block_tag(&tag) {
                    // 块级元素出现在行内位置：展开为行内内容，避免整段丢失
                    let inner = self.inlines_from_children(node);
                    inlines.extend(inner);
                } else {
                    let inner = self.inlines_from_element(&tag, el, node);
                    inlines.extend(inner);
                }
            }
            _ => {}
        }
    }

    fn inlines_from_element(
        &mut self,
        tag: &str,
        el: &Element,
        node: NodeRef<'_, Node>,
    ) -> Vec<Inline> {
        match tag {
            "strong" | "b" => vec![Inline::Strong(self.inlines_from_children(node))],
            "em" | "i" | "cite" | "dfn" => vec![Inline::Emphasis(self.inlines_from_children(node))],
            "del" | "s" | "strike" => {
                vec![Inline::Strikethrough(self.inlines_from_children(node))]
            }
            "code" | "kbd" | "samp" | "tt" | "var" => {
                let text = collapse_whitespace(&collect_raw_text(node));
                let text = text.trim().to_string();
                if text.is_empty() {
                    Vec::new()
                } else {
                    vec![Inline::Code(text)]
                }
            }
            "a" => {
                let content = self.inlines_from_children(node);
                let href = match el.attr("href") {
                    Some(href) => sanitize_url(href, false, self.ctx),
                    None => None,
                };
                match href {
                    Some(url) => vec![Inline::Link {
                        url,
                        title: el.attr("title").unwrap_or("").trim().to_string(),
                        content,
                    }],
                    None => content,
                }
            }
            "img" => match self.image_inline(el) {
                Some(image) => vec![image],
                None => Vec::new(),
            },
            "sup" | "sub" => self.inlines_from_children(node),
            "input" => {
                let mut inner = Vec::new();
                self.consume_input(el, &mut inner);
                inner
            }
            _ => self.inlines_from_children(node),
        }
    }

    fn image_inline(&mut self, el: &Element) -> Option<Inline> {
        let src = el.attr("src")?;
        let url = sanitize_url(src, true, self.ctx)?;
        Some(Inline::Image {
            url,
            title: el.attr("title").unwrap_or("").trim().to_string(),
            alt: el.attr("alt").unwrap_or("").trim().to_string(),
        })
    }

    fn consume_input(&mut self, el: &Element, inlines: &mut Vec<Inline>) {
        let is_checkbox = el
            .attr("type")
            .map(|t| t.eq_ignore_ascii_case("checkbox"))
            .unwrap_or(false);
        if is_checkbox {
            let checked = el.attr("checked").is_some();
            inlines.push(Inline::TaskMarker(checked));
        } else {
            self.ctx.ignore_tag("input");
        }
    }
}

struct TableRow {
    cells: Vec<Vec<Inline>>,
    alignments: Vec<Align>,
    is_header: bool,
}

fn collect_table_rows(
    converter: &mut HtmlConverter<'_>,
    node: NodeRef<'_, Node>,
    rows: &mut Vec<TableRow>,
) {
    for child in node.children() {
        if let Node::Element(el) = child.value() {
            let tag = el.name().to_ascii_lowercase();
            match tag.as_str() {
                "tr" => {
                    let mut cells = Vec::new();
                    let mut alignments = Vec::new();
                    let mut is_header = false;
                    for cell in child.children() {
                        if let Node::Element(cell_el) = cell.value() {
                            let cell_tag = cell_el.name().to_ascii_lowercase();
                            if cell_tag == "th" || cell_tag == "td" {
                                if cell_tag == "th" {
                                    is_header = true;
                                }
                                if cell_el.attr("rowspan").is_some()
                                    || cell_el.attr("colspan").is_some()
                                {
                                    converter.ctx.merged_cells += 1;
                                }
                                cells.push(converter.inlines_from_children(cell));
                                alignments.push(cell_alignment(cell_el));
                            }
                        }
                    }
                    if !cells.is_empty() {
                        rows.push(TableRow {
                            cells,
                            alignments,
                            is_header,
                        });
                    }
                }
                "table" => {
                    // 嵌套表格：忽略，不把内层表格的行并进外层
                    converter
                        .ctx
                        .warn("嵌套表格已简化为外层表格内容。".to_string());
                }
                "caption" => {
                    converter
                        .ctx
                        .warn("表格标题（caption）已忽略。".to_string());
                }
                _ => collect_table_rows(converter, child, rows),
            }
        }
    }
}

fn cell_alignment(el: &Element) -> Align {
    if let Some(align) = el.attr("align") {
        return parse_alignment(align);
    }
    if let Some(style) = el.attr("style") {
        for part in style.split(';') {
            let lower = part.trim().to_ascii_lowercase();
            if let Some(value) = lower.strip_prefix("text-align:") {
                return parse_alignment(value.trim());
            }
        }
    }
    Align::None
}

fn parse_alignment(value: &str) -> Align {
    match value.trim().to_ascii_lowercase().as_str() {
        "left" => Align::Left,
        "center" | "middle" => Align::Center,
        "right" => Align::Right,
        _ => Align::None,
    }
}

fn detect_language(el: &Element) -> Option<String> {
    for attr in ["data-lang", "data-language"] {
        if let Some(value) = el.attr(attr) {
            if let Some(lang) = clean_language(value) {
                return Some(lang);
            }
        }
    }
    for class in el.classes() {
        let lower = class.to_ascii_lowercase();
        for prefix in ["language-", "lang-", "brush:"] {
            if let Some(rest) = lower.strip_prefix(prefix) {
                if let Some(lang) = clean_language(rest) {
                    return Some(lang);
                }
            }
        }
    }
    None
}

/// 递归收集文本内容（保留换行；`<br>` 视为换行）。用显式栈避免深层嵌套爆栈。
fn collect_raw_text(node: NodeRef<'_, Node>) -> String {
    let mut out = String::new();
    let mut stack: Vec<NodeRef<'_, Node>> = node.children().collect();
    stack.reverse();
    while let Some(current) = stack.pop() {
        match current.value() {
            Node::Text(text) => out.push_str(&text.text.to_string()),
            Node::Element(el) => {
                if el.name().eq_ignore_ascii_case("br") {
                    out.push('\n');
                } else {
                    let mut children: Vec<NodeRef<'_, Node>> = current.children().collect();
                    children.reverse();
                    stack.extend(children);
                }
            }
            _ => {}
        }
    }
    out
}

fn ignored_tag(tag: &str) -> bool {
    matches!(
        tag,
        "script"
            | "style"
            | "head"
            | "meta"
            | "link"
            | "title"
            | "base"
            | "noscript"
            | "template"
            | "iframe"
            | "frame"
            | "frameset"
            | "noframes"
            | "object"
            | "embed"
            | "applet"
            | "param"
            | "canvas"
            | "svg"
            | "math"
            | "video"
            | "audio"
            | "source"
            | "track"
            | "select"
            | "option"
            | "optgroup"
            | "textarea"
            | "button"
            | "datalist"
            | "output"
            | "progress"
            | "meter"
            | "map"
            | "area"
            | "col"
            | "colgroup"
            | "wbr"
            | "basefont"
            | "bgsound"
            | "marquee"
    )
}

fn is_block_tag(tag: &str) -> bool {
    matches!(
        tag,
        "p" | "div"
            | "section"
            | "article"
            | "main"
            | "header"
            | "footer"
            | "aside"
            | "nav"
            | "blockquote"
            | "pre"
            | "ul"
            | "ol"
            | "li"
            | "table"
            | "thead"
            | "tbody"
            | "tfoot"
            | "tr"
            | "td"
            | "th"
            | "caption"
            | "hr"
            | "h1"
            | "h2"
            | "h3"
            | "h4"
            | "h5"
            | "h6"
            | "dl"
            | "dt"
            | "dd"
            | "figure"
            | "figcaption"
            | "details"
            | "summary"
            | "address"
            | "center"
            | "fieldset"
            | "legend"
            | "form"
            | "body"
            | "html"
            | "dialog"
            | "hgroup"
            | "menu"
            | "search"
    )
}

/// 合并相邻文本、压缩空白、去掉段落首尾空白。
fn normalize_inlines(inlines: &mut Vec<Inline>) {
    let mut merged: Vec<Inline> = Vec::with_capacity(inlines.len());
    for inline in inlines.drain(..) {
        match inline {
            Inline::Text(text) => {
                let text = collapse_whitespace(&text);
                if text.is_empty() {
                    continue;
                }
                if let Some(Inline::Text(prev)) = merged.last_mut() {
                    prev.push_str(&text);
                } else {
                    merged.push(Inline::Text(text));
                }
            }
            other => merged.push(other),
        }
    }
    if let Some(Inline::Text(text)) = merged.first_mut() {
        *text = text.trim_start().to_string();
    }
    if let Some(Inline::Text(text)) = merged.last_mut() {
        *text = text.trim_end().to_string();
    }
    merged.retain(|inline| !matches!(inline, Inline::Text(text) if text.is_empty()));
    *inlines = merged;
}

/// HTML 文本节点：把连续空白折叠为一个空格，保留首尾各一个空格。
fn normalize_html_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut last_whitespace = false;
    for ch in raw.chars() {
        if ch.is_whitespace() || ch == '\u{00a0}' {
            if !last_whitespace {
                out.push(' ');
                last_whitespace = true;
            }
        } else {
            out.push(ch);
            last_whitespace = false;
        }
    }
    out
}

fn collapse_whitespace(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut last_whitespace = false;
    for ch in raw.chars() {
        if ch.is_whitespace() {
            if !last_whitespace {
                out.push(' ');
                last_whitespace = true;
            }
        } else {
            out.push(ch);
            last_whitespace = false;
        }
    }
    out
}

// ============================================================================
//  Markdown 渲染（GFM）
// ============================================================================

fn render_markdown(document: &Document) -> String {
    let mut out = String::new();
    render_md_blocks(&document.blocks, &mut out);
    let mut text = out.trim_end().to_string();
    text.push('\n');
    text
}

fn render_md_blocks(blocks: &[Block], out: &mut String) {
    for block in blocks {
        render_md_block(block, out);
    }
}

fn render_md_block(block: &Block, out: &mut String) {
    match block {
        Block::Heading { level, content } => {
            out.push_str(&"#".repeat((*level).clamp(1, 6) as usize));
            out.push(' ');
            render_md_inlines(content, out);
            out.push_str("\n\n");
        }
        Block::Paragraph(content) => {
            render_md_inlines(content, out);
            out.push_str("\n\n");
        }
        Block::CodeBlock { language, code } => {
            let fence = md_code_fence(code);
            out.push_str(&fence);
            if let Some(language) = language {
                out.push_str(language);
            }
            out.push('\n');
            out.push_str(code);
            if !code.ends_with('\n') {
                out.push('\n');
            }
            out.push_str(&fence);
            out.push_str("\n\n");
        }
        Block::BlockQuote(inner) => {
            let mut body = String::new();
            render_md_blocks(inner, &mut body);
            for line in body.trim_end().split('\n') {
                if line.is_empty() {
                    out.push('>');
                } else {
                    out.push_str("> ");
                    out.push_str(line);
                }
                out.push('\n');
            }
            out.push('\n');
        }
        Block::List {
            ordered,
            start,
            items,
        } => {
            for (index, item) in items.iter().enumerate() {
                let marker = if *ordered {
                    format!("{}. ", start + index as u64)
                } else {
                    "- ".to_string()
                };
                let marker = match item.checkbox {
                    Some(true) => format!("{}[x] ", marker),
                    Some(false) => format!("{}[ ] ", marker),
                    None => marker,
                };
                let mut body = String::new();
                render_md_blocks(&item.blocks, &mut body);
                let body = body.trim_end();
                if body.is_empty() {
                    out.push_str(&marker);
                    out.push('\n');
                    continue;
                }
                let indent = " ".repeat(marker.chars().count());
                for (line_index, line) in body.split('\n').enumerate() {
                    let prefix = if line_index == 0 {
                        marker.as_str()
                    } else {
                        indent.as_str()
                    };
                    if line.is_empty() {
                        out.push('\n');
                    } else {
                        out.push_str(prefix);
                        out.push_str(line);
                        out.push('\n');
                    }
                }
            }
            out.push('\n');
        }
        Block::Table {
            alignments,
            header,
            rows,
        } => {
            let column_count = header
                .len()
                .max(rows.iter().map(|row| row.len()).max().unwrap_or(0))
                .max(alignments.len());
            if column_count == 0 {
                return;
            }
            out.push_str("| ");
            out.push_str(
                &(0..column_count)
                    .map(|index| {
                        header
                            .get(index)
                            .map(|cell| render_md_cell(cell))
                            .unwrap_or_default()
                    })
                    .collect::<Vec<_>>()
                    .join(" | "),
            );
            out.push_str(" |\n| ");
            out.push_str(
                &(0..column_count)
                    .map(|index| {
                        let align = alignments.get(index).copied().unwrap_or(Align::None);
                        match align {
                            Align::None => "---",
                            Align::Left => ":--",
                            Align::Center => ":-:",
                            Align::Right => "--:",
                        }
                        .to_string()
                    })
                    .collect::<Vec<_>>()
                    .join(" | "),
            );
            out.push_str(" |\n");
            for row in rows {
                out.push_str("| ");
                out.push_str(
                    &(0..column_count)
                        .map(|index| {
                            row.get(index)
                                .map(|cell| render_md_cell(cell))
                                .unwrap_or_default()
                        })
                        .collect::<Vec<_>>()
                        .join(" | "),
                );
                out.push_str(" |\n");
            }
            out.push('\n');
        }
        Block::Rule => out.push_str("---\n\n"),
    }
}

fn render_md_cell(cell: &[Inline]) -> String {
    let mut text = String::new();
    render_md_inlines(cell, &mut text);
    text.replace('|', "\\|").replace('\n', " ")
}

fn render_md_inlines(inlines: &[Inline], out: &mut String) {
    for inline in inlines {
        match inline {
            Inline::Text(text) => escape_md_text(out, text),
            Inline::Code(code) => out.push_str(&md_code_span(code)),
            Inline::Strong(content) => {
                out.push_str("**");
                render_md_inlines(content, out);
                out.push_str("**");
            }
            Inline::Emphasis(content) => {
                out.push('*');
                render_md_inlines(content, out);
                out.push('*');
            }
            Inline::Strikethrough(content) => {
                out.push_str("~~");
                render_md_inlines(content, out);
                out.push_str("~~");
            }
            Inline::Link {
                url,
                title,
                content,
            } => {
                out.push('[');
                render_md_inlines(content, out);
                out.push_str("](");
                out.push_str(&md_url(url));
                if !title.is_empty() {
                    out.push_str(" \"");
                    out.push_str(&md_escape_quoted(title));
                    out.push('"');
                }
                out.push(')');
            }
            Inline::Image { url, title, alt } => {
                out.push_str("![");
                out.push_str(&md_escape_alt(alt));
                out.push_str("](");
                out.push_str(&md_url(url));
                if !title.is_empty() {
                    out.push_str(" \"");
                    out.push_str(&md_escape_quoted(title));
                    out.push('"');
                }
                out.push(')');
            }
            Inline::SoftBreak => out.push('\n'),
            Inline::HardBreak => out.push_str("  \n"),
            Inline::TaskMarker(checked) => {
                out.push_str(if *checked { "[x] " } else { "[ ] " });
            }
        }
    }
}

fn escape_md_text(out: &mut String, text: &str) {
    let chars: Vec<char> = text.chars().collect();
    let mut at_line_start = out.is_empty() || out.ends_with('\n');
    let mut index = 0;
    while index < chars.len() {
        let ch = chars[index];
        // 行首的有序列表标记（1. / 1) / 2024. ）必须转义，否则段落会被重新解析成列表
        if at_line_start && ch.is_ascii_digit() {
            let mut end = index;
            while end < chars.len() && chars[end].is_ascii_digit() {
                end += 1;
            }
            let is_list_marker = end < chars.len()
                && (chars[end] == '.' || chars[end] == ')')
                && (end + 1 == chars.len() || chars[end + 1] == ' ');
            if is_list_marker {
                for digit in &chars[index..end] {
                    out.push(*digit);
                }
                out.push('\\');
                out.push(chars[end]);
                index = end + 1;
                at_line_start = false;
                continue;
            }
        }
        // 行首的块级标记字符
        if at_line_start && matches!(ch, '#' | '-' | '+' | '=') {
            out.push('\\');
        }
        match ch {
            '\\' | '`' | '*' | '_' | '[' | ']' | '<' | '>' | '~' => {
                out.push('\\');
                out.push(ch);
            }
            '&' => out.push_str("&amp;"),
            _ => out.push(ch),
        }
        at_line_start = ch == '\n';
        index += 1;
    }
}

fn md_code_span(code: &str) -> String {
    let mut longest = 0;
    let mut run = 0;
    for ch in code.chars() {
        if ch == '`' {
            run += 1;
            longest = longest.max(run);
        } else {
            run = 0;
        }
    }
    let fence = "`".repeat(longest + 1);
    let need_padding = code.starts_with('`')
        || code.ends_with('`')
        || (code.starts_with(' ') && code.ends_with(' '));
    if need_padding {
        format!("{} {} {}", fence, code, fence)
    } else {
        format!("{}{}{}", fence, code, fence)
    }
}

fn md_code_fence(code: &str) -> String {
    let mut longest = 0;
    let mut run = 0;
    for ch in code.chars() {
        if ch == '`' {
            run += 1;
            longest = longest.max(run);
        } else {
            run = 0;
        }
    }
    "`".repeat(longest.max(2) + 1)
}

fn md_url(url: &str) -> String {
    // Markdown 链接目标不能有换行/控制字符；空白与控制字符按 UTF-8 百分号编码
    let encoded = percent_encode_url(url);
    let needs_angle = encoded
        .chars()
        .any(|c| c == '(' || c == ')' || c == '<' || c == '>');
    if needs_angle {
        format!("<{}>", encoded.replace('<', "%3C").replace('>', "%3E"))
    } else {
        encoded
    }
}

fn percent_encode_url(url: &str) -> String {
    let mut out = String::with_capacity(url.len());
    for ch in url.chars() {
        // 引号/反斜杠也必须编码，避免在 Markdown 链接目标里提前结束/破坏语法。
        if ch.is_control() || ch.is_ascii_whitespace() || matches!(ch, '"' | '\\') {
            let mut buffer = [0u8; 4];
            for byte in ch.encode_utf8(&mut buffer).as_bytes() {
                out.push_str(&format!("%{:02X}", byte));
            }
        } else {
            out.push(ch);
        }
    }
    out
}

/// Markdown 链接标题：反斜杠必须最先转义，否则结尾的 `\"` 会吃掉收尾引号。
fn md_escape_quoted(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' | '\r' => out.push(' '),
            _ => out.push(ch),
        }
    }
    out
}

fn md_escape_alt(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '[' => out.push_str("\\["),
            ']' => out.push_str("\\]"),
            '\n' | '\r' => out.push(' '),
            _ => out.push(ch),
        }
    }
    out
}

// ============================================================================
//  Confluence Wiki 标记渲染（Server / Data Center）
// ============================================================================

fn render_wiki(document: &Document) -> String {
    let mut out = String::new();
    render_wiki_blocks(&document.blocks, &mut out);
    let mut text = out.trim_end().to_string();
    text.push('\n');
    text
}

fn render_wiki_blocks(blocks: &[Block], out: &mut String) {
    for block in blocks {
        render_wiki_block(block, out);
    }
}

fn render_wiki_block(block: &Block, out: &mut String) {
    match block {
        Block::Heading { level, content } => {
            out.push_str(&format!("h{}. ", (*level).clamp(1, 6)));
            render_wiki_inlines(content, out);
            out.push_str("\n\n");
        }
        Block::Paragraph(content) => {
            render_wiki_inlines(content, out);
            out.push_str("\n\n");
        }
        Block::CodeBlock { language, code } => {
            match language {
                Some(language) if !language.is_empty() => {
                    out.push_str(&format!("{{code:language={}}}\n", language));
                }
                _ => out.push_str("{code}\n"),
            }
            out.push_str(code);
            if !code.ends_with('\n') {
                out.push('\n');
            }
            out.push_str("{code}\n\n");
        }
        Block::BlockQuote(inner) => {
            out.push_str("{quote}\n");
            render_wiki_blocks(inner, out);
            out.push_str("{quote}\n\n");
        }
        Block::List {
            ordered,
            start: _,
            items,
        } => {
            render_wiki_list(*ordered, items, out, 1);
            out.push('\n');
        }
        Block::Table {
            header,
            rows,
            alignments: _,
        } => {
            if !header.is_empty() {
                out.push_str("||");
                out.push_str(
                    &header
                        .iter()
                        .map(|cell| wiki_cell(cell))
                        .collect::<Vec<_>>()
                        .join("||"),
                );
                out.push_str("||\n");
            }
            for row in rows {
                out.push('|');
                out.push_str(
                    &row.iter()
                        .map(|cell| wiki_cell(cell))
                        .collect::<Vec<_>>()
                        .join("|"),
                );
                out.push_str("|\n");
            }
            out.push('\n');
        }
        Block::Rule => out.push_str("----\n\n"),
    }
}

fn render_wiki_list(ordered: bool, items: &[ListItem], out: &mut String, depth: usize) {
    let bullet = if ordered { "#" } else { "*" };
    let marker = bullet.repeat(depth.max(1));
    for item in items {
        out.push_str(&marker);
        out.push(' ');
        if let Some(checked) = item.checkbox {
            out.push_str(if checked { "☑ " } else { "☐ " });
        }
        let mut first_paragraph = false;
        if let Some(Block::Paragraph(content)) = item.blocks.first() {
            render_wiki_inlines(content, out);
            first_paragraph = true;
        }
        out.push('\n');
        for block in item.blocks.iter().skip(if first_paragraph { 1 } else { 0 }) {
            if let Block::List {
                ordered: nested_ordered,
                items: nested_items,
                ..
            } = block
            {
                render_wiki_list(*nested_ordered, nested_items, out, depth + 1);
            } else {
                out.push('\n');
                render_wiki_block(block, out);
            }
        }
    }
}

fn wiki_cell(cell: &[Inline]) -> String {
    let mut text = String::new();
    render_wiki_inlines(cell, &mut text);
    text.replace('|', "\\|").replace('\n', " ")
}

fn render_wiki_inlines(inlines: &[Inline], out: &mut String) {
    for inline in inlines {
        match inline {
            Inline::Text(text) => escape_wiki_text(out, text),
            Inline::Code(code) => out.push_str(&wiki_code_span(code)),
            Inline::Strong(content) => {
                out.push('*');
                render_wiki_inlines(content, out);
                out.push('*');
            }
            Inline::Emphasis(content) => {
                out.push('_');
                render_wiki_inlines(content, out);
                out.push('_');
            }
            Inline::Strikethrough(content) => {
                out.push('-');
                render_wiki_inlines(content, out);
                out.push('-');
            }
            Inline::Link {
                url,
                title: _,
                content,
            } => {
                let text = inline_plain(content);
                if text.is_empty() {
                    out.push('[');
                    out.push_str(&url.replace('[', "%5B").replace(']', "%5D"));
                    out.push(']');
                } else {
                    out.push('[');
                    out.push_str(&text.replace('|', "\\|").replace(']', "\\]"));
                    if !url.is_empty() {
                        out.push('|');
                        out.push_str(&url.replace('|', "\\|").replace(']', "\\]"));
                    }
                    out.push(']');
                }
            }
            Inline::Image { url, title, alt } => {
                let mut attrs = Vec::new();
                if !alt.is_empty() {
                    attrs.push(format!("alt={}", alt.replace('|', " ")));
                }
                if !title.is_empty() {
                    attrs.push(format!("title={}", title.replace('|', " ")));
                }
                out.push('!');
                out.push_str(&url.replace('!', "\\!").replace('|', "\\|"));
                if !attrs.is_empty() {
                    out.push('|');
                    out.push_str(&attrs.join(","));
                }
                out.push('!');
            }
            Inline::SoftBreak => out.push('\n'),
            Inline::HardBreak => out.push_str("\\\\\n"),
            Inline::TaskMarker(checked) => {
                out.push_str(if *checked { "☑ " } else { "☐ " });
            }
        }
    }
}

fn escape_wiki_text(out: &mut String, text: &str) {
    let chars: Vec<char> = text.chars().collect();
    let mut at_line_start = out.is_empty() || out.ends_with('\n');
    let mut index = 0;
    while index < chars.len() {
        let ch = chars[index];
        if at_line_start {
            // 行首的 h1.~h6. / bq. 是 Confluence wiki 的块级标记；转义其中的点号
            let lookahead: String = chars[index..chars.len().min(index + 4)]
                .iter()
                .collect::<String>()
                .to_ascii_lowercase();
            if lookahead.starts_with("bq.") {
                out.push('b');
                out.push('q');
                out.push('\\');
                out.push('.');
                index += 3;
                at_line_start = false;
                continue;
            }
            if lookahead.len() >= 3
                && lookahead.as_bytes()[0] == b'h'
                && (b'1'..=b'6').contains(&lookahead.as_bytes()[1])
                && lookahead.as_bytes()[2] == b'.'
            {
                out.push(ch);
                out.push(chars[index + 1]);
                out.push('\\');
                out.push('.');
                index += 3;
                at_line_start = false;
                continue;
            }
            if ch == '#' || ch == '-' {
                out.push('\\');
            }
        }
        match ch {
            '\\' | '{' | '}' | '[' | ']' | '|' | '!' | '*' | '_' | '+' | '^' | '~' => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
        at_line_start = ch == '\n';
        index += 1;
    }
}

fn wiki_code_span(code: &str) -> String {
    if code.contains('{') || code.contains('}') {
        format!("{{monospace}}{}{{monospace}}", code)
    } else {
        format!("{{{{{}}}}}", code)
    }
}

// ============================================================================
//  Confluence 存储格式（XHTML + ac:/ri: 宏）
// ============================================================================

fn render_storage(document: &Document) -> String {
    let mut out = String::new();
    render_storage_blocks(&document.blocks, &mut out, 0);
    let mut text = out.trim_end().to_string();
    text.push('\n');
    text
}

fn render_storage_blocks(blocks: &[Block], out: &mut String, indent: usize) {
    let padding = "  ".repeat(indent);
    for block in blocks {
        match block {
            Block::Heading { level, content } => {
                let tag = format!("h{}", (*level).clamp(1, 6));
                out.push_str(&padding);
                out.push_str(&format!("<{}>", tag));
                render_storage_inlines(content, out);
                out.push_str(&format!("</{}>\n\n", tag));
            }
            Block::Paragraph(content) => {
                out.push_str(&padding);
                out.push_str("<p>");
                render_storage_inlines(content, out);
                out.push_str("</p>\n\n");
            }
            Block::CodeBlock { language, code } => {
                out.push_str(&padding);
                out.push_str("<ac:structured-macro ac:name=\"code\">");
                if let Some(language) = language {
                    if !language.is_empty() {
                        out.push_str(&format!(
                            "<ac:parameter ac:name=\"language\">{}</ac:parameter>",
                            xml_escape(language)
                        ));
                    }
                }
                out.push_str("<ac:plain-text-body><![CDATA[");
                out.push_str(&xml_sanitize(code).replace("]]>", "]]]]><![CDATA[>"));
                out.push_str("]]></ac:plain-text-body></ac:structured-macro>\n\n");
            }
            Block::BlockQuote(inner) => {
                out.push_str(&padding);
                out.push_str("<blockquote>\n");
                render_storage_blocks(inner, out, indent + 1);
                out.push_str(&padding);
                out.push_str("</blockquote>\n\n");
            }
            Block::List {
                ordered,
                start,
                items,
            } => {
                let is_task_list =
                    !items.is_empty() && items.iter().all(|item| item.checkbox.is_some());
                if is_task_list {
                    out.push_str(&padding);
                    out.push_str("<ac:task-list>\n");
                    for (index, item) in items.iter().enumerate() {
                        let checked = item.checkbox.unwrap_or(false);
                        out.push_str(&"  ".repeat(indent + 1));
                        out.push_str("<ac:task>\n");
                        out.push_str(&"  ".repeat(indent + 2));
                        out.push_str(&format!("<ac:task-id>{}</ac:task-id>\n", index + 1));
                        out.push_str(&"  ".repeat(indent + 2));
                        out.push_str(&format!(
                            "<ac:task-status>{}</ac:task-status>\n",
                            if checked { "complete" } else { "incomplete" }
                        ));
                        out.push_str(&"  ".repeat(indent + 2));
                        out.push_str("<ac:task-body>");
                        render_storage_blocks_cell(&item.blocks, out);
                        out.push_str("</ac:task-body>\n");
                        out.push_str(&"  ".repeat(indent + 1));
                        out.push_str("</ac:task>\n");
                    }
                    out.push_str(&padding);
                    out.push_str("</ac:task-list>\n\n");
                } else {
                    let tag = if *ordered { "ol" } else { "ul" };
                    out.push_str(&padding);
                    if *ordered && *start != 1 {
                        out.push_str(&format!("<ol start=\"{}\">\n", start));
                    } else {
                        out.push_str(&format!("<{}>\n", tag));
                    }
                    for item in items {
                        out.push_str(&"  ".repeat(indent + 1));
                        out.push_str("<li>");
                        // 只有部分列表项是任务项时（混合列表），用符号保留勾选状态；
                        // 全部是任务项时走上面的 ac:task-list 宏。
                        if let Some(checked) = item.checkbox {
                            out.push_str(if checked { "☑ " } else { "☐ " });
                        }
                        render_storage_blocks_cell(&item.blocks, out);
                        out.push_str("</li>\n");
                    }
                    out.push_str(&padding);
                    if *ordered && *start != 1 {
                        out.push_str("</ol>\n\n");
                    } else {
                        out.push_str(&format!("</{}>\n\n", tag));
                    }
                }
            }
            Block::Table {
                alignments,
                header,
                rows,
            } => {
                let column_count = header
                    .len()
                    .max(rows.iter().map(|row| row.len()).max().unwrap_or(0))
                    .max(alignments.len());
                out.push_str(&padding);
                out.push_str("<table>\n");
                out.push_str(&"  ".repeat(indent + 1));
                out.push_str("<tbody>\n");
                if !header.is_empty() {
                    out.push_str(&"  ".repeat(indent + 2));
                    out.push_str("<tr>\n");
                    for index in 0..column_count {
                        out.push_str(&"  ".repeat(indent + 3));
                        out.push_str("<th>");
                        if let Some(cell) = header.get(index) {
                            render_storage_inlines(cell, out);
                        }
                        out.push_str("</th>\n");
                    }
                    out.push_str(&"  ".repeat(indent + 2));
                    out.push_str("</tr>\n");
                }
                for row in rows {
                    out.push_str(&"  ".repeat(indent + 2));
                    out.push_str("<tr>\n");
                    for index in 0..column_count {
                        out.push_str(&"  ".repeat(indent + 3));
                        out.push_str("<td>");
                        if let Some(cell) = row.get(index) {
                            render_storage_inlines(cell, out);
                        }
                        out.push_str("</td>\n");
                    }
                    out.push_str(&"  ".repeat(indent + 2));
                    out.push_str("</tr>\n");
                }
                out.push_str(&"  ".repeat(indent + 1));
                out.push_str("</tbody>\n");
                out.push_str(&padding);
                out.push_str("</table>\n\n");
            }
            Block::Rule => {
                out.push_str(&padding);
                out.push_str("<hr />\n\n");
            }
        }
    }
}

/// 列表项 / 任务项内部：单段落时只输出行内内容，避免多一层 <p>。
fn render_storage_blocks_cell(blocks: &[Block], out: &mut String) {
    if blocks.is_empty() {
        return;
    }
    if blocks.len() == 1 {
        if let Block::Paragraph(content) = &blocks[0] {
            render_storage_inlines(content, out);
            return;
        }
    }
    let mut inner = String::new();
    render_storage_blocks(blocks, &mut inner, 0);
    out.push_str(inner.trim_end());
}

fn render_storage_inlines(inlines: &[Inline], out: &mut String) {
    for inline in inlines {
        match inline {
            Inline::Text(text) => out.push_str(&xml_escape(text)),
            Inline::Code(code) => {
                out.push_str("<code>");
                out.push_str(&xml_escape(code));
                out.push_str("</code>");
            }
            Inline::Strong(content) => {
                out.push_str("<strong>");
                render_storage_inlines(content, out);
                out.push_str("</strong>");
            }
            Inline::Emphasis(content) => {
                out.push_str("<em>");
                render_storage_inlines(content, out);
                out.push_str("</em>");
            }
            Inline::Strikethrough(content) => {
                out.push_str("<del>");
                render_storage_inlines(content, out);
                out.push_str("</del>");
            }
            Inline::Link {
                url,
                title: _,
                content,
            } => {
                out.push_str(&format!("<a href=\"{}\">", xml_escape(url)));
                render_storage_inlines(content, out);
                out.push_str("</a>");
            }
            Inline::Image { url, .. } => {
                out.push_str("<ac:image><ri:url ri:value=\"");
                out.push_str(&xml_escape(url));
                out.push_str("\" /></ac:image>");
            }
            Inline::SoftBreak => out.push('\n'),
            Inline::HardBreak => out.push_str("<br />"),
            Inline::TaskMarker(checked) => {
                out.push_str(if *checked { "☑" } else { "☐" });
            }
        }
    }
}

// ============================================================================
//  富文本 HTML 渲染（剪贴板兜底）
// ============================================================================

fn render_html(document: &Document) -> String {
    let mut out = String::new();
    render_html_blocks(&document.blocks, &mut out);

    // 表格单元格带最小内联样式（边框/内边距），保证粘贴到飞书或 Confluence 后表格
    // 仍有分隔线；其余排版交给目标编辑器自己的主题，避免被当成“外来样式”清掉。
    let mut text = out.trim_end().to_string();
    text.push('\n');
    text
}

fn render_html_blocks(blocks: &[Block], out: &mut String) {
    for block in blocks {
        match block {
            Block::Heading { level, content } => {
                let tag = format!("h{}", (*level).clamp(1, 6));
                out.push_str(&format!("<{}>", tag));
                render_html_inlines(content, out);
                out.push_str(&format!("</{}>\n", tag));
            }
            Block::Paragraph(content) => {
                out.push_str("<p>");
                render_html_inlines(content, out);
                out.push_str("</p>\n");
            }
            Block::CodeBlock { language, code } => {
                out.push_str("<pre><code");
                if let Some(language) = language {
                    out.push_str(&format!(
                        " class=\"language-{}\"",
                        html_escape_attr(language)
                    ));
                }
                out.push('>');
                out.push_str(&html_escape(code));
                out.push_str("</code></pre>\n");
            }
            Block::BlockQuote(inner) => {
                out.push_str("<blockquote>\n");
                render_html_blocks(inner, out);
                out.push_str("</blockquote>\n");
            }
            Block::List {
                ordered,
                start,
                items,
            } => {
                let tag = if *ordered { "ol" } else { "ul" };
                if *ordered && *start != 1 {
                    out.push_str(&format!("<ol start=\"{}\">\n", start));
                } else {
                    out.push_str(&format!("<{}>\n", tag));
                }
                for item in items {
                    out.push_str("<li>");
                    if let Some(checked) = item.checkbox {
                        out.push_str(if checked { "☑ " } else { "☐ " });
                    }
                    render_html_list_item(&item.blocks, out);
                    out.push_str("</li>\n");
                }
                out.push_str(&format!("</{}>\n", tag));
            }
            Block::Table {
                alignments,
                header,
                rows,
            } => {
                let column_count = header
                    .len()
                    .max(rows.iter().map(|row| row.len()).max().unwrap_or(0))
                    .max(alignments.len());
                out.push_str("<table style=\"border-collapse:collapse;\">\n<thead>\n<tr>\n");
                for index in 0..column_count {
                    out.push_str("<th style=\"border:1px solid #d0d7de;padding:6px 10px;background-color:#f6f8fa;text-align:left;\">");
                    if let Some(cell) = header.get(index) {
                        render_html_inlines(cell, out);
                    }
                    out.push_str("</th>\n");
                }
                out.push_str("</tr>\n</thead>\n<tbody>\n");
                for row in rows {
                    out.push_str("<tr>\n");
                    for index in 0..column_count {
                        out.push_str("<td style=\"border:1px solid #d0d7de;padding:6px 10px;vertical-align:top;\">");
                        if let Some(cell) = row.get(index) {
                            render_html_inlines(cell, out);
                        }
                        out.push_str("</td>\n");
                    }
                    out.push_str("</tr>\n");
                }
                out.push_str("</tbody>\n</table>\n");
            }
            Block::Rule => out.push_str("<hr />\n"),
        }
    }
}

fn render_html_list_item(blocks: &[Block], out: &mut String) {
    if blocks.is_empty() {
        return;
    }
    if blocks.len() == 1 {
        if let Block::Paragraph(content) = &blocks[0] {
            render_html_inlines(content, out);
        } else {
            render_html_blocks(blocks, out);
        }
        return;
    }
    // 复杂列表项（多段落 / 嵌套列表）：段落包 <p>，避免相邻段落的文字直接粘连
    for block in blocks {
        match block {
            Block::Paragraph(content) => {
                out.push_str("<p>");
                render_html_inlines(content, out);
                out.push_str("</p>");
            }
            other => render_html_blocks(std::slice::from_ref(other), out),
        }
    }
}

fn render_html_inlines(inlines: &[Inline], out: &mut String) {
    for inline in inlines {
        match inline {
            Inline::Text(text) => out.push_str(&html_escape(text)),
            Inline::Code(code) => {
                out.push_str("<code>");
                out.push_str(&html_escape(code));
                out.push_str("</code>");
            }
            Inline::Strong(content) => {
                out.push_str("<strong>");
                render_html_inlines(content, out);
                out.push_str("</strong>");
            }
            Inline::Emphasis(content) => {
                out.push_str("<em>");
                render_html_inlines(content, out);
                out.push_str("</em>");
            }
            Inline::Strikethrough(content) => {
                out.push_str("<del>");
                render_html_inlines(content, out);
                out.push_str("</del>");
            }
            Inline::Link {
                url,
                title,
                content,
            } => {
                out.push_str(&format!("<a href=\"{}\"", html_escape_attr(url)));
                if !title.is_empty() {
                    out.push_str(&format!(" title=\"{}\"", html_escape_attr(title)));
                }
                out.push('>');
                render_html_inlines(content, out);
                out.push_str("</a>");
            }
            Inline::Image { url, title, alt } => {
                out.push_str(&format!("<img src=\"{}\"", html_escape_attr(url)));
                if !alt.is_empty() {
                    out.push_str(&format!(" alt=\"{}\"", html_escape_attr(alt)));
                }
                if !title.is_empty() {
                    out.push_str(&format!(" title=\"{}\"", html_escape_attr(title)));
                }
                out.push_str(" />");
            }
            Inline::SoftBreak => out.push('\n'),
            Inline::HardBreak => out.push_str("<br />"),
            Inline::TaskMarker(checked) => {
                out.push_str(if *checked { "☑" } else { "☐" });
            }
        }
    }
}

// ============================================================================
//  纯文本渲染
// ============================================================================

fn render_plain_text(document: &Document) -> String {
    let mut out = String::new();
    render_plain_blocks(&document.blocks, &mut out, 0);
    out.trim_end().to_string() + "\n"
}

fn render_plain_blocks(blocks: &[Block], out: &mut String, indent: usize) {
    for block in blocks {
        match block {
            Block::Heading { content, .. } => {
                out.push_str(&inline_plain(content));
                out.push_str("\n\n");
            }
            Block::Paragraph(content) => {
                out.push_str(&inline_plain(content));
                out.push_str("\n\n");
            }
            Block::CodeBlock { code, .. } => {
                let padding = " ".repeat(indent);
                for line in code.split('\n') {
                    out.push_str(&padding);
                    out.push_str("    ");
                    out.push_str(line);
                    out.push('\n');
                }
                out.push('\n');
            }
            Block::BlockQuote(inner) => {
                let mut body = String::new();
                render_plain_blocks(inner, &mut body, indent);
                for line in body.trim_end().split('\n') {
                    out.push_str("> ");
                    out.push_str(line);
                    out.push('\n');
                }
                out.push('\n');
            }
            Block::List {
                ordered,
                start,
                items,
            } => {
                let padding = "  ".repeat(indent);
                for (index, item) in items.iter().enumerate() {
                    out.push_str(&padding);
                    match item.checkbox {
                        Some(true) => out.push_str("[x] "),
                        Some(false) => out.push_str("[ ] "),
                        None => {
                            if *ordered {
                                out.push_str(&format!("{}. ", start + index as u64));
                            } else {
                                out.push_str("- ");
                            }
                        }
                    }
                    let mut body = String::new();
                    render_plain_blocks(&item.blocks, &mut body, indent + 1);
                    out.push_str(body.trim());
                    out.push('\n');
                }
                out.push('\n');
            }
            Block::Table {
                header,
                rows,
                alignments: _,
            } => {
                let column_count = header
                    .len()
                    .max(rows.iter().map(|row| row.len()).max().unwrap_or(0));
                let render_row = |cells: &[Vec<Inline>]| {
                    (0..column_count)
                        .map(|index| {
                            cells
                                .get(index)
                                .map(|cell| inline_plain(cell).replace('\n', " "))
                                .unwrap_or_default()
                        })
                        .collect::<Vec<_>>()
                        .join(" | ")
                };
                if !header.is_empty() {
                    out.push_str(&render_row(header));
                    out.push('\n');
                    out.push_str(
                        &(0..column_count)
                            .map(|_| "---")
                            .collect::<Vec<_>>()
                            .join(" | "),
                    );
                    out.push('\n');
                }
                for row in rows {
                    out.push_str(&render_row(row));
                    out.push('\n');
                }
                out.push('\n');
            }
            Block::Rule => out.push_str("-----\n\n"),
        }
    }
}

/// 行内内容 → 纯文本。
fn inline_plain(inlines: &[Inline]) -> String {
    let mut out = String::new();
    for inline in inlines {
        match inline {
            Inline::Text(text) => out.push_str(text),
            Inline::Code(code) => {
                out.push('`');
                out.push_str(code);
                out.push('`');
            }
            Inline::Strong(content)
            | Inline::Emphasis(content)
            | Inline::Strikethrough(content) => out.push_str(&inline_plain(content)),
            Inline::Link {
                url,
                title: _,
                content,
            } => {
                let text = inline_plain(content);
                if text.is_empty() {
                    out.push_str(url);
                } else if url.is_empty() || text == *url {
                    out.push_str(&text);
                } else {
                    out.push_str(&format!("{} ({})", text, url));
                }
            }
            Inline::Image { url, title: _, alt } => {
                if !alt.is_empty() {
                    out.push_str(&format!("[图片: {}]", alt));
                } else {
                    out.push_str(&format!("[图片: {}]", url));
                }
            }
            Inline::SoftBreak | Inline::HardBreak => out.push(' '),
            Inline::TaskMarker(checked) => {
                out.push_str(if *checked { "[x] " } else { "[ ] " });
            }
        }
    }
    out
}

// ============================================================================
//  统计
// ============================================================================

fn collect_stats(content: &str, document: &Document) -> DocStats {
    let mut stats = DocStats {
        chars: content.chars().count(),
        ..DocStats::default()
    };
    walk_blocks(&document.blocks, &mut stats);
    stats
}

fn walk_blocks(blocks: &[Block], stats: &mut DocStats) {
    for block in blocks {
        stats.blocks += 1;
        match block {
            Block::Heading { content, .. } => {
                stats.headings += 1;
                count_inlines(content, stats);
            }
            Block::Paragraph(content) => {
                stats.paragraphs += 1;
                count_inlines(content, stats);
            }
            Block::CodeBlock { .. } => stats.code_blocks += 1,
            Block::BlockQuote(inner) => walk_blocks(inner, stats),
            Block::List { items, .. } => {
                for item in items {
                    stats.list_items += 1;
                    walk_blocks(&item.blocks, stats);
                }
            }
            Block::Table {
                header,
                rows,
                alignments: _,
            } => {
                stats.tables += 1;
                for cell in header {
                    count_inlines(cell, stats);
                }
                for row in rows {
                    for cell in row {
                        count_inlines(cell, stats);
                    }
                }
            }
            Block::Rule => {}
        }
    }
}

fn count_inlines(inlines: &[Inline], stats: &mut DocStats) {
    for inline in inlines {
        match inline {
            Inline::Text(_) | Inline::Code(_) | Inline::SoftBreak | Inline::HardBreak => {}
            Inline::Strong(content)
            | Inline::Emphasis(content)
            | Inline::Strikethrough(content) => {
                count_inlines(content, stats);
            }
            Inline::Link { content, .. } => {
                stats.links += 1;
                count_inlines(content, stats);
            }
            Inline::Image { .. } => stats.images += 1,
            Inline::TaskMarker(_) => {}
        }
    }
}

// ============================================================================
//  小工具
// ============================================================================

/// XML 1.0 允许的字符：剔除 NUL、ANSI 控制符、U+FFFE/U+FFFF 等，避免 Confluence REST 解析失败。
fn is_xml_char(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r')
        || ('\u{20}'..='\u{D7FF}').contains(&c)
        || ('\u{E000}'..='\u{FFFD}').contains(&c)
        || ('\u{10000}'..='\u{10FFFF}').contains(&c)
}

fn xml_sanitize(text: &str) -> String {
    text.chars().filter(|c| is_xml_char(*c)).collect()
}

fn xml_escape(text: &str) -> String {
    xml_sanitize(text)
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn html_escape(text: &str) -> String {
    xml_sanitize(text)
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn html_escape_attr(text: &str) -> String {
    html_escape(text)
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

// ============================================================================
//  测试
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn md(input: &str) -> DocConvertResult {
        convert(input, "markdown").expect("Markdown 转换失败")
    }

    fn html(input: &str) -> DocConvertResult {
        convert(input, "html").expect("HTML 转换失败")
    }

    #[test]
    fn detects_input_format() {
        assert_eq!(
            detect_format("<!DOCTYPE html><html><body><p>hi</p></body></html>"),
            InputFormat::Html
        );
        assert_eq!(detect_format("# 标题\n\n正文"), InputFormat::Markdown);
        assert_eq!(
            detect_format("<div><p>a</p><p>b</p></div>"),
            InputFormat::Html
        );
        // 行内 HTML 出现在正文中间：仍按 Markdown 处理
        assert_eq!(
            detect_format("这是 <b>粗体</b> 文本，还有 **Markdown**。"),
            InputFormat::Markdown
        );
    }

    #[test]
    fn empty_input_is_rejected() {
        assert!(convert("   \n\t", "auto").is_err());
        assert!(convert("<html><body></body></html>", "html").is_err());
    }

    #[test]
    fn markdown_headings_and_inline_formatting() {
        let result = md("# 一级标题\n\n这是 **粗体**、*斜体*、~~删除~~ 和 `代码`。\n");
        assert!(result.outputs.markdown.contains("# 一级标题"));
        assert!(result.outputs.markdown.contains("**粗体**"));
        assert!(result.outputs.markdown.contains("*斜体*"));
        assert!(result.outputs.markdown.contains("~~删除~~"));
        assert!(result.outputs.markdown.contains("`代码`"));

        assert!(result.outputs.html.contains("<h1>一级标题</h1>"));
        assert!(result.outputs.html.contains("<strong>粗体</strong>"));
        assert!(result.outputs.html.contains("<em>斜体</em>"));
        assert!(result.outputs.html.contains("<del>删除</del>"));
        assert!(result.outputs.html.contains("<code>代码</code>"));

        assert!(result.outputs.storage.contains("<h1>一级标题</h1>"));
        assert!(result.outputs.storage.contains("<strong>粗体</strong>"));

        assert!(result.outputs.wiki.contains("h1. 一级标题"));
        assert!(result.outputs.wiki.contains("*粗体*"));
        assert!(result.outputs.wiki.contains("_斜体_"));
        assert!(result.outputs.wiki.contains("{{代码}}"));

        assert_eq!(result.stats.headings, 1);
        assert_eq!(result.stats.paragraphs, 1);
    }

    #[test]
    fn markdown_lists_nested_and_ordered() {
        let result = md("1. 第一\n2. 第二\n   - 子项 A\n   - 子项 B\n");
        assert!(result.outputs.markdown.contains("1. 第一"));
        assert!(result.outputs.markdown.contains("   - 子项 A"));
        assert_eq!(result.stats.list_items, 4);
        assert!(result.outputs.html.contains("<ol>"));
        assert!(result.outputs.storage.contains("<ol>"));
        assert!(result.outputs.wiki.contains("# 第一"));
        assert!(result.outputs.wiki.contains("** 子项 A"));
    }

    #[test]
    fn markdown_task_list_renders_each_target() {
        let result = md("- [x] 完成\n- [ ] 未完成\n");
        assert!(result.outputs.markdown.contains("- [x] 完成"));
        assert!(result.outputs.markdown.contains("- [ ] 未完成"));
        assert!(result.outputs.storage.contains("<ac:task-list>"));
        assert!(result
            .outputs
            .storage
            .contains("<ac:task-status>complete</ac:task-status>"));
        assert!(result
            .outputs
            .storage
            .contains("<ac:task-status>incomplete</ac:task-status>"));
        assert!(result.outputs.wiki.contains("☑ 完成"));
        assert!(result.outputs.wiki.contains("☐ 未完成"));
        assert_eq!(result.stats.list_items, 2);
    }

    #[test]
    fn markdown_code_block_keeps_language() {
        let result = md("```rust\nfn main() {}\n```\n");
        assert!(result
            .outputs
            .markdown
            .contains("```rust\nfn main() {}\n```"));
        assert!(result
            .outputs
            .html
            .contains("<pre><code class=\"language-rust\">"));
        assert!(result
            .outputs
            .storage
            .contains("<ac:parameter ac:name=\"language\">rust</ac:parameter>"));
        assert!(result.outputs.storage.contains("<![CDATA[fn main() {}]]>"));
        assert!(result.outputs.wiki.contains("{code:language=rust}"));
        assert_eq!(result.stats.code_blocks, 1);
    }

    #[test]
    fn markdown_code_block_with_backticks_uses_longer_fence() {
        let result = md("````\ncode with ``` inside\n````\n");
        assert!(result
            .outputs
            .markdown
            .contains("````\ncode with ``` inside"));
        assert!(result.outputs.markdown.contains("\n````\n"));
    }

    #[test]
    fn storage_format_escapes_cdata_end() {
        let result = md("```\n]]> boom\n```\n");
        assert!(result.outputs.storage.contains("]]]]><![CDATA[>"));
    }

    #[test]
    fn markdown_table_with_alignment() {
        let result = md("| 左 | 中 | 右 |\n| :-- | :-: | --: |\n| a | b | c |\n");
        assert!(result.outputs.markdown.contains("| 左 | 中 | 右 |"));
        assert!(result.outputs.markdown.contains("| :-- | :-: | --: |"));
        assert!(result.outputs.markdown.contains("| a | b | c |"));
        assert!(result.outputs.html.contains("<table"));
        assert!(result.outputs.html.contains("<th"));
        assert!(result.outputs.storage.contains("<table>"));
        assert!(result.outputs.storage.contains("<th>左</th>"));
        assert!(result.outputs.wiki.contains("||左||中||右||"));
        assert_eq!(result.stats.tables, 1);
    }

    #[test]
    fn markdown_quote_link_image_and_rule() {
        let result = md(
            "> 引用内容\n\n[飞书](https://open.feishu.cn/)\n\n![图](https://example.com/a.png)\n\n---\n",
        );
        assert!(result.outputs.markdown.contains("> 引用内容"));
        assert!(result
            .outputs
            .markdown
            .contains("[飞书](https://open.feishu.cn/)"));
        assert!(result
            .outputs
            .markdown
            .contains("![图](https://example.com/a.png)"));
        assert!(result
            .outputs
            .storage
            .contains("<a href=\"https://open.feishu.cn/\">飞书</a>"));
        assert!(result
            .outputs
            .storage
            .contains("<ri:url ri:value=\"https://example.com/a.png\" />"));
        assert!(result
            .outputs
            .wiki
            .contains("[飞书|https://open.feishu.cn/]"));
        assert!(result
            .outputs
            .plain_text
            .contains("飞书 (https://open.feishu.cn/)"));
        assert!(result.stats.links >= 1);
        assert_eq!(result.stats.images, 1);
        assert!(result.outputs.html.contains("<hr />"));
    }

    #[test]
    fn html_converts_to_structural_markdown() {
        let result = html(concat!(
            "<h1>标题</h1>",
            "<p>正文 <strong>加粗</strong> 与 <a href=\"https://example.com\">链接</a></p>",
            "<ul><li>一</li><li>二<ul><li>三</li></ul></li></ul>"
        ));
        assert!(result.outputs.markdown.contains("# 标题"));
        assert!(result.outputs.markdown.contains("**加粗**"));
        assert!(result
            .outputs
            .markdown
            .contains("[链接](https://example.com)"));
        assert!(result.outputs.markdown.contains("- 一"));
        assert!(result.outputs.markdown.contains("  - 三"));
        assert_eq!(result.stats.list_items, 3);
        assert_eq!(result.detected_format, "html");
    }

    #[test]
    fn html_strips_scripts_styles_and_colors() {
        let result = html(concat!(
            "<html><head><style>p{color:red}</style>",
            "<script>alert(1)</script></head><body>",
            "<p>安全内容</p>",
            "<p style=\"color:red\">样式内容</p>",
            "</body></html>"
        ));
        assert!(result.outputs.html.contains("安全内容"));
        assert!(result.outputs.html.contains("样式内容"));
        assert!(!result.outputs.html.contains("alert"));
        assert!(!result.outputs.html.contains("color:red"));
        assert!(!result.warnings.is_empty());
    }

    #[test]
    fn html_decodes_entities_and_nbsp() {
        let result = html("<p>a &amp; b &lt; c&nbsp;d</p>");
        assert!(result.outputs.plain_text.contains("a & b < c d"));
    }

    #[test]
    fn html_table_becomes_markdown_and_storage_table() {
        let result = html(concat!(
            "<table><thead><tr><th>系统</th><th>格式</th></tr></thead>",
            "<tbody><tr><td>飞书</td><td>Markdown</td></tr></tbody></table>"
        ));
        assert!(result.outputs.markdown.contains("| 系统 | 格式 |"));
        assert!(result.outputs.markdown.contains("| 飞书 | Markdown |"));
        assert!(result.outputs.storage.contains("<table>"));
        assert!(result.outputs.storage.contains("<th>系统</th>"));
        assert_eq!(result.stats.tables, 1);
    }

    #[test]
    fn html_pre_code_detects_language() {
        let result = html("<pre><code class=\"language-javascript\">console.log(1);</code></pre>");
        assert!(result
            .outputs
            .html
            .contains("class=\"language-javascript\""));
        assert!(result
            .outputs
            .storage
            .contains("ac:name=\"language\">javascript"));
        assert!(result.outputs.wiki.contains("{code:language=javascript}"));
    }

    #[test]
    fn html_task_list_checkbox() {
        let result = html(concat!(
            "<ul><li><input type=\"checkbox\" checked> 已完成</li>",
            "<li><input type=\"checkbox\"> 未完成</li></ul>"
        ));
        assert!(result.outputs.markdown.contains("- [x] 已完成"));
        assert!(result.outputs.markdown.contains("- [ ] 未完成"));
        assert!(result.outputs.storage.contains("<ac:task-list>"));
    }

    #[test]
    fn html_relative_urls_and_data_images_are_warned() {
        let result = html(concat!(
            "<p><a href=\"/relative/page\">相对链接</a></p>",
            "<p><img src=\"data:image/png;base64,AAAA\"></p>"
        ));
        assert!(result.outputs.html.contains("/relative/page"));
        assert!(!result.outputs.html.contains("data:image/png"));
        assert!(result.warnings.iter().any(|w| w.contains("data: 图片")));
        assert!(result.warnings.iter().any(|w| w.contains("相对链接")));
    }

    #[test]
    fn wiki_escapes_special_characters() {
        let result = md("a | b {c} [d] e\n");
        let wiki = &result.outputs.wiki;
        assert!(wiki.contains("a \\| b"));
        assert!(wiki.contains("\\{c\\}"));
        assert!(wiki.contains("\\[d\\]"));
    }

    #[test]
    fn unsafe_link_is_removed() {
        let result = html("<p><a href=\"javascript:alert(1)\">点我</a></p>");
        assert!(!result.outputs.html.contains("javascript:"));
        assert!(!result.outputs.markdown.contains("javascript:"));
        assert!(result.warnings.iter().any(|w| w.contains("不安全")));
    }

    #[test]
    fn footnotes_degrade_to_text() {
        let result = md("正文[^1]\n\n[^1]: 脚注内容\n");
        assert!(result.outputs.markdown.contains("脚注内容"));
        assert!(result.warnings.iter().any(|w| w.contains("脚注")));
    }

    #[test]
    fn yaml_frontmatter_is_stripped() {
        let result = md("---\ntitle: 示例\ntags: [a, b]\n---\n\n# 正文\n");
        assert!(!result.outputs.markdown.contains("title: 示例"));
        assert!(result.outputs.markdown.contains("# 正文"));
        assert!(result.warnings.iter().any(|w| w.contains("frontmatter")));
    }

    #[test]
    fn forced_format_mismatch_adds_warning() {
        let result = convert("<p>html</p>", "markdown").expect("转换失败");
        assert_eq!(result.input_format, "markdown");
        assert!(result.warnings.iter().any(|w| w.contains("markdown")));
    }

    #[test]
    fn plain_text_has_no_markup() {
        let result = md("# 标题\n\n**粗体**\n\n- 项目\n");
        assert!(!result.outputs.plain_text.contains('#'));
        assert!(!result.outputs.plain_text.contains("**"));
        assert!(result.outputs.plain_text.contains("粗体"));
        assert!(result.outputs.plain_text.contains("项目"));
    }

    #[test]
    fn stats_count_structure() {
        let result = md("# H\n\n段落\n\n- a\n- b\n\n| x |\n| --- |\n| 1 |\n");
        assert_eq!(result.stats.headings, 1);
        // 列表项内部各有一个段落
        assert_eq!(result.stats.paragraphs, 3);
        assert_eq!(result.stats.list_items, 2);
        assert_eq!(result.stats.tables, 1);
        assert!(result.stats.blocks >= 4);
    }

    #[test]
    fn html_auto_detect_and_full_document() {
        let result = convert(
            "<!DOCTYPE html><html><body><h2>标题</h2><p>正文</p></body></html>",
            "auto",
        )
        .expect("自动识别失败");
        assert_eq!(result.detected_format, "html");
        assert_eq!(result.input_format, "html");
        assert!(result.outputs.markdown.contains("## 标题"));
    }

    #[test]
    fn markdown_special_text_is_escaped() {
        let result = md("正文包含 *星号* 和 [方括号] 以及 <尖括号>。\n");
        // 原文的 *星号* 会被解析为强调；方括号/尖括号在输出中必须转义，避免被二次解析
        assert!(result.outputs.markdown.contains("\\[方括号\\]"));
        assert!(result.outputs.markdown.contains("\\<尖括号\\>"));
    }

    #[test]
    fn tight_list_inline_formatting_is_preserved() {
        let result = md("- **粗体** 与 [链接](https://example.com) 以及 `代码`\n");
        assert!(
            result
                .outputs
                .markdown
                .contains("- **粗体** 与 [链接](https://example.com) 以及 `代码`"),
            "实际输出: {}",
            result.outputs.markdown
        );
        assert!(result.outputs.html.contains("<strong>粗体</strong>"));
        assert!(result
            .outputs
            .html
            .contains("<a href=\"https://example.com\">"));
        assert!(result.outputs.html.contains("<code>代码</code>"));
        assert_eq!(result.stats.paragraphs, 1);
        assert_eq!(result.stats.links, 1);
    }

    #[test]
    fn tight_list_image_is_not_lost() {
        let result = md("- ![图](https://example.com/a.png)\n");
        assert!(result
            .outputs
            .markdown
            .contains("![图](https://example.com/a.png)"));
        assert_eq!(result.stats.images, 1);
    }

    #[test]
    fn paragraph_starting_with_ordered_list_symbol_is_escaped() {
        let result = html("<p>1. 第一步</p><p>2024. 年度总结</p>");
        assert!(
            result.outputs.markdown.contains("1\\. 第一步"),
            "实际输出: {}",
            result.outputs.markdown
        );
        assert!(result.outputs.markdown.contains("2024\\. 年度总结"));
        let reparsed = convert(&result.outputs.markdown, "markdown").expect("重新解析失败");
        assert_eq!(reparsed.stats.list_items, 0);
    }

    #[test]
    fn horizontal_rule_at_start_is_not_treated_as_frontmatter() {
        let result = md("---\n\n正文段落\n\n---\n\n尾部段落\n");
        assert!(result.outputs.markdown.contains("正文段落"));
        assert!(result.outputs.markdown.contains("尾部段落"));
        assert!(!result.warnings.iter().any(|w| w.contains("frontmatter")));
    }

    #[test]
    fn javascript_url_with_control_char_is_removed() {
        let result = html("<p><a href=\"jav&#x09;ascript:alert(1)\">点我</a></p>");
        assert!(!result.outputs.html.contains("javascript:"));
        assert!(!result.outputs.markdown.contains("javascript:"));
        assert!(result.warnings.iter().any(|w| w.contains("不安全")));
    }

    #[test]
    fn data_link_is_removed() {
        let result = html("<p><a href=\"data:text/html,hello\">点我</a></p>");
        assert!(!result.outputs.html.contains("data:text/html"));
        assert!(result.warnings.iter().any(|w| w.contains("不安全")));
    }

    #[test]
    fn html_list_item_with_multiple_paragraphs_keeps_separation() {
        let result = html("<ul><li><p>first</p><p>second</p></li></ul>");
        assert!(
            result
                .outputs
                .html
                .contains("<li><p>first</p><p>second</p></li>"),
            "实际输出: {}",
            result.outputs.html
        );
        assert!(result.outputs.markdown.contains("first"));
        assert!(result.outputs.markdown.contains("second"));
    }

    #[test]
    fn storage_format_strips_xml_illegal_control_chars() {
        let result = md("```\nbefore\u{1b}[31mafter\n```\n");
        assert!(!result.outputs.storage.contains('\u{1b}'));
        assert!(result.outputs.storage.contains("before[31mafter"));
        assert!(!result.outputs.html.contains('\u{1b}'));
    }

    #[test]
    fn wiki_escapes_line_start_markup() {
        let result = html("<p># 不是列表</p><p>h1. 不是标题</p>");
        let wiki = &result.outputs.wiki;
        assert!(wiki.contains("\\# 不是列表"), "实际输出: {}", wiki);
        assert!(wiki.contains("h1\\."), "实际输出: {}", wiki);
    }

    #[test]
    fn markdown_with_html_examples_stays_markdown() {
        let input = "# HTML 教程\n\n示例：`<p>`、`<div>`、`<table>` 都是常见标签。\n";
        let result = convert(input, "auto").expect("自动识别失败");
        assert_eq!(result.detected_format, "markdown");
        assert!(result.outputs.markdown.contains("# HTML 教程"));
    }

    #[test]
    fn deeply_nested_input_does_not_overflow() {
        let markdown = format!("{}深层内容", "> ".repeat(400));
        let _ = convert(&markdown, "markdown");
        let html = format!("{}内容{}", "<div>".repeat(400), "</div>".repeat(400));
        let _ = convert(&html, "html");
    }

    #[test]
    fn link_title_trailing_backslash_is_escaped() {
        let result = html("<p><a href=\"https://example.com\" title=\"ends with\\\">链接</a></p>");
        let reparsed = convert(&result.outputs.markdown, "markdown").expect("重新解析失败");
        assert_eq!(reparsed.stats.links, 1);
    }
}
