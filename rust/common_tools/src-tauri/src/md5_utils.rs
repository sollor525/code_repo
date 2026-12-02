use serde::{Deserialize, Serialize};

/// 文件 MD5 的最大字节数（64 MiB）。
///
/// 上传字节路径在哈希前检查大小，避免对超大输入做无上限计算。
pub const MAX_FILE_MD5_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Serialize, Deserialize, Debug)]
pub struct Md5Response {
    pub success: bool,
    pub md5_hash: Option<String>,
    pub input_type: String,
    pub input_size: Option<usize>,
    pub error: Option<String>,
}

/// 计算字符串的 MD5 哈希值
pub fn calculate_text_md5(text: &str) -> String {
    let digest = md5::compute(text);
    format!("{:x}", digest)
}

fn too_large_error(size: u64) -> String {
    format!(
        "数据过大（{size} 字节，最大 {} MB）",
        MAX_FILE_MD5_BYTES / (1024 * 1024)
    )
}

/// 计算二进制数据的 MD5 哈希值
///
/// 用于桌面端「文件 MD5」：浏览器的文件选择框只暴露文件名而非真实路径，
/// 服务器无法按路径读取本地文件，因此前端直接读取文件内容并上传字节，
/// 由此函数对内容求 MD5（避免依赖服务器端文件系统路径）。
pub fn calculate_data_md5(data: &[u8]) -> String {
    let digest = md5::compute(data);
    format!("{:x}", digest)
}

/// 对上传的文件字节构造 MD5 响应。
///
/// 上传路线同样有 64 MiB 上限（请求体在到达这里前已进内存，但至少避免对超大
/// 数据做无上限的哈希计算）。
pub fn process_md5_bytes(data: &[u8]) -> Md5Response {
    if data.len() as u64 > MAX_FILE_MD5_BYTES {
        return Md5Response {
            success: false,
            md5_hash: None,
            input_type: "file".to_string(),
            input_size: Some(data.len()),
            error: Some(too_large_error(data.len() as u64)),
        };
    }
    Md5Response {
        success: true,
        md5_hash: Some(calculate_data_md5(data)),
        input_type: "file".to_string(),
        input_size: Some(data.len()),
        error: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_text_md5() {
        let text = "Hello, World!";
        let hash = calculate_text_md5(text);
        assert_eq!(hash, "65a8e27d8879283831b664bd8b7f0ad4");
    }

    #[test]
    fn test_empty_text_md5() {
        let text = "";
        let hash = calculate_text_md5(text);
        assert_eq!(hash, "d41d8cd98f00b204e9800998ecf8427e");
    }

    #[test]
    fn test_chinese_text_md5() {
        let text = "你好，世界！";
        let hash = calculate_text_md5(text);
        assert_eq!(hash, "5082079d92a8ef985f59e001d445ff20");
    }

    #[test]
    fn test_data_md5_matches_text() {
        // 对相同内容，字节 MD5 应与文本 MD5 一致
        assert_eq!(
            calculate_data_md5(b"Hello, World!"),
            "65a8e27d8879283831b664bd8b7f0ad4"
        );
        assert_eq!(calculate_data_md5(b""), "d41d8cd98f00b204e9800998ecf8427e");
    }

    #[test]
    fn test_process_md5_bytes_builds_file_response() {
        let response = process_md5_bytes(b"Hello, World!");
        assert!(response.success);
        assert_eq!(
            response.md5_hash.as_deref(),
            Some("65a8e27d8879283831b664bd8b7f0ad4")
        );
        assert_eq!(response.input_type, "file");
        assert_eq!(response.input_size, Some(13));
        assert!(response.error.is_none());

        // 空内容也应有合法 MD5，而不是被当成「未接收到内容」
        let empty = process_md5_bytes(b"");
        assert!(empty.success);
        assert_eq!(
            empty.md5_hash.as_deref(),
            Some("d41d8cd98f00b204e9800998ecf8427e")
        );
    }
}
