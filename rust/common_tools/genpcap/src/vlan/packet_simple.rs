//! 简化的VLAN数据包构建功能
//!
//! 专注于基本VLAN支持，使用现有的数据包构建逻辑

use crate::core::IpVersion;

/// VLAN标签配置
#[derive(Debug, Clone)]
pub struct VlanTag {
    /// VLAN ID (1-4094)
    pub vlan_id: u16,
    /// 优先级 (0-7)
    pub priority: u8,
    /// DEI位 (Drop Eligible Indicator)
    pub dei: bool,
}

impl VlanTag {
    pub fn new(vlan_id: u16, priority: u8, dei: bool) -> Self {
        Self {
            vlan_id,
            priority,
            dei,
        }
    }

    /// 校验标签取值：VLAN ID 1-4094、优先级 0-7。
    pub fn validate(&self) -> Result<(), String> {
        if self.vlan_id == 0 || self.vlan_id > 4094 {
            return Err(format!(
                "无效的 VLAN ID: {}（有效范围 1-4094）",
                self.vlan_id
            ));
        }
        if self.priority > 7 {
            return Err(format!(
                "无效的 VLAN 优先级: {}（有效范围 0-7）",
                self.priority
            ));
        }
        Ok(())
    }

    /// 创建VLAN TCI (Tag Control Information)
    pub fn to_tci(&self) -> u16 {
        let mut tci = 0u16;

        // PCP: Priority Code Point (bits 13-15)
        tci |= ((self.priority as u16) & 0x07) << 13;

        // DEI: Drop Eligible Indicator (bit 12)
        if self.dei {
            tci |= 1 << 12;
        }

        // VLAN ID (bits 0-11)
        tci |= self.vlan_id & 0x0FFF;

        tci
    }
}

/// VLAN配置
#[derive(Debug, Clone)]
pub struct VlanConfig {
    /// 外层VLAN标签
    pub outer_tag: Option<VlanTag>,
    /// 内层VLAN标签 (用于QinQ)
    pub inner_tag: Option<VlanTag>,
    /// 是否为QinQ (双层VLAN)
    pub is_qinq: bool,
}

impl VlanConfig {
    pub fn new() -> Self {
        Self {
            outer_tag: None,
            inner_tag: None,
            is_qinq: false,
        }
    }

    /// 创建单层VLAN配置
    pub fn single_layer(vlan_id: u16, priority: u8, dei: bool) -> Self {
        Self {
            outer_tag: Some(VlanTag::new(vlan_id, priority, dei)),
            inner_tag: None,
            is_qinq: false,
        }
    }

    /// 创建双层VLAN (QinQ) 配置
    pub fn double_layer(
        outer_vlan_id: u16,
        inner_vlan_id: u16,
        outer_priority: u8,
        inner_priority: u8,
    ) -> Self {
        Self {
            outer_tag: Some(VlanTag::new(outer_vlan_id, outer_priority, false)),
            inner_tag: Some(VlanTag::new(inner_vlan_id, inner_priority, false)),
            is_qinq: true,
        }
    }

    /// 校验配置是否自洽：QinQ 必须同时有外层与内层标签；非 QinQ 不能只有内层标签。
    pub fn validate(&self) -> Result<(), String> {
        if self.is_qinq {
            match (&self.outer_tag, &self.inner_tag) {
                (Some(outer), Some(inner)) => {
                    outer.validate()?;
                    inner.validate()?;
                }
                _ => {
                    return Err("QinQ 需要同时提供外层与内层 VLAN 标签".to_string());
                }
            }
        } else {
            if self.inner_tag.is_some() {
                return Err("未启用 QinQ 时不能设置内层 VLAN 标签".to_string());
            }
            if let Some(outer) = &self.outer_tag {
                outer.validate()?;
            }
        }
        Ok(())
    }

    /// 添加VLAN标签到现有数据包。
    ///
    /// 帧布局（从以太网目的 MAC 起）：
    /// - 单层：`dst(6) src(6) 0x8100 TCI 原EtherType 载荷`
    /// - QinQ：`dst(6) src(6) 0x88A8 外层TCI 0x8100 内层TCI 原EtherType 载荷`
    ///
    /// 原以太网头的前 14 字节不是简单复制：12-14 字节处的 EtherType 要挪到标签之后。
    pub fn add_vlan_tags(&self, packet: Vec<u8>) -> Vec<u8> {
        if packet.len() < 14 {
            return packet;
        }
        let qinq = self.is_qinq && self.outer_tag.is_some() && self.inner_tag.is_some();
        if !qinq && self.outer_tag.is_none() {
            return packet; // 没有VLAN配置，返回原数据包
        }

        // 原 EtherType（标签插入后要保留在标签末尾）
        let original_ethertype = [packet[12], packet[13]];
        let payload = &packet[14..];
        let extra = if qinq { 8 } else { 4 };
        let mut new_packet = Vec::with_capacity(packet.len() + extra);

        // 目的 / 源 MAC（前 12 字节不变）
        new_packet.extend_from_slice(&packet[..12]);

        if qinq {
            let outer = self.outer_tag.as_ref().expect("qinq 已确认外层标签存在");
            let inner = self.inner_tag.as_ref().expect("qinq 已确认内层标签存在");
            new_packet.extend_from_slice(&0x88A8u16.to_be_bytes()); // 外层 QinQ EtherType
            new_packet.extend_from_slice(&outer.to_tci().to_be_bytes());
            new_packet.extend_from_slice(&0x8100u16.to_be_bytes()); // 内层 VLAN EtherType
            new_packet.extend_from_slice(&inner.to_tci().to_be_bytes());
        } else {
            let outer = self.outer_tag.as_ref().expect("已确认外层标签存在");
            new_packet.extend_from_slice(&0x8100u16.to_be_bytes());
            new_packet.extend_from_slice(&outer.to_tci().to_be_bytes());
        }

        // 保留原 EtherType，再接上原载荷
        new_packet.extend_from_slice(&original_ethertype);
        new_packet.extend_from_slice(payload);

        new_packet
    }
}

/// 解析MAC地址字符串
pub fn parse_mac_address(mac_str: &str) -> Result<[u8; 6], String> {
    let parts: Vec<&str> = mac_str.split(':').collect();
    if parts.len() != 6 {
        return Err("MAC地址格式错误，期望格式: XX:XX:XX:XX:XX:XX".to_string());
    }

    let mut mac_bytes = [0u8; 6];
    for (i, part) in parts.iter().enumerate() {
        mac_bytes[i] =
            u8::from_str_radix(part, 16).map_err(|_| format!("无效的MAC地址段: {}", part))?;
    }

    Ok(mac_bytes)
}

/// 构建VLAN以太网帧头（根据 IP 版本自动选择 EtherType）。
///
/// 只有 `is_qinq` 为真**且**外层与内层标签都存在时才输出双层标签；否则只要外层
/// 标签存在就退化为单层 802.1Q，避免生成缺少 TCI 字段的畸形帧。
pub fn build_vlan_ethernet_header(
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    vlan_config: &VlanConfig,
    ip_version: IpVersion,
) -> Vec<u8> {
    let mut header = Vec::with_capacity(22); // 最大: 14 + 4 + 4

    // 根据 IP 版本选择最终的以太网类型
    let final_ethertype = match ip_version {
        IpVersion::V4 => 0x0800u16, // IPv4
        IpVersion::V6 => 0x86DDu16, // IPv6
    };

    // 以太网头 (14字节中的 MAC 部分)
    header.extend_from_slice(&dst_mac);
    header.extend_from_slice(&src_mac);

    let qinq =
        vlan_config.is_qinq && vlan_config.outer_tag.is_some() && vlan_config.inner_tag.is_some();

    if qinq {
        // QinQ: 0x88A8 外层TCI 0x8100 内层TCI 最终EtherType
        header.extend_from_slice(&0x88A8u16.to_be_bytes()); // QinQ EtherType
        let outer = vlan_config
            .outer_tag
            .as_ref()
            .expect("qinq 已确认外层标签存在");
        header.extend_from_slice(&outer.to_tci().to_be_bytes());
        header.extend_from_slice(&0x8100u16.to_be_bytes()); // VLAN EtherType
        let inner = vlan_config
            .inner_tag
            .as_ref()
            .expect("qinq 已确认内层标签存在");
        header.extend_from_slice(&inner.to_tci().to_be_bytes());
        header.extend_from_slice(&final_ethertype.to_be_bytes());
    } else if let Some(vlan_tag) = &vlan_config.outer_tag {
        // 单层VLAN配置
        header.extend_from_slice(&0x8100u16.to_be_bytes()); // VLAN EtherType
        header.extend_from_slice(&vlan_tag.to_tci().to_be_bytes());
        header.extend_from_slice(&final_ethertype.to_be_bytes());
    } else {
        // 无VLAN配置
        header.extend_from_slice(&final_ethertype.to_be_bytes());
    }

    header
}

#[cfg(test)]
mod tests {
    use super::*;

    const DST: [u8; 6] = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
    const SRC: [u8; 6] = [0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb];

    fn tci(priority: u8, dei: bool, vid: u16) -> u16 {
        ((priority as u16 & 0x7) << 13) | ((dei as u16) << 12) | (vid & 0x0fff)
    }

    #[test]
    fn single_vlan_header_byte_offsets() {
        let cfg = VlanConfig::single_layer(100, 5, true);
        let h = build_vlan_ethernet_header(SRC, DST, &cfg, IpVersion::V4);
        assert_eq!(h.len(), 18);
        assert_eq!(&h[0..6], &DST);
        assert_eq!(&h[6..12], &SRC);
        assert_eq!(&h[12..14], &[0x81, 0x00]);
        assert_eq!(&h[14..16], &tci(5, true, 100).to_be_bytes());
        assert_eq!(&h[16..18], &[0x08, 0x00]);

        // IPv6 的最终 EtherType
        let h6 = build_vlan_ethernet_header(SRC, DST, &cfg, IpVersion::V6);
        assert_eq!(&h6[16..18], &[0x86, 0xdd]);
    }

    #[test]
    fn qinq_header_byte_offsets() {
        let cfg = VlanConfig::double_layer(200, 100, 3, 6);
        let h = build_vlan_ethernet_header(SRC, DST, &cfg, IpVersion::V4);
        assert_eq!(h.len(), 22);
        assert_eq!(&h[0..6], &DST);
        assert_eq!(&h[6..12], &SRC);
        assert_eq!(&h[12..14], &[0x88, 0xa8], "外层 EtherType 应为 0x88A8");
        assert_eq!(
            &h[14..16],
            &tci(3, false, 200).to_be_bytes(),
            "外层 TCI 偏移错误"
        );
        assert_eq!(&h[16..18], &[0x81, 0x00], "内层 EtherType 应为 0x8100");
        assert_eq!(
            &h[18..20],
            &tci(6, false, 100).to_be_bytes(),
            "内层 TCI 偏移错误"
        );
        assert_eq!(&h[20..22], &[0x08, 0x00]);

        let h6 = build_vlan_ethernet_header(SRC, DST, &cfg, IpVersion::V6);
        assert_eq!(&h6[20..22], &[0x86, 0xdd]);
    }

    #[test]
    fn qinq_without_inner_tag_falls_back_to_single_layer() {
        let cfg = VlanConfig {
            outer_tag: Some(VlanTag::new(200, 1, false)),
            inner_tag: None,
            is_qinq: true,
        };
        let h = build_vlan_ethernet_header(SRC, DST, &cfg, IpVersion::V4);
        assert_eq!(h.len(), 18, "缺少内层标签时不能输出双层头");
        assert_eq!(&h[12..14], &[0x81, 0x00]);
        assert_eq!(&h[14..16], &tci(1, false, 200).to_be_bytes());
    }

    #[test]
    fn add_vlan_tags_single_layer_offsets() {
        let cfg = VlanConfig::single_layer(100, 2, false);
        let payload = [0xde, 0xad, 0xbe, 0xef];
        let mut frame = Vec::new();
        frame.extend_from_slice(&DST);
        frame.extend_from_slice(&SRC);
        frame.extend_from_slice(&[0x08, 0x00]);
        frame.extend_from_slice(&payload);

        let out = cfg.add_vlan_tags(frame);
        assert_eq!(out.len(), 18 + payload.len());
        assert_eq!(&out[0..6], &DST);
        assert_eq!(&out[6..12], &SRC);
        assert_eq!(&out[12..14], &[0x81, 0x00]);
        assert_eq!(&out[14..16], &tci(2, false, 100).to_be_bytes());
        assert_eq!(&out[16..18], &[0x08, 0x00], "原 EtherType 应在标签之后");
        assert_eq!(&out[18..], &payload);
    }

    #[test]
    fn add_vlan_tags_qinq_offsets_and_preserves_ethertype() {
        let cfg = VlanConfig::double_layer(200, 100, 3, 4);
        let payload = [1, 2, 3, 4, 5];
        let mut frame = Vec::new();
        frame.extend_from_slice(&DST);
        frame.extend_from_slice(&SRC);
        frame.extend_from_slice(&[0x86, 0xdd]); // 原 IPv6 EtherType
        frame.extend_from_slice(&payload);

        let out = cfg.add_vlan_tags(frame);
        assert_eq!(out.len(), 22 + payload.len());
        assert_eq!(&out[12..14], &[0x88, 0xa8]);
        assert_eq!(&out[14..16], &tci(3, false, 200).to_be_bytes());
        assert_eq!(&out[16..18], &[0x81, 0x00]);
        assert_eq!(&out[18..20], &tci(4, false, 100).to_be_bytes());
        assert_eq!(&out[20..22], &[0x86, 0xdd], "原 IPv6 EtherType 应保留");
        assert_eq!(&out[22..], &payload);
    }

    #[test]
    fn add_vlan_tags_without_config_is_noop() {
        let cfg = VlanConfig::new();
        let frame = vec![0u8; 20];
        assert_eq!(cfg.add_vlan_tags(frame.clone()), frame);
    }

    #[test]
    fn tag_and_config_validation() {
        assert!(VlanTag::new(0, 0, false).validate().is_err());
        assert!(VlanTag::new(4095, 0, false).validate().is_err());
        assert!(VlanTag::new(100, 8, false).validate().is_err());
        assert!(VlanTag::new(100, 7, true).validate().is_ok());

        // QinQ 必须同时有内外层标签
        let bad_qinq = VlanConfig {
            outer_tag: Some(VlanTag::new(200, 0, false)),
            inner_tag: None,
            is_qinq: true,
        };
        assert!(bad_qinq.validate().is_err());

        // 非 QinQ 不能只有内层
        let bad_single = VlanConfig {
            outer_tag: None,
            inner_tag: Some(VlanTag::new(100, 0, false)),
            is_qinq: false,
        };
        assert!(bad_single.validate().is_err());

        assert!(VlanConfig::single_layer(100, 0, false).validate().is_ok());
        assert!(VlanConfig::double_layer(200, 100, 0, 0).validate().is_ok());
    }
}
