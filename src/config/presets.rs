use std::path::{Path, PathBuf};

use anyhow::Result;
use uuid::Uuid;

use super::{Credentials, GenerationRequest, Protocol, ServerConfig};

mod anytls;
mod hysteria2;
mod naiveproxy;
mod reality;
mod shadowsocks;
mod snell;
mod socks5;
mod tls;
mod trojan_reality;
mod trojan_tls;
mod tuic;
pub(super) mod vless_enc;
mod vless_sudoku;
mod vless_tls_vision;
mod vless_ws_tls;
mod vless_xhttp_reality;
mod vmess_ws_tls;

type Generator = fn(&GenerationRequest, &Path, Uuid) -> Result<GeneratedPreset>;

pub(super) struct PresetDescriptor {
    pub protocol: Protocol,
    #[cfg_attr(not(test), allow(dead_code))]
    pub menu_number: usize,
    pub menu_label: &'static str,
    #[cfg_attr(not(test), allow(dead_code))]
    pub advanced_label: &'static str,
    pub slug: &'static str,
    pub display_prefix: &'static str,
    pub tcp_required: bool,
    pub udp_required: bool,
    generator: Generator,
}

pub(super) struct GeneratedPreset {
    pub server: ServerConfig,
    pub credentials: Credentials,
    pub certificate_path: Option<PathBuf>,
    pub certificate_key_path: Option<PathBuf>,
    pub naive_certificate_validity: Option<super::NaiveCertificateValidity>,
}

const PRESETS: &[PresetDescriptor] = &[
    PresetDescriptor {
        protocol: Protocol::Reality,
        menu_number: 1,
        menu_label: "VLESS-REALITY",
        advanced_label: "VLESS-REALITY",
        slug: "reality",
        display_prefix: "VLESS-REALITY",
        tcp_required: true,
        udp_required: false,
        generator: reality::generate,
    },
    PresetDescriptor {
        protocol: Protocol::Hysteria2,
        menu_number: 2,
        menu_label: "Hysteria2",
        advanced_label: "Hysteria2",
        slug: "hysteria2",
        display_prefix: "HYSTERIA2",
        tcp_required: false,
        udp_required: true,
        generator: hysteria2::generate,
    },
    PresetDescriptor {
        protocol: Protocol::Shadowsocks,
        menu_number: 3,
        menu_label: "Shadowsocks",
        advanced_label: "Shadowsocks",
        slug: "shadowsocks",
        display_prefix: "SHADOWSOCKS",
        tcp_required: true,
        udp_required: true,
        generator: shadowsocks::generate,
    },
    PresetDescriptor {
        protocol: Protocol::VlessXhttpReality,
        menu_number: 4,
        menu_label: "VLESS-XHTTP-REALITY",
        advanced_label: "VLESS-XHTTP-REALITY",
        slug: "vless-xhttp-reality",
        display_prefix: "VLESS-XHTTP-REALITY",
        tcp_required: true,
        udp_required: false,
        generator: vless_xhttp_reality::generate,
    },
    PresetDescriptor {
        protocol: Protocol::VlessEnc,
        menu_number: 5,
        menu_label: "VLESS-ENC",
        advanced_label: "VLESS-ENC",
        slug: "vless-enc",
        display_prefix: "VLESS-ENC",
        tcp_required: true,
        udp_required: false,
        generator: vless_enc::generate,
    },
    PresetDescriptor {
        protocol: Protocol::NaiveProxy,
        menu_number: 6,
        menu_label: "NaiveProxy",
        advanced_label: "NaiveProxy",
        slug: "naiveproxy",
        display_prefix: "NAIVEPROXY",
        tcp_required: true,
        udp_required: false,
        generator: naiveproxy::generate,
    },
    PresetDescriptor {
        protocol: Protocol::AnyTls,
        menu_number: 7,
        menu_label: "AnyTLS",
        advanced_label: "AnyTLS",
        slug: "anytls",
        display_prefix: "ANYTLS",
        tcp_required: true,
        udp_required: false,
        generator: anytls::generate,
    },
    PresetDescriptor {
        protocol: Protocol::Tuic,
        menu_number: 8,
        menu_label: "TUIC",
        advanced_label: "TUIC",
        slug: "tuic",
        display_prefix: "TUIC",
        tcp_required: false,
        udp_required: true,
        generator: tuic::generate,
    },
    PresetDescriptor {
        protocol: Protocol::VlessTlsVision,
        menu_number: 9,
        menu_label: "VLESS-TLS-Vision",
        advanced_label: "VLESS-TLS-Vision",
        slug: "vless-tls-vision",
        display_prefix: "VLESS-TLS-VISION",
        tcp_required: true,
        udp_required: false,
        generator: vless_tls_vision::generate,
    },
    PresetDescriptor {
        protocol: Protocol::TrojanTls,
        menu_number: 10,
        menu_label: "Trojan-TLS",
        advanced_label: "Trojan-TLS",
        slug: "trojan-tls",
        display_prefix: "TROJAN-TLS",
        tcp_required: true,
        udp_required: false,
        generator: trojan_tls::generate,
    },
    PresetDescriptor {
        protocol: Protocol::VlessWsTls,
        menu_number: 11,
        menu_label: "VLESS-WS-TLS",
        advanced_label: "VLESS-WS-TLS",
        slug: "vless-ws-tls",
        display_prefix: "VLESS-WS-TLS",
        tcp_required: true,
        udp_required: false,
        generator: vless_ws_tls::generate,
    },
    PresetDescriptor {
        protocol: Protocol::TrojanReality,
        menu_number: 12,
        menu_label: "Trojan-REALITY",
        advanced_label: "Trojan-REALITY",
        slug: "trojan-reality",
        display_prefix: "TROJAN-REALITY",
        tcp_required: true,
        udp_required: false,
        generator: trojan_reality::generate,
    },
    PresetDescriptor {
        protocol: Protocol::Snell,
        menu_number: 13,
        menu_label: "Snell v3",
        advanced_label: "Snell v3",
        slug: "snell",
        display_prefix: "SNELL",
        tcp_required: true,
        udp_required: false,
        generator: snell::generate,
    },
    PresetDescriptor {
        protocol: Protocol::VmessWsTls,
        menu_number: 14,
        menu_label: "VMess-WS-TLS",
        advanced_label: "VMess-WS-TLS",
        slug: "vmess-ws-tls",
        display_prefix: "VMESS-WS-TLS",
        tcp_required: true,
        udp_required: false,
        generator: vmess_ws_tls::generate,
    },
    PresetDescriptor {
        protocol: Protocol::Socks5,
        menu_number: 15,
        menu_label: "SOCKS5",
        advanced_label: "SOCKS5",
        slug: "socks5",
        display_prefix: "SOCKS5",
        tcp_required: true,
        udp_required: false,
        generator: socks5::generate,
    },
    PresetDescriptor {
        protocol: Protocol::VlessSudoku,
        menu_number: 16,
        menu_label: "VLESS-Sudoku",
        advanced_label: "VLESS-Sudoku",
        slug: "vless-sudoku",
        display_prefix: "VLESS-SUDOKU",
        tcp_required: true,
        udp_required: false,
        generator: vless_sudoku::generate,
    },
];

#[cfg(test)]
pub(super) fn all() -> &'static [PresetDescriptor] {
    PRESETS
}

pub(super) fn descriptor(protocol: Protocol) -> &'static PresetDescriptor {
    PRESETS
        .iter()
        .find(|preset| preset.protocol == protocol)
        .expect("every Protocol variant must have one preset descriptor")
}

#[cfg(test)]
pub(super) fn from_menu_number(number: usize) -> Option<Protocol> {
    PRESETS
        .iter()
        .find(|preset| preset.menu_number == number)
        .map(|preset| preset.protocol)
}

pub(super) fn generate(
    request: &GenerationRequest,
    parent: &Path,
    profile_id: Uuid,
) -> Result<GeneratedPreset> {
    (descriptor(request.protocol).generator)(request, parent, profile_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_has_one_contiguous_entry_for_every_protocol() {
        let expected = [
            Protocol::Reality,
            Protocol::Hysteria2,
            Protocol::Shadowsocks,
            Protocol::VlessXhttpReality,
            Protocol::VlessEnc,
            Protocol::NaiveProxy,
            Protocol::AnyTls,
            Protocol::Tuic,
            Protocol::VlessTlsVision,
            Protocol::TrojanTls,
            Protocol::VlessWsTls,
            Protocol::TrojanReality,
            Protocol::Snell,
            Protocol::VmessWsTls,
            Protocol::Socks5,
            Protocol::VlessSudoku,
        ];
        assert_eq!(PRESETS.len(), expected.len());
        for (index, (preset, protocol)) in PRESETS.iter().zip(expected).enumerate() {
            assert_eq!(preset.menu_number, index + 1);
            assert_eq!(preset.protocol, protocol);
            assert_eq!(from_menu_number(index + 1), Some(protocol));
            assert_eq!(descriptor(protocol).menu_number, index + 1);
        }
        assert_eq!(from_menu_number(0), None);
        assert_eq!(from_menu_number(PRESETS.len() + 1), None);
    }
}
