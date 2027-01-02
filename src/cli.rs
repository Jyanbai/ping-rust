use std::{
    io::{self, IsTerminal, Write},
    path::{Path, PathBuf},
};

use crate::menu::input;
use anyhow::{bail, Context, Result};
use clap::{Args, Parser, Subcommand, ValueEnum};
use colored::Colorize;
use qrcode::{render::unicode, EcLevel, QrCode};
use uuid::Uuid;

use crate::{
    client::{self, ClientFormat, TlsExport},
    config::{
        self, AnyTlsMode, AnyTlsUser, GenerationOptions, GenerationRequest, Protocol,
        ShadowsocksCipher, ShadowsocksMode, SnellCipher,
    },
    deployment, fast_add, install_self,
    installer::{self, InstallMethod},
    menu, operations, self_update,
    service::{self, ServiceAction},
};

/// 构建时注入的 git commit；无 .git 的源码构建为 "unknown"。
pub const GIT_COMMIT: &str = env!("PING_RUST_GIT_COMMIT");

/// `--version` / `-V` 的输出：stdout 第一行保持 `ping-rust <版本>`（已发布版本的 self-update
/// 校验按整行精确比较 stdout），commit 单独输出到 stderr。
pub fn version_output() -> (String, String) {
    (
        format!("ping-rust {}", env!("CARGO_PKG_VERSION")),
        format!("commit {GIT_COMMIT}"),
    )
}

/// 仅当参数恰好为单个 `--version` 或 `-V` 时返回 true。
pub fn is_version_request<I: IntoIterator<Item = String>>(args: I) -> bool {
    let args: Vec<String> = args.into_iter().skip(1).collect();
    args.len() == 1 && matches!(args[0].as_str(), "--version" | "-V")
}

#[derive(Debug, Parser)]
#[command(name = "ping-rust")]
#[command(version, about = "shoes 代理的一键安装与管理工具")]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// 可选的 SNI 检测与推荐，只输出结果，不更改配置
    Sni {
        #[command(subcommand)]
        command: crate::sni::Command,
    },
    /// 管理 Let's Encrypt 自动证书
    Acme {
        #[command(subcommand)]
        command: crate::acme::Command,
    },
    /// 多用户管理：每个用户一个独立节点，按端口统计流量、配额、到期和 IP 数
    #[command(hide = true)]
    Users {
        #[command(subcommand)]
        command: crate::users::Command,
    },
    /// 管理现有 SOCKS5 节点
    Socks5 {
        #[command(subcommand)]
        command: Socks5Command,
    },
    /// 打开数字菜单（不带子命令时的默认行为）
    Menu,
    /// 首次安装时零输入部署默认 VLESS-REALITY
    #[command(hide = true)]
    Bootstrap,
    /// 将已校验的当前二进制原子安装到目标目录
    #[command(hide = true)]
    InstallSelf {
        #[arg(long)]
        install_dir: PathBuf,
        #[arg(long)]
        quiet: bool,
        #[arg(long)]
        no_bootstrap: bool,
    },
    /// 安装 shoes
    Install {
        #[arg(long, value_enum, default_value_t = InstallMethod::Release)]
        method: InstallMethod,
    },
    /// 生成服务端配置
    Generate(Box<GenerateArgs>),
    /// 像 233boy 一样快速添加配置并直接输出分享链接
    #[command(alias = "a")]
    Add(Box<AddArgs>),
    /// 管理 shoes systemd 服务
    Service {
        #[arg(value_enum)]
        action: ServiceAction,
    },
    /// 查看服务状态并检查 NaiveProxy 测试证书有效期
    Status,
    /// 重新生成 NaiveProxy 自签测试证书（dry-run、事务和受控重启）
    RegenerateTestCertificate {
        /// 配置名称或 UUID；只有一个配置时可省略
        profile: Option<String>,
    },
    /// 查看安装、配置和服务信息
    #[command(alias = "i")]
    Info {
        /// 配置 UUID 或名称；省略时显示全部配置
        profile: Option<String>,
    },
    /// 重新输出配置的分享链接
    Url {
        /// 配置 UUID 或名称；只有一个配置时可省略
        profile: Option<String>,
        /// 覆盖保存的服务器公网 IP 或域名
        #[arg(long)]
        server_address: Option<String>,
        /// 允许输出不校验自签 TLS 服务器身份的链接
        #[arg(long)]
        allow_insecure: bool,
    },
    /// 显示配置分享链接的终端二维码
    Qr {
        /// 配置 UUID 或名称；只有一个配置时可省略
        profile: Option<String>,
        /// 覆盖保存的服务器公网 IP 或域名
        #[arg(long)]
        server_address: Option<String>,
        /// 允许输出不校验自签 TLS 服务器身份的二维码
        #[arg(long)]
        allow_insecure: bool,
    },
    /// 删除一个由 ping-rust 管理的配置
    Delete {
        profile: Uuid,
        /// 跳过确认保护（脚本调用时必需）
        #[arg(long)]
        yes: bool,
    },
    /// 导出客户端配置
    Export {
        #[arg(value_enum)]
        format: ClientFormat,
        /// 配置 UUID；只有一个配置时可省略
        #[arg(long)]
        profile: Option<Uuid>,
        /// VPS 公网域名或 IP
        #[arg(long)]
        server: String,
        #[arg(long)]
        output: Option<PathBuf>,
        /// 允许 NekoBox 导出跳过自签 TLS 服务器身份校验（不影响 Clash Meta 或 sing-box）
        #[arg(long)]
        allow_insecure: bool,
    },
    /// 查看服务日志
    Logs {
        #[arg(short = 'n', long, default_value_t = 100)]
        lines: usize,
    },
    /// 检查 TCP/UDP 端口是否可用
    CheckPort {
        port: u16,
        #[arg(long, value_enum, default_value_t = PortKind::Both)]
        kind: PortKind,
    },
    /// 备份配置
    Backup { output: Option<PathBuf> },
    /// 恢复配置
    Restore { archive: PathBuf },
    /// 开启 BBR
    EnableBbr,
    /// 更新 shoes
    Update {
        #[arg(long, value_enum, default_value_t = InstallMethod::Release)]
        method: InstallMethod,
        /// 明确允许 shoes Release 降级或来源未知的旧安装
        #[arg(long)]
        allow_downgrade: bool,
    },
    /// 更新 ping-rust 自身（不会修改 shoes）
    SelfUpdate {
        /// 安装指定版本，例如 v0.1.2；默认使用最新 Release
        #[arg(long, value_name = "VERSION")]
        version: Option<String>,
        /// 即使版本相同也重新安装
        #[arg(long)]
        force: bool,
        /// 有节点使用自动申请的证书时，明确允许换到没有证书续期功能的旧版本
        #[arg(long)]
        allow_downgrade: bool,
    },
    /// 卸载 shoes（默认保留配置）
    Uninstall {
        #[arg(long)]
        purge: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum Socks5Command {
    /// 加固旧版无认证公网 SOCKS5 节点
    Secure {
        /// 节点名称或 UUID
        profile: String,
        /// 生成随机用户名和密码，保留原监听地址
        #[arg(long, conflicts_with = "local")]
        auth: bool,
        /// 改为仅监听本机回环地址
        #[arg(long)]
        local: bool,
        /// 预览脱敏后的配置差异
        #[arg(long)]
        dry_run: bool,
        /// 使用非交互模式，必须显式指定 --auth 或 --local
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Debug, Args)]
pub struct AddArgs {
    #[command(flatten)]
    pub vless_enc: crate::vless_encryption::Options,
    #[arg(value_enum)]
    pub protocol: Protocol,
    /// XHTTP 路径；省略时随机生成 / 加 16 位小写十六进制
    #[arg(long, value_parser = parse_xhttp_path)]
    pub xhttp_path: Option<String>,
    /// 快速添加位置参数端口，例如 `prs add reality 443`
    #[arg(value_name = "PORT", conflicts_with_all = ["port", "random_port"])]
    pub legacy_port: Option<u16>,
    /// 指定监听端口
    #[arg(long, conflicts_with_all = ["legacy_port", "random_port"])]
    pub port: Option<u16>,
    /// 显式要求随机可用端口（未指定端口时本来就是默认行为）
    #[arg(long)]
    pub random_port: bool,
    /// 配置名称；默认自动生成
    #[arg(long)]
    pub name: Option<String>,
    /// 客户端连接使用的服务器公网 IP 或域名
    #[arg(long)]
    pub server_address: Option<String>,
    /// Reality/ShadowTLS SNI 或 TLS 证书名称；未指定时自动检测选择 SNI
    #[arg(long)]
    pub server_name: Option<String>,
    /// shoes 未安装时自动确认安装
    #[arg(long)]
    pub yes: bool,
    /// stdout 只输出一行分享 URI（Snell v3 无标准 URI，不支持）
    #[arg(long)]
    pub plain: bool,
    /// 允许输出不校验自签 TLS 服务器身份的分享链接
    #[arg(long)]
    pub allow_insecure: bool,
    /// 显式创建 Shadowsocks 2022 + ShadowTLS v3（TCP-only）
    #[arg(long)]
    pub shadowtls: bool,
    /// NaiveProxy 使用测试自签名证书；生产请提供 --cert/--key
    #[arg(long)]
    pub self_signed: bool,
    /// NaiveProxy 用户名
    #[arg(long)]
    pub username: Option<String>,
    /// NaiveProxy/其它协议密码
    #[arg(long)]
    pub password: Option<String>,
    /// 向 Let's Encrypt 自动申请受信任证书并定时续期；需要 --server-name 指定已指向本机的域名，
    /// 签发时临时使用 80 端口
    #[arg(long, conflicts_with_all = ["cert", "key", "self_signed"])]
    pub acme: bool,
    /// 同意 Let's Encrypt 用户协议（第一次使用自动证书且非交互运行时必需）
    #[arg(long, requires = "acme")]
    pub acme_agree_tos: bool,
    /// NaiveProxy 服务器证书
    #[arg(long, requires = "key")]
    pub cert: Option<PathBuf>,
    /// NaiveProxy 服务器私钥
    #[arg(long, requires = "cert")]
    pub key: Option<PathBuf>,
    /// NaiveProxy padding（默认开启）
    #[arg(long, conflicts_with = "no_padding")]
    pub padding: bool,
    #[arg(long)]
    pub no_padding: bool,
    #[arg(long, conflicts_with = "no_udp")]
    pub udp: bool,
    #[arg(long = "no-udp", conflicts_with = "udp")]
    pub no_udp: bool,
    /// NaiveProxy 静态 fallback 目录
    #[arg(long)]
    pub fallback: Option<String>,
}

#[derive(Debug, Args)]
pub struct GenerateArgs {
    #[command(flatten)]
    vless_enc: crate::vless_encryption::Options,
    /// 配置显示名称
    #[arg(long)]
    name: Option<String>,
    #[arg(value_enum)]
    protocol: Protocol,
    #[arg(long, default_value_t = 443)]
    port: u16,
    #[arg(long)]
    output: Option<PathBuf>,
    /// Reality/ShadowTLS SNI 或 QUIC/TLS 证书域名；generate 未指定时从名单随机选，不检测连通性
    #[arg(long)]
    server_name: Option<String>,
    /// Reality fallback，格式为 host:port
    #[arg(long)]
    dest: Option<String>,
    /// Reality short ID；不指定时安全随机生成
    #[arg(long)]
    short_id: Option<String>,
    /// Reality 允许的最大时间差（毫秒）
    #[arg(long, default_value_t = 60_000)]
    reality_max_time_diff: u64,
    /// 禁用协议 UDP 支持
    #[arg(long = "no-udp", alias = "disable-udp", conflicts_with = "udp")]
    disable_udp: bool,
    /// 显式启用协议 UDP 支持（默认已启用）
    #[arg(long, conflicts_with = "disable_udp")]
    udp: bool,
    /// Hysteria2/TUIC 的 QUIC endpoint 数；0 表示跟随 shoes 线程数
    #[arg(long, default_value_t = 0)]
    quic_endpoints: usize,
    /// 为 TUIC v5 启用 0-RTT
    #[arg(long)]
    zero_rtt: bool,
    /// Shadowsocks/Snell 加密方式；省略时按协议使用安全默认值
    #[arg(long, value_enum)]
    cipher: Option<ShadowsocksCipher>,
    /// Shadowsocks、Snell 或 SOCKS5 密码；省略时安全随机生成
    #[arg(long)]
    password: Option<String>,
    /// 为 Shadowsocks 启用 ShadowTLS v3（TCP-only）
    #[arg(long)]
    shadowtls: bool,
    /// ShadowTLS v3 密码；省略时安全随机生成
    #[arg(long, requires = "shadowtls")]
    shadowtls_password: Option<String>,
    /// ShadowTLS 远程握手目标，格式为 host:port；默认 SNI:443
    #[arg(long, requires = "shadowtls")]
    handshake: Option<String>,
    /// SOCKS5 用户名；省略时安全随机生成
    #[arg(long)]
    username: Option<String>,
    /// 显式创建无认证 SOCKS5（不推荐用于公网监听）
    #[arg(long, conflicts_with_all = ["username", "password"])]
    no_auth: bool,
    /// AnyTLS 外层安全模式
    #[arg(long, value_enum, default_value_t = AnyTlsMode::default())]
    anytls_mode: AnyTlsMode,
    /// AnyTLS 用户，可重复；格式为 `[名称:]密码`
    #[arg(long = "user")]
    anytls_users: Vec<AnyTlsUser>,
    /// AnyTLS padding 条目，可重复，例如 --padding stop=8 --padding 0=30-30
    #[arg(long = "padding", num_args = 0..=1, default_missing_value = "true")]
    anytls_padding: Vec<String>,
    /// AnyTLS 认证失败 fallback，格式为 host:port
    #[arg(long)]
    fallback: Option<String>,
    /// VLESS-WS-TLS/VMess-WS-TLS 的 WebSocket 路径；不指定时安全随机生成
    #[arg(long)]
    websocket_path: Option<String>,
    /// VLESS-XHTTP-REALITY 路径；只接受 / 和 URL 非保留字符
    #[arg(long, value_parser = parse_xhttp_path)]
    xhttp_path: Option<String>,
    /// 使用 TLS 的协议预设所需 PEM 证书；不指定时生成自签名证书
    #[arg(long, requires = "key")]
    cert: Option<PathBuf>,
    /// 与 --cert 配套的 PEM 私钥
    #[arg(long, requires = "cert")]
    key: Option<PathBuf>,
    /// NaiveProxy 使用测试自签名证书
    #[arg(long)]
    self_signed: bool,
    #[arg(long)]
    no_padding: bool,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum PortKind {
    Tcp,
    Udp,
    Both,
}

pub async fn run(cli: Cli) -> Result<()> {
    match cli.command.unwrap_or(Command::Menu) {
        Command::Sni { command } => crate::sni::run(command).await,
        Command::Acme { command } => crate::acme::run(command).await,
        Command::Users { command } => crate::users::run(command).await,
        Command::Socks5 {
            command:
                Socks5Command::Secure {
                    profile,
                    auth,
                    local,
                    dry_run,
                    yes,
                },
        } => {
            let mode = match (auth, local) {
                (true, _) => Some(config::Socks5SecureMode::Auth),
                (_, true) => Some(config::Socks5SecureMode::Local),
                _ => None,
            };
            if mode.is_none() && (yes || !io::stdin().is_terminal() || !io::stdout().is_terminal())
            {
                bail!("非交互模式必须显式指定 --auth 或 --local");
            }
            config::secure_socks5(&profile, dry_run, || {
                if mode.is_some() {
                    return Ok(mode);
                }
                println!("1) 启用用户名密码认证：保留监听地址，远端客户端需更新凭据。");
                println!("2) 仅监听回环地址：远端连接将中断。");
                println!("0) 取消");
                let choice =
                    match input::read_menu_choice(&mut io::stdin().lock(), &mut io::stdout(), 2) {
                        Ok(choice) => choice,
                        Err(error) if error.is::<input::MenuEof>() => return Ok(None),
                        Err(error) => return Err(error),
                    };
                Ok(match choice.trim().parse::<u8>()? {
                    1 => Some(config::Socks5SecureMode::Auth),
                    2 => Some(config::Socks5SecureMode::Local),
                    _ => None,
                })
            })
            .await
        }
        Command::Menu => menu::run().await,
        Command::Bootstrap => {
            if !bootstrap_default_reality().await? {
                println!("检测到已有 shoes 配置，跳过默认 VLESS-REALITY 部署。");
                restore_acme_timer_for_current_binary();
            }
            Ok(())
        }
        Command::InstallSelf {
            install_dir,
            quiet,
            no_bootstrap,
        } => {
            let report = install_self::install(&install_dir, quiet)?;
            println!("安装成功：ping-rust {}", env!("CARGO_PKG_VERSION"));
            // 卸载时保留了配置、之后重新安装：还有节点使用自动证书就重建续期定时器。
            crate::acme::restore_timer_after_install(&report.destination);
            // 用过用户管理就重建流量同步定时器和 nftables 规则。
            crate::users::restore_after_install(&report.destination);
            if !no_bootstrap {
                if !quiet {
                    println!("正在零输入部署默认 VLESS-REALITY（随机端口）...");
                }
                if crate::utils::is_root()? {
                    bootstrap_default_reality().await?;
                } else {
                    install_self::run_bootstrap_as_root(&report.destination)?;
                }
            }
            println!("管理命令：sudo {}", report.command);
            Ok(())
        }
        Command::Install { method } => {
            let report = installer::install(method, false).await?;
            service::install_unit(false)?;
            restore_acme_timer_for_current_binary();
            println!("{} {}", "shoes 安装成功：".green(), report.version);
            println!("来源：{}", report.source);
            println!("路径：{}", report.destination.display());
            println!("systemd unit 已写入；生成配置后再启动服务。");
            Ok(())
        }
        Command::Generate(args) => {
            let GenerateArgs {
                vless_enc,
                name,
                protocol,
                port,
                output,
                server_name,
                dest,
                short_id,
                reality_max_time_diff,
                disable_udp,
                udp,
                quic_endpoints,
                zero_rtt,
                cipher,
                password,
                shadowtls,
                shadowtls_password,
                handshake,
                username,
                no_auth,
                anytls_mode,
                mut anytls_users,
                anytls_padding,
                fallback,
                websocket_path,
                xhttp_path,
                cert,
                key,
                self_signed,
                no_padding,
            } = *args;
            if password.is_some()
                && !matches!(
                    protocol,
                    Protocol::Shadowsocks
                        | Protocol::Snell
                        | Protocol::Socks5
                        | Protocol::NaiveProxy
                )
            {
                bail!("--password 仅适用于 Shadowsocks、Snell v3、SOCKS5 或 NaiveProxy");
            }
            if username.is_some() && !matches!(protocol, Protocol::Socks5 | Protocol::NaiveProxy) {
                bail!("--username 仅适用于 SOCKS5 或 NaiveProxy");
            }
            if fallback.is_some() && !matches!(protocol, Protocol::AnyTls | Protocol::NaiveProxy) {
                bail!("--fallback 仅适用于 AnyTLS 或 NaiveProxy");
            }
            if !anytls_padding.is_empty()
                && !matches!(protocol, Protocol::AnyTls | Protocol::NaiveProxy)
            {
                bail!("--padding 仅适用于 AnyTLS 或 NaiveProxy");
            }
            if matches!(protocol, Protocol::NaiveProxy) && server_name.is_none() {
                bail!("NaiveProxy requires --server-name matching the TLS certificate");
            }
            if matches!(protocol, Protocol::NaiveProxy) && udp {
                bail!("NaiveProxy UDP-over-TCP 尚未通过端到端验证，当前版本仅支持 TCP");
            }
            if matches!(protocol, Protocol::NaiveProxy)
                && (!anytls_padding.is_empty() && anytls_padding != ["true"]
                    || no_padding && !anytls_padding.is_empty())
            {
                bail!("NaiveProxy --padding 不需要参数，且不能与 --no-padding 并用");
            }
            vless_enc.sudoku.validate_for(protocol)?;
            if protocol == Protocol::VlessEnc {
                vless_enc.warn();
            }
            let shadowsocks_cipher = cipher.unwrap_or_default();
            let snell_cipher = if matches!(protocol, Protocol::Snell) {
                cipher
                    .map(SnellCipher::from_shadowsocks)
                    .transpose()?
                    .unwrap_or_default()
            } else {
                SnellCipher::default()
            };
            if matches!(protocol, Protocol::Snell) && cipher.is_some() {
                if let Some(warning) = snell_cipher.mihomo_warning() {
                    eprintln!("{warning}");
                }
            }
            if matches!(protocol, Protocol::AnyTls) && anytls_users.is_empty() {
                anytls_users.push(config::generated_anytls_user("default"));
            }
            let server_name = generated_server_name(server_name, protocol, anytls_mode, shadowtls);
            let output = output.unwrap_or_else(|| PathBuf::from(crate::utils::CONFIG_FILE));
            let managed = output == Path::new(crate::utils::CONFIG_FILE);
            let request = GenerationRequest {
                name,
                protocol,
                port,
                output,
                server_address: None,
                server_name,
                reality_dest: dest,
                certificate: cert,
                certificate_key: key,
                options: GenerationOptions {
                    xhttp_path,
                    vless_enc_mode: vless_enc.mode,
                    vless_enc_auth: vless_enc.auth,
                    vless_enc_vision: vless_enc.vision,
                    sudoku: vless_enc.sudoku.config_for(protocol)?,
                    reality_short_id: short_id,
                    reality_max_time_diff,
                    udp_enabled: udp || !disable_udp,
                    quic_endpoints,
                    tuic_zero_rtt: zero_rtt,
                    shadowsocks_cipher,
                    shadowsocks_password: if matches!(protocol, Protocol::Shadowsocks) {
                        password.clone()
                    } else {
                        None
                    },
                    shadowsocks_mode: if shadowtls {
                        ShadowsocksMode::ShadowTlsV3
                    } else {
                        ShadowsocksMode::Plain
                    },
                    shadowtls_password,
                    shadowtls_handshake: handshake,
                    snell_cipher,
                    snell_password: if matches!(protocol, Protocol::Snell) {
                        password.clone()
                    } else {
                        None
                    },
                    socks5_username: if matches!(protocol, Protocol::Socks5) {
                        username.clone()
                    } else {
                        None
                    },
                    socks5_password: if matches!(protocol, Protocol::Socks5) {
                        password.clone()
                    } else {
                        None
                    },
                    socks5_no_auth: no_auth,
                    anytls_mode,
                    anytls_users,
                    anytls_padding_scheme: (matches!(protocol, Protocol::AnyTls)
                        && !anytls_padding.is_empty())
                    .then_some(anytls_padding),
                    anytls_fallback: if matches!(protocol, Protocol::AnyTls) {
                        fallback.clone()
                    } else {
                        None
                    },
                    websocket_path,
                    naive_username: if matches!(protocol, Protocol::NaiveProxy) {
                        username.clone()
                    } else {
                        None
                    },
                    naive_password: if matches!(protocol, Protocol::NaiveProxy) {
                        password.clone()
                    } else {
                        None
                    },
                    naive_padding: !no_padding,
                    naive_udp_enabled: false,
                    naive_fallback: if matches!(protocol, Protocol::NaiveProxy) {
                        fallback.clone()
                    } else {
                        None
                    },
                    naive_self_signed: self_signed,
                },
            };
            let result = if managed {
                deployment::generate_and_activate(request).await?
            } else {
                config::generate(request).await?
            };
            print_credentials(&result);
            if managed {
                println!("{}", "配置验证通过，shoes 已启用并启动。".green());
            }
            Ok(())
        }
        Command::Add(args) => run_add(*args).await,
        Command::Service { action } => execute_service(action),
        Command::Status => execute_service(ServiceAction::Status),
        Command::RegenerateTestCertificate { profile } => {
            let state = config::load_state()?;
            let id = client::select_profile(&state.profiles, profile.as_deref())?.id;
            regenerate_test_certificate(id).await
        }
        Command::Logs { lines } => service::logs(lines),
        Command::Info { profile } => show_info(profile.as_deref()).await,
        Command::Url {
            profile,
            server_address,
            allow_insecure,
        } => print_saved_share(
            profile.as_deref(),
            server_address.as_deref(),
            allow_insecure.into(),
            false,
        ),
        Command::Qr {
            profile,
            server_address,
            allow_insecure,
        } => print_saved_share(
            profile.as_deref(),
            server_address.as_deref(),
            allow_insecure.into(),
            true,
        ),
        Command::Delete { profile, yes } => {
            if !yes {
                anyhow::bail!("删除配置需要显式添加 --yes；也可使用交互菜单确认");
            }
            let deleted = deployment::delete_and_activate(profile).await?;
            println!("已删除配置 {} ({})", deleted.name, deleted.id);
            Ok(())
        }
        Command::Export {
            format,
            profile,
            server,
            output,
            allow_insecure,
        } => {
            let content = client::export(
                profile,
                format,
                &server,
                output.as_deref(),
                allow_insecure.into(),
            )?;
            if let Some(path) = output {
                println!("客户端配置已写入：{}", path.display());
            } else {
                println!("{content}");
            }
            Ok(())
        }
        Command::CheckPort { port, kind } => {
            let (tcp, udp) = match kind {
                PortKind::Tcp => (true, false),
                PortKind::Udp => (false, true),
                PortKind::Both => (true, true),
            };
            print_port_status(port, operations::check_port(port, tcp, udp));
            Ok(())
        }
        Command::Backup { output } => {
            let path = operations::backup(output)?;
            println!("备份已创建：{}", path.display());
            println!("备份包含私钥和密码，请按敏感文件保管。");
            Ok(())
        }
        Command::Restore { archive } => {
            let rollback = operations::restore(&archive).await?;
            println!("配置恢复成功。");
            if let Some(path) = rollback {
                println!("恢复前配置保留于：{}", path.display());
            }
            Ok(())
        }
        Command::EnableBbr => {
            operations::enable_bbr()?;
            println!("{}", "BBR 已启用并验证生效。".green());
            Ok(())
        }
        Command::Update {
            method,
            allow_downgrade,
        } => {
            let report = update_shoes_with_options(method, allow_downgrade).await?;
            println!("{} {}", "shoes 更新完成：".green(), report.version);
            Ok(())
        }
        Command::SelfUpdate {
            version,
            force,
            allow_downgrade,
        } => run_self_update(version.as_deref(), force, allow_downgrade)
            .await
            .map(|_| ()),
        Command::Uninstall { purge } => {
            crate::utils::require_linux_root()?;
            let _lock =
                crate::utils::exclusive_lock(std::path::Path::new(crate::utils::LOCK_FILE))?;
            let renewal_removed = crate::acme::timer::remove()?;
            let users_removed = crate::users::remove_for_uninstall();
            let unit_removed = service::uninstall_unit()?;
            let binary_removed = installer::uninstall_binary()?;
            let aliases_removed = crate::utils::remove_command_aliases()?;
            let pre_restore_removed = if purge {
                operations::purge_config(&operations::pre_restore_directories()?)?
            } else {
                Vec::new()
            };
            println!(
                "卸载完成：二进制={}，systemd={}，快捷命令清理={}，配置清理={}，证书续期定时器清理={}，用户流量规则清理={}",
                binary_removed, unit_removed, aliases_removed, purge, renewal_removed, users_removed
            );
            for directory in pre_restore_removed {
                println!("已删除恢复备份时保留的旧配置：{}", directory.display());
            }
            Ok(())
        }
    }
}

pub(crate) async fn update_shoes(method: InstallMethod) -> Result<installer::InstallReport> {
    update_shoes_with_options(method, false).await
}

pub(crate) async fn update_shoes_with_options(
    method: InstallMethod,
    allow_downgrade: bool,
) -> Result<installer::InstallReport> {
    crate::utils::require_linux_root()?;
    let lock = crate::utils::exclusive_lock(std::path::Path::new(crate::utils::LOCK_FILE))?;
    config::preflight_shoes_migration()?;
    let service_snapshot = if std::path::Path::new(crate::utils::SERVICE_FILE).is_file() {
        Some(service::capture_snapshot()?)
    } else {
        None
    };
    let mut report =
        installer::install_locked_for_migration(method, true, allow_downgrade, lock).await?;
    let mut migration = if std::path::Path::new(crate::utils::CONFIG_FILE).is_file() {
        match config::migrate_managed_config_with_binary(std::path::Path::new(
            crate::utils::SHOES_BIN,
        ))
        .await
        {
            Ok(migration) => Some(migration),
            Err(error) => {
                let restore = report.rollback_binary();
                return match restore {
                    Ok(()) => Err(error.context("shoes 配置迁移失败，旧二进制已恢复")),
                    Err(restore) => anyhow::bail!(
                        "shoes 配置迁移失败且旧二进制恢复失败：迁移={error:#}；二进制={restore:#}"
                    ),
                };
            }
        }
    } else {
        None
    };

    if service_snapshot
        .as_ref()
        .is_some_and(service::ServiceSnapshot::was_active)
    {
        if let Err(restart) = service::restart_and_verify() {
            let config_rollback = migration
                .as_mut()
                .map(|migration| migration.rollback_managed())
                .transpose();
            let binary_rollback = report.rollback_binary();
            let service_rollback = service_snapshot
                .map(service::restore_snapshot)
                .unwrap_or(Ok(()));
            return match (config_rollback, binary_rollback, service_rollback) {
                (Ok(_), Ok(()), Ok(())) => {
                    Err(restart.context("新版 shoes 启动失败，二进制、配置和服务已恢复"))
                }
                (config, binary, service) => anyhow::bail!(
                    "新版 shoes 启动失败，回滚不完整：启动={restart:#}；配置={config:?}；二进制={binary:?}；服务={service:?}"
                ),
            };
        }
    }

    if let Err(error) = report.commit_provenance() {
        let config_rollback = migration
            .as_mut()
            .map(|migration| migration.rollback_managed())
            .transpose();
        let binary_rollback = report.rollback_binary();
        let service_rollback = service_snapshot
            .map(service::restore_snapshot)
            .unwrap_or(Ok(()));
        return match (config_rollback, binary_rollback, service_rollback) {
            (Ok(_), Ok(()), Ok(())) => {
                Err(error.context("shoes 安装来源保存失败，旧二进制、配置和服务已恢复"))
            }
            (config, binary, service) => anyhow::bail!(
                "shoes 安装来源保存失败，回滚不完整：来源={error:#}；配置={config:?}；二进制={binary:?}；服务={service:?}"
            ),
        };
    }
    if let Some(migration) = migration {
        migration.finish();
    }
    Ok(report)
}

fn generated_server_name(
    explicit: Option<String>,
    protocol: Protocol,
    anytls_mode: AnyTlsMode,
    shadowtls: bool,
) -> String {
    if protocol.uses_reality(anytls_mode) || (protocol == Protocol::Shadowsocks && shadowtls) {
        eprintln!("SNI：未做连通性检测（generate）；部署时可用 prs add 自动检测选择");
        explicit.unwrap_or_else(|| config::random_reality_server_name().to_owned())
    } else {
        config::resolve_server_name(explicit, protocol, anytls_mode)
    }
}

fn parse_xhttp_path(value: &str) -> std::result::Result<String, String> {
    config::validate_xhttp_path(value).map_err(|error| error.to_string())?;
    Ok(value.to_owned())
}

async fn run_add(args: AddArgs) -> Result<()> {
    match run_add_inner(args).await {
        Err(error) if input::is_back(&error) => Ok(()),
        result => result,
    }
}

async fn run_add_inner(mut args: AddArgs) -> Result<()> {
    if args.xhttp_path.is_some() && args.protocol != Protocol::VlessXhttpReality {
        bail!("--xhttp-path 仅适用于 VLESS-XHTTP-REALITY");
    }
    args.vless_enc.sudoku.validate_for(args.protocol)?;
    if args.shadowtls && !matches!(args.protocol, Protocol::Shadowsocks) {
        bail!("--shadowtls 仅适用于 Shadowsocks");
    }
    if args.plain && matches!(args.protocol, Protocol::NaiveProxy) {
        bail!("NaiveProxy 没有可互操作的标准分享 URI；请使用 sing-box JSON 导出");
    }
    if args.plain && matches!(args.protocol, Protocol::Snell) {
        bail!("Snell v3 没有可互操作的标准分享 URI，不能使用 --plain；请直接运行 prs add snell 查看连接参数");
    }
    if args.plain && args.shadowtls {
        bail!("ShadowTLS v3 没有可互操作的标准分享 URI，不能使用 --plain；请使用 sing-box 或 Mihomo 导出");
    }
    validate_acme_args(&args)?;
    if args.protocol != Protocol::NaiveProxy
        && (args.self_signed
            || args.cert.is_some()
            || args.key.is_some()
            || args.username.is_some()
            || args.password.is_some()
            || args.padding
            || args.no_padding
            || args.udp
            || args.no_udp
            || args.fallback.is_some())
    {
        bail!("这些 TLS/认证参数仅适用于 NaiveProxy 快速添加");
    }
    if matches!(args.protocol, Protocol::NaiveProxy) {
        if args.udp {
            bail!("NaiveProxy UDP-over-TCP 尚未通过端到端验证，当前版本仅支持 TCP");
        }
        if !args.yes && io::stdin().is_terminal() {
            if args.server_name.is_none() {
                args.server_name = Some(input::checked_text(
                    "NaiveProxy 域名 / SNI",
                    None,
                    false,
                    config::validate_server_name,
                )?);
            }
            if !args.self_signed && args.cert.is_none() && !args.acme {
                let choice = crate::menu::select_keyed(
                    "TLS 证书模式",
                    &[
                        (1, "使用已有受信任证书"),
                        (2, "自签名证书（仅供测试）"),
                        (3, "自动申请 Let's Encrypt 证书（域名需已解析到本机）"),
                        (0, "返回"),
                    ],
                )?;
                match choice {
                    1 => {
                        let cert = input::file_path("PEM 证书路径")?;
                        let key = input::file_path("PEM 私钥路径")?;
                        args.cert = Some(cert.into());
                        args.key = Some(key.into());
                    }
                    2 => {
                        args.self_signed = true;
                        println!("警告：自签名证书仅供测试，不推荐用于生产环境。");
                    }
                    3 => {
                        args.acme = true;
                        validate_acme_args(&args)?;
                    }
                    0 => return Ok(()),
                    _ => unreachable!("菜单编号已验证"),
                }
            }
        }
        if args.server_name.is_none() {
            bail!("NaiveProxy requires --server-name matching the TLS certificate");
        }
        if !args.self_signed && !args.acme && (args.cert.is_none() || args.key.is_none()) {
            bail!("NaiveProxy requires a trusted TLS certificate for production. Provide --server-name, --cert and --key, or explicitly use testing self-signed mode (--self-signed).");
        }
        if args.self_signed && (args.cert.is_some() || args.key.is_some()) {
            bail!("NaiveProxy --self-signed cannot be combined with --cert/--key");
        }
    }
    let tls = TlsExport::from(args.allow_insecure);
    let anytls_mode = AnyTlsMode::default();
    let plain_tls = args.plain && client::uses_ordinary_tls(args.protocol, anytls_mode);
    if plain_tls {
        // #205：能固定自签证书的协议默认输出只带 pin 的链接，不需要预先拒绝。
        tls.check(
            args.cert.is_none()
                && !args.acme
                && client::share_uri_pin_field(args.protocol).is_none(),
        )?;
    }
    ensure_shoes_for_add_inner(args.yes, false, !plain_tls).await?;
    let request = fast_add::AddRequest {
        anytls_mode,
        interactive: true,
        vless_enc: args.vless_enc,
        xhttp_path: args.xhttp_path,
        name: args.name,
        protocol: args.protocol,
        port: args.port.or(args.legacy_port),
        server_address: args.server_address,
        server_name: args.server_name,
        shadowsocks_cipher: None,
        shadowsocks_password: None,
        shadowsocks_mode: if args.shadowtls {
            ShadowsocksMode::ShadowTlsV3
        } else {
            ShadowsocksMode::Plain
        },
        shadowtls_password: None,
        shadowtls_handshake: None,
        certificate: args.cert,
        certificate_key: args.key,
        naive_self_signed: args.self_signed,
        naive_username: if matches!(args.protocol, Protocol::NaiveProxy) {
            args.username
        } else {
            None
        },
        naive_password: if matches!(args.protocol, Protocol::NaiveProxy) {
            args.password
        } else {
            None
        },
        naive_padding: args.padding || !args.no_padding,
        naive_fallback: args.fallback,
        acme: args.acme.then_some(crate::acme::AddOptions {
            agree_tos: args.acme_agree_tos,
            interactive: !args.yes && io::stdin().is_terminal() && io::stdout().is_terminal(),
        }),
    };
    let result = fast_add::execute_with_tls(request, tls).await?;
    if args.plain {
        return write_plain_add_uri(
            &result.generation.profile,
            result.share_uri,
            tls,
            io::stdout().lock(),
            io::stderr().lock(),
        );
    }
    if matches!(&result.share_uri, Ok(Some(_))) {
        tls.warn(&result.generation.profile, io::stderr().lock());
    }
    print_add_result(&result, QrTerminal::stdout);
    Ok(())
}

fn write_plain_add_uri(
    profile: &config::ManagedProfile,
    uri: Result<Option<String>>,
    tls: TlsExport,
    mut stdout: impl io::Write,
    stderr: impl io::Write,
) -> Result<()> {
    let uri = uri?.context("该协议没有标准分享 URI")?;
    tls.warn(profile, stderr);
    writeln!(stdout, "{uri}")?;
    Ok(())
}

/// 自动证书只用于需要 TLS 证书的协议，并且要有指向本机的域名。
fn restore_acme_timer_for_current_binary() {
    match std::env::current_exe() {
        Ok(binary) => {
            crate::acme::restore_timer_after_install(&binary);
            crate::users::restore_after_install(&binary);
        }
        Err(error) => eprintln!("警告：无法确定 ping-rust 的路径，没有检查证书续期定时器：{error}"),
    }
}

fn validate_acme_args(args: &AddArgs) -> Result<()> {
    if !args.acme {
        return Ok(());
    }
    if !args.protocol.requires_certificate(AnyTlsMode::default()) {
        bail!(
            "--acme 只适用于需要 TLS 证书的协议；REALITY、Shadowsocks、Snell、SOCKS5 等不使用证书"
        );
    }
    if args.protocol != Protocol::NaiveProxy && args.server_name.is_none() {
        bail!("--acme 需要用 --server-name 指定已指向本机的域名，例如 --server-name proxy.example.com");
    }
    if let Some(server_name) = &args.server_name {
        crate::acme::normalize_domain(server_name)?;
    }
    Ok(())
}

pub(crate) async fn bootstrap_default_reality() -> Result<bool> {
    bootstrap_default_reality_with_menu(false).await
}

pub(crate) async fn bootstrap_default_reality_for_menu() -> Result<bool> {
    bootstrap_default_reality_with_menu(true).await
}

async fn bootstrap_default_reality_with_menu(menu: bool) -> Result<bool> {
    if !bootstrap_required(
        Path::new(crate::utils::CONFIG_FILE),
        Path::new(crate::utils::STATE_FILE),
    ) {
        return Ok(false);
    }
    if menu && std::io::IsTerminal::is_terminal(&std::io::stdin()) {
        // 菜单里照原版画法：清屏、横幅、标题和线。
        crate::menu::ui::header("首次安装：自动部署 VLESS-REALITY")?;
        crate::menu::ui::line();
    } else {
        println!();
        println!(
            "{}",
            "首次安装：自动部署 VLESS-REALITY".bright_cyan().bold()
        );
    }
    if menu {
        use std::io::IsTerminal;
        let confirmed = crate::menu::bootstrap_confirmed(std::io::stdin().is_terminal(), || {
            input::confirm(
                "现在部署？需要从 GitHub 下载 shoes，网络不通时可能要等几分钟",
                true,
            )
        })?;
        if !confirmed {
            crate::menu::ui::info("已跳过默认部署，可在菜单 1 中添加配置");
            return Ok(false);
        }
        crate::menu::ui::info("正在自动安装 shoes、选择随机端口并生成安全凭据……");
    } else {
        println!("正在自动安装 shoes、选择随机端口并生成安全凭据……");
    }
    if !menu {
        ensure_shoes_for_add(true).await?;
    }
    let server_address = if menu {
        use std::io::IsTerminal;
        let address = crate::menu::bootstrap_address(
            || fast_add::resolve_server_address(None),
            std::io::stdin().is_terminal(),
            || {
                input::validated_text(
                    "请输入 VPS 公网域名或 IP（直接回车跳过默认部署）",
                    None,
                    true,
                    |value| {
                        if value.is_empty() {
                            Ok(String::new())
                        } else {
                            client::normalize_server_address(value)
                        }
                    },
                )
            },
        )
        .await?;
        let Some(address) = address else {
            println!("已跳过默认部署，可在菜单 1 中添加配置");
            return Ok(false);
        };
        address
    } else {
        fast_add::resolve_server_address(None).await?
    };
    if menu {
        ensure_shoes_for_add(true).await?;
    }
    let result = fast_add::execute(fast_add::AddRequest {
        anytls_mode: AnyTlsMode::default(),
        interactive: menu,
        name: Some("reality-default".to_owned()),
        vless_enc: Default::default(),
        xhttp_path: None,
        protocol: Protocol::Reality,
        port: None,
        server_address: Some(server_address),
        server_name: None,
        shadowsocks_cipher: None,
        shadowsocks_password: None,
        shadowsocks_mode: ShadowsocksMode::Plain,
        shadowtls_password: None,
        shadowtls_handshake: None,
        certificate: None,
        certificate_key: None,
        naive_self_signed: false,
        naive_username: None,
        naive_password: None,
        naive_padding: true,
        naive_fallback: None,
        acme: None,
    })
    .await?;
    print_add_result(
        &result,
        if menu {
            QrTerminal::stdout
        } else {
            QrTerminal::default
        },
    );
    Ok(true)
}

fn bootstrap_required(config: &Path, state: &Path) -> bool {
    !config.exists() && !state.exists()
}

fn print_add_result(result: &fast_add::AddResult, terminal: fn() -> QrTerminal) {
    let profile = &result.generation.profile;
    println!("{}", "部署成功，shoes 服务已启动。".green().bold());
    let (uri, notice) = add_share_output(&result.share_uri);
    print_profile_details_with_qr_using(profile, uri, terminal);
    if let Some(notice) = notice {
        let _ = writeln!(io::stdout(), "{notice}");
    }
}

fn add_share_output(share_uri: &Result<Option<String>>) -> (Option<&str>, Option<String>) {
    match share_uri {
        Ok(uri) => (uri.as_deref(), None),
        Err(error) => (
            None,
            Some(format!("节点已部署，但未生成分享链接：{error:#}")),
        ),
    }
}

pub(crate) fn print_profile_details_with_qr(
    profile: &config::ManagedProfile,
    share_uri: Option<&str>,
) {
    print_profile_details_with_qr_using(profile, share_uri, QrTerminal::stdout);
}

fn print_profile_details_with_qr_using(
    profile: &config::ManagedProfile,
    share_uri: Option<&str>,
    terminal: fn() -> QrTerminal,
) {
    write_profile_details_with_qr(profile, share_uri, terminal, io::stdout(), io::stderr())
        .expect("failed printing profile details");
}

fn write_profile_details_with_qr(
    profile: &config::ManagedProfile,
    share_uri: Option<&str>,
    terminal: impl FnOnce() -> QrTerminal,
    mut stdout: impl io::Write,
    mut stderr: impl io::Write,
) -> io::Result<()> {
    let (text, warning) = profile_details_with_qr_text(profile, share_uri, terminal);
    writeln!(stdout, "{text}")?;
    if let Some(warning) = warning {
        let _ = writeln!(stderr, "{warning}");
    }
    Ok(())
}

fn profile_details_lines(profile: &config::ManagedProfile, share_uri: Option<&str>) -> Vec<String> {
    let insecure_setting = || {
        (!profile.self_signed_certificate || share_uri.is_some()).then(|| {
            match share_uri.and_then(|uri| client::share_uri_pin(profile, uri)) {
                Some(field) => format!("跳过证书验证 (allowInsecure) = false，证书固定 ({field})"),
                None => format!(
                    "跳过证书验证 (allowInsecure) = {}",
                    profile.self_signed_certificate
                ),
            }
        })
    };
    let mut lines = vec![format!(
        "\n-------------- {} -------------",
        profile.config_file_name()
    )];
    let address = profile
        .socks5_loopback()
        .or(profile.server_address.as_deref())
        .unwrap_or("未保存");
    match &profile.credentials {
        config::Credentials::VlessSudoku {
            user_id, sudoku, ..
        } => {
            lines.push(format!("地址：{address}"));
            lines.push(format!("端口：{}", profile.port));
            lines.push(format!("UUID：{user_id}"));
            lines.push(sudoku.description());
        }
        config::Credentials::VlessEnc {
            user_id,
            encryption,
            mode,
            auth,
            vision,
            sudoku,
            ..
        } => {
            lines.push(format!("地址：{address}"));
            lines.push(format!("端口：{}", profile.port));
            lines.push(format!("UUID：{user_id}"));
            lines.push(format!(
                "模式：{} / {} / Vision={vision}",
                mode.as_str(),
                auth.as_str()
            ));
            lines.push(format!("Encryption：{encryption}"));
            if let Some(sudoku) = sudoku {
                lines.push(sudoku.description());
            }
        }
        config::Credentials::VlessXhttpReality {
            user_id,
            public_key,
            short_id,
            server_name,
            xhttp,
            ..
        } => {
            lines.push(format!("地址：{address}"));
            lines.push(format!("端口：{}", profile.port));
            lines.push(format!("UUID：{user_id}"));
            lines.push(format!("SNI：{server_name}"));
            lines.push(format!("Reality 公钥：{public_key}"));
            lines.push(format!("Short ID：{short_id}"));
            lines.push(format!("指纹：{}", config::REALITY_FINGERPRINT));
            lines.push(format!("传输：XHTTP（path {}，mode auto）", xhttp.path));
        }
        config::Credentials::Reality {
            user_id,
            public_key,
            short_id,
            server_name,
            ..
        } => {
            lines.push("协议 (protocol)         = vless".to_owned());
            lines.push(format!("地址 (address)          = {address}"));
            lines.push(format!("端口 (port)             = {}", profile.port));
            lines.push(format!("用户ID (id)             = {user_id}"));
            lines.push("流控 (flow)             = xtls-rprx-vision".to_owned());
            lines.push("传输协议 (network)      = tcp".to_owned());
            lines.push("传输层安全 (TLS)        = reality".to_owned());
            lines.push(format!("SNI (serverName)        = {server_name}"));
            lines.push(format!(
                "指纹 (Fingerprint)      = {}",
                config::REALITY_FINGERPRINT
            ));
            lines.push(format!("公钥 (Public key)       = {public_key}"));
            lines.push(format!("短 ID (shortId)         = {short_id}"));
        }
        config::Credentials::Hysteria2 {
            password,
            server_name,
            alpn_protocols,
        } => {
            lines.push("协议 (protocol)         = hysteria2".to_owned());
            lines.push(format!("地址 (address)          = {address}"));
            lines.push(format!("端口 (port)             = {}", profile.port));
            lines.push(format!("密码 (password)         = {password}"));
            lines.push("传输层安全 (TLS)        = tls".to_owned());
            lines.push(format!(
                "应用层协议协商 (Alpn)   = {}",
                alpn_protocols.join(",")
            ));
            lines.push(format!("SNI (serverName)        = {server_name}"));
            lines.extend(insecure_setting());
        }
        config::Credentials::Tuic {
            user_id,
            password,
            server_name,
            alpn_protocols,
            zero_rtt_handshake,
        } => {
            lines.push("协议 (protocol)         = tuic".to_owned());
            lines.push(format!("地址 (address)          = {address}"));
            lines.push(format!("端口 (port)             = {}", profile.port));
            lines.push(format!("用户ID (id)             = {user_id}"));
            lines.push(format!("密码 (password)         = {password}"));
            lines.push("传输层安全 (TLS)        = tls".to_owned());
            lines.push(format!(
                "应用层协议协商 (Alpn)   = {}",
                alpn_protocols.join(",")
            ));
            lines.push(format!("SNI (serverName)        = {server_name}"));
            lines.extend(insecure_setting());
            lines.push("拥塞控制算法 (congestion_control) = bbr".to_owned());
            lines.push(format!("0-RTT                   = {zero_rtt_handshake}"));
        }
        config::Credentials::Shadowsocks {
            cipher,
            password,
            shadowtls,
            ..
        } => {
            if let Some(shadowtls) = shadowtls {
                lines.push("协议                   = Shadowsocks 2022".to_owned());
                lines.push(format!("地址 (address)          = {address}"));
                lines.push(format!("端口 (port)             = {}", profile.port));
                lines.push(format!("Cipher                 = {}", cipher.as_str()));
                lines.push(format!("SS2022 Key             = {password}"));
                lines.push("传输/伪装              = ShadowTLS v3".to_owned());
                lines.push(format!("ShadowTLS Password      = {}", shadowtls.password));
                lines.push(format!(
                    "SNI                    = {}",
                    shadowtls.server_name
                ));
                lines.push(format!(
                    "Handshake              = {}",
                    shadowtls.handshake_address
                ));
                lines.push("UDP/UoT                = NOT_IMPLEMENTED (TCP only)".to_owned());
            } else {
                lines.push("协议 (protocol)         = shadowsocks".to_owned());
                lines.push(format!("地址 (address)          = {address}"));
                lines.push(format!("端口 (port)             = {}", profile.port));
                lines.push(format!("密码 (password)         = {password}"));
                lines.push(format!("加密方式 (encryption)   = {}", cipher.as_str()));
            }
        }
        config::Credentials::Snell {
            cipher,
            password,
            udp_enabled,
        } => {
            lines.push("协议 (protocol)         = snell".to_owned());
            lines.push("版本 (version)          = 3".to_owned());
            lines.push(format!("地址 (address)          = {address}"));
            lines.push(format!("端口 (port)             = {}", profile.port));
            lines.push(format!("密码 (password)         = {password}"));
            lines.push(format!("加密方式 (cipher)       = {}", cipher.as_str()));
            lines.push(format!("UDP-over-TCP            = {udp_enabled}"));
        }
        config::Credentials::Socks5 {
            username,
            password,
            udp_enabled,
            ..
        } => {
            lines.push("协议 (protocol)         = socks5".to_owned());
            lines.push(format!("地址 (address)          = {address}"));
            lines.push(format!("端口 (port)             = {}", profile.port));
            if let (Some(username), Some(password)) = (username, password) {
                lines.push(format!("用户名 (username)       = {username}"));
                lines.push(format!("密码 (password)         = {password}"));
            } else {
                lines.push("认证 (authentication)   = none".to_owned());
            }
            lines.push(format!(
                "UDP ASSOCIATE           = {}",
                if *udp_enabled { "enabled" } else { "disabled" }
            ));
        }
        config::Credentials::NaiveProxy {
            username,
            password,
            server_name,
            padding,
            udp_enabled,
            fallback,
        } => {
            lines.push("协议                  = naiveproxy".to_owned());
            lines.push(format!("地址                  = {address}"));
            lines.push(format!("端口                  = {}", profile.port));
            lines.push(format!("用户名                = {username}"));
            lines.push(format!("密码                  = {password}"));
            lines.push(format!("SNI / server name     = {server_name}"));
            lines.push("ALPN                  = h2".to_owned());
            lines.push(format!(
                "Padding               = {}",
                if *padding { "enabled" } else { "disabled" }
            ));
            lines.push(format!(
                "UDP over TCP           = {}",
                if *udp_enabled { "enabled" } else { "disabled" }
            ));
            lines.push(format!(
                "Fallback              = {}",
                fallback.as_deref().unwrap_or("none")
            ));
            lines.push(format!(
                "TLS certificate mode   = {}",
                if profile.self_signed_certificate {
                    "self-signed (testing)"
                } else {
                    "external trusted"
                }
            ));
            if profile.self_signed_certificate {
                lines.push("警告：测试模式，需要客户端信任该证书。".to_owned());
                lines.extend(profile.naive_certificate_details());
            }
        }
        config::Credentials::AnyTls {
            users,
            server_name,
            alpn_protocols,
            security,
            ..
        } => {
            lines.push("协议 (protocol)         = anytls".to_owned());
            lines.push(format!("地址 (address)          = {address}"));
            lines.push(format!("端口 (port)             = {}", profile.port));
            for user in users {
                if !user.name.is_empty() {
                    lines.push(format!("用户名 (Username)      = {}", user.name));
                }
                lines.push(format!("密码 (password)         = {}", user.password));
            }
            lines.push(format!("SNI (serverName)        = {server_name}"));
            lines.push(format!(
                "应用层协议协商 (Alpn)   = {}",
                alpn_protocols.join(",")
            ));
            match security {
                config::AnyTlsSecurity::Tls => {
                    lines.push("传输层安全 (TLS)        = tls".to_owned());
                    lines.extend(insecure_setting());
                }
                config::AnyTlsSecurity::Reality {
                    public_key,
                    short_id,
                    ..
                } => {
                    lines.push("传输层安全 (TLS)        = reality".to_owned());
                    lines.push(format!(
                        "指纹 (Fingerprint)      = {}",
                        config::REALITY_FINGERPRINT
                    ));
                    lines.push(format!("公钥 (Public key)       = {public_key}"));
                    lines.push(format!("短 ID (shortId)         = {short_id}"));
                }
            }
        }
        config::Credentials::VlessTls {
            user_id,
            server_name,
            alpn_protocols,
            vision,
            websocket_path,
        } => {
            lines.push("协议 (protocol)         = vless".to_owned());
            lines.push(format!("地址 (address)          = {address}"));
            lines.push(format!("端口 (port)             = {}", profile.port));
            lines.push(format!("用户ID (id)             = {user_id}"));
            lines.push(format!(
                "流控 (flow)             = {}",
                if *vision { "xtls-rprx-vision" } else { "none" }
            ));
            lines.push(format!(
                "传输协议 (network)      = {}",
                if websocket_path.is_some() {
                    "ws"
                } else {
                    "tcp"
                }
            ));
            if let Some(path) = websocket_path {
                lines.push(format!("WebSocket 路径 (path)  = {path}"));
            }
            lines.push("传输层安全 (TLS)        = tls".to_owned());
            lines.push(format!("SNI (serverName)        = {server_name}"));
            lines.push(format!(
                "应用层协议协商 (Alpn)   = {}",
                alpn_protocols.join(",")
            ));
        }
        config::Credentials::Trojan {
            password,
            server_name,
            alpn_protocols,
            security,
        } => {
            lines.push("协议 (protocol)         = trojan".to_owned());
            lines.push(format!("地址 (address)          = {address}"));
            lines.push(format!("端口 (port)             = {}", profile.port));
            lines.push(format!("密码 (password)         = {password}"));
            lines.push(format!("SNI (serverName)        = {server_name}"));
            match security {
                config::TlsSecurity::Tls => {
                    lines.push("传输层安全 (TLS)        = tls".to_owned());
                    lines.push(format!(
                        "应用层协议协商 (Alpn)   = {}",
                        alpn_protocols.join(",")
                    ));
                }
                config::TlsSecurity::Reality {
                    public_key,
                    short_id,
                    ..
                } => {
                    lines.push("传输层安全 (TLS)        = reality".to_owned());
                    lines.push(format!("公钥 (Public key)       = {public_key}"));
                    lines.push(format!("短 ID (shortId)         = {short_id}"));
                }
            }
        }
        config::Credentials::VmessTls {
            user_id,
            server_name,
            alpn_protocols,
            websocket_path,
        } => {
            lines.push("协议 (protocol)         = vmess".to_owned());
            lines.push(format!("地址 (address)          = {address}"));
            lines.push(format!("端口 (port)             = {}", profile.port));
            lines.push(format!("用户ID (id)             = {user_id}"));
            lines.push("加密方式 (security)     = auto".to_owned());
            lines.push("传输协议 (network)      = ws".to_owned());
            lines.push(format!("WebSocket 路径 (path)  = {websocket_path}"));
            lines.push("传输层安全 (TLS)        = tls".to_owned());
            lines.push(format!("SNI (serverName)        = {server_name}"));
            lines.push(format!(
                "应用层协议协商 (Alpn)   = {}",
                alpn_protocols.join(",")
            ));
        }
    }
    if profile.h2mux.enabled {
        lines.push(format!(
            "H2MUX 客户端偏好       = on (max_connections={}, min_streams={}, max_streams={}, padding={})",
            profile.h2mux.max_connections,
            profile.h2mux.min_streams,
            profile.h2mux.max_streams,
            profile.h2mux.padding
        ));
    } else if profile.h2mux_eligible() {
        lines.push("H2MUX 客户端偏好       = off".to_owned());
    }
    lines.extend(crate::acme::profile_certificate_details(profile));
    if let Some(uri) = share_uri {
        lines.push("------------- 链接 (URL) -------------".to_owned());
        lines.push(uri.to_owned());
    }
    lines
}

pub(crate) fn profile_details_text(
    profile: &config::ManagedProfile,
    share_uri: Option<&str>,
) -> String {
    let mut lines = profile_details_lines(profile, share_uri);
    lines.push("------------- END -------------".to_owned());
    lines.join("\n")
}

fn profile_details_with_qr_text(
    profile: &config::ManagedProfile,
    share_uri: Option<&str>,
    terminal: impl FnOnce() -> QrTerminal,
) -> (String, Option<String>) {
    let mut lines = profile_details_lines(profile, share_uri);
    let warning = share_uri.and_then(|uri| match terminal_qr_text(uri, terminal) {
        Ok(qr) => {
            lines.push("------------- 二维码 (QR) -------------".to_owned());
            lines.push(qr);
            None
        }
        Err(QrError::TooNarrow(notice)) => Some(notice),
        Err(QrError::Encoding(error)) => Some(format!(
            "二维码生成失败：{error:#}；URL 已保留，可直接复制。"
        )),
    });
    lines.push("------------- END -------------".to_owned());
    (lines.join("\n"), warning)
}

#[derive(Clone, Copy, Default)]
enum QrTerminal {
    #[default]
    Legacy,
    Tty(Option<usize>),
}

impl QrTerminal {
    fn stdout() -> Self {
        let stdout = io::stdout();
        if !stdout.is_terminal() {
            return Self::Legacy;
        }
        Self::Tty(stdout_columns(&stdout).or_else(|| {
            std::env::var("COLUMNS")
                .ok()?
                .parse::<usize>()
                .ok()
                .filter(|&columns| columns > 0)
        }))
    }
}

#[cfg(unix)]
fn stdout_columns(stdout: &io::Stdout) -> Option<usize> {
    use std::os::fd::AsRawFd;

    let mut size: libc::winsize = unsafe { std::mem::zeroed() };
    let status = unsafe { libc::ioctl(stdout.as_raw_fd(), libc::TIOCGWINSZ, &mut size) };
    (status == 0 && size.ws_col > 0).then(|| usize::from(size.ws_col))
}

#[cfg(not(unix))]
fn stdout_columns(_stdout: &io::Stdout) -> Option<usize> {
    console::Term::stdout()
        .size_checked()
        .map(|(_, columns)| usize::from(columns))
        .filter(|&columns| columns > 0)
}

#[derive(Debug)]
enum QrError {
    Encoding(anyhow::Error),
    TooNarrow(String),
}

fn terminal_qr_text(
    value: &str,
    terminal: impl FnOnce() -> QrTerminal,
) -> std::result::Result<String, QrError> {
    if value.len() > 1200 {
        return Err(QrError::Encoding(anyhow::anyhow!(
            "二维码内容过长（超过 1200 字节），终端二维码过密，可能无法扫描；请复制分享链接"
        )));
    }
    render_terminal_qr(value.as_bytes(), terminal())
}

fn render_terminal_qr(value: &[u8], terminal: QrTerminal) -> std::result::Result<String, QrError> {
    const STANDARD_QUIET_ZONE: usize = 4;
    const COMPACT_QUIET_ZONE: u32 = 2;
    let mut code = QrCode::new(value)
        .context("二维码内容过长，无法编码")
        .map_err(QrError::Encoding)?;
    let columns = match terminal {
        QrTerminal::Tty(Some(columns)) if columns < code.width() + 2 * STANDARD_QUIET_ZONE => {
            columns
        }
        _ => return Ok(code.render::<unicode::Dense1x2>().quiet_zone(true).build()),
    };
    let width = |code: &QrCode| code.width() + 2 * COMPACT_QUIET_ZONE as usize;
    if columns < width(&code) {
        code = QrCode::with_error_correction_level(value, EcLevel::L)
            .context("二维码内容过长，无法编码")
            .map_err(QrError::Encoding)?;
        let needed = width(&code);
        if columns < needed {
            return Err(QrError::TooNarrow(format!(
                "当前 {columns} 列，二维码需要 {needed} 列（已尝试低纠错）：请横屏、缩小字号，或复制上面的分享链接"
            )));
        }
    }
    let side = code.width();
    Ok(qrcode::render::Renderer::<unicode::Dense1x2>::new(
        &code.into_colors(),
        side,
        COMPACT_QUIET_ZONE,
    )
    .build())
}

fn terminal_qr_or_url_text(
    value: &str,
    terminal: impl FnOnce() -> QrTerminal,
) -> (String, Option<String>) {
    match terminal_qr_text(value, terminal) {
        Ok(qr) => (qr, None),
        Err(QrError::TooNarrow(notice)) => (value.to_owned(), Some(notice)),
        Err(QrError::Encoding(error)) => (
            value.to_owned(),
            Some(format!(
                "二维码生成失败：{error:#}；已改为输出原始 URL，可直接复制。"
            )),
        ),
    }
}

/// 菜单详情页的二维码：按终端宽度画，太窄或编码失败时返回说明（链接已在上面）。
pub(crate) fn menu_qr(uri: &str) -> std::result::Result<String, String> {
    terminal_qr_text(uri, QrTerminal::stdout).map_err(|error| match error {
        QrError::TooNarrow(notice) => notice,
        QrError::Encoding(error) => format!("二维码生成失败：{error:#}；请复制上面的分享链接。"),
    })
}

#[cfg(test)]
pub(crate) fn share_uri_with_qr_text(uri: &str) -> Result<String> {
    let qr = terminal_qr_text(uri, QrTerminal::default).map_err(|error| match error {
        QrError::Encoding(error) => error,
        QrError::TooNarrow(notice) => anyhow::anyhow!(notice),
    })?;
    Ok([
        "------------- 链接 (URL) -------------".to_owned(),
        uri.to_owned(),
        "------------- 二维码 (QR) -------------".to_owned(),
        qr,
        "------------- END -------------".to_owned(),
    ]
    .join("\n"))
}

pub(crate) async fn ensure_shoes_for_add(yes: bool) -> Result<()> {
    ensure_shoes_for_add_inner(yes, false, true).await
}

pub(crate) async fn ensure_shoes_binary_for_menu_add() -> Result<()> {
    ensure_shoes_for_add_inner(true, true, true).await
}

async fn ensure_shoes_for_add_inner(yes: bool, defer_unit: bool, interactive: bool) -> Result<()> {
    if Path::new(crate::utils::SHOES_BIN).is_file() {
        return Ok(());
    }
    let approved = yes
        || (interactive
            && io::stdin().is_terminal()
            && input::confirm(
                "shoes 尚未安装，是否从 GitHub Release 自动安装并继续？",
                true,
            )?);
    if !approved {
        bail!("shoes 尚未安装；请先运行 ping-rust install，或添加 --yes 自动安装");
    }
    finish_add_install(
        installer::install(InstallMethod::Release, false),
        defer_unit,
        || service::install_unit(false),
    )
    .await
}

async fn finish_add_install<Installed>(
    install: impl std::future::Future<Output = Result<Installed>>,
    defer_unit: bool,
    install_unit: impl FnOnce() -> Result<()>,
) -> Result<()> {
    let _installed = install.await?;
    if !defer_unit {
        install_unit()?;
    }
    Ok(())
}

pub async fn run_self_update(
    version: Option<&str>,
    force: bool,
    allow_downgrade: bool,
) -> Result<bool> {
    let report = self_update::update(version, force, allow_downgrade).await?;
    let updated = should_exit_after_self_update(&report);
    match report {
        self_update::UpdateReport::Current { current, available } => {
            if current == available {
                println!("ping-rust 已是当前版本：{current}");
            } else {
                println!("当前版本 {current} 不低于最新 Release {available}，无需更新。");
            }
        }
        self_update::UpdateReport::Updated {
            from,
            to,
            destination,
        } => {
            println!("{} {from} → {to}", "ping-rust 自更新完成：".green());
            println!("路径：{}", destination.display());
            println!("重新运行 ping-rust 可使用新版本。");
        }
    };
    Ok(updated)
}

fn should_exit_after_self_update(report: &self_update::UpdateReport) -> bool {
    matches!(report, self_update::UpdateReport::Updated { .. })
}

fn ping_version_status(current: &str, latest_tag: &str) -> &'static str {
    match (
        semver::Version::parse(current),
        semver::Version::parse(latest_tag.trim_start_matches('v')),
    ) {
        (Ok(current), Ok(latest)) if latest > current => "有更新",
        (Ok(_), Ok(_)) => "已是最新",
        _ => "Release tag 无法解析",
    }
}

fn upstream_drift(pin: &str, head: &str) -> bool {
    pin != head
}

pub async fn print_update_status() -> Result<()> {
    #[derive(serde::Deserialize)]
    struct ReleaseTag {
        tag_name: String,
    }
    #[derive(serde::Deserialize)]
    struct CommitSha {
        sha: String,
    }

    let ping_latest = async {
        Ok::<_, anyhow::Error>(
            crate::github_api::get::<ReleaseTag>(
                "https://api.github.com/repos/Jyanbai/ping-rust/releases/latest",
            )
            .await?
            .tag_name,
        )
    }
    .await;
    let shoes_latest = async {
        Ok::<_, anyhow::Error>(
            crate::github_api::get::<ReleaseTag>(
                "https://api.github.com/repos/cfal/shoes/releases/latest",
            )
            .await?
            .tag_name,
        )
    }
    .await;
    let upstream = async {
        Ok::<_, anyhow::Error>(
            crate::github_api::get::<CommitSha>(
                "https://api.github.com/repos/cfal/shoes/commits/master",
            )
            .await?
            .sha,
        )
    }
    .await;
    let installed = Path::new(crate::utils::SHOES_BIN).is_file();
    let known = if installed {
        installer::load_provenance()
    } else {
        Default::default()
    };
    println!("\nping-rust:");
    println!("  当前：{}", env!("CARGO_PKG_VERSION"));
    match ping_latest {
        Ok(tag) => {
            println!("  GitHub Latest：{tag}");
            println!(
                "  状态：{}",
                ping_version_status(env!("CARGO_PKG_VERSION"), &tag)
            );
        }
        Err(error) => println!("  GitHub Latest：查询失败（{error}）"),
    }
    println!("shoes:");
    println!("  二进制：{}", if installed { "已安装" } else { "未安装" });
    println!("  当前版本：{}", known.version.as_deref().unwrap_or("未知"));
    match shoes_latest {
        Ok(tag) => println!("  最新版本：{tag}"),
        Err(error) => println!("  最新版本：查询失败（{error}）"),
    }
    println!("shoes upstream master:");
    match upstream {
        Ok(sha) => {
            println!("  HEAD: {sha}");
            println!(
                "Upstream drift: {}",
                if upstream_drift(installer::verified_pin(), &sha) {
                    "detected"
                } else {
                    "none"
                }
            );
        }
        Err(error) => println!("  HEAD: 查询失败（{error}）"),
    }
    Ok(())
}

pub(crate) fn execute_service(action: ServiceAction) -> Result<()> {
    if matches!(action, ServiceAction::Status) && Path::new(crate::utils::STATE_FILE).exists() {
        let state = config::load_state().context("读取节点风险状态失败")?;
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        for profile in &state.profiles {
            if let Some(warning) = profile.socks5_risk_warning() {
                eprintln!("{warning}");
            }
            if let Some(warning) = profile.naive_certificate_warning(now) {
                eprintln!("{}：{warning}", profile.name);
            }
        }
    }
    service::execute(action)
}

pub(crate) async fn regenerate_test_certificate(id: Uuid) -> Result<()> {
    let result =
        deployment::update_and_activate(id, config::ProfileChange::RegenerateNaiveCertificate)
            .await?;
    println!("NaiveProxy 测试证书已重新生成。");
    print_profile_details_with_qr(&result.profile, None);
    Ok(())
}

pub async fn show_info(selector: Option<&str>) -> Result<()> {
    let version = installer::installed_version()
        .await
        .unwrap_or_else(|_| "未安装".to_owned());
    let active = service::is_active().unwrap_or(false);
    println!("shoes：{version}");
    println!("二进制：{}", crate::utils::SHOES_BIN);
    println!("配置：{}", crate::utils::CONFIG_FILE);
    println!("服务：{}", if active { "运行中" } else { "未运行" });
    if !std::path::Path::new(crate::utils::STATE_FILE).exists() {
        println!("管理状态：未创建");
    } else {
        let state = config::load_state()?;
        if state.profiles.is_empty() {
            println!("配置：无");
        } else {
            let profiles = if let Some(selector) = selector {
                vec![client::select_profile(&state.profiles, Some(selector))?]
            } else {
                state.profiles.iter().collect::<Vec<_>>()
            };
            println!("配置数量：{}", profiles.len());
            for profile in profiles {
                if matches!(
                    profile.credentials,
                    config::Credentials::VlessEnc { .. } | config::Credentials::VlessSudoku { .. }
                ) {
                    let uri = profile
                        .server_address
                        .as_deref()
                        .map(|server| client::share_uri(profile, server))
                        .transpose()?;
                    println!("{}", profile_details_text(profile, uri.as_deref()));
                    continue;
                }
                for line in profile.naive_certificate_details() {
                    println!("  {line}");
                }
                for line in crate::acme::profile_certificate_details(profile) {
                    println!("  {line}");
                }
                println!(
                    "- {} | {} | {} | {} | {}",
                    profile.id,
                    profile.name,
                    profile.listen_address()?,
                    profile.protocol_name(),
                    profile.server_name()
                );
                if let config::Credentials::Snell {
                    cipher,
                    password,
                    udp_enabled,
                } = &profile.credentials
                {
                    println!("  Snell 版本：3");
                    println!("  加密方式：{}", cipher.as_str());
                    println!("  密码：{password}");
                    println!(
                        "  UDP-over-TCP：{}",
                        if *udp_enabled { "启用" } else { "关闭" }
                    );
                }
                if let config::Credentials::Socks5 {
                    username,
                    password,
                    udp_enabled,
                    ..
                } = &profile.credentials
                {
                    println!("  用户名：{}", username.as_deref().unwrap_or("无认证"));
                    if let Some(password) = password {
                        println!("  密码：{password}");
                    }
                    println!(
                        "  UDP ASSOCIATE：{}",
                        if *udp_enabled { "启用" } else { "关闭" }
                    );
                    println!("  传输加密：无");
                }
                let server = profile
                    .socks5_loopback()
                    .or(profile.server_address.as_deref());
                if let Some(server) = server {
                    println!("  客户端地址：{server}");
                }
                if server.is_some() || client::self_signed_tls(profile) {
                    match client::stored_share_uri(profile, None) {
                        Ok(uri) => println!("  URL：{uri}"),
                        Err(error) => println!("  URL：无法生成（{error}）"),
                    }
                } else {
                    println!("  URL：未保存公网地址，可用 url --server-address 指定");
                }
            }
        }
    }
    Ok(())
}

pub(crate) fn print_saved_share(
    selector: Option<&str>,
    server_address: Option<&str>,
    tls: TlsExport,
    qr: bool,
) -> Result<()> {
    let state = config::load_state()?;
    let profile = client::select_profile(&state.profiles, selector)?;
    write_saved_share(
        profile,
        server_address,
        tls,
        qr.then_some(QrTerminal::stdout),
        io::stdout().lock(),
        io::stderr().lock(),
    )
}

fn write_saved_share(
    profile: &config::ManagedProfile,
    server_address: Option<&str>,
    tls: TlsExport,
    qr: Option<impl FnOnce() -> QrTerminal>,
    mut stdout: impl io::Write,
    mut stderr: impl io::Write,
) -> Result<()> {
    let uri = client::stored_share_uri_with_tls(profile, server_address, tls)?;
    tls.warn(profile, &mut stderr);
    let is_qr = qr.is_some();
    let (output, warning) = match qr {
        Some(terminal) => terminal_qr_or_url_text(&uri, terminal),
        None => (uri, None),
    };
    writeln!(stdout, "{output}")?;
    if profile.h2mux.enabled {
        let kind = if is_qr { "二维码" } else { "标准 URI" };
        let _ = writeln!(
            stderr,
            "提示：{kind} 不包含 H2MUX 客户端偏好；此链接仍可用于普通连接。"
        );
    }
    if let Some(warning) = warning {
        let _ = writeln!(stderr, "{warning}");
    }
    Ok(())
}

pub fn print_port_status(port: u16, status: operations::PortStatus) {
    if let Some(result) = status.tcp_available {
        match result {
            Ok(()) => println!("TCP {port}: {}", "可用".green()),
            Err(error) => println!("TCP {port}: {} ({error})", "被占用/不可绑定".red()),
        }
    }
    if let Some(result) = status.udp_available {
        match result {
            Ok(()) => println!("UDP {port}: {}", "可用".green()),
            Err(error) => println!("UDP {port}: {} ({error})", "被占用/不可绑定".red()),
        }
    }
}

pub fn print_credentials(result: &config::GenerationResult) {
    println!(
        "{} {}",
        "配置已写入：".green(),
        result.config_path.display()
    );
    println!("配置 ID：{}", result.profile_id);
    match &result.credentials {
        config::Credentials::VlessSudoku {
            user_id, sudoku, ..
        } => {
            println!("协议：VLESS-Sudoku");
            println!("UUID：{user_id}");
            println!("加密：无");
            println!("{}", sudoku.description());
        }
        config::Credentials::VlessEnc {
            user_id,
            encryption,
            mode,
            auth,
            vision,
            sudoku,
            ..
        } => {
            println!("协议：VLESS-ENC");
            println!("UUID：{user_id}");
            println!(
                "模式：{} / {} / Vision={vision}",
                mode.as_str(),
                auth.as_str()
            );
            println!("Encryption：{encryption}");
            if let Some(sudoku) = sudoku {
                println!("{}", sudoku.description());
            }
        }
        config::Credentials::VlessXhttpReality {
            user_id,
            public_key,
            short_id,
            server_name,
            xhttp,
            ..
        } => {
            println!("协议：VLESS-XHTTP-REALITY");
            println!("UUID：{user_id}");
            println!("SNI：{server_name}");
            println!("Short ID：{short_id}");
            println!("Reality 公钥：{public_key}");
            println!("传输：XHTTP（path {}，mode auto）", xhttp.path);
        }
        config::Credentials::Reality {
            user_id,
            private_key,
            public_key,
            short_id,
            server_name,
        } => {
            println!("协议：VLESS-Reality-Vision");
            println!("UUID：{user_id}");
            println!("SNI：{server_name}");
            println!("Short ID：{short_id}");
            println!("Reality 私钥：{private_key}");
            println!("Reality 公钥：{public_key}");
        }
        config::Credentials::Hysteria2 {
            password,
            server_name,
            alpn_protocols,
        } => {
            println!("协议：Hysteria2");
            println!("服务器名称：{server_name}");
            println!("密码：{password}");
            println!("ALPN：{}", alpn_protocols.join(", "));
            print_certificate_notice(result);
        }
        config::Credentials::Snell {
            cipher,
            password,
            udp_enabled,
        } => {
            println!("协议：Snell v3");
            println!("加密：{}", cipher.as_str());
            println!("密码：{password}");
            println!(
                "UDP-over-TCP：{}",
                if *udp_enabled { "启用" } else { "关闭" }
            );
        }
        config::Credentials::Socks5 {
            username,
            password,
            udp_enabled,
            ..
        } => {
            println!("协议：SOCKS5");
            println!("用户名：{}", username.as_deref().unwrap_or("无认证"));
            if let Some(password) = password {
                println!("密码：{password}");
            }
            println!(
                "UDP ASSOCIATE：{}",
                if *udp_enabled { "启用" } else { "关闭" }
            );
        }
        config::Credentials::Tuic {
            user_id,
            password,
            server_name,
            alpn_protocols,
            zero_rtt_handshake,
        } => {
            println!("协议：TUIC v5");
            println!("服务器名称：{server_name}");
            println!("UUID：{user_id}");
            println!("密码：{password}");
            println!("ALPN：{}", alpn_protocols.join(", "));
            println!(
                "0-RTT：{}",
                if *zero_rtt_handshake {
                    "启用"
                } else {
                    "关闭"
                }
            );
            print_certificate_notice(result);
        }
        config::Credentials::Shadowsocks {
            cipher,
            password,
            udp_enabled,
            shadowtls,
        } => {
            if let Some(shadowtls) = shadowtls {
                println!("协议：Shadowsocks 2022");
                println!("加密：{}", cipher.as_str());
                println!("SS2022 Key：{password}");
                println!("传输/伪装：ShadowTLS v3");
                println!("ShadowTLS Password：{}", shadowtls.password);
                println!("SNI：{}", shadowtls.server_name);
                println!("Handshake：{}", shadowtls.handshake_address);
                println!("UDP/UoT：NOT_IMPLEMENTED（TCP only）");
            } else {
                println!("协议：Shadowsocks");
                println!("加密：{}", cipher.as_str());
                println!("密码：{password}");
                println!("UDP：{}", if *udp_enabled { "启用" } else { "关闭" });
            }
        }
        config::Credentials::NaiveProxy {
            username,
            password,
            server_name,
            padding,
            udp_enabled,
            fallback,
        } => {
            println!("协议：NaiveProxy");
            println!("用户名：{username}");
            println!("密码：{password}");
            println!("SNI：{server_name}");
            println!("ALPN：h2");
            println!("Padding：{}", if *padding { "启用" } else { "关闭" });
            println!(
                "UDP-over-TCP：{}",
                if *udp_enabled {
                    "启用"
                } else {
                    "NOT_IMPLEMENTED"
                }
            );
            println!("Fallback：{}", fallback.as_deref().unwrap_or("none"));
            print_certificate_notice(result);
        }
        config::Credentials::AnyTls {
            users,
            server_name,
            alpn_protocols,
            udp_enabled,
            security,
        } => {
            println!("协议：AnyTLS");
            println!("服务器名称：{server_name}");
            println!("ALPN：{}", alpn_protocols.join(", "));
            println!("UDP：{}", if *udp_enabled { "启用" } else { "关闭" });
            for user in users {
                let label = if user.name.is_empty() {
                    "default"
                } else {
                    &user.name
                };
                println!("用户 {label}：{}", user.password);
            }
            match security {
                config::AnyTlsSecurity::Tls => print_certificate_notice(result),
                config::AnyTlsSecurity::Reality {
                    private_key,
                    public_key,
                    short_id,
                } => {
                    println!("Short ID：{short_id}");
                    println!("Reality 私钥：{private_key}");
                    println!("Reality 公钥：{public_key}");
                }
            }
        }
        config::Credentials::VlessTls {
            user_id,
            server_name,
            alpn_protocols,
            vision,
            websocket_path,
        } => {
            println!(
                "协议：{}",
                if websocket_path.is_some() {
                    "VLESS-WS-TLS"
                } else if *vision {
                    "VLESS-TLS-Vision"
                } else {
                    "VLESS-TLS"
                }
            );
            println!("UUID：{user_id}");
            println!("服务器名称：{server_name}");
            println!("ALPN：{}", alpn_protocols.join(", "));
            if let Some(path) = websocket_path {
                println!("WebSocket 路径：{path}");
            }
            print_certificate_notice(result);
        }
        config::Credentials::Trojan {
            password,
            server_name,
            security,
            ..
        } => {
            println!("协议：{}", result.profile.protocol_name());
            println!("密码：{password}");
            println!("服务器名称：{server_name}");
            match security {
                config::TlsSecurity::Tls => print_certificate_notice(result),
                config::TlsSecurity::Reality {
                    private_key,
                    public_key,
                    short_id,
                } => {
                    println!("Short ID：{short_id}");
                    println!("Reality 私钥：{private_key}");
                    println!("Reality 公钥：{public_key}");
                }
            }
        }
        config::Credentials::VmessTls {
            user_id,
            server_name,
            alpn_protocols,
            websocket_path,
        } => {
            println!("协议：VMess-WS-TLS");
            println!("UUID：{user_id}");
            println!("服务器名称：{server_name}");
            println!("ALPN：{}", alpn_protocols.join(", "));
            println!("WebSocket 路径：{websocket_path}");
            print_certificate_notice(result);
        }
    }
}

fn print_certificate_notice(result: &config::GenerationResult) {
    if let Some(cert) = &result.certificate_path {
        println!("证书：{}", cert.display());
    }
    if let Some(key) = &result.certificate_key_path {
        println!("私钥：{}", key.display());
    }
    println!(
        "{}",
        "若使用自动生成的自签名证书，生产环境应将证书导入客户端信任库；不要长期关闭证书校验。"
            .yellow()
    );
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn menu_install_defers_unit_until_candidate_validation() {
        super::finish_add_install(async { Ok(()) }, true, || {
            panic!("候选配置尚未校验，不应写入 unit")
        })
        .await
        .unwrap();
    }

    #[test]
    fn xhttp_reality_cli_accepts_paths_and_rejects_invalid_paths() {
        for command in ["add", "generate"] {
            for path in ["/", "/a/b_~.-"] {
                let cli = Cli::try_parse_from([
                    "prs",
                    command,
                    "vless-xhttp-reality",
                    "--xhttp-path",
                    path,
                ])
                .unwrap();
                match cli.command.unwrap() {
                    Command::Add(args) => {
                        assert_eq!(args.protocol, Protocol::VlessXhttpReality);
                        assert_eq!(args.xhttp_path.as_deref(), Some(path));
                    }
                    Command::Generate(args) => {
                        assert_eq!(args.protocol, Protocol::VlessXhttpReality);
                        assert_eq!(args.xhttp_path.as_deref(), Some(path));
                    }
                    _ => panic!("unexpected command"),
                }
            }
            for path in ["bad", "/a b", "/a?b", "/a#b", "/a%b"] {
                assert!(Cli::try_parse_from([
                    "prs",
                    command,
                    "vless-xhttp-reality",
                    "--xhttp-path",
                    path
                ])
                .is_err());
            }
        }
    }

    #[test]
    fn generate_sni_selection_is_offline_for_every_target_protocol() {
        let candidates = config::reality_server_names();
        for (protocol, mode, shadowtls) in [
            (Protocol::Reality, AnyTlsMode::Tls, false),
            (Protocol::TrojanReality, AnyTlsMode::Tls, false),
            (Protocol::AnyTls, AnyTlsMode::Reality, false),
            (Protocol::Shadowsocks, AnyTlsMode::Tls, true),
        ] {
            for _ in 0..8 {
                assert!(candidates
                    .contains(&generated_server_name(None, protocol, mode, shadowtls).as_str()));
            }
            assert_eq!(
                generated_server_name(
                    Some("manual.example.com".to_owned()),
                    protocol,
                    mode,
                    shadowtls
                ),
                "manual.example.com"
            );
        }
        assert_eq!(
            generated_server_name(None, Protocol::AnyTls, AnyTlsMode::Tls, false),
            config::DEFAULT_SNI
        );
    }

    #[test]
    fn vless_enc_cli_defaults_and_advanced_options() {
        use clap::Parser;
        let cli = super::Cli::try_parse_from(["prs", "add", "vless-enc"]).unwrap();
        let Some(super::Command::Add(args)) = cli.command else {
            panic!("add expected")
        };
        assert_eq!(args.protocol, crate::config::Protocol::VlessEnc);
        assert_eq!(args.vless_enc.mode, crate::config::VlessEncMode::Native);
        assert_eq!(args.vless_enc.auth, crate::config::VlessEncAuth::X25519);
        assert!(!args.vless_enc.vision);
        let cli = super::Cli::try_parse_from([
            "prs",
            "generate",
            "vless-enc",
            "--encryption-mode",
            "random",
            "--encryption-auth",
            "mlkem768",
            "--vision",
        ])
        .unwrap();
        let Some(super::Command::Generate(args)) = cli.command else {
            panic!("generate expected")
        };
        assert_eq!(args.vless_enc.mode, crate::config::VlessEncMode::Random);
        assert_eq!(args.vless_enc.auth, crate::config::VlessEncAuth::Mlkem768);
        assert!(args.vless_enc.vision);
        assert!(super::Cli::try_parse_from([
            "prs",
            "add",
            "vless-enc",
            "--encryption-mode",
            "sudoku"
        ])
        .is_err());
        assert!(super::terminal_qr_text(&"x".repeat(1201), QrTerminal::default).is_err());
    }
    use super::*;

    #[tokio::test]
    async fn self_signed_add_plain_refuses_before_install_or_deploy() {
        // #205：其余五种协议的 --plain 输出只带 pin 的链接，只有这两种仍在部署前拒绝。
        for protocol in ["vmess-ws-tls", "tuic"] {
            let cli = Cli::try_parse_from([
                "prs",
                "add",
                protocol,
                "--plain",
                "--server-address",
                "invalid/address",
            ])
            .unwrap();
            let Some(Command::Add(args)) = cli.command else {
                panic!("expected add command");
            };
            assert_eq!(run_add(*args).await.unwrap_err().to_string(),
                "无法固定自签证书，继续导出会使客户端不校验服务器身份；请使用 prs export clash-meta … 或 prs export sing-box …，或改用受信证书。若明确接受风险，可加 --allow-insecure", "{protocol}");
        }
    }

    #[test]
    fn self_signed_cli_outputs_keep_warnings_off_stdout() {
        let state: config::ManagedState =
            serde_json::from_str(include_str!("../tests/fixtures/yaml/compat/state.json")).unwrap();
        // #205：Hysteria2 默认改为只带 pin 的链接，这里改用仍然拒绝的 TUIC 核对旧行为。
        let profile = client::select_profile(&state.profiles, Some("golden-tuic")).unwrap();
        assert!(!profile_details_text(profile, None).contains("allowInsecure"));
        let server = "203.0.113.10";
        let expected = serde_json::from_str::<serde_json::Value>(include_str!(
            "../tests/fixtures/yaml/golden/clients.json"
        ))
        .unwrap();
        let legacy = expected["golden-tuic.nekobox"].as_str().unwrap();
        let warning =
            "警告：已允许跳过自签证书校验，客户端不会校验服务器身份，连接可能遭受中间人攻击。\n";
        for (command, qr) in [("url", false), ("qr", true)] {
            let cli = Cli::try_parse_from(["prs", command, "--allow-insecure"]).unwrap();
            let allow = match cli.command.unwrap() {
                Command::Url { allow_insecure, .. } | Command::Qr { allow_insecure, .. } => {
                    allow_insecure
                }
                _ => panic!("expected URL or QR command"),
            };
            let capture = |tls| {
                let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
                let result = write_saved_share(
                    profile,
                    Some(server),
                    tls,
                    qr.then_some(QrTerminal::default),
                    &mut stdout,
                    &mut stderr,
                );
                (result, stdout, stderr)
            };
            let (result, stdout, stderr) = capture(TlsExport::Verify);
            assert!(stdout.is_empty() && stderr.is_empty());
            let denied = Err(result.unwrap_err());
            let (uri, notice) = add_share_output(&denied);
            assert!(uri.is_none());
            assert!(notice
                .unwrap()
                .starts_with("节点已部署，但未生成分享链接：无法固定自签证书"));
            let (result, stdout, stderr) = capture(allow.into());
            result.unwrap();
            let content = if qr {
                terminal_qr_text(legacy, QrTerminal::default).unwrap()
            } else {
                legacy.to_owned()
            };
            assert_eq!(stdout, format!("{content}\n").as_bytes());
            assert_eq!(stderr, warning.as_bytes());
        }
        assert!(matches!(
            Cli::try_parse_from([
                "prs",
                "export",
                "clash-meta",
                "--server",
                server,
                "--allow-insecure"
            ])
            .unwrap()
            .command,
            Some(Command::Export {
                allow_insecure: true,
                ..
            })
        ));
        let cli = Cli::try_parse_from(["prs", "add", "hysteria2", "--plain", "--allow-insecure"])
            .unwrap();
        let Some(Command::Add(args)) = cli.command else {
            panic!("expected add command")
        };
        let tls = TlsExport::from(args.allow_insecure);
        let uri = client::share_uri_with_tls(profile, server, tls).map(Some);
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        write_plain_add_uri(profile, uri, tls, &mut stdout, &mut stderr).unwrap();
        assert_eq!(stdout, format!("{legacy}\n").as_bytes());
        assert_eq!(stderr, warning.as_bytes());
    }

    #[test]
    fn version_output_includes_git_commit() {
        let (stdout, stderr) = version_output();
        assert_eq!(stdout, format!("ping-rust {}", env!("CARGO_PKG_VERSION")));
        let commit = stderr.strip_prefix("commit ").expect("commit line");
        assert!(
            commit == "unknown"
                || (commit.len() >= 7 && commit.chars().all(|c| c.is_ascii_hexdigit()))
        );
        let args = |list: &[&str]| list.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert!(is_version_request(args(&["ping-rust", "--version"])));
        assert!(is_version_request(args(&["prs", "-V"])));
        assert!(!is_version_request(args(&[
            "ping-rust",
            "self-update",
            "--version",
            "v0.2.2"
        ])));
        assert!(!is_version_request(args(&["ping-rust"])));
    }

    #[test]
    fn parses_self_update_options() {
        let cli =
            Cli::try_parse_from(["ping-rust", "self-update", "--version", "v0.1.2", "--force"])
                .unwrap();
        match cli.command.unwrap() {
            Command::SelfUpdate {
                version,
                force,
                allow_downgrade,
            } => {
                assert_eq!(version.as_deref(), Some("v0.1.2"));
                assert!(force);
                assert!(!allow_downgrade);
            }
            command => panic!("unexpected command: {command:?}"),
        }
        let cli = Cli::try_parse_from([
            "ping-rust",
            "self-update",
            "--version",
            "v0.3.7",
            "--allow-downgrade",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::SelfUpdate {
                force: false,
                allow_downgrade: true,
                ..
            })
        ));
    }

    #[test]
    fn self_update_current_continues_but_updated_exits_menu() {
        let current = self_update::UpdateReport::Current {
            current: semver::Version::new(0, 1, 20),
            available: semver::Version::new(0, 1, 20),
        };
        let updated = self_update::UpdateReport::Updated {
            from: semver::Version::new(0, 1, 20),
            to: semver::Version::new(0, 2, 0),
            destination: PathBuf::from("/tmp/ping-rust"),
        };
        assert!(!should_exit_after_self_update(&current));
        assert!(should_exit_after_self_update(&updated));
    }

    #[test]
    fn update_status_comparison_is_fail_soft_and_drift_is_explicit() {
        assert_eq!(ping_version_status("0.1.20", "v0.1.20"), "已是最新");
        assert_eq!(ping_version_status("0.1.20", "v0.2.0"), "有更新");
        assert_eq!(
            ping_version_status("0.1.20", "latest"),
            "Release tag 无法解析"
        );
        assert!(!upstream_drift("abc", "abc"));
        assert!(upstream_drift("abc", "def"));
    }

    #[test]
    fn keeps_shoes_update_as_distinct_command() {
        let cli = Cli::try_parse_from(["ping-rust", "update"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Update {
                method: InstallMethod::Release,
                allow_downgrade: false
            })
        ));
        let cli = Cli::try_parse_from([
            "ping-rust",
            "update",
            "--method",
            "release",
            "--allow-downgrade",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Update {
                allow_downgrade: true,
                ..
            })
        ));
    }

    #[test]
    fn parses_new_protocol_options_without_changing_generate_shape() {
        let ss = Cli::try_parse_from([
            "ping-rust",
            "generate",
            "shadowsocks",
            "--cipher",
            "2022-blake3-aes-128-gcm",
        ])
        .unwrap();
        let Some(Command::Generate(args)) = ss.command else {
            panic!("expected generate command");
        };
        assert_eq!(args.protocol, Protocol::Shadowsocks);
        assert_eq!(args.cipher, Some(ShadowsocksCipher::Aes128Gcm2022));

        let anytls = Cli::try_parse_from([
            "ping-rust",
            "generate",
            "anytls",
            "--anytls-mode",
            "reality",
            "--user",
            "alice:secret",
            "--padding",
            "stop=8",
        ])
        .unwrap();
        let Some(Command::Generate(args)) = anytls.command else {
            panic!("expected generate command");
        };
        assert_eq!(args.protocol, Protocol::AnyTls);
        assert_eq!(args.anytls_mode, AnyTlsMode::Reality);

        let websocket = Cli::try_parse_from([
            "ping-rust",
            "generate",
            "vless-ws-tls",
            "--websocket-path",
            "/vless",
        ])
        .unwrap();
        let Some(Command::Generate(args)) = websocket.command else {
            panic!("expected generate command");
        };
        assert_eq!(args.protocol, Protocol::VlessWsTls);
        assert_eq!(args.websocket_path.as_deref(), Some("/vless"));

        for protocol in ["vless-tls", "trojan-tls", "trojan-reality", "vmess-ws-tls"] {
            assert!(Cli::try_parse_from(["prs", "add", protocol]).is_ok());
        }

        let snell = Cli::try_parse_from([
            "ping-rust",
            "generate",
            "snell",
            "--port",
            "8389",
            "--cipher",
            "aes-128-gcm",
            "--password",
            "secret",
        ])
        .unwrap();
        let Some(Command::Generate(args)) = snell.command else {
            panic!("expected Snell generate command");
        };
        assert_eq!(args.protocol, Protocol::Snell);
        assert_eq!(args.port, 8389);
        assert_eq!(args.cipher, Some(ShadowsocksCipher::Aes128Gcm));
        assert_eq!(args.password.as_deref(), Some("secret"));

        let socks5 = Cli::try_parse_from([
            "ping-rust",
            "generate",
            "socks5",
            "--name",
            "tools",
            "--port",
            "1080",
            "--username",
            "alice",
            "--password",
            "socks-secret",
            "--no-udp",
        ])
        .unwrap();
        let Some(Command::Generate(args)) = socks5.command else {
            panic!("expected SOCKS5 generate command");
        };
        assert_eq!(args.protocol, Protocol::Socks5);
        assert_eq!(args.username.as_deref(), Some("alice"));
        assert_eq!(args.password.as_deref(), Some("socks-secret"));
        assert!(args.disable_udp);
        assert!(!args.no_auth);

        let anonymous =
            Cli::try_parse_from(["ping-rust", "generate", "socks", "--no-auth", "--udp"]).unwrap();
        let Some(Command::Generate(args)) = anonymous.command else {
            panic!("expected SOCKS5 generate command");
        };
        assert_eq!(args.protocol, Protocol::Socks5);
        assert!(args.no_auth);
        assert!(args.udp);
    }

    #[test]
    fn parses_prs_add_aliases_and_output_controls() {
        let cli = Cli::try_parse_from([
            "prs",
            "a",
            "r",
            "443",
            "--server-address",
            "203.0.113.9",
            "--yes",
            "--plain",
        ])
        .unwrap();
        let Some(Command::Add(args)) = cli.command else {
            panic!("expected add command");
        };
        assert_eq!(args.protocol, Protocol::Reality);
        assert_eq!(args.legacy_port, Some(443));
        assert!(args.yes);
        assert!(args.plain);

        let cli = Cli::try_parse_from(["prs", "add", "ss", "--random-port"]).unwrap();
        let Some(Command::Add(args)) = cli.command else {
            panic!("expected add command");
        };
        assert_eq!(args.protocol, Protocol::Shadowsocks);
        assert!(args.random_port);

        for command in [["prs", "add", "snell"], ["prs", "a", "snell"]] {
            let cli = Cli::try_parse_from(command).unwrap();
            let Some(Command::Add(args)) = cli.command else {
                panic!("expected Snell add command");
            };
            assert_eq!(args.protocol, Protocol::Snell);
        }
        for command in [["prs", "add", "socks5"], ["prs", "a", "socks5"]] {
            let cli = Cli::try_parse_from(command).unwrap();
            let Some(Command::Add(args)) = cli.command else {
                panic!("expected SOCKS5 add command");
            };
            assert_eq!(args.protocol, Protocol::Socks5);
        }
    }

    #[test]
    fn rejects_conflicting_fast_add_port_options() {
        assert!(Cli::try_parse_from(["prs", "add", "reality", "443", "--random-port"]).is_err());
    }

    #[test]
    fn parses_info_url_and_qr_commands() {
        assert!(matches!(
            Cli::try_parse_from(["prs", "i", "main"]).unwrap().command,
            Some(Command::Info { profile: Some(profile) }) if profile == "main"
        ));
        assert!(matches!(
            Cli::try_parse_from(["prs", "url", "main"]).unwrap().command,
            Some(Command::Url { profile: Some(profile), .. }) if profile == "main"
        ));
        assert!(matches!(
            Cli::try_parse_from(["prs", "qr", "main"]).unwrap().command,
            Some(Command::Qr { profile: Some(profile), .. }) if profile == "main"
        ));
    }

    #[test]
    fn bootstrap_only_runs_when_both_managed_files_are_absent() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config.yaml");
        let state = dir.path().join("state.json");
        assert!(bootstrap_required(&config, &state));
        std::fs::write(&config, b"servers: []").unwrap();
        assert!(!bootstrap_required(&config, &state));
        std::fs::remove_file(&config).unwrap();
        std::fs::write(&state, b"{}").unwrap();
        assert!(!bootstrap_required(&config, &state));
        assert!(matches!(
            Cli::try_parse_from(["ping-rust", "bootstrap"])
                .unwrap()
                .command,
            Some(Command::Bootstrap)
        ));
    }

    #[test]
    fn parses_hidden_install_self_options() {
        assert!(matches!(
            Cli::try_parse_from([
                "ping-rust",
                "install-self",
                "--install-dir",
                "/tmp/ping-rust-bin",
                "--quiet",
                "--no-bootstrap",
            ])
            .unwrap()
            .command,
            Some(Command::InstallSelf {
                install_dir,
                quiet: true,
                no_bootstrap: true,
            }) if install_dir == Path::new("/tmp/ping-rust-bin")
        ));
    }

    #[test]
    fn parses_automatic_certificate_options() {
        let cli = Cli::try_parse_from([
            "prs",
            "add",
            "hysteria2",
            "--acme",
            "--acme-agree-tos",
            "--server-name",
            "proxy.example.com",
        ])
        .unwrap();
        let Some(Command::Add(args)) = cli.command else {
            panic!("expected add")
        };
        assert!(args.acme && args.acme_agree_tos);
        validate_acme_args(&args).unwrap();
        for conflict in [
            vec!["--cert", "/etc/ssl/a.pem", "--key", "/etc/ssl/a.key"],
            vec!["--self-signed"],
        ] {
            let mut argv = vec!["prs", "add", "naiveproxy", "--acme"];
            argv.extend(conflict);
            assert!(Cli::try_parse_from(argv).is_err());
        }
        assert!(Cli::try_parse_from(["prs", "add", "hysteria2", "--acme-agree-tos"]).is_err());
        assert!(matches!(
            Cli::try_parse_from(["ping-rust", "acme", "renew", "--force"])
                .unwrap()
                .command,
            Some(Command::Acme {
                command: crate::acme::Command::Renew { force: true }
            })
        ));
        assert!(matches!(
            Cli::try_parse_from(["ping-rust", "acme", "status"])
                .unwrap()
                .command,
            Some(Command::Acme {
                command: crate::acme::Command::Status
            })
        ));
    }

    #[test]
    fn automatic_certificates_need_a_tls_protocol_and_a_domain() {
        let parse = |argv: &[&str]| {
            let cli = Cli::try_parse_from(argv.iter().copied()).unwrap();
            let Some(Command::Add(args)) = cli.command else {
                panic!("expected add")
            };
            args
        };
        let reality = parse(&[
            "prs",
            "add",
            "reality",
            "--acme",
            "--server-name",
            "a.example.com",
        ]);
        assert!(validate_acme_args(&reality)
            .unwrap_err()
            .to_string()
            .contains("REALITY"));
        let missing = parse(&["prs", "add", "trojan-tls", "--acme"]);
        assert!(validate_acme_args(&missing)
            .unwrap_err()
            .to_string()
            .contains("--server-name"));
        let address = parse(&[
            "prs",
            "add",
            "tuic",
            "--acme",
            "--server-name",
            "203.0.113.10",
        ]);
        assert!(validate_acme_args(&address).is_err());
        // NaiveProxy 可以在终端里再输入域名。
        assert!(validate_acme_args(&parse(&["prs", "add", "naiveproxy", "--acme"])).is_ok());
    }

    #[test]
    fn parses_naiveproxy_certificate_regeneration() {
        assert!(
            Cli::try_parse_from(["ping-rust", "regenerate-test-certificate", "legacy-naive"])
                .is_ok()
        );
    }

    #[test]
    fn parses_naiveproxy_quick_and_generate_tls_modes() {
        let cli = Cli::try_parse_from([
            "prs",
            "a",
            "naiveproxy",
            "443",
            "--server-name",
            "naive.example.com",
            "--self-signed",
            "--no-padding",
            "--username",
            "alice",
        ])
        .unwrap();
        let Some(Command::Add(args)) = cli.command else {
            panic!("expected add");
        };
        assert_eq!(args.protocol, Protocol::NaiveProxy);
        assert!(args.self_signed);
        assert!(args.no_padding);
        assert_eq!(args.username.as_deref(), Some("alice"));
        let cli = Cli::try_parse_from([
            "ping-rust",
            "generate",
            "naiveproxy",
            "--server-name",
            "naive.example.com",
            "--self-signed",
            "--padding",
        ])
        .unwrap();
        let Some(Command::Generate(args)) = cli.command else {
            panic!("expected generate");
        };
        assert_eq!(args.anytls_padding, ["true"]);
    }

    #[test]
    fn shadowsocks_details_include_import_fields() {
        let profile = config::ManagedProfile {
            h2mux: Default::default(),
            id: Uuid::nil(),
            name: "ss-main".to_owned(),
            port: 34333,
            server_address: Some("203.0.113.8".to_owned()),
            credentials: config::Credentials::Shadowsocks {
                cipher: ShadowsocksCipher::Aes256Gcm2022,
                password: "generated-password".to_owned(),
                udp_enabled: true,
                shadowtls: None,
            },
            certificate_path: None,
            certificate_key_path: None,
            self_signed_certificate: false,
            naive_certificate_validity: None,
        };
        let output = profile_details_text(&profile, Some("ss://import-link"));
        for expected in [
            "SHADOWSOCKS-34333.yaml",
            "协议 (protocol)         = shadowsocks",
            "地址 (address)          = 203.0.113.8",
            "端口 (port)             = 34333",
            "密码 (password)         = generated-password",
            "加密方式 (encryption)   = 2022-blake3-aes-256-gcm",
            "ss://import-link",
            "------------- END -------------",
        ] {
            assert!(
                output.contains(expected),
                "missing {expected:?} in {output}"
            );
        }

        let (qr_output, warning) =
            profile_details_with_qr_text(&profile, Some("ss://import-link"), QrTerminal::default);
        assert!(warning.is_none());
        let url_position = qr_output.find("ss://import-link").unwrap();
        let qr_position = qr_output
            .find("------------- 二维码 (QR) -------------")
            .unwrap();
        let end_position = qr_output.find("------------- END -------------").unwrap();
        assert!(url_position < qr_position);
        assert!(qr_position < end_position);
        assert!(qr_output
            .chars()
            .any(|value| matches!(value, '▀' | '▄' | '█')));

        let (without_url, warning) =
            profile_details_with_qr_text(&profile, None, QrTerminal::default);
        assert!(warning.is_none());
        assert!(!without_url.contains("二维码 (QR)"));
    }

    #[test]
    fn snell_details_show_every_manual_client_field_without_fake_url() {
        let profile = config::ManagedProfile {
            h2mux: Default::default(),
            id: Uuid::nil(),
            name: "snell-main".to_owned(),
            port: 8389,
            server_address: Some("203.0.113.8".to_owned()),
            credentials: config::Credentials::Snell {
                cipher: SnellCipher::Chacha20IetfPoly1305,
                password: "snell-secret".to_owned(),
                udp_enabled: true,
            },
            certificate_path: None,
            certificate_key_path: None,
            self_signed_certificate: false,
            naive_certificate_validity: None,
        };
        let output = profile_details_text(&profile, None);
        for expected in [
            "SNELL-8389.yaml",
            "协议 (protocol)         = snell",
            "版本 (version)          = 3",
            "地址 (address)          = 203.0.113.8",
            "端口 (port)             = 8389",
            "密码 (password)         = snell-secret",
            "加密方式 (cipher)       = chacha20-ietf-poly1305",
            "UDP-over-TCP            = true",
        ] {
            assert!(
                output.contains(expected),
                "missing {expected:?} in {output}"
            );
        }
        assert!(!output.contains("链接 (URL)"));
        assert!(!output.contains("二维码 (QR)"));
    }

    #[test]
    fn socks5_details_show_auth_udp_encryption_and_share_uri() {
        let profile = config::ManagedProfile {
            h2mux: Default::default(),
            id: Uuid::nil(),
            name: "socks-main".to_owned(),
            port: 1080,
            server_address: Some("203.0.113.8".to_owned()),
            credentials: config::Credentials::Socks5 {
                listen: Some(crate::config::Socks5Listen::new("0.0.0.0")),
                username: Some("default".to_owned()),
                password: Some("socks-secret".to_owned()),
                udp_enabled: true,
            },
            certificate_path: None,
            certificate_key_path: None,
            self_signed_certificate: false,
            naive_certificate_validity: None,
        };
        let (output, warning) = profile_details_with_qr_text(
            &profile,
            Some("socks5://default:socks-secret@203.0.113.8:1080#socks-main"),
            QrTerminal::default,
        );
        assert!(warning.is_none());
        for expected in [
            "SOCKS5-1080.yaml",
            "协议 (protocol)         = socks5",
            "地址 (address)          = 203.0.113.8",
            "端口 (port)             = 1080",
            "用户名 (username)       = default",
            "密码 (password)         = socks-secret",
            "UDP ASSOCIATE           = enabled",
            "------------- 链接 (URL) -------------",
            "socks5://default:socks-secret@203.0.113.8:1080#socks-main",
            "------------- 二维码 (QR) -------------",
        ] {
            assert!(
                output.contains(expected),
                "missing {expected:?} in {output}"
            );
        }
        assert!(!output.contains("传输加密"));
        assert!(!output.contains("请勿将其误认为"));
    }

    #[test]
    fn standalone_qr_falls_back_to_the_original_url_when_encoding_fails() {
        let uri = format!("vless://{}", "x".repeat(10_000));
        let (output, error) = terminal_qr_or_url_text(&uri, QrTerminal::default);
        assert_eq!(output, uri);
        assert!(
            error
                .as_deref()
                .is_some_and(|message| message.contains("二维码内容过长")),
            "missing explicit QR fallback error: {error:?}"
        );
    }

    #[test]
    fn share_uri_qr_block_keeps_url_before_terminal_qr() {
        let output = share_uri_with_qr_text("vless://import-link").unwrap();
        let url_position = output.find("vless://import-link").unwrap();
        let qr_position = output.find("二维码 (QR)").unwrap();
        let end_position = output.find("------------- END -------------").unwrap();
        assert!(url_position < qr_position);
        assert!(qr_position < end_position);
        assert!(output.chars().any(|value| matches!(value, '▀' | '▄' | '█')));
    }

    fn qr_fixture_profiles() -> [config::ManagedProfile; 2] {
        [
            (
                include_str!("../tests/fixtures/yaml/vless-enc/state.json"),
                "golden-vless-enc",
            ),
            (
                include_str!("../tests/fixtures/yaml/compat/state.json"),
                "golden-reality",
            ),
        ]
        .map(|(fixture, name)| {
            let state: config::ManagedState = serde_json::from_str(fixture).unwrap();
            state
                .profiles
                .into_iter()
                .find(|profile| profile.name == name)
                .unwrap()
        })
    }

    fn assert_terminal_qr_matrix(
        image: &str,
        code: &QrCode,
        quiet_zone: usize,
        columns: usize,
        rows: usize,
    ) {
        assert_eq!(columns, code.width() + 2 * quiet_zone);
        assert_eq!(rows, columns.div_ceil(2));
        assert_eq!(image.lines().count(), rows);
        for (line_index, line) in image.lines().enumerate() {
            assert_eq!(line.chars().count(), columns);
            for (column, glyph) in line.chars().enumerate() {
                let halves = match glyph {
                    ' ' => [false, false],
                    '▀' => [true, false],
                    '▄' => [false, true],
                    '█' => [true, true],
                    _ => panic!("unexpected QR glyph: {glyph}"),
                };
                for (half, dark) in halves.into_iter().enumerate() {
                    let row = line_index * 2 + half;
                    let inner = quiet_zone..code.width() + quiet_zone;
                    let expected = inner.contains(&row)
                        && inner.contains(&column)
                        && code[(column - quiet_zone, row - quiet_zone)] == qrcode::Color::Dark;
                    assert_eq!(dark, expected, "QR module ({column}, {row})");
                }
            }
        }
    }

    #[test]
    fn terminal_qr_prefers_standard_margin_and_matches_fixture_matrices() {
        let dimensions = [
            [(65, 33), (61, 31), (53, 27)],
            [(69, 35), (65, 33), (61, 31)],
        ];
        for (profile, [wide, compact, fallback]) in
            qr_fixture_profiles().into_iter().zip(dimensions)
        {
            let uri = client::share_uri(&profile, "example.com").unwrap();
            let medium = QrCode::new(uri.as_bytes()).unwrap();
            let low = QrCode::with_error_correction_level(uri.as_bytes(), EcLevel::L).unwrap();
            assert!(fallback.0 < compact.0);
            for (available, code, quiet_zone, (columns, rows)) in [
                (None, &medium, 4, wide),
                (Some(wide.0), &medium, 4, wide),
                (Some(wide.0 - 1), &medium, 2, compact),
                (Some(compact.0), &medium, 2, compact),
                (Some(compact.0 - 1), &low, 2, fallback),
                (Some(fallback.0), &low, 2, fallback),
            ] {
                let qr = render_terminal_qr(uri.as_bytes(), QrTerminal::Tty(available)).unwrap();
                assert_terminal_qr_matrix(&qr, code, quiet_zone, columns, rows);
            }
            let legacy = medium
                .render::<unicode::Dense1x2>()
                .quiet_zone(true)
                .build();
            let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
            write_saved_share(
                &profile,
                Some("example.com"),
                TlsExport::Verify,
                Some(QrTerminal::default),
                &mut stdout,
                &mut stderr,
            )
            .unwrap();
            assert!(
                stdout == format!("{legacy}\n").as_bytes(),
                "legacy QR bytes changed"
            );
            assert!(stderr.is_empty());
        }
    }

    #[test]
    fn terminal_qr_narrow_results_keep_full_uri_without_qr() {
        for profile in qr_fixture_profiles() {
            let uri = client::share_uri(&profile, "example.com").unwrap();
            let required = QrCode::with_error_correction_level(uri.as_bytes(), EcLevel::L)
                .unwrap()
                .width()
                + 4;
            let columns = required - 1;
            let terminal = QrTerminal::Tty(Some(columns));
            let notice = format!("当前 {columns} 列，二维码需要 {required} 列（已尝试低纠错）：请横屏、缩小字号，或复制上面的分享链接");
            let (details, warning) =
                profile_details_with_qr_text(&profile, Some(&uri), || terminal);
            assert!(details == profile_details_text(&profile, Some(&uri)));
            assert_eq!(warning.as_deref(), Some(notice.as_str()));

            let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
            write_saved_share(
                &profile,
                Some("example.com"),
                TlsExport::Verify,
                Some(|| terminal),
                &mut stdout,
                &mut stderr,
            )
            .unwrap();
            assert!(
                stdout == format!("{uri}\n").as_bytes(),
                "stdout must contain only the URI"
            );
            assert_eq!(stderr, format!("{notice}\n").as_bytes());
        }
    }

    #[test]
    fn terminal_qr_menu_ignores_notice_write_failure_but_not_details_failure() {
        struct BrokenPipe(usize);

        impl io::Write for BrokenPipe {
            fn write(&mut self, _buffer: &[u8]) -> io::Result<usize> {
                self.0 += 1;
                Err(io::ErrorKind::BrokenPipe.into())
            }

            fn flush(&mut self) -> io::Result<()> {
                Err(io::ErrorKind::BrokenPipe.into())
            }
        }

        let [profile, _] = qr_fixture_profiles();
        let uri = client::share_uri(&profile, "example.com").unwrap();
        for uri in [uri, "x".repeat(1201)] {
            let terminal = || QrTerminal::Tty(Some(1));
            let mut stdout = Vec::new();
            let mut stderr = BrokenPipe(0);
            write_profile_details_with_qr(&profile, Some(&uri), terminal, &mut stdout, &mut stderr)
                .unwrap();
            assert_eq!(stderr.0, 1);
            let expected = profile_details_text(&profile, Some(&uri));
            assert!(stdout == format!("{expected}\n").as_bytes());
            let result = write_profile_details_with_qr(
                &profile,
                Some(&uri),
                terminal,
                BrokenPipe(0),
                io::sink(),
            );
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::BrokenPipe);
        }
    }

    #[test]
    fn terminal_qr_checks_byte_limit_before_probing_width() {
        let error =
            terminal_qr_text(&"x".repeat(1201), || panic!("probed before byte limit")).unwrap_err();
        assert!(matches!(error, QrError::Encoding(error) if error.to_string().contains("1200")));
    }

    #[test]
    fn all_protocol_details_include_client_fields() {
        let reality = config::ManagedProfile {
            h2mux: Default::default(),
            id: Uuid::nil(),
            name: "reality".to_owned(),
            port: 443,
            server_address: Some("203.0.113.8".to_owned()),
            credentials: config::Credentials::Reality {
                user_id: Uuid::nil(),
                private_key: "never-print-private".to_owned(),
                public_key: "reality-public".to_owned(),
                short_id: "0123456789abcdef".to_owned(),
                server_name: "www.cloudflare.com".to_owned(),
            },
            certificate_path: None,
            certificate_key_path: None,
            self_signed_certificate: false,
            naive_certificate_validity: None,
        };
        let reality_uri = client::share_uri(&reality, "203.0.113.8").unwrap();
        let reality_output = profile_details_text(&reality, Some(&reality_uri));
        for expected in [
            "协议 (protocol)         = vless",
            "用户ID (id)",
            "xtls-rprx-vision",
            "reality-public",
            "0123456789abcdef",
            "vless://",
        ] {
            assert!(reality_output.contains(expected));
        }
        assert!(!reality_output.contains("never-print-private"));

        let hysteria2 = config::ManagedProfile {
            h2mux: Default::default(),
            id: Uuid::nil(),
            name: "hysteria2".to_owned(),
            port: 2443,
            server_address: Some("203.0.113.8".to_owned()),
            credentials: config::Credentials::Hysteria2 {
                password: "hy2-password".to_owned(),
                server_name: "proxy.example.com".to_owned(),
                alpn_protocols: vec!["h3".to_owned()],
            },
            certificate_path: None,
            certificate_key_path: None,
            self_signed_certificate: true,
            naive_certificate_validity: None,
        };
        let hysteria2_uri =
            client::share_uri_with_tls(&hysteria2, "203.0.113.8", TlsExport::AllowInsecure)
                .unwrap();
        let hysteria2_output = profile_details_text(&hysteria2, Some(&hysteria2_uri));
        for expected in [
            "协议 (protocol)         = hysteria2",
            "密码 (password)         = hy2-password",
            "应用层协议协商 (Alpn)   = h3",
            "allowInsecure) = true",
            "hysteria2://",
        ] {
            assert!(hysteria2_output.contains(expected));
        }
        let mut pinned = hysteria2.clone();
        pinned.certificate_path = Some(
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/tls/self-signed.pem"
            )
            .into(),
        );
        let pinned_uri = client::share_uri(&pinned, "203.0.113.8").unwrap();
        let pinned_output = profile_details_text(&pinned, Some(&pinned_uri));
        assert!(
            pinned_output.contains("跳过证书验证 (allowInsecure) = false，证书固定 (pinSHA256)")
        );
        assert!(!pinned_output.contains("allowInsecure) = true"));

        let tuic = config::ManagedProfile {
            h2mux: Default::default(),
            id: Uuid::nil(),
            name: "tuic".to_owned(),
            port: 3443,
            server_address: Some("203.0.113.8".to_owned()),
            credentials: config::Credentials::Tuic {
                user_id: Uuid::nil(),
                password: "tuic-password".to_owned(),
                server_name: "proxy.example.com".to_owned(),
                alpn_protocols: vec!["h3".to_owned()],
                zero_rtt_handshake: false,
            },
            certificate_path: None,
            certificate_key_path: None,
            self_signed_certificate: true,
            naive_certificate_validity: None,
        };
        let tuic_uri =
            client::share_uri_with_tls(&tuic, "203.0.113.8", TlsExport::AllowInsecure).unwrap();
        let tuic_output = profile_details_text(&tuic, Some(&tuic_uri));
        for expected in [
            "协议 (protocol)         = tuic",
            "用户ID (id)",
            "密码 (password)         = tuic-password",
            "congestion_control) = bbr",
            "tuic://",
        ] {
            assert!(tuic_output.contains(expected));
        }

        let anytls = config::ManagedProfile {
            h2mux: Default::default(),
            id: Uuid::nil(),
            name: "anytls".to_owned(),
            port: 4443,
            server_address: Some("203.0.113.8".to_owned()),
            credentials: config::Credentials::AnyTls {
                users: vec![config::AnyTlsUser {
                    name: "default".to_owned(),
                    password: "anytls-password".to_owned(),
                }],
                server_name: "proxy.example.com".to_owned(),
                alpn_protocols: vec!["h2".to_owned(), "http/1.1".to_owned()],
                udp_enabled: true,
                security: config::AnyTlsSecurity::Tls,
            },
            certificate_path: None,
            certificate_key_path: None,
            self_signed_certificate: true,
            naive_certificate_validity: None,
        };
        let anytls_uri =
            client::share_uri_with_tls(&anytls, "203.0.113.8", TlsExport::AllowInsecure).unwrap();
        let anytls_output = profile_details_text(&anytls, Some(&anytls_uri));
        for expected in [
            "协议 (protocol)         = anytls",
            "用户名 (Username)      = default",
            "密码 (password)         = anytls-password",
            "传输层安全 (TLS)        = tls",
            "anytls://",
        ] {
            assert!(anytls_output.contains(expected));
        }
    }
}
