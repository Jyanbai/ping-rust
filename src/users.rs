//! 多用户管理（后端）。
//!
//! 一个用户就是一个独立节点：复制原节点的协议、SNI、证书、加密方式和 path，重新生成凭据，
//! 在 20000–20999 里自动选端口。原有节点显示为 default 用户，端口、凭据和链接都不变。
//! 流量、配额、停用、到期和 IP 数限制都按端口用 nftables 实现（见 `nft` 模块），
//! 用户数据单独保存在 `/etc/shoes/ping-rust-users.json`，受管 state 的格式不变。
//!
//! 降级到没有用户管理的版本后，用户节点变成普通节点，流量统计、配额、到期、禁用和
//! IP 数限制全部失效（自更新降级时会删除定时器和 nftables 规则）。

mod nft;
mod store;
pub(crate) mod telegram;
mod timer;

#[cfg(test)]
mod tests;

use std::{
    collections::{BTreeMap, BTreeSet},
    ops::RangeInclusive,
    path::{Path, PathBuf},
};

use anyhow::{bail, Context, Result};
use clap::{Subcommand, ValueEnum};
use serde::Serialize;
use time::{Date, Month};
use uuid::Uuid;

use crate::{
    chain_proxy::ChainProxyState,
    config::{self, ManagedProfile, ManagedState, Protocol},
    utils,
};

pub(crate) use nft::NftablesMissing;
pub(crate) use store::{
    beijing_now, format_date, quota_bytes_from_gb, validate_alert_percent, validate_interval,
    validate_ip_limit, validate_reset_day, validate_user_password, DisableReason, SyncStatus,
    UserRecord, UserRoute, UsersFile,
};

/// 用户节点端口的自动选择范围；添加后提醒在安全组放行这段 TCP 和 UDP。
pub(crate) const USER_PORT_RANGE: RangeInclusive<u16> = 20000..=20999;
pub(crate) const SECURITY_GROUP_REMINDER: &str =
    "提醒：如果云服务器有安全组或防火墙，请放行 20000-20999 端口的 TCP 和 UDP。";
pub(crate) const IP_LIMIT_NOTE: &str =
    "IP 数按客户端 IP 计算，不是设备数：IPv4 和 IPv6 分别最多 N 个（IPv6 按 /64 计），同一 IP 下的多台设备算一个，空闲 2 分钟后释放名额。";

fn users_path() -> PathBuf {
    PathBuf::from(store::USERS_FILE)
}

/// 用户节点的用户名（不含 default）。菜单的节点列表用它注明端口是谁的；读不到时按没有用户处理。
pub(crate) fn node_names() -> BTreeMap<Uuid, String> {
    let Ok(Some(file)) = store::load(&users_path()) else {
        return BTreeMap::new();
    };
    file.users
        .into_iter()
        .filter(|(_, user)| !user.is_default())
        .map(|(id, user)| (id, user.name))
        .collect()
}

/// 用户在菜单和通知里的名字；同一协议有几个原有节点时它们都叫 default，后面加端口区分。
pub(crate) fn user_label(name: &str, with_port: bool, port: u16) -> String {
    if with_port {
        format!("{name}:{port}")
    } else {
        name.to_owned()
    }
}

pub(crate) fn nftables_installed() -> bool {
    nft::binary().is_some()
}

/// 配置目录里用户数据保存的单用户路由（不含使用全局规则的用户）。
/// 生成 shoes 配置时这些节点用自己的路由，不套用全局分流规则。
pub(crate) fn profile_routes(directory: &Path) -> Result<BTreeMap<Uuid, config::ProfileRoute>> {
    let Some(file) = store::load(&directory.join(store::USERS_FILE_NAME))? else {
        return Ok(BTreeMap::new());
    };
    Ok(file
        .users
        .iter()
        .filter_map(|(id, user)| user.route.to_profile_route().map(|route| (*id, route)))
        .collect())
}

/// 配置目录里用户数据允许的单用户路由：当前路由，以及正在改路由时记下的原路由。
/// 一致性检查只放过规则正好等于其中之一的节点；路由为全局规则的节点照常严格比对。
pub(crate) fn allowed_routes(
    directory: &Path,
) -> Result<BTreeMap<Uuid, Vec<config::ProfileRoute>>> {
    let Some(file) = store::load(&directory.join(store::USERS_FILE_NAME))? else {
        return Ok(BTreeMap::new());
    };
    Ok(file
        .users
        .iter()
        .filter_map(|(id, user)| {
            let routes: Vec<_> = std::iter::once(&user.route)
                .chain(user.route_previous.as_ref())
                .filter_map(UserRoute::to_profile_route)
                .collect();
            (!routes.is_empty()).then_some((*id, routes))
        })
        .collect())
}

/// 配置目录里设了单用户路由或正在改路由的节点：同步时核对这些节点的规则。
pub(crate) fn route_nodes(directory: &Path) -> Result<BTreeSet<Uuid>> {
    Ok(store::load(&directory.join(store::USERS_FILE_NAME))?
        .map(|file| {
            file.users
                .into_iter()
                .filter(|(_, user)| !user.route.is_global() || user.route_previous.is_some())
                .map(|(id, _)| id)
                .collect()
        })
        .unwrap_or_default())
}

/// 解析路由：global、direct、node:名称、chain:名称、pool:名称（名称也可以写 UUID）。
pub(crate) fn parse_route(text: &str, chain: &ChainProxyState) -> Result<UserRoute> {
    let text = text.trim();
    match text {
        "global" => return Ok(UserRoute::Global),
        "direct" => return Ok(UserRoute::Direct),
        _ => {}
    }
    let (kind, name) = text
        .split_once(':')
        .context("路由写法：global、direct、node:名称、chain:名称或 pool:名称")?;
    let pick = |items: Vec<(Uuid, &str)>, label: &str| -> Result<Uuid> {
        items
            .iter()
            .find(|(id, item)| *item == name || id.to_string() == name)
            .map(|(id, _)| *id)
            .with_context(|| format!("未找到{label} {name}"))
    };
    Ok(match kind {
        "node" => UserRoute::Node {
            id: pick(
                chain
                    .nodes
                    .iter()
                    .map(|n| (n.id, n.name.as_str()))
                    .collect(),
                "链式代理节点",
            )?,
        },
        "chain" => UserRoute::Chain {
            id: pick(
                chain
                    .chains
                    .iter()
                    .map(|c| (c.id, c.name.as_str()))
                    .collect(),
                "Chain",
            )?,
        },
        "pool" => UserRoute::Pool {
            id: pick(
                chain
                    .pools
                    .iter()
                    .map(|p| (p.id, p.name.as_str()))
                    .collect(),
                "负载均衡组",
            )?,
        },
        _ => bail!("路由写法：global、direct、node:名称、chain:名称或 pool:名称"),
    })
}

/// 路由的显示文字。
pub(crate) fn route_label(route: &UserRoute, chain: &ChainProxyState) -> String {
    fn named<'a>(items: impl IntoIterator<Item = (Uuid, &'a str)>, id: &Uuid) -> String {
        items
            .into_iter()
            .find(|(item, _)| item == id)
            .map_or_else(|| "（已不存在）".to_owned(), |(_, name)| name.to_owned())
    }
    match route {
        UserRoute::Global => "全局规则".to_owned(),
        UserRoute::Direct => "直连".to_owned(),
        UserRoute::Node { id } => format!(
            "链式节点 {}",
            named(chain.nodes.iter().map(|n| (n.id, n.name.as_str())), id)
        ),
        UserRoute::Chain { id } => format!(
            "Chain {}",
            named(chain.chains.iter().map(|c| (c.id, c.name.as_str())), id)
        ),
        UserRoute::Pool { id } => format!(
            "负载均衡组 {}",
            named(chain.pools.iter().map(|p| (p.id, p.name.as_str())), id)
        ),
    }
}

// ---- 纯逻辑：记录整理、到期、配额、按月重置 ----

/// 让用户记录和节点一一对应：删掉节点已经不存在的记录，给没有记录的节点补一个 default 用户。
pub(crate) fn reconcile(file: &mut UsersFile, profiles: &[ManagedProfile]) -> bool {
    let present: BTreeSet<Uuid> = profiles.iter().map(|profile| profile.id).collect();
    let before = file.users.len();
    file.users.retain(|id, _| present.contains(id));
    let mut changed = file.users.len() != before;
    for profile in profiles {
        let record = file
            .users
            .entry(profile.id)
            .or_insert_with(UserRecord::default_user);
        if record.pending {
            record.pending = false;
            changed = true;
        }
    }
    changed || file.users.len() != before
}

/// 清零流量。流量用尽停用的用户恢复；到期和手动禁用的不恢复。
/// `month` 给出时是按月重置：这个用户本月已重置过就跳过。
pub(crate) fn reset_user_traffic(user: &mut UserRecord, month: Option<&str>) -> bool {
    if let Some(month) = month {
        if user.traffic_reset_month.as_deref() == Some(month) {
            return false;
        }
        user.traffic_reset_month = Some(month.to_owned());
    }
    user.upload_bytes = 0;
    user.download_bytes = 0;
    user.quota_exhausted = false;
    if user.disabled == Some(DisableReason::Quota) {
        user.disabled = None;
    }
    true
}

/// 按今天（北京时间）处理按月重置、到期和流量用尽，返回是否有变化。
pub(crate) fn evaluate(file: &mut UsersFile, today: Date) -> bool {
    let mut changed = false;
    let settings = &mut file.settings;
    if settings.monthly_reset_enabled {
        let month = store::format_month(today);
        if today.day() >= settings.monthly_reset_day
            && settings.monthly_reset_last.as_deref() != Some(month.as_str())
        {
            for user in file.users.values_mut() {
                reset_user_traffic(user, Some(&month));
            }
            settings.monthly_reset_last = Some(month);
            file.traffic_fingerprint = None;
            changed = true;
        }
    }
    for user in file.users.values_mut() {
        let expired = user
            .expire_date
            .as_deref()
            .and_then(|date| store::parse_date(date).ok())
            .is_some_and(|date| store::is_expired(date, today));
        let next = match user.disabled {
            Some(DisableReason::Manual) => Some(DisableReason::Manual),
            _ if expired => Some(DisableReason::Expired),
            _ if user.over_quota() => Some(DisableReason::Quota),
            _ => None,
        };
        if next != user.disabled {
            user.disabled = next;
            changed = true;
        }
    }
    changed
}

fn traffic_entries(file: &UsersFile, profiles: &[ManagedProfile]) -> Vec<nft::TrafficEntry> {
    profiles
        .iter()
        .filter_map(|profile| {
            let user = file.users.get(&profile.id)?;
            Some(nft::TrafficEntry {
                key: nft::key(profile.id),
                port: profile.port,
                quota: (user.quota_bytes > 0).then(|| (user.quota_bytes, user.used_bytes())),
            })
        })
        .collect()
}

fn control_plan(file: &UsersFile, profiles: &[ManagedProfile]) -> nft::ControlPlan {
    let mut plan = nft::ControlPlan::default();
    for profile in profiles {
        let Some(user) = file.users.get(&profile.id) else {
            continue;
        };
        if user.enabled() {
            plan.tracked.push(nft::ControlEntry {
                key: nft::key(profile.id),
                port: profile.port,
                ip_limit: user.ip_limit,
            });
        } else {
            plan.disabled_ports.insert(profile.port);
        }
    }
    plan
}

fn ensure_unique_keys(profiles: &[ManagedProfile]) -> Result<()> {
    let mut seen = BTreeMap::new();
    for profile in profiles {
        if let Some(other) = seen.insert(nft::key(profile.id), profile.id) {
            bail!(
                "节点 {} 和 {} 的 UUID 前 16 位相同，无法区分 nftables 规则；请删除其中一个后重建",
                other,
                profile.id
            );
        }
    }
    Ok(())
}

// ---- 会话：加锁后先把计数器读数记入用户数据，再改动、检查、保存和写回规则 ----

struct Session {
    file: UsersFile,
    state: ManagedState,
    binary: PathBuf,
    present: BTreeSet<String>,
    traffic_objects: nft::TableObjects,
    first_use: bool,
}

impl Session {
    /// 调用方必须已持有配置锁。
    fn open(create: bool) -> Result<Option<Self>> {
        Self::open_with(create, true)
    }

    /// `attribute` 为 false 时只清零计数器，不把读到的流量记到用户头上（恢复备份时用：
    /// 这些流量属于恢复前的用户数据，不属于恢复出来的用户）。
    fn open_with(create: bool, attribute: bool) -> Result<Option<Self>> {
        let path = users_path();
        let (mut file, first_use) = match store::load(&path)? {
            Some(file) => (file, false),
            None if create => (UsersFile::default(), true),
            None => return Ok(None),
        };
        let state = config::load_state()?;
        ensure_unique_keys(&state.profiles)?;
        let binary = match nft::require() {
            Ok(binary) => binary,
            Err(error) => {
                if !first_use {
                    file.settings.last_sync = Some(store::format_datetime(store::beijing_now()));
                    file.settings.last_sync_status = Some(SyncStatus::NoNftables);
                    let _ = store::save(&path, &file);
                }
                return Err(error);
            }
        };
        reconcile(&mut file, &state.profiles);
        let present = nft::present_tables(&binary)?;
        let mut traffic_objects = if present.contains(nft::TRAFFIC_TABLE) {
            nft::parse_table_objects(&nft::list_table(&binary, nft::TRAFFIC_TABLE)?)
        } else {
            nft::TableObjects::default()
        };
        // 只清零属于现有用户的计数器；表里多出的计数器在重建时删除。
        let keys: BTreeMap<String, Uuid> =
            file.users.keys().map(|id| (nft::key(*id), *id)).collect();
        let names: BTreeSet<String> = nft::counter_names(keys.keys().cloned())
            .into_iter()
            .filter(|name| traffic_objects.counters.contains_key(name))
            .collect();
        let deltas = nft::reset_counters(&binary, &names)?;
        for (key, id) in keys.iter().filter(|_| attribute) {
            let (upload, download) = nft::counter_bytes(&deltas, key);
            if let Some(user) = file.users.get_mut(id) {
                user.upload_bytes = user.upload_bytes.saturating_add(upload);
                user.download_bytes = user.download_bytes.saturating_add(download);
                if user.quota_bytes > 0 && nft::exhausted_bytes(&deltas, key) > 0 {
                    user.quota_exhausted = true;
                }
            }
        }
        for name in &names {
            traffic_objects.counters.insert(name.clone(), 0);
        }
        Ok(Some(Self {
            file,
            state,
            binary,
            present,
            traffic_objects,
            first_use,
        }))
    }

    fn reload_state(&mut self) -> Result<()> {
        self.state = config::load_state()?;
        ensure_unique_keys(&self.state.profiles)?;
        reconcile(&mut self.file, &self.state.profiles);
        Ok(())
    }

    /// 检查到期和配额、保存用户数据、写回 nftables 规则；`install_units` 时第一次使用会安装定时器。
    fn commit(mut self, install_units: bool) -> Result<UsersFile> {
        let path = users_path();
        let now = store::beijing_now();
        evaluate(&mut self.file, now.date());
        self.file.settings.last_sync = Some(store::format_datetime(now));
        store::save(&path, &self.file)?;
        let result = self.apply_rules();
        self.file.settings.last_sync_status = Some(if result.is_ok() {
            SyncStatus::Ok
        } else {
            SyncStatus::NftError
        });
        if result.is_err() {
            self.file.traffic_fingerprint = None;
            self.file.control_fingerprint = None;
        }
        store::save(&path, &self.file)?;
        result?;
        if install_units && (self.first_use || !timer::installed()) {
            timer::ensure_installed(
                self.file.settings.sync_interval_minutes,
                self.file.settings.auto_sync,
            )
            .context("用户数据已保存，但安装流量同步定时器失败")?;
        }
        Ok(self.file)
    }

    fn apply_rules(&mut self) -> Result<()> {
        let profiles = &self.state.profiles;
        let entries = traffic_entries(&self.file, profiles);
        let fingerprint = nft::traffic_fingerprint(&entries);
        if !self.present.contains(nft::TRAFFIC_TABLE)
            || self.file.traffic_fingerprint.as_deref() != Some(fingerprint.as_str())
        {
            nft::apply(
                &self.binary,
                &nft::render_traffic(&entries, &self.traffic_objects),
            )
            .context("写入流量统计规则失败")?;
            self.file.traffic_fingerprint = Some(fingerprint);
        }
        let plan = control_plan(&self.file, profiles);
        let fingerprint = nft::control_fingerprint(&plan);
        if !self.present.contains(nft::CONTROL_TABLE)
            || self.file.control_fingerprint.as_deref() != Some(fingerprint.as_str())
        {
            let previous = if self.present.contains(nft::CONTROL_TABLE) {
                nft::parse_table_objects(&nft::list_table(&self.binary, nft::CONTROL_TABLE)?)
            } else {
                nft::TableObjects::default()
            };
            let dynamic = nft::supports_dynamic_flag(nft::version(&self.binary));
            nft::apply(
                &self.binary,
                &nft::render_control(&plan, &previous, dynamic),
            )
            .context("写入用户停用和 IP 数限制规则失败")?;
            self.file.control_fingerprint = Some(fingerprint);
        }
        Ok(())
    }

    fn user_mut(&mut self, id: Uuid) -> Result<&mut UserRecord> {
        self.file
            .users
            .get_mut(&id)
            .with_context(|| format!("未找到用户节点 {id}"))
    }
}

fn lock() -> Result<utils::ExclusiveLock> {
    utils::exclusive_lock(Path::new(utils::LOCK_FILE))
}

/// 对一个用户做改动：加锁、记入流量、改动、检查、保存并写回规则。
fn modify<T>(id: Uuid, change: impl FnOnce(&mut Session, Uuid) -> Result<T>) -> Result<T> {
    utils::require_linux_root()?;
    let _lock = lock()?;
    let mut session = Session::open(true)?.expect("create=true always opens a session");
    session.user_mut(id)?;
    let value = change(&mut session, id)?;
    session.commit(true)?;
    Ok(value)
}

// ---- 用户操作 ----

fn protocol_of(state: &ManagedState, id: Uuid) -> Result<Protocol> {
    state
        .profiles
        .iter()
        .find(|profile| profile.id == id)
        .map(ManagedProfile::protocol)
        .with_context(|| format!("未找到节点 {id}"))
}

/// 同一协议下的用户名不区分大小写唯一。
fn ensure_name_available(
    file: &UsersFile,
    state: &ManagedState,
    protocol: Protocol,
    name: &str,
) -> Result<()> {
    store::validate_user_name(name)?;
    for profile in &state.profiles {
        if profile.protocol() != protocol {
            continue;
        }
        if let Some(user) = file.users.get(&profile.id) {
            if user.name.eq_ignore_ascii_case(name) {
                if user.name == name {
                    bail!("用户 {name} 已存在");
                }
                bail!("用户名 {name} 与已存在的用户 {} 冲突", user.name);
            }
        }
    }
    Ok(())
}

/// 添加用户前检查用户名：格式正确，同一协议下不重名。提交时还会再检查一次。
pub(crate) fn check_new_name(parent: Uuid, name: &str) -> Result<()> {
    store::validate_user_name(name)?;
    let state = config::load_state()?;
    let file = store::load(&users_path())?.unwrap_or_default();
    ensure_name_available(&file, &state, protocol_of(&state, parent)?, name)
}

fn port_in_use_on_host(port: u16) -> bool {
    let status = crate::operations::check_port(port, true, true);
    !matches!(status.tcp_available, Some(Ok(())) | None)
        || !matches!(status.udp_available, Some(Ok(())) | None)
}

pub(crate) fn pick_port(
    profiles: &[ManagedProfile],
    in_use_on_host: impl Fn(u16) -> bool,
) -> Result<u16> {
    let taken: BTreeSet<u16> = profiles.iter().map(|profile| profile.port).collect();
    USER_PORT_RANGE
        .clone()
        .find(|port| !taken.contains(port) && !in_use_on_host(*port))
        .context("20000-20999 端口已全部占用，无法再添加用户")
}

fn profile_name_for(state: &ManagedState, protocol: Protocol, name: &str, id: Uuid) -> String {
    let plain = format!("{}-{name}", protocol.slug());
    if config::validate_profile_name(&plain, &state.profiles, None).is_ok() {
        plain
    } else {
        format!("{plain}-{}", &id.simple().to_string()[..8])
    }
}

pub(crate) struct AddUserRequest {
    /// 要复制的节点；选了用户节点时复制它所属的原节点。
    pub parent: Uuid,
    pub name: String,
    pub quota_gb: u64,
    pub expire_date: Option<Date>,
    pub ip_limit: Option<u32>,
    pub route: UserRoute,
    /// 不指定时在 20000–20999 自动选择。
    pub port: Option<u16>,
    /// 自己起的密码；不指定时自动生成。
    pub password: Option<String>,
}

/// 选了用户节点时复制它所属的原有节点；原有节点已经删掉时复制选中的这个。
fn root_of(file: &UsersFile, state: &ManagedState, selected: Uuid) -> Uuid {
    file.users
        .get(&selected)
        .and_then(|record| record.parent)
        .filter(|parent| state.profiles.iter().any(|profile| profile.id == *parent))
        .unwrap_or(selected)
}

pub(crate) struct AddedUser {
    pub profile: ManagedProfile,
}

pub(crate) async fn add_user(request: AddUserRequest) -> Result<AddedUser> {
    utils::require_linux_root()?;
    let quota_bytes = store::quota_bytes_from_gb(request.quota_gb)?;
    if let Some(limit) = request.ip_limit {
        store::validate_ip_limit(limit)?;
    }
    if let Some(password) = &request.password {
        store::validate_user_password(password)?;
    }
    // 添加用户会启动 shoes：卸载后重装的机器上先补回定时器和规则。会取配置锁，所以放在加锁之前。
    crate::cli::restore_timers(false);
    let lock = lock()?;
    let mut session = Session::open(true)?.expect("create=true always opens a session");
    let root = root_of(&session.file, &session.state, request.parent);
    let protocol = protocol_of(&session.state, root)?;
    ensure_name_available(&session.file, &session.state, protocol, &request.name)?;
    let port = match request.port {
        Some(port) => port,
        None => pick_port(&session.state.profiles, port_in_use_on_host)?,
    };
    let id = Uuid::new_v4();
    let clone = config::CloneRequest {
        parent: root,
        id,
        name: profile_name_for(&session.state, protocol, &request.name, id),
        port,
        route: request.route.to_profile_route(),
        password: request.password,
    };
    config::preflight_clone(&session.state, &clone)?;
    session.file.users.insert(
        id,
        UserRecord {
            name: request.name.clone(),
            parent: Some(root),
            quota_bytes,
            expire_date: request.expire_date.map(store::format_date),
            ip_limit: request.ip_limit,
            route: request.route.clone(),
            pending: true,
            ..UserRecord::default_user()
        },
    );
    store::save(&users_path(), &session.file)?;
    // 用户记录先写入（pending），节点提交后才清掉标记：中途失败也不会把用户节点当成原有节点。
    let result = match crate::deployment::clone_and_activate(clone, lock).await {
        Ok(result) => result,
        Err(error) => {
            if let Err(cleanup) = remove_pending(id) {
                eprintln!("警告：清理未完成的用户记录失败：{cleanup:#}；下次同步会自动清理");
            }
            return Err(error);
        }
    };
    // 配置锁仍由 result 持有。
    session.reload_state()?;
    let profile = result.profile.clone();
    let commit = session.commit(true);
    drop(result);
    commit.context("用户节点已添加，但流量统计规则没有生效；可运行 sudo prs users sync 重试")?;
    Ok(AddedUser { profile })
}

/// 节点没有提交成功时删掉预先写入的用户记录。
fn remove_pending(id: Uuid) -> Result<()> {
    let _lock = lock()?;
    if let Some(mut file) = store::load(&users_path())? {
        if file.users.get(&id).is_some_and(|user| user.pending) {
            file.users.remove(&id);
            store::save(&users_path(), &file)?;
        }
    }
    Ok(())
}

/// 设置单用户路由并立刻写进 shoes 配置；优先于全局分流规则。
/// 先在用户数据里保存新路由并记下原路由，再改配置，改完清掉原路由；改配置失败时改回原路由。
/// 中途中断时配置里还是原路由，一致性检查照样放行，`users sync`（含定时同步）会按用户数据重写。
/// 路由本身不靠 nftables，但会留下用户数据，之后的定时同步和每次改节点都要用它更新规则，所以也先要求装好。
pub(crate) async fn set_route(id: Uuid, route: UserRoute) -> Result<()> {
    utils::require_linux_root()?;
    nft::require()?;
    let previous = {
        let _lock = lock()?;
        let mut file = store::load(&users_path())?.unwrap_or_default();
        // 还没用过用户管理，或节点是上次同步之后添加的：先补上它的用户记录。
        reconcile(&mut file, &config::load_state()?.profiles);
        let user = file
            .users
            .get_mut(&id)
            .with_context(|| format!("未找到用户节点 {id}"))?;
        let previous = std::mem::replace(&mut user.route, route.clone());
        user.route_previous = (previous != route).then(|| previous.clone());
        store::save(&users_path(), &file)?;
        previous
    };
    let change = config::ProfileChange::Route(route.to_profile_route());
    // 成功时配置锁由返回的结果持有，在它释放之前写完用户数据；失败时锁已释放，重新加锁。
    let (saved, outcome) = match crate::deployment::update_and_activate(id, change).await {
        Ok(result) => {
            let saved = save_route(id, route);
            drop(result);
            (saved, Ok(()))
        }
        Err(error) => {
            let _lock = lock()?;
            (save_route(id, previous), Err(error))
        }
    };
    if let Err(save) = saved {
        eprintln!("警告：更新用户数据里的路由失败：{save:#}；可运行 sudo prs users sync 重试");
    }
    outcome
}

fn save_route(id: Uuid, route: UserRoute) -> Result<()> {
    let mut file = store::load(&users_path())?.context("用户数据文件不见了")?;
    let user = file.users.get_mut(&id).context("用户记录不见了")?;
    user.route = route;
    user.route_previous = None;
    user.route_repair_failures = 0;
    store::save(&users_path(), &file)
}

/// 自动同步连续重写路由失败这么多次后不再重写，避免每个间隔都重启 shoes。
const ROUTE_REPAIR_ATTEMPTS: u8 = 3;

/// 配置里的单用户路由和用户数据不一致时（改路由中途中断等）按用户数据重写，
/// 全部一致后清掉记下的原路由。不持有配置锁时调用。`automatic` 为 true（定时同步）时
/// 跳过已经连续失败 `ROUTE_REPAIR_ATTEMPTS` 次的节点；手动同步总是重试。
pub(crate) async fn repair_routes(automatic: bool) -> Result<()> {
    let directory = Path::new(utils::CONFIG_DIR);
    if !directory.join(store::USERS_FILE_NAME).exists() {
        return Ok(());
    }
    let mismatched = {
        let _lock = lock()?;
        let file = store::load(&users_path())?.unwrap_or_default();
        config::route_mismatches(directory)?
            .into_iter()
            .map(|(id, _)| id)
            .filter(|id| {
                !automatic
                    || file
                        .users
                        .get(id)
                        .is_none_or(|user| user.route_repair_failures < ROUTE_REPAIR_ATTEMPTS)
            })
            .collect::<Vec<_>>()
    };
    let mut failed = Vec::new();
    for id in mismatched {
        // 提交时在配置锁内按当时的用户数据重写，不会把期间刚改过的路由写回旧值。
        let outcome =
            crate::deployment::update_and_activate(id, config::ProfileChange::RouteFromUsers)
                .await
                .map(drop);
        let _lock = lock()?;
        let Some(mut file) = store::load(&users_path())? else {
            break;
        };
        if let Some(user) = file.users.get_mut(&id) {
            match &outcome {
                Ok(()) => user.route_repair_failures = 0,
                Err(_) => user.route_repair_failures = user.route_repair_failures.saturating_add(1),
            }
        }
        store::save(&users_path(), &file)?;
        if let Err(error) = outcome {
            failed.push(format!("节点 {id}：{error:#}"));
        }
    }
    let _lock = lock()?;
    if let Some(mut file) = store::load(&users_path())? {
        if file
            .users
            .values()
            .any(|user| user.route_previous.is_some())
            && config::route_mismatches(directory)?.is_empty()
        {
            for user in file.users.values_mut() {
                user.route_previous = None;
            }
            store::save(&users_path(), &file)?;
        }
    }
    if !failed.is_empty() {
        bail!("按用户数据重写路由失败：{}", failed.join("；"));
    }
    Ok(())
}

/// 删除用户节点；default 用户（原有节点）不能在这里删除。
pub(crate) async fn delete_user(id: Uuid) -> Result<ManagedProfile> {
    utils::require_linux_root()?;
    {
        let _lock = lock()?;
        if let Some(file) = store::load(&users_path())? {
            match file.users.get(&id) {
                Some(user) if user.is_default() => {
                    bail!("default 用户不能删除：它是原有节点，删除会让这个协议无法使用；要删除整个节点请用主菜单 3) 卸载指定协议")
                }
                Some(_) => {}
                None => bail!("未找到用户节点 {id}"),
            }
        } else {
            bail!("还没有添加过用户");
        }
    }
    let deleted = crate::deployment::delete_and_activate(id).await?;
    let _lock = lock()?;
    if let Some(session) = Session::open(false)? {
        session.commit(true).context(
            "用户节点已删除，但清理它的 nftables 规则失败；可运行 sudo prs users sync 重试",
        )?;
    }
    Ok(deleted)
}

/// 设置配额（GB，0 表示不限）。提高配额后流量用尽停用的用户自动恢复。
pub(crate) fn set_quota(id: Uuid, gb: u64) -> Result<()> {
    let bytes = store::quota_bytes_from_gb(gb)?;
    modify(id, |session, id| {
        let user = session.user_mut(id)?;
        user.quota_bytes = bytes;
        // 配额规则会按新配额和当前已用流量重建；是否用尽按新配额重新判断。
        user.quota_exhausted = false;
        if user.disabled == Some(DisableReason::Quota) && !user.over_quota() {
            user.disabled = None;
        }
        Ok(())
    })
}

pub(crate) fn reset_traffic(ids: &[Uuid]) -> Result<()> {
    utils::require_linux_root()?;
    let _lock = lock()?;
    let mut session = Session::open(true)?.expect("create=true always opens a session");
    for id in ids {
        reset_user_traffic(session.user_mut(*id)?, None);
    }
    session.file.traffic_fingerprint = None;
    session.commit(true)?;
    Ok(())
}

/// 手动启用或禁用。启用只解除手动禁用；到期或流量用尽的用户在检查后仍会停用。
pub(crate) fn set_enabled(id: Uuid, enabled: bool) -> Result<Option<DisableReason>> {
    modify(id, |session, id| {
        let user = session.user_mut(id)?;
        user.disabled = if enabled {
            None
        } else {
            Some(DisableReason::Manual)
        };
        Ok(())
    })?;
    Ok(current(id)?.and_then(|user| user.disabled))
}

/// 返回改完之后的停用原因：到期的用户延长后自动恢复，手动禁用的不恢复。
pub(crate) fn set_expire_date(id: Uuid, date: Option<Date>) -> Result<Option<DisableReason>> {
    modify(id, |session, id| {
        session.user_mut(id)?.expire_date = date.map(store::format_date);
        Ok(())
    })?;
    Ok(current(id)?.and_then(|user| user.disabled))
}

pub(crate) fn set_ip_limit(id: Uuid, limit: Option<u32>) -> Result<()> {
    if let Some(limit) = limit {
        store::validate_ip_limit(limit)?;
    }
    modify(id, |session, id| {
        session.user_mut(id)?.ip_limit = limit;
        Ok(())
    })
}

fn current(id: Uuid) -> Result<Option<UserRecord>> {
    Ok(store::load(&users_path())?.and_then(|file| file.users.get(&id).cloned()))
}

#[derive(Default)]
pub(crate) struct SettingsChange {
    pub auto_sync: Option<bool>,
    pub interval_minutes: Option<u8>,
    pub alert_percent: Option<u8>,
    pub monthly_reset_day: Option<u8>,
    pub monthly_reset_enabled: Option<bool>,
}

/// 把改动写进设置。启用按月重置或改重置日时，今天已经到了或过了重置日就从下个月开始：
/// 打开开关不能当场清零大家的流量，要马上清零用“重置用户流量”。
/// 只改别的设置时，不跳过因为关机等原因还没执行的重置。
pub(crate) fn apply_settings(settings: &mut store::Settings, change: &SettingsChange, today: Date) {
    let before = (settings.monthly_reset_enabled, settings.monthly_reset_day);
    if let Some(value) = change.auto_sync {
        settings.auto_sync = value;
    }
    if let Some(value) = change.interval_minutes {
        settings.sync_interval_minutes = value;
    }
    if let Some(value) = change.alert_percent {
        settings.alert_percent = value;
    }
    if let Some(value) = change.monthly_reset_day {
        settings.monthly_reset_day = value;
    }
    if let Some(value) = change.monthly_reset_enabled {
        settings.monthly_reset_enabled = value;
    }
    if before != (settings.monthly_reset_enabled, settings.monthly_reset_day)
        && settings.monthly_reset_enabled
        && today.day() >= settings.monthly_reset_day
    {
        settings.monthly_reset_last = Some(store::format_month(today));
    }
}

/// 下一次按月重置的日期；错过了还没执行的算今天。
pub(crate) fn next_monthly_reset(settings: &store::Settings, today: Date) -> Date {
    let done = settings.monthly_reset_last.as_deref() == Some(store::format_month(today).as_str());
    let (year, month) = match (done, today.month()) {
        (false, month) => (today.year(), month),
        (true, Month::December) => (today.year() + 1, Month::January),
        (true, month) => (today.year(), month.next()),
    };
    Date::from_calendar_date(year, month, settings.monthly_reset_day)
        .map_or(today, |date| date.max(today))
}

pub(crate) fn change_settings(change: SettingsChange) -> Result<store::Settings> {
    if let Some(minutes) = change.interval_minutes {
        store::validate_interval(minutes)?;
    }
    if let Some(percent) = change.alert_percent {
        store::validate_alert_percent(percent)?;
    }
    if let Some(day) = change.monthly_reset_day {
        store::validate_reset_day(day)?;
    }
    utils::require_linux_root()?;
    let _lock = lock()?;
    let mut session = Session::open(true)?.expect("create=true always opens a session");
    let timer_changed = change.auto_sync.is_some() || change.interval_minutes.is_some();
    apply_settings(
        &mut session.file.settings,
        &change,
        store::beijing_now().date(),
    );
    let file = session.commit(true)?;
    if timer_changed {
        timer::ensure_installed(file.settings.sync_interval_minutes, file.settings.auto_sync)?;
    }
    Ok(file.settings)
}

// ---- 同步、开机恢复、卸载 ----

#[derive(Debug, Default)]
pub(crate) struct SyncReport {
    pub users: usize,
    pub disabled: Vec<(String, DisableReason)>,
}

fn report_of(file: &UsersFile) -> SyncReport {
    SyncReport {
        users: file.users.len(),
        disabled: file
            .users
            .values()
            .filter_map(|user| user.disabled.map(|reason| (user.name.clone(), reason)))
            .collect(),
    }
}

/// 定时器和菜单调用：记入流量、处理到期和按月重置、检查并恢复被清掉的规则。
/// 没用过用户管理时什么都不做。调用方必须已持有配置锁。
pub(crate) fn sync_with_lock_held() -> Result<Option<SyncReport>> {
    let Some(session) = Session::open(false)? else {
        return Ok(None);
    };
    let file = session.commit(false)?;
    Ok(Some(report_of(&file)))
}

pub(crate) fn sync() -> Result<Option<SyncReport>> {
    utils::require_linux_root()?;
    let _lock = lock()?;
    sync_with_lock_held()
}

/// 恢复备份后按恢复的用户数据重建规则。恢复流程持有配置锁，这里不再加锁；失败只警告。
pub(crate) fn resync_after_restore() {
    if !Path::new(store::USERS_FILE).exists() {
        // 恢复的配置没用过用户管理：删掉旧配置留下的规则，免得按旧端口误拦。
        remove_for_uninstall();
        return;
    }
    if let Err(error) = rebuild_after_restore() {
        eprintln!(
            "警告：配置已恢复，但重建用户流量规则失败：{error:#}；可运行 sudo prs users sync 重试"
        );
    }
    // 定时器跟着恢复出来的 TG 设置走：启用了机器人就补上，没启用就删掉。
    if let Err(error) = std::env::current_exe()
        .context("无法确定 ping-rust 的路径")
        .and_then(|binary| telegram::restore_bot_timer(&binary))
    {
        eprintln!("警告：配置已恢复，但更新用户查询机器人的定时器失败：{error:#}；可在 TG 通知配置里重新启用");
    }
}

fn rebuild_after_restore() -> Result<()> {
    let Some(mut session) = Session::open_with(false, false)? else {
        return Ok(());
    };
    // 备份里的指纹描述的是备份时的规则，和内核里现在的规则无关：两张表都按恢复的数据重建。
    session.file.traffic_fingerprint = None;
    session.file.control_fingerprint = None;
    // 恢复到新机器时还没有定时器和开机恢复单元：用过用户管理或 TG 通知就安装。
    let install_units = session.file.users.values().any(UserRecord::in_use) || telegram::in_use();
    session.commit(install_units)?;
    Ok(())
}

/// 节点管理改了端口或删了节点之后立即按新端口写回用户规则，不等下一次定时同步。
/// 调用方必须已持有配置锁；没用过用户管理时什么都不做，失败只警告。
pub(crate) fn refresh_after_node_change_with_lock_held() {
    if !Path::new(store::USERS_FILE).exists() {
        return;
    }
    if let Err(error) = sync_with_lock_held() {
        eprintln!(
            "警告：节点已更新，但更新用户流量规则失败：{error:#}；可运行 sudo prs users sync 重试"
        );
    }
}

/// 卸载（保留配置）后重新安装 ping-rust：用过用户管理就重建定时器和规则，指向新安装的二进制；
/// 启用了用户查询机器人也补回它的定时器。
/// 不读输入；没有 root、不是 Linux 或没有 systemd 时什么都不做。会取配置锁。
/// 成功时只在 `announce` 为真时提示一行。
pub(crate) fn restore_after_install(binary: &Path, announce: bool) {
    if utils::require_linux_root().is_err() || !utils::command_exists("systemctl") {
        return;
    }
    restore_sync(binary, announce);
    match telegram::restore_bot_timer(binary) {
        Ok(true) if announce => println!("检测到用户查询机器人，已重建收消息的定时器"),
        Ok(_) => {}
        Err(error) => eprintln!("警告：重建用户查询机器人的定时器失败：{error:#}"),
    }
}

fn restore_sync(binary: &Path, announce: bool) {
    if timer::installed() {
        return;
    }
    let settings = match store::load(&users_path()) {
        Ok(Some(file)) if file.users.values().any(UserRecord::in_use) || telegram::in_use() => {
            file.settings
        }
        Ok(_) => return,
        Err(error) => {
            eprintln!("警告：读取用户数据失败，没有重建用户流量同步定时器：{error:#}");
            return;
        }
    };
    match timer::ensure_installed_for(binary, settings.sync_interval_minutes, settings.auto_sync)
        .and_then(|()| sync().map(drop))
    {
        Ok(()) if announce => println!("检测到用户管理数据，已重建用户流量同步定时器和规则"),
        Ok(()) => {}
        Err(error) => eprintln!(
            "警告：重建用户流量同步定时器或规则失败：{error:#}；可运行 sudo prs users sync 检查"
        ),
    }
}

/// 卸载或降级到没有用户管理的版本：删除定时器、开机恢复单元和 nftables 表，用户数据文件不动。
pub(crate) fn remove_system_integration() -> Result<bool> {
    let units = timer::remove()?;
    let tables = match nft::binary() {
        Some(binary) => nft::delete_tables(&binary)?,
        None => false,
    };
    Ok(units || tables)
}

/// 卸载时调用：失败只警告，不让卸载失败。
pub(crate) fn remove_for_uninstall() -> bool {
    match remove_system_integration() {
        Ok(removed) => removed,
        Err(error) => {
            eprintln!("警告：清理用户流量同步定时器或 nftables 规则失败：{error:#}");
            false
        }
    }
}

/// 用过用户管理（有用户节点或任何限制）时，列出会在降级后失效的用户。
pub(crate) fn users_lost_on_downgrade() -> Result<Vec<String>> {
    let Some(file) = store::load(&users_path())? else {
        return Ok(Vec::new());
    };
    Ok(file
        .users
        .values()
        .filter(|user| user.in_use())
        .map(|user| user.name.clone())
        .collect())
}

/// 安装 nftables：只用系统包管理器，不读输入。
pub(crate) fn install_nftables() -> Result<()> {
    utils::require_linux_root()?;
    if nft::binary().is_some() {
        println!("nftables 已安装");
        return Ok(());
    }
    let attempts: &[(&str, &[&str])] = &[
        ("apt-get", &["install", "-y", "nftables"]),
        ("dnf", &["install", "-y", "nftables"]),
        ("yum", &["install", "-y", "nftables"]),
        ("apk", &["add", "nftables"]),
    ];
    for (manager, args) in attempts {
        if !utils::command_exists(manager) {
            continue;
        }
        let mut command = std::process::Command::new(manager);
        command.args(*args).stdin(std::process::Stdio::null());
        if *manager == "apt-get" {
            command.env("DEBIAN_FRONTEND", "noninteractive");
        }
        let status = command
            .status()
            .with_context(|| format!("无法执行 {manager}"))?;
        if !status.success() {
            bail!("{manager} 安装 nftables 失败（{status}）");
        }
        if nft::binary().is_none() {
            bail!("{manager} 报告安装成功，但仍找不到 nft 命令");
        }
        return Ok(());
    }
    bail!("没有找到 apt-get、dnf、yum 或 apk；请手动安装 nftables")
}

// ---- 查看 ----

#[derive(Debug, Serialize)]
pub(crate) struct UserView {
    pub id: Uuid,
    pub name: String,
    pub default: bool,
    pub port: u16,
    pub quota_bytes: u64,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub used_bytes: u64,
    pub enabled: bool,
    pub disabled_reason: Option<DisableReason>,
    pub expire_date: Option<String>,
    pub days_left: Option<i64>,
    pub ip_limit: Option<u32>,
    pub online_ips: Vec<String>,
    pub route: UserRoute,
    pub route_label: String,
    /// 定时同步按用户数据重写这个节点的路由连续失败的次数。
    pub route_repair_failures: u8,
}

#[derive(Debug, Serialize)]
pub(crate) struct ProtocolGroup {
    pub protocol: String,
    pub name: String,
    pub users: Vec<UserView>,
}

#[derive(Debug, Serialize)]
pub(crate) struct Overview {
    pub groups: Vec<ProtocolGroup>,
    pub settings: store::Settings,
    pub timer_installed: bool,
    pub timer_active: bool,
    pub nftables: bool,
    /// 计数规则已经装好，正在统计流量；第一次使用用户管理时才安装。
    pub counting: bool,
    /// 单用户路由已写进 shoes 配置（旧版本为 false，只保存不生效）。
    pub routes_applied: bool,
}

/// 按协议分组列出用户。已用流量包括还没同步的计数，不改动任何数据。
pub(crate) fn overview() -> Result<Overview> {
    utils::require_linux_root()?;
    let _lock = lock()?;
    let state = config::load_state()?;
    let mut file = store::load(&users_path())?.unwrap_or_default();
    reconcile(&mut file, &state.profiles);
    let binary = nft::binary();
    let mut counting = false;
    let (pending, online) = match &binary {
        Some(binary) => {
            let present = nft::present_tables(binary)?;
            counting = present.contains(nft::TRAFFIC_TABLE);
            let traffic = if present.contains(nft::TRAFFIC_TABLE) {
                nft::parse_table_objects(&nft::list_table(binary, nft::TRAFFIC_TABLE)?)
            } else {
                nft::TableObjects::default()
            };
            let control = if present.contains(nft::CONTROL_TABLE) {
                nft::parse_table_objects(&nft::list_table(binary, nft::CONTROL_TABLE)?)
            } else {
                nft::TableObjects::default()
            };
            (traffic, control)
        }
        None => Default::default(),
    };
    let today = store::beijing_now().date();
    let mut groups: Vec<ProtocolGroup> = Vec::new();
    let mut ordered: Vec<&ManagedProfile> = state.profiles.iter().collect();
    // 每个协议里原有节点（default）排在前面，其余按添加顺序。
    ordered.sort_by_key(|profile| {
        file.users
            .get(&profile.id)
            .is_some_and(|user| !user.is_default())
    });
    for profile in ordered {
        let Some(user) = file.users.get(&profile.id) else {
            continue;
        };
        let key = nft::key(profile.id);
        let (upload, download) = nft::counter_bytes(&pending.counters, &key);
        let upload_bytes = user.upload_bytes.saturating_add(upload);
        let download_bytes = user.download_bytes.saturating_add(download);
        let expire = user
            .expire_date
            .as_deref()
            .and_then(|date| store::parse_date(date).ok());
        let view = UserView {
            id: profile.id,
            name: user.name.clone(),
            default: user.is_default(),
            port: profile.port,
            quota_bytes: user.quota_bytes,
            upload_bytes,
            download_bytes,
            used_bytes: upload_bytes.saturating_add(download_bytes),
            enabled: user.enabled(),
            disabled_reason: user.disabled,
            expire_date: user.expire_date.clone(),
            days_left: expire.map(|date| store::days_left(date, today)),
            ip_limit: user.ip_limit,
            online_ips: nft::online_addresses(&online, &key),
            route: user.route.clone(),
            route_label: route_label(&user.route, &state.chain_proxy),
            route_repair_failures: user.route_repair_failures,
        };
        let protocol = profile.protocol();
        match groups
            .iter_mut()
            .find(|group| group.protocol == protocol.slug())
        {
            Some(group) => group.users.push(view),
            None => groups.push(ProtocolGroup {
                protocol: protocol.slug().to_owned(),
                name: profile.protocol_name().to_owned(),
                users: vec![view],
            }),
        }
    }
    // 分组按协议第一次出现的顺序。
    let order: Vec<&str> = state
        .profiles
        .iter()
        .map(|profile| profile.protocol().slug())
        .collect();
    groups.sort_by_key(|group| {
        order
            .iter()
            .position(|slug| *slug == group.protocol)
            .unwrap_or(usize::MAX)
    });
    Ok(Overview {
        groups,
        settings: file.settings,
        timer_installed: timer::installed(),
        timer_active: timer::timer_active(),
        nftables: binary.is_some(),
        counting,
        routes_applied: true,
    })
}

pub(crate) fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.2} {}", UNITS[unit])
    }
}

/// `30` 表示 30 天后，`2026-03-01` 表示指定日期，`0` 表示取消到期限制。
pub(crate) fn parse_expire_input(input: &str, today: Date) -> Result<Option<Date>> {
    let input = input.trim();
    if input == "0" {
        return Ok(None);
    }
    if !input.is_empty() && input.bytes().all(|byte| byte.is_ascii_digit()) {
        let days: u32 = input
            .parse()
            .context("到期天数须为 1–36500，且日期可计算")?;
        return store::expire_after_days(today, days).map(Some);
    }
    store::parse_date(input).map(Some).context("无效格式")
}

// ---- 命令行（定时器、开机恢复和脚本使用；交互菜单在 `menu::users`） ----

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum Switch {
    On,
    Off,
}

impl From<Switch> for bool {
    fn from(value: Switch) -> Self {
        matches!(value, Switch::On)
    }
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// 按协议列出用户、流量、配额、到期和在线 IP
    List {
        /// 输出 JSON
        #[arg(long)]
        json: bool,
    },
    /// 复制一个节点成为新用户（独立端口和凭据）
    Add {
        /// 要复制的节点 UUID 或名称
        #[arg(long)]
        node: String,
        /// 用户名：字母、数字、下划线和横线
        #[arg(long)]
        name: String,
        /// 流量配额（GB），0 表示不限
        #[arg(long, default_value_t = 0)]
        quota_gb: u64,
        /// 到期：天数（如 30）或日期（如 2026-03-01）
        #[arg(long)]
        expire: Option<String>,
        /// IPv4 和 IPv6 /64 各最多 N 个同时使用（按 IP 计，不是设备数；空闲 2 分钟释放）
        #[arg(long)]
        ip_limit: Option<u32>,
        /// 路由：global（默认）、direct、node:名称、chain:名称、pool:名称
        #[arg(long)]
        route: Option<String>,
        /// 指定端口；默认在 20000-20999 自动选择
        #[arg(long)]
        port: Option<u16>,
        /// 允许输出不校验自签 TLS 服务器身份的链接
        #[arg(long)]
        allow_insecure: bool,
    },
    /// 删除用户节点（default 用户不能删除）
    Delete {
        /// 用户节点 UUID 或名称
        node: String,
        /// 确认删除（脚本调用时必需）
        #[arg(long)]
        yes: bool,
    },
    /// 设置用户配额（GB），0 表示不限
    Quota { node: String, gb: u64 },
    /// 重置用户流量
    Reset {
        /// 用户节点 UUID 或名称；不写时配合 --all
        node: Option<String>,
        /// 重置全部用户
        #[arg(long)]
        all: bool,
    },
    /// 启用用户
    Enable { node: String },
    /// 禁用用户
    Disable { node: String },
    /// 设置到期：天数、日期（YYYY-MM-DD），0 表示永不过期
    Expire { node: String, value: String },
    /// 设置 IP 数上限：IPv4 和 IPv6 /64 各最多 N 个，0 表示不限（按 IP 计，不是设备数）
    IpLimit { node: String, limit: u32 },
    /// 设置用户路由：global、direct、node:名称、chain:名称、pool:名称
    Route { node: String, route: String },
    /// 流量统计设置
    Settings {
        /// 启用或停用自动同步
        #[arg(long, value_enum)]
        auto_sync: Option<Switch>,
        /// 同步间隔（分钟，1-60）
        #[arg(long)]
        interval: Option<u8>,
        /// 告警阈值（1-99%）
        #[arg(long)]
        alert_percent: Option<u8>,
        /// 每月重置日（1-28）
        #[arg(long)]
        reset_day: Option<u8>,
        /// 启用或停用每月重置；启用时今天已到或过了重置日，就从下个月开始
        #[arg(long, value_enum)]
        monthly_reset: Option<Switch>,
    },
    /// 立即同步流量数据
    Sync {
        /// 由定时器调用：跳过自动重写路由已连续失败的节点
        #[arg(long, hide = true)]
        timer: bool,
    },
    /// 开机时在 shoes 启动前写回规则（由 systemd 调用）
    #[command(hide = true)]
    Restore,
    /// 收一次用户查询机器人的消息（由 systemd 定时器调用）
    #[command(hide = true)]
    BotPoll,
    /// 用系统包管理器安装 nftables
    InstallNftables,
}

fn resolve(selector: &str) -> Result<Uuid> {
    let state = config::load_state()?;
    Ok(crate::client::select_profile(&state.profiles, Some(selector))?.id)
}

fn print_overview(overview: &Overview) {
    for group in &overview.groups {
        println!("{} ({} 用户)", group.name, group.users.len());
        for user in &group.users {
            let quota = if user.quota_bytes == 0 {
                "无限".to_owned()
            } else {
                format_bytes(user.quota_bytes)
            };
            let status = match user.disabled_reason {
                None => "启用".to_owned(),
                Some(reason) => reason.label().to_owned(),
            };
            let expire = match (&user.expire_date, user.days_left) {
                (Some(date), Some(days)) if days < 0 => format!("已过期 ({date})"),
                (Some(date), Some(0)) => format!("{date} (今天)"),
                (Some(date), Some(days)) => format!("{date} (剩余 {days} 天)"),
                _ => "永久".to_owned(),
            };
            let ipv6 = user
                .online_ips
                .iter()
                .filter(|ip| ip.ends_with("/64"))
                .count();
            let ipv4 = user.online_ips.len() - ipv6;
            let limit = user
                .ip_limit
                .map_or_else(|| "不限".to_owned(), |limit| limit.to_string());
            let ips = format!("IPv4 {ipv4}/{limit}，IPv6 /64 {ipv6}/{limit}");
            println!(
                "  {} 端口 {} 已用 {} / {} 状态 {} 到期 {} IP {} 路由 {} [{}]",
                user.name,
                user.port,
                format_bytes(user.used_bytes),
                quota,
                status,
                expire,
                ips,
                user.route_label,
                user.id
            );
            if user.route_repair_failures > 0 {
                println!(
                    "    路由没有写进 shoes 配置：自动重写已失败 {} 次{}",
                    user.route_repair_failures,
                    if user.route_repair_failures >= ROUTE_REPAIR_ATTEMPTS {
                        "，定时同步不再重试；修好后运行 sudo prs users sync 或重新设置路由"
                    } else {
                        ""
                    }
                );
            }
        }
    }
    let settings = &overview.settings;
    println!(
        "自动同步：{}（每 {} 分钟），告警阈值 {}%，月重置 {}",
        if overview.timer_installed && overview.timer_active {
            "已启用"
        } else if settings.auto_sync && overview.timer_installed {
            "定时器没有运行"
        } else {
            "未启用"
        },
        settings.sync_interval_minutes,
        settings.alert_percent,
        if settings.monthly_reset_enabled {
            format!("每月 {} 日", settings.monthly_reset_day)
        } else {
            "关闭".to_owned()
        }
    );
    if let Some(last) = &settings.last_sync {
        println!(
            "最后同步：{last}（{}）",
            settings
                .last_sync_status
                .map(SyncStatus::label)
                .unwrap_or("暂无状态")
        );
    }
    if !overview.nftables {
        println!("{NftablesMissing}");
    }
}

pub async fn run(command: Command) -> Result<()> {
    match command {
        Command::List { json } => {
            let overview = overview()?;
            if json {
                println!("{}", serde_json::to_string_pretty(&overview)?);
            } else {
                print_overview(&overview);
            }
            Ok(())
        }
        Command::Add {
            node,
            name,
            quota_gb,
            expire,
            ip_limit,
            route,
            port,
            allow_insecure,
        } => {
            let route = match route.as_deref() {
                None => UserRoute::Global,
                Some(text) => parse_route(text, &config::load_state()?.chain_proxy)?,
            };
            let today = store::beijing_now().date();
            let expire_date = match expire.as_deref() {
                None => None,
                Some(value) => parse_expire_input(value, today)?,
            };
            let added = add_user(AddUserRequest {
                parent: resolve(&node)?,
                name: name.clone(),
                quota_gb,
                expire_date,
                ip_limit: ip_limit.filter(|limit| *limit > 0),
                route,
                port,
                password: None,
            })
            .await?;
            println!(
                "用户 {name} 添加成功：端口 {}，节点 {} ({})",
                added.profile.port, added.profile.name, added.profile.id
            );
            if let Err(error) = crate::cli::print_saved_share(
                Some(&added.profile.id.to_string()),
                None,
                allow_insecure.into(),
                true,
            ) {
                eprintln!("分享链接暂时无法生成：{error:#}");
            }
            println!("{SECURITY_GROUP_REMINDER}");
            Ok(())
        }
        Command::Delete { node, yes } => {
            if !yes {
                bail!("删除用户需要显式添加 --yes");
            }
            let deleted = delete_user(resolve(&node)?).await?;
            println!("已删除用户节点 {} ({})", deleted.name, deleted.id);
            Ok(())
        }
        Command::Quota { node, gb } => {
            set_quota(resolve(&node)?, gb)?;
            if gb == 0 {
                println!("配额已设置为 无限制");
            } else {
                println!("配额已设置为 {gb} GB");
            }
            Ok(())
        }
        Command::Reset { node, all } => {
            let ids = match (node, all) {
                (Some(node), false) => vec![resolve(&node)?],
                (None, true) => {
                    let _lock = lock()?;
                    let state = config::load_state()?;
                    let mut file = store::load(&users_path())?.unwrap_or_default();
                    reconcile(&mut file, &state.profiles);
                    file.users.keys().copied().collect()
                }
                _ => bail!("请指定一个用户，或用 --all 重置全部用户"),
            };
            reset_traffic(&ids)?;
            println!("流量已重置");
            Ok(())
        }
        Command::Enable { node } => {
            match set_enabled(resolve(&node)?, true)? {
                None => println!("用户已启用"),
                Some(reason) => println!("已解除手动禁用，但用户仍因{}停用", reason.label()),
            }
            Ok(())
        }
        Command::Disable { node } => {
            set_enabled(resolve(&node)?, false)?;
            println!("用户已禁用，连接已断开");
            Ok(())
        }
        Command::Expire { node, value } => {
            let date = parse_expire_input(&value, store::beijing_now().date())?;
            set_expire_date(resolve(&node)?, date)?;
            match date {
                None => println!("已设为永不过期"),
                Some(date) => println!("到期日期已设为 {}", store::format_date(date)),
            }
            Ok(())
        }
        Command::IpLimit { node, limit } => {
            let limit = (limit > 0).then_some(limit);
            set_ip_limit(resolve(&node)?, limit)?;
            match limit {
                None => println!("IP 数不限"),
                Some(limit) => println!("IPv4 和 IPv6 /64 各最多 {limit} 个同时使用"),
            }
            println!("{IP_LIMIT_NOTE}");
            Ok(())
        }
        Command::Route { node, route } => {
            let state = config::load_state()?;
            let route = parse_route(&route, &state.chain_proxy)?;
            let label = route_label(&route, &state.chain_proxy);
            set_route(resolve(&node)?, route).await?;
            println!("路由已改为：{label}");
            Ok(())
        }
        Command::Settings {
            auto_sync,
            interval,
            alert_percent,
            reset_day,
            monthly_reset,
        } => {
            let settings = change_settings(SettingsChange {
                auto_sync: auto_sync.map(bool::from),
                interval_minutes: interval,
                alert_percent,
                monthly_reset_day: reset_day,
                monthly_reset_enabled: monthly_reset.map(bool::from),
            })?;
            println!(
                "自动同步 {}，间隔 {} 分钟，告警阈值 {}%，月重置 {}（每月 {} 日）",
                if settings.auto_sync {
                    "启用"
                } else {
                    "停用"
                },
                settings.sync_interval_minutes,
                settings.alert_percent,
                if settings.monthly_reset_enabled {
                    "启用"
                } else {
                    "关闭"
                },
                settings.monthly_reset_day
            );
            Ok(())
        }
        command @ (Command::Sync { .. } | Command::Restore) => {
            // 开机恢复在 shoes 启动前运行，只写 nftables；路由的纠正留给同步。
            let repair = match command {
                Command::Sync { timer } => Some(timer),
                _ => None,
            };
            match sync()? {
                None => println!("还没有使用用户管理"),
                Some(report) => {
                    println!("流量数据已同步（{} 个用户）", report.users);
                    for (name, reason) in report.disabled {
                        println!("  {name}：{}", reason.label());
                    }
                }
            }
            // 定时器调用时带隐藏参数 --timer；手动运行（包括 systemctl start）总是重试。
            if let Some(automatic) = repair {
                if let Err(error) = repair_routes(automatic).await {
                    eprintln!("警告：{error:#}；运行 sudo prs users list 查看，修好后运行 sudo prs users sync 或重新设置路由");
                }
                if let Err(error) = telegram::notify().await {
                    eprintln!("警告：TG 通知没有全部发出：{error:#}；下次同步再发");
                }
            }
            Ok(())
        }
        Command::BotPoll => {
            let answered = telegram::poll().await.context("处理机器人消息失败")?;
            if answered > 0 {
                println!("回复了 {answered} 条机器人消息");
            }
            Ok(())
        }
        Command::InstallNftables => {
            install_nftables()?;
            println!("nftables 已就绪");
            Ok(())
        }
    }
}
