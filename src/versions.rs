//! 版本缓存：主界面的“脚本有新版本”和 2) 核心版本管理 的“上游版本”只读这个文件，不等网络。
//! 打开菜单时在后台查一次 GitHub（一小时内查过就不再查），有总时限；失败不提示，也不改缓存。
use std::{
    fs,
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{anyhow, Context, Result};
use semver::Version;
use serde::{Deserialize, Serialize};

use crate::utils;

const CACHE_FILE: &str = "/var/lib/ping-rust/versions.json";
/// 和原版一样，一小时内查过就不再自动查。
const FRESH_SECONDS: u64 = 3600;
/// 菜单里查版本的总时限。`github_api` 自己会隔几分钟重试，界面不能等那么久。
const TIMEOUT: Duration = Duration::from_secs(20);

static CHECKING: AtomicBool = AtomicBool::new(false);

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
#[serde(default)]
pub(crate) struct Versions {
    checked_at: u64,
    /// ping-rust 最新 Release 的版本号，不带 v。
    ping_rust: Option<String>,
    /// shoes 上游最新 Release 的版本号，不带 v；没有经过 ping-rust 验证。
    shoes: Option<String>,
}

#[derive(Deserialize)]
struct ReleaseTag {
    tag_name: String,
}

impl Versions {
    /// 比当前程序新的 ping-rust 版本号。缓存内容重新解析，坏掉的缓存不会显示出来。
    pub(crate) fn script_update(&self) -> Option<String> {
        newer(env!("CARGO_PKG_VERSION"), self.ping_rust.as_deref())
    }

    pub(crate) fn shoes_latest(&self) -> Option<Version> {
        Version::parse(self.shoes.as_deref()?).ok()
    }

    /// 时间比现在还晚（改过系统时间）也算过期。
    fn is_fresh(&self, now: u64) -> bool {
        now.checked_sub(self.checked_at)
            .is_some_and(|age| age < FRESH_SECONDS)
    }
}

fn newer(current: &str, latest: Option<&str>) -> Option<String> {
    let latest = Version::parse(latest?).ok()?;
    (latest > Version::parse(current).ok()?).then(|| latest.to_string())
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |age| age.as_secs())
}

pub(crate) fn load() -> Versions {
    load_from(Path::new(CACHE_FILE))
}

fn load_from(path: &Path) -> Versions {
    fs::read(path)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

fn store_to(path: &Path, versions: &Versions) -> Result<()> {
    let parent = path.parent().context("版本缓存路径没有父目录")?;
    utils::ensure_directory(parent, 0o700)?;
    let json = serde_json::to_vec(versions).context("序列化版本缓存失败")?;
    utils::atomic_write(path, &json, 0o600)
}

async fn latest_release(repository: &str) -> Result<String> {
    let url = format!("https://api.github.com/repos/{repository}/releases/latest");
    let tag = crate::github_api::get::<ReleaseTag>(&url).await?.tag_name;
    parse_tag(&tag)
}

fn parse_tag(tag: &str) -> Result<String> {
    let tag = tag.trim();
    Version::parse(tag.strip_prefix('v').unwrap_or(tag))
        .map(|version| version.to_string())
        .map_err(|_| anyhow!("GitHub 返回的版本号无法识别"))
}

/// 给菜单里的 GitHub 请求加总时限，超时时说明怎么办。
pub(crate) async fn within_timeout<T>(
    request: impl std::future::Future<Output = Result<T>>,
) -> Result<T> {
    tokio::time::timeout(TIMEOUT, request).await.map_err(|_| {
        anyhow!(
            "{} 秒内没有收到 GitHub 的回应，请检查网络后重试",
            TIMEOUT.as_secs()
        )
    })?
}

/// 查两个最新版本并写入缓存。
pub(crate) async fn refresh() -> Result<()> {
    let (ping_rust, shoes) = within_timeout(async {
        tokio::try_join!(
            latest_release("Jyanbai/ping-rust"),
            latest_release("cfal/shoes")
        )
    })
    .await?;
    store_to(
        Path::new(CACHE_FILE),
        &Versions {
            checked_at: now(),
            ping_rust: Some(ping_rust),
            shoes: Some(shoes),
        },
    )
}

/// 缓存过期时在后台更新。用独立线程而不是 tokio 任务：退出菜单时不用等 DNS 或网络超时。
/// 缓存目录只有 root 能写，其他情况不联网。
pub(crate) fn refresh_in_background() {
    if load().is_fresh(now())
        || utils::require_linux_root().is_err()
        || CHECKING.swap(true, Ordering::AcqRel)
    {
        return;
    }
    let spawned = std::thread::Builder::new()
        .name("version-check".to_owned())
        .spawn(|| {
            if let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                let _ = runtime.block_on(refresh());
            }
            CHECKING.store(false, Ordering::Release);
        });
    if spawned.is_err() {
        CHECKING.store(false, Ordering::Release);
    }
}

/// 后台查询还没结束。
pub(crate) fn checking() -> bool {
    CHECKING.load(Ordering::Acquire)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn versions(checked_at: u64, ping_rust: &str, shoes: &str) -> Versions {
        Versions {
            checked_at,
            ping_rust: Some(ping_rust.to_owned()),
            shoes: Some(shoes.to_owned()),
        }
    }

    #[test]
    fn only_a_newer_release_is_an_update() {
        assert_eq!(newer("0.3.8", Some("0.3.9")).as_deref(), Some("0.3.9"));
        assert_eq!(newer("0.3.8", Some("0.10.0")).as_deref(), Some("0.10.0"));
        assert_eq!(newer("0.3.8", Some("0.3.8")), None);
        assert_eq!(newer("0.3.8", Some("0.3.7")), None);
        assert_eq!(newer("0.3.8", None), None);
    }

    #[test]
    fn unreadable_versions_are_never_shown() {
        // 缓存被改坏或 tag 里带控制字符时，不能原样打到终端上。
        for broken in ["", "latest", "0.3", "\u{1b}[31m9.9.9"] {
            assert_eq!(newer("0.3.8", Some(broken)), None, "{broken:?}");
            assert!(parse_tag(broken).is_err(), "{broken:?}");
            assert_eq!(versions(0, broken, broken).shoes_latest(), None);
        }
        assert_eq!(parse_tag("v0.4.1").unwrap(), "0.4.1");
        assert_eq!(parse_tag(" 0.4.1\n").unwrap(), "0.4.1");
    }

    #[test]
    fn cache_is_fresh_for_one_hour_and_not_when_the_clock_moved_back() {
        let cached = versions(10_000, "0.3.8", "0.4.0");
        assert!(cached.is_fresh(10_000));
        assert!(cached.is_fresh(10_000 + FRESH_SECONDS - 1));
        assert!(!cached.is_fresh(10_000 + FRESH_SECONDS));
        assert!(!cached.is_fresh(9_999));
        assert!(!Versions::default().is_fresh(now()));
    }

    #[test]
    fn cache_round_trips_and_a_missing_or_broken_file_reads_as_empty() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("state/versions.json");
        assert_eq!(load_from(&path), Versions::default());
        let saved = versions(7, "0.3.9", "0.4.1");
        store_to(&path, &saved).unwrap();
        assert_eq!(load_from(&path), saved);
        assert_eq!(saved.shoes_latest(), Some(Version::new(0, 4, 1)));
        fs::write(&path, b"{").unwrap();
        assert_eq!(load_from(&path), Versions::default());
        // 以后的版本多写了字段也能读。
        fs::write(&path, br#"{"checked_at":7,"shoes":"0.4.1","other":1}"#).unwrap();
        assert_eq!(load_from(&path).shoes_latest(), Some(Version::new(0, 4, 1)));
    }
}
