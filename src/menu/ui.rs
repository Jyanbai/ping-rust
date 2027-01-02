//! 照 vless-all-in-one 原版的共用画法：每屏先清屏画五行横幅，内容两格缩进，
//! `─` 细线分隔，编号绿色，提示行用 ▸ ✓ ✗ ! 四种记号。其他菜单改成原版画法时也用这里。
//! 这里只管画；输入仍在 `input` 里（提示同样不带括号说明，输入 0 照旧返回）。
use anyhow::Result;
use colored::Colorize;

use super::input;

/// 原版 `_line` 和 `_dline` 的宽度。
pub(crate) const WIDTH: usize = 45;
/// 横幅第一行。原版写“多协议代理 一键部署 vX [服务端]”，ping-rust 只换版本号。
const BANNER_TITLE: &str = "多协议代理";
const BANNER_SUBTITLE: &str = "一键部署";
/// 横幅第二行。不用原版作者名。
const BANNER_AUTHOR: &str = "作者: Jyanbai  快捷命令: prs";
const BANNER_REPO: &str = "https://github.com/Jyanbai/ping-rust";

/// 细线 `─`×45（暗色）。
pub(crate) fn line() {
    println!("{}", "─".repeat(WIDTH).dimmed());
}

/// 双线 `═`×45（青色）：横幅上下，以及用户管理各页的标题下面。
pub(crate) fn double_line() {
    println!("{}", "═".repeat(WIDTH).cyan());
}

/// 菜单项之间的分组线：缩进两格、比细线短两格。
pub(crate) fn group_line() {
    println!("  {}", "─".repeat(WIDTH - 2).dimmed());
}

/// 横幅五行的文字（不清屏、不着色），便于测试。
#[cfg(test)]
pub(crate) fn banner_lines() -> [String; 5] {
    [
        "═".repeat(WIDTH),
        format!(
            "      {BANNER_TITLE} {BANNER_SUBTITLE} v{} [服务端]",
            env!("CARGO_PKG_VERSION")
        ),
        format!("      {BANNER_AUTHOR}"),
        format!("      {BANNER_REPO}"),
        "═".repeat(WIDTH),
    ]
}

/// 原版 `_header`：清屏、空一行、画横幅，再写页面标题。
pub(crate) fn header(title: &str) -> Result<()> {
    banner()?;
    self::title(title);
    Ok(())
}

/// 原版 `_header`：清屏后只画横幅，不带页面标题（配置详情页自己画“X 配置详情”）。
pub(crate) fn banner() -> Result<()> {
    input::clear_screen()?;
    println!();
    double_line();
    println!(
        "      {} {} {} {}",
        BANNER_TITLE.bold(),
        BANNER_SUBTITLE.dimmed(),
        format!("v{}", env!("CARGO_PKG_VERSION")).cyan(),
        "[服务端]".yellow()
    );
    println!("      {}", BANNER_AUTHOR.dimmed());
    println!("      {}", BANNER_REPO.dimmed());
    double_line();
    Ok(())
}

/// 页面标题：两格缩进、加粗。
pub(crate) fn title(text: &str) {
    println!("  {}", text.bold());
}

/// 小节标题（原版青色或黄色的“出口状态”“选择出口:”等）。
pub(crate) fn heading(text: &str) {
    println!("  {}", text.cyan());
}

/// 提问前的黄色说明行，如“粘贴代理链接:”。
pub(crate) fn ask(text: &str) {
    println!("  {}", text.yellow());
}

/// 暗色的补充说明。
pub(crate) fn note(text: &str) {
    println!("  {}", text.dimmed());
}

/// 两格缩进的普通行。
pub(crate) fn text(text: impl std::fmt::Display) {
    println!("  {text}");
}

pub(crate) fn info(text: impl std::fmt::Display) {
    println!("  {} {text}", "▸".cyan());
}

pub(crate) fn ok(text: impl std::fmt::Display) {
    println!("  {} {text}", "✓".green());
}

pub(crate) fn err(text: impl std::fmt::Display) {
    println!("  {} {text}", "✗".red());
}

pub(crate) fn warn(text: impl std::fmt::Display) {
    println!("  {} {text}", "!".yellow());
}

/// 菜单项 `  1) 文字`，编号绿色。
pub(crate) fn item(key: impl std::fmt::Display, text: impl std::fmt::Display) {
    println!("  {}) {text}", key.to_string().green());
}

/// 原版 `_pause`：空一行后“按回车继续...”。只在终端里等待。
pub(crate) fn pause() -> Result<()> {
    input::pause_before_redraw()
}

/// 原版菜单的提示符（不带范围）。
pub(crate) const CHOOSE: &str = "  请选择: ";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn banner_is_five_lines_without_the_original_author() {
        let lines = banner_lines();
        assert_eq!(lines[0].chars().count(), WIDTH);
        assert_eq!(lines[4], lines[0]);
        assert!(lines[1].starts_with("      多协议代理 一键部署 v"));
        assert!(lines[1].ends_with(" [服务端]"));
        assert_eq!(lines[2], "      作者: Jyanbai  快捷命令: prs");
        assert_eq!(lines[3], "      https://github.com/Jyanbai/ping-rust");
    }
}
