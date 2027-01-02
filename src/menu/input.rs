//! 菜单共享的纯文本输入。取消与 EOF 分开，调用方只吞掉当前操作的取消。
use std::{
    fmt::Display,
    io::{self, BufRead, IsTerminal, Write},
    str::FromStr,
};

use anyhow::{bail, Context, Result};
use colored::Colorize;
use console::Term;

#[derive(Debug)]
pub(crate) struct MenuEof;
impl Display for MenuEof {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("输入已结束")
    }
}
impl std::error::Error for MenuEof {}

#[derive(Debug)]
struct MenuBack;
impl Display for MenuBack {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("已返回")
    }
}
impl std::error::Error for MenuBack {}

// Navigation state only controls the result-page pause; it never changes a
// validation, transaction, or service decision. The interactive root future
// stays on the main thread while background work uses Tokio workers.
thread_local! {
    static RETURNED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// 照原版 `_pause`：结果页统一写“按回车继续...”。
pub(crate) const PAUSE_TEXT: &str = "  按回车继续...";
/// 照原版 `_err "无效选择"`。
pub(crate) const INVALID_CHOICE: &str = "无效选择";

/// 照原版 `_err`：红色的 `✗` 加原因。写到 stdout 时用 `ui::err`。
pub(crate) fn write_error(writer: &mut impl Write, reason: impl Display) -> io::Result<()> {
    writeln!(writer, "  {} {reason}", "✗".red())
}

pub(crate) fn reset_navigation() {
    RETURNED.with(|value| value.set(false));
}

pub(crate) fn returned_to_parent() -> bool {
    RETURNED.with(std::cell::Cell::get)
}

pub(crate) fn back() -> anyhow::Error {
    RETURNED.with(|value| value.set(true));
    MenuBack.into()
}

pub(crate) fn clear_screen() -> Result<()> {
    let term = Term::stdout();
    if term.is_term() {
        term.clear_screen().context("清理终端失败")?;
    }
    Ok(())
}

pub(crate) fn pause_main_menu() -> Result<()> {
    read_pause(&mut io::stdin().lock(), &mut io::stdout())
}

pub(super) fn pause_before_redraw() -> Result<()> {
    if io::stdin().is_terminal() && Term::stdout().is_term() {
        read_pause_with(&mut io::stdin().lock(), &mut io::stdout(), PAUSE_TEXT)?;
    }
    Ok(())
}

/// 首次默认部署结束后、主菜单首次清屏前等待回车，让用户看清部署结果或失败原因。
pub(crate) fn pause_enter_main_menu() -> Result<()> {
    read_pause_with(
        &mut io::stdin().lock(),
        &mut io::stdout(),
        "按回车进入主菜单...",
    )
}

pub(super) fn pause_enter_updated_menu() -> Result<()> {
    read_pause_with(
        &mut io::stdin().lock(),
        &mut io::stdout(),
        "  已更新到新版本，按回车进入新版本菜单...",
    )
}

fn read_pause(reader: &mut impl BufRead, writer: &mut impl Write) -> Result<()> {
    read_pause_with(reader, writer, PAUSE_TEXT)
}

fn read_pause_with(reader: &mut impl BufRead, writer: &mut impl Write, text: &str) -> Result<()> {
    write!(writer, "\n{text}")?;
    writer.flush()?;
    loop {
        match line(reader) {
            Ok(value) if value.trim().is_empty() => return Ok(()),
            Ok(_) => continue,
            Err(error) => return Err(error),
        }
    }
}

pub(crate) fn is_back(error: &anyhow::Error) -> bool {
    error.is::<MenuBack>()
}

fn line(reader: &mut impl BufRead) -> Result<String> {
    let mut value = String::new();
    if reader.read_line(&mut value).context("读取输入失败")? == 0 {
        return Err(MenuEof.into());
    }
    Ok(value.trim_end_matches(['\r', '\n']).to_owned())
}

fn text_prompt(writer: &mut impl Write, prompt: &str, default: Option<&str>) -> Result<()> {
    match default {
        Some(value) => write!(writer, "  {prompt} [{value}]: ")?,
        None => write!(writer, "  {prompt}: ")?,
    }
    writer.flush().context("输出输入提示失败")
}

fn parse_text<T>(
    value: &str,
    default: Option<&str>,
    allow_empty: bool,
    parse: &impl Fn(&str) -> Result<T>,
) -> Result<T> {
    if value.trim() == "0" {
        return Err(back());
    }
    let value = if value.is_empty() {
        default.unwrap_or(value)
    } else {
        value
    };
    if !allow_empty && value.trim().is_empty() {
        bail!("请输入内容");
    }
    if value.trim() == "0" {
        bail!("0 用于返回，请输入其他内容");
    }
    parse(value)
}

pub(crate) fn read_text<T>(
    reader: &mut impl BufRead,
    writer: &mut impl Write,
    prompt: &str,
    default: Option<&str>,
    allow_empty: bool,
    parse: impl Fn(&str) -> Result<T>,
) -> Result<T> {
    loop {
        text_prompt(writer, prompt, default)?;
        let value = line(reader)?;
        match parse_text(&value, default, allow_empty, &parse) {
            Ok(value) => {
                reset_navigation();
                return Ok(value);
            }
            Err(error) if is_back(&error) => return Err(error),
            Err(error) => write_error(writer, format_args!("{error:#}"))?,
        }
    }
}

pub(crate) fn read_confirm(
    reader: &mut impl BufRead,
    writer: &mut impl Write,
    prompt: &str,
    default: bool,
) -> Result<bool> {
    loop {
        write!(
            writer,
            "  {prompt} [{}]: ",
            if default { "Y/n" } else { "y/N" }
        )?;
        writer.flush()?;
        match line(reader)?.trim().to_ascii_lowercase().as_str() {
            "y" | "yes" => {
                reset_navigation();
                return Ok(true);
            }
            "n" | "no" => {
                reset_navigation();
                return Ok(false);
            }
            "" => {
                reset_navigation();
                return Ok(default);
            }
            "0" => return Err(back()),
            _ => write_error(writer, "请输入 y 或 n")?,
        }
    }
}

/// 仅用于 0 本身有意义的数字参数，回车保留当前值。
pub(crate) fn read_number<T>(
    reader: &mut impl BufRead,
    writer: &mut impl Write,
    prompt: &str,
    current: T,
) -> Result<T>
where
    T: FromStr + Display + Copy,
    T::Err: Display,
{
    loop {
        write!(writer, "  {prompt} [{current}]: ")?;
        writer.flush()?;
        let value = line(reader)?;
        if value.trim().is_empty() {
            return Ok(current);
        }
        match value.trim().parse() {
            Ok(value) => return Ok(value),
            Err(error) => write_error(writer, format_args!("请输入有效数字：{error}"))?,
        }
    }
}

pub(crate) fn read_menu_choice(
    reader: &mut impl BufRead,
    writer: &mut impl Write,
    max: usize,
) -> Result<String> {
    loop {
        write!(writer, "  请选择 [0-{max}]: ")?;
        writer.flush().context("输出菜单提示失败")?;
        let value = line(reader)?;
        if value.trim().is_empty() {
            continue;
        }
        if let Ok(selected) = value.trim().parse::<usize>() {
            if selected <= max {
                RETURNED.with(|returned| returned.set(selected == 0));
                return Ok(value);
            }
        }
        write_error(writer, INVALID_CHOICE)?;
    }
}

/// 编号以外还接受字母（如 c、a、all）或回车默认值的菜单输入。`parse` 收到去掉首尾空白的输入，
/// 返回 None 时提示无效并重新读取；空行不提示。输入 0 时同 `read_menu_choice` 一样标记返回上一级。
pub(crate) fn read_choice<T>(
    reader: &mut impl BufRead,
    writer: &mut impl Write,
    prompt: &str,
    parse: impl Fn(&str) -> Option<T>,
) -> Result<T> {
    loop {
        write!(writer, "{prompt}")?;
        writer.flush().context("输出菜单提示失败")?;
        let value = line(reader)?;
        let value = value.trim();
        if let Some(choice) = parse(value) {
            RETURNED.with(|returned| returned.set(value == "0"));
            return Ok(choice);
        }
        if !value.is_empty() {
            write_error(writer, INVALID_CHOICE)?;
        }
    }
}

/// 提示原样写出，输入去掉首尾空白后交给 `parse`；解析失败时写“✗ 原因”并重新输入。
/// 0 是普通的值：配额、到期、IP 数这些用 0 表示不限制的输入用它。
pub(crate) fn read_value<T>(
    reader: &mut impl BufRead,
    writer: &mut impl Write,
    prompt: &str,
    parse: impl Fn(&str) -> Result<T>,
) -> Result<T> {
    loop {
        write!(writer, "{prompt}")?;
        writer.flush().context("输出输入提示失败")?;
        match parse(line(reader)?.trim()) {
            Ok(value) => {
                reset_navigation();
                return Ok(value);
            }
            Err(error) if is_back(&error) => return Err(error),
            Err(error) => write_error(writer, format_args!("{error:#}"))?,
        }
    }
}

/// 同 `read_value`（原版自带括号或默认值写法的提示用它），但输入 0 返回上一级。
pub(crate) fn read_raw_text<T>(
    reader: &mut impl BufRead,
    writer: &mut impl Write,
    prompt: &str,
    parse: impl Fn(&str) -> Result<T>,
) -> Result<T> {
    read_value(reader, writer, prompt, |value| {
        if value == "0" {
            return Err(back());
        }
        parse(value)
    })
}

pub(crate) fn value<T>(prompt: &str, parse: impl Fn(&str) -> Result<T>) -> Result<T> {
    read_value(&mut io::stdin().lock(), &mut io::stdout(), prompt, parse)
}

pub(crate) fn choice_text<T>(prompt: &str, parse: impl Fn(&str) -> Result<T>) -> Result<T> {
    read_raw_text(&mut io::stdin().lock(), &mut io::stdout(), prompt, parse)
}

pub(crate) fn choice<T>(prompt: &str, parse: impl Fn(&str) -> Option<T>) -> Result<T> {
    read_choice(&mut io::stdin().lock(), &mut io::stdout(), prompt, parse)
}

pub(crate) fn text(
    prompt: impl AsRef<str>,
    default: Option<&str>,
    allow_empty: bool,
) -> Result<String> {
    validated_text(prompt, default, allow_empty, |v| Ok(v.to_owned()))
}

pub(crate) fn validated_text<T>(
    prompt: impl AsRef<str>,
    default: Option<&str>,
    allow_empty: bool,
    parse: impl Fn(&str) -> Result<T>,
) -> Result<T> {
    read_text(
        &mut io::stdin().lock(),
        &mut io::stdout(),
        prompt.as_ref(),
        default,
        allow_empty,
        parse,
    )
}

pub(crate) fn checked_text(
    prompt: impl AsRef<str>,
    default: Option<&str>,
    allow_empty: bool,
    validate: impl Fn(&str) -> Result<()>,
) -> Result<String> {
    validated_text(prompt, default, allow_empty, |value| {
        if !value.is_empty() {
            validate(value)?;
        }
        Ok(value.to_owned())
    })
}

pub(crate) fn file_path(prompt: &str) -> Result<String> {
    checked_text(prompt, None, false, validate_file_path)
}

pub(super) fn validate_file_path(value: &str) -> Result<()> {
    std::fs::metadata(value)
        .and_then(|metadata| {
            if metadata.is_file() {
                std::fs::File::open(value).map(drop)
            } else {
                Err(io::Error::other("路径不是文件"))
            }
        })
        .context("无法读取文件，请检查路径及权限")
}

pub(crate) fn confirm(prompt: impl AsRef<str>, default: bool) -> Result<bool> {
    read_confirm(
        &mut io::stdin().lock(),
        &mut io::stdout(),
        prompt.as_ref(),
        default,
    )
}

pub(crate) fn number<T>(prompt: impl AsRef<str>, current: T) -> Result<T>
where
    T: FromStr + Display + Copy,
    T::Err: Display,
{
    read_number(
        &mut io::stdin().lock(),
        &mut io::stdout(),
        prompt.as_ref(),
        current,
    )
}

/// 注入的 reader 在终端环境由 SecureReader 提供不回显的整行输入。
pub(crate) fn read_password(
    reader: &mut impl BufRead,
    writer: &mut impl Write,
    prompt: &str,
    allow_empty: bool,
) -> Result<String> {
    read_text(reader, writer, prompt, None, allow_empty, |value| {
        Ok(value.to_owned())
    })
}

struct SecureReader {
    term: Term,
    line: io::Cursor<Vec<u8>>,
}

impl io::Read for SecureReader {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let available = self.fill_buf()?;
        let count = available.len().min(buffer.len());
        buffer[..count].copy_from_slice(&available[..count]);
        self.consume(count);
        Ok(count)
    }
}

impl BufRead for SecureReader {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        if self.line.position() as usize == self.line.get_ref().len() {
            if !self.term.is_term() {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            let mut value = self.term.read_secure_line()?;
            value.push('\n');
            self.line = io::Cursor::new(value.into_bytes());
        }
        self.line.fill_buf()
    }

    fn consume(&mut self, amount: usize) {
        self.line.consume(amount);
    }
}

pub(crate) fn password(prompt: impl AsRef<str>, allow_empty: bool) -> Result<String> {
    let mut reader = SecureReader {
        term: Term::stderr(),
        line: io::Cursor::new(Vec::new()),
    };
    read_password(&mut reader, &mut io::stdout(), prompt.as_ref(), allow_empty).map_err(|error| {
        if error
            .downcast_ref::<io::Error>()
            .is_some_and(|e| e.kind() == io::ErrorKind::UnexpectedEof)
        {
            MenuEof.into()
        } else {
            error
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn text(input: &str, default: Option<&str>) -> (Result<String>, String) {
        let mut output = Vec::new();
        let result = read_text(
            &mut Cursor::new(input),
            &mut output,
            "名称",
            default,
            false,
            |value| {
                if value.contains('/') {
                    anyhow::bail!("名称不能包含斜杠");
                }
                Ok(value.to_owned())
            },
        );
        (result, String::from_utf8(output).unwrap())
    }

    #[test]
    fn raw_text_keeps_the_prompt_and_retries_with_a_cross() {
        let mut output = Vec::new();
        let parse = |value: &str| {
            if value.is_empty() {
                Ok("默认".to_owned())
            } else if value.contains('/') {
                anyhow::bail!("名称不能包含斜杠")
            } else {
                Ok(value.to_owned())
            }
        };
        assert_eq!(
            read_raw_text(
                &mut Cursor::new("a/b\n  新组 \n"),
                &mut output,
                "  名称 (默认: 默认): ",
                parse
            )
            .unwrap(),
            "新组"
        );
        let output = String::from_utf8(output).unwrap();
        assert_eq!(output.matches("  名称 (默认: 默认): ").count(), 2);
        assert!(output.contains("  ✗ 名称不能包含斜杠"));
        assert_eq!(
            read_raw_text(&mut Cursor::new("\n"), &mut Vec::new(), "> ", parse).unwrap(),
            "默认"
        );
        assert!(is_back(
            &read_raw_text(&mut Cursor::new("0\n"), &mut Vec::new(), "> ", parse).unwrap_err()
        ));
    }

    #[test]
    fn value_prompt_keeps_zero_as_a_value_and_retries_with_a_cross() {
        let mut output = Vec::new();
        let parse = |value: &str| {
            value
                .parse::<u8>()
                .map_err(|_| anyhow::anyhow!("请输入有效数字"))
        };
        let read = read_value(
            &mut Cursor::new("x\n 0 \n"),
            &mut output,
            "  配额 [0]: ",
            parse,
        );
        assert_eq!(read.unwrap(), 0);
        assert!(!returned_to_parent());
        let output = String::from_utf8(output).unwrap();
        assert_eq!(output.matches("  配额 [0]: ").count(), 2);
        assert!(output.contains("  ✗ 请输入有效数字"));
    }

    #[test]
    fn keyed_choice_accepts_letters_defaults_and_marks_return() {
        let parse = |value: &str| match value {
            "" => Some("default"),
            "c" => Some("custom"),
            "all" => Some("all"),
            "0" => Some("back"),
            _ => None,
        };
        let mut output = Vec::new();
        assert_eq!(
            read_choice(
                &mut Cursor::new("x\n  c \n"),
                &mut output,
                "请选择: ",
                parse
            )
            .unwrap(),
            "custom"
        );
        let output = String::from_utf8(output).unwrap();
        assert_eq!(output.matches("✗ 无效选择").count(), 1);
        assert_eq!(output.matches("请选择: ").count(), 2);
        assert!(!returned_to_parent());
        let mut sink = Vec::new();
        assert_eq!(
            read_choice(&mut Cursor::new("\n"), &mut sink, "", parse).unwrap(),
            "default"
        );
        assert_eq!(
            read_choice(&mut Cursor::new("0\n"), &mut sink, "", parse).unwrap(),
            "back"
        );
        assert!(returned_to_parent());
        reset_navigation();
        // 空行不算无效输入，也不提示；输入结束返回 EOF。
        let strict = |value: &str| (value == "all").then_some(());
        let mut output = Vec::new();
        assert!(
            read_choice(&mut Cursor::new("\n"), &mut output, "> ", strict)
                .unwrap_err()
                .is::<MenuEof>()
        );
        assert!(!String::from_utf8(output).unwrap().contains("无效选择"));
    }

    #[test]
    fn numeric_menu_ignores_empty_and_unifies_invalid_choices() {
        let mut output = Vec::new();
        assert_eq!(
            read_menu_choice(&mut Cursor::new("\n  \n-1\ntext\n11\n2\n"), &mut output, 10).unwrap(),
            "2"
        );
        let output = String::from_utf8(output).unwrap();
        assert_eq!(output.matches("✗ 无效选择").count(), 3);
        assert_eq!(output.matches("  请选择 [0-10]: ").count(), 6);
        assert!(!output.contains("可选"));
        assert!(!returned_to_parent());
        for zero in ["0\n", "00\n", "+0\n"] {
            read_menu_choice(&mut Cursor::new(zero), &mut Vec::new(), 10).unwrap();
            assert!(returned_to_parent());
        }
        reset_navigation();
        assert!(!returned_to_parent());
    }

    #[test]
    fn result_page_waits_for_enter_without_repeating_output() {
        let mut output = Vec::new();
        read_pause(&mut Cursor::new("1\n0\n\n"), &mut output).unwrap();
        assert_eq!(String::from_utf8(output).unwrap(), "\n  按回车继续...");
    }

    #[test]
    fn result_page_preserves_eof_instead_of_returning_to_main_menu() {
        for input in ["", "1\n0\n"] {
            let mut output = Vec::new();
            assert!(read_pause(&mut Cursor::new(input), &mut output)
                .unwrap_err()
                .is::<MenuEof>());
            assert_eq!(String::from_utf8(output).unwrap(), "\n  按回车继续...");
        }
    }

    #[test]
    fn text_default_required_back_invalid_and_eof() {
        assert_eq!(text("\n", Some("当前名称")).0.unwrap(), "当前名称");
        let (result, output) = text("\n新名称\n", None);
        assert_eq!(result.unwrap(), "新名称");
        assert_eq!(output.matches("  名称: ").count(), 2);
        assert!(output.contains("  ✗ 请输入内容"));
        assert!(is_back(&text("0\n", Some("原名称")).0.unwrap_err()));
        let (result, output) = text("bad/name\n正确名称\n", None);
        assert_eq!(result.unwrap(), "正确名称");
        assert!(output.contains("  ✗ 名称不能包含斜杠"));
        assert!(text("", None).0.unwrap_err().is::<MenuEof>());
    }

    #[test]
    fn zero_default_cannot_create_a_name_and_numbered_eof_is_typed() {
        let (result, output) = text("\n新名称\n", Some("0"));
        assert_eq!(result.unwrap(), "新名称");
        assert!(output.contains("  ✗ 0 用于返回，请输入其他内容"));
        let mut output = Vec::new();
        assert_eq!(
            read_menu_choice(&mut Cursor::new("2\n"), &mut output, 10).unwrap(),
            "2"
        );
        assert_eq!(String::from_utf8(output).unwrap(), "  请选择 [0-10]: ");
        assert!(read_menu_choice(&mut Cursor::new(""), &mut Vec::new(), 10)
            .unwrap_err()
            .is::<MenuEof>());
    }

    #[test]
    fn plain_text_input_transcripts() {
        let mut output = Vec::new();
        assert_eq!(
            read_menu_choice(&mut Cursor::new("2\n"), &mut output, 10).unwrap(),
            "2"
        );
        writeln!(output, "[注入输入：2]").unwrap();
        assert!(is_back(
            &read_text(
                &mut Cursor::new("0\n"),
                &mut output,
                "新配置名称",
                Some("example-node"),
                false,
                |v| Ok(v.to_owned())
            )
            .unwrap_err()
        ));
        writeln!(output, "[注入输入：0；返回上一级]").unwrap();
        println!(
            "记录一（输入模块，注入 I/O）：\n{}",
            String::from_utf8(output).unwrap()
        );

        let mut output = Vec::new();
        assert!(!read_confirm(
            &mut Cursor::new("\n"),
            &mut output,
            "确认删除 example-node？",
            false
        )
        .unwrap());
        writeln!(output, "[注入输入：回车；确认结果：否]").unwrap();
        println!(
            "记录二（输入模块，注入 I/O）：\n{}",
            String::from_utf8(output).unwrap()
        );

        let mut output = Vec::new();
        let port = read_text(
            &mut Cursor::new("65536\n443\n"),
            &mut output,
            "新端口",
            Some("443"),
            false,
            |v| v.parse::<u16>().context("请输入 1 到 65535 的端口"),
        )
        .unwrap();
        assert_eq!(port, 443);
        writeln!(output, "[依次注入：65536、443；读取结果：443]").unwrap();
        println!(
            "记录三（输入模块，注入 I/O）：\n{}",
            String::from_utf8(output).unwrap()
        );
    }

    #[test]
    fn confirm_yes_no_default_back_and_retry() {
        for (value, expected) in [
            ("y\n", true),
            ("yes\n", true),
            ("n\n", false),
            ("no\n", false),
            ("\n", false),
        ] {
            let mut output = Vec::new();
            assert_eq!(
                read_confirm(&mut Cursor::new(value), &mut output, "确认删除？", false).unwrap(),
                expected
            );
            assert_eq!(String::from_utf8(output).unwrap(), "  确认删除？ [y/N]: ");
        }
        assert!(read_confirm(&mut Cursor::new("\n"), &mut Vec::new(), "启用？", true).unwrap());
        assert!(is_back(
            &read_confirm(&mut Cursor::new("0\n"), &mut Vec::new(), "删除？", false).unwrap_err()
        ));
        let mut output = Vec::new();
        assert!(read_confirm(
            &mut Cursor::new("maybe\nyes\n"),
            &mut output,
            "继续？",
            false
        )
        .unwrap());
        assert!(String::from_utf8(output)
            .unwrap()
            .contains("  ✗ 请输入 y 或 n"));
        assert!(
            read_confirm(&mut Cursor::new(""), &mut Vec::new(), "继续？", false)
                .unwrap_err()
                .is::<MenuEof>()
        );
    }

    #[test]
    fn zero_is_a_number_and_enter_keeps_current_value() {
        for (value, expected) in [("0\n", 0), ("\n", 4), ("bad\n0\n", 0)] {
            let mut output = Vec::new();
            assert_eq!(
                read_number(
                    &mut Cursor::new(value),
                    &mut output,
                    "Max connections",
                    4u32
                )
                .unwrap(),
                expected
            );
            let output = String::from_utf8(output).unwrap();
            assert!(output.contains("  Max connections [4]: "));
            assert!(!output.contains("输入 0 返回"));
        }
    }

    #[test]
    fn password_rules_use_same_parser_without_writing_secret() {
        let mut output = Vec::new();
        assert_eq!(
            read_password(
                &mut Cursor::new("\n"),
                &mut output,
                "密码（留空安全随机生成）",
                true
            )
            .unwrap(),
            ""
        );
        assert!(is_back(
            &read_password(&mut Cursor::new("0\n"), &mut output, "密码", true).unwrap_err()
        ));
        assert!(
            read_password(&mut Cursor::new(""), &mut output, "密码", true)
                .unwrap_err()
                .is::<MenuEof>()
        );
        let secret = "fixture-only-password";
        assert_eq!(
            read_password(
                &mut Cursor::new(format!("{secret}\n")),
                &mut output,
                "密码",
                true
            )
            .unwrap(),
            secret
        );
        assert!(!String::from_utf8(output).unwrap().contains(secret));
    }
}
