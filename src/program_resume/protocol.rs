//! Rex Program Resume Protocol, revision 0.6. The OSC collector supplies
//! complete bodies. Only authenticated, current reports can change state.
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use base64::Engine;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

pub(super) const WINDOW: u64 = 60;
const MAX_ARGS: usize = 64;

#[derive(Debug, PartialEq)]
pub(super) struct Invocation {
    pub argv: Vec<String>,
    pub cwd: Option<PathBuf>,
}

#[derive(Debug, PartialEq)]
pub(super) struct Report {
    pub pid: u32,
    pub time: u64,
    // Both a clear and an authenticated rejection revoke this owner's command.
    pub command: Option<Invocation>,
}

fn mac(body: &[u8], token: &str) -> String {
    let hash = Sha256::new()
        .chain_update(body)
        .chain_update(b":")
        .chain_update(token);
    format!("{:x}", hash.finalize())
}

fn number(body: &[u8], prefix: &[u8]) -> Option<u64> {
    let mut values = body
        .split(|&b| b == b':')
        .filter_map(|pair| pair.strip_prefix(prefix));
    let value = values.next()?;
    // Identical duplicates have an unambiguous owner/time, but parse() rejects
    // them. Conflicting values cannot establish a trustworthy envelope.
    if !matches!(value.first(), Some(b'1'..=b'9'))
        || !value.iter().all(u8::is_ascii_digit)
        || values.any(|other| other != value)
    {
        return None;
    }
    std::str::from_utf8(value).ok()?.parse().ok()
}

pub(super) fn authenticate(payload: &[u8], token: &str, now: u64) -> Option<Report> {
    let (body, suffix) = payload.split_at(payload.len().checked_sub(64 + b":mac=".len())?);
    let supplied = suffix.strip_prefix(b":mac=")?;
    let expected = mac(body, token);
    if supplied
        .iter()
        .zip(expected.bytes())
        .fold(0, |acc, (a, b)| acc | (a ^ b))
        != 0
    {
        return None;
    }
    let time = number(body, b"time=")?;
    if time.abs_diff(now) > WINDOW {
        return None;
    }
    let pid = u32::try_from(number(body, b"pid=")?).ok()?;
    Some(Report {
        pid,
        time,
        command: std::str::from_utf8(body).ok().and_then(parse),
    })
}

fn decode(value: &str) -> Option<String> {
    let engine = if value.ends_with('=') {
        STANDARD
    } else {
        STANDARD_NO_PAD
    };
    let text = String::from_utf8(engine.decode(value).ok()?).ok()?;
    (!text.chars().any(char::is_control)).then_some(text)
}

pub(super) fn valid_argv(argv: &[String]) -> bool {
    let Some(program) = argv.first() else {
        return false;
    };
    let bare = !program.is_empty()
        && program != "."
        && program != ".."
        && !program.starts_with('-')
        && !program.contains(['/', '\\']);
    argv.len() <= MAX_ARGS
        && (bare || Path::new(program).is_absolute())
        && argv.iter().all(|arg| !arg.chars().any(char::is_control))
}

fn parse(body: &str) -> Option<Invocation> {
    let mut seen = HashSet::from(["mac"]);
    let mut argv = None;
    let mut cwd = None;
    for pair in body.split(':') {
        let (key, value) = pair.split_once('=')?;
        if key.is_empty()
            || !key.bytes().all(|b| b.is_ascii_lowercase())
            || !seen.insert(key)
            || !value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.,+/=-".contains(&b))
        {
            return None;
        }
        match key {
            "argv" => {
                let args = value
                    .split(',')
                    .take(MAX_ARGS + 1)
                    .map(decode)
                    .collect::<Option<Vec<_>>>()?;
                if !valid_argv(&args) {
                    return None;
                }
                argv = Some(args);
            }
            "cwd" => {
                let dir = PathBuf::from(decode(value)?);
                if !dir.is_absolute() {
                    return None;
                }
                cwd = Some(dir);
            }
            "clear" => return None,
            "need"
                if !value.split(',').all(|name| {
                    matches!(
                        name,
                        "pid" | "time" | "mac" | "argv" | "cwd" | "clear" | "need"
                    )
                }) =>
            {
                return None
            }
            _ => {}
        }
    }
    Some(Invocation { argv: argv?, cwd })
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN: &str = "dummy-token-replace-me";
    const TIME: u64 = 1795543200;

    fn signed(fields: &str) -> Vec<u8> {
        let body = format!("pid=74877:time={TIME}:{fields}");
        format!("{body}:mac={}", mac(body.as_bytes(), TOKEN)).into_bytes()
    }

    #[test]
    fn program_resume_checks_published_vectors_before_parsing() {
        let report = b"pid=74877:time=1795543200:argv=bnZpbQ==,LVM=,L2hvbWUvdXNlci8ubG9jYWwvc3RhdGUvbnZpbS9zZXNzaW9ucy84ZjJjMWQudmlt:mac=9dbb99bfb856749a87563839d7ce9062818d78cf25909db93f309e0cd3b1909b";
        let Invocation { argv, cwd } = authenticate(report, TOKEN, TIME).unwrap().command.unwrap();
        assert_eq!(
            argv,
            [
                "nvim",
                "-S",
                "/home/user/.local/state/nvim/sessions/8f2c1d.vim"
            ]
        );
        assert!(cwd.is_none());
        let clear = b"pid=74877:time=1795543200:clear=1:mac=c30603369f98fef581a4098be889175b0c74f0641e49f8b25f4326cb38f97c93";
        for now in [TIME - 60, TIME + 60] {
            assert_eq!(
                authenticate(clear, TOKEN, now),
                Some(Report {
                    pid: 74877,
                    time: TIME,
                    command: None
                })
            );
        }
        for now in [TIME - 61, TIME + 61] {
            assert!(authenticate(clear, TOKEN, now).is_none());
        }
        assert!(authenticate(clear, "another pane", TIME).is_none());
        assert!(authenticate(&clear[..clear.len() - 1], TOKEN, TIME).is_none());
        assert!(authenticate(b"?", TOKEN, TIME).is_none());
    }

    #[test]
    fn program_resume_validates_complete_reports_and_preserves_empty_arguments() {
        for invalid in [
            "argv=",
            "argv=Li9ydW4=",
            "argv=LWE=",
            "argv=Yg=",
            "argv=Yh",
            "argv=Yg,AA",
            "argv=Yg,/w==",
            "argv=Yg:cwd=cmVs",
            "argv=Yg:need=later",
            "argv=Yg:argv=Yw",
            "argv=Yg:clear=1",
            "argv=Yg:X=y",
            "argv=Yg:other=!",
            "argv=Yg:pid=74877",
            "argv=Yg:mac=a",
            "argv=Yg:need=",
        ] {
            assert_eq!(
                authenticate(&signed(invalid), TOKEN, TIME).unwrap().command,
                None,
                "{invalid}"
            );
        }
        let request = authenticate(&signed("argv=Yg,LA==,:future=value:need=argv"), TOKEN, TIME)
            .unwrap()
            .command
            .unwrap();
        assert_eq!(request.argv, ["b", ",", ""]);
        let full = format!("argv=Yg{}", ",YQ".repeat(63));
        assert!(authenticate(&signed(&full), TOKEN, TIME)
            .unwrap()
            .command
            .is_some());
        assert!(authenticate(&signed(&format!("{full},YQ")), TOKEN, TIME)
            .unwrap()
            .command
            .is_none());
    }
}
