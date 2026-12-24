use crate::{Code, Error};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Clone, Copy, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Format {
    AutoProxy,
    Domains,
    Cidr,
}

#[derive(Default, Serialize, Deserialize, Clone)]
pub struct Report {
    pub accepted: usize,
    pub exceptions: usize,
    pub skipped: usize,
    pub unsupported_exceptions: usize,
    pub unresolved_exceptions: usize,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct List {
    pub report: Report,
    pub entries: Vec<String>,
    pub format: Format,
}

pub(crate) fn domain(name: &str) -> bool {
    name.len() <= 253
        && name.split('.').all(|s| {
            !s.is_empty()
                && s.len() <= 63
                && !s.starts_with('-')
                && !s.ends_with('-')
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
        && name.bytes().any(|b| b.is_ascii_alphabetic())
}

fn entry(format: Format, text: &str) -> Option<String> {
    let (neg, body) = text.strip_prefix("@@").map_or(("", text), |s| ("!", s));
    let name = match format {
        Format::AutoProxy => body.strip_prefix("||")?,
        Format::Domains => text,
        Format::Cidr => {
            let (ip, bits) = text
                .split_once('/')
                .map_or((text, None), |(a, b)| (a, Some(b)));
            let ip = ip.parse::<std::net::IpAddr>().ok()?;
            if let Some(bits) = bits
                && bits.parse::<u8>().ok()? > if ip.is_ipv4() { 32 } else { 128 }
            {
                return None;
            }
            return Some(text.to_owned());
        }
    };
    let name = name.strip_suffix('^').unwrap_or(name);
    let suffix = name.strip_prefix("*.").unwrap_or(name);
    domain(suffix).then(|| format!("{neg}{}", name.to_ascii_lowercase()))
}

fn conservative_exception(line: &str) -> Option<String> {
    let body = line.strip_prefix("@@")?;
    if let Some(host) = body
        .strip_prefix("||")
        .and_then(|rest| rest.split(['/', '^', '$', ':']).next())
        && domain(host.trim_start_matches("*."))
    {
        return Some(host.to_ascii_lowercase());
    }
    // Host-only regexes with a literal terminal domain can exclude that suffix.
    let pattern = body.strip_prefix(r"/^https?:\/\/(?=.*?(")?;
    let pattern = pattern
        .strip_suffix('/')
        .unwrap_or(pattern)
        .strip_suffix('$')?;
    let (tokens, suffix) = pattern.split_once(r"))[a-z0-9.-]+\.")?;
    if !tokens
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'|')
    {
        return None;
    }
    let host = suffix.replace(r"\.", ".");
    domain(&host).then(|| host.to_ascii_lowercase())
}

pub fn parse(format: Format, input: &str) -> Result<List, Error> {
    let too_large = || Error::new(Code::ContentTooLarge, "List exceeds the size limit");
    let encoding = |_| Error::new(Code::UnsupportedContent, "Invalid list encoding");
    if input.len() > 2_000_000 {
        return Err(too_large());
    }
    let mut text = input.trim().trim_start_matches('\u{feff}').to_owned();
    if matches!(format, Format::AutoProxy) && text.starts_with("W0F1dG9Q") {
        let bytes = STANDARD
            .decode(text.split_whitespace().collect::<String>())
            .map_err(|_| encoding(()))?;
        text = String::from_utf8(bytes).map_err(|_| encoding(()))?;
    }
    let mut entries = BTreeSet::new();
    let mut report = Report::default();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with(['!', '#', '[']) {
            continue;
        }
        if let Some(value) = entry(format, line) {
            if entries.insert(value) {
                if line.starts_with("@@") {
                    report.exceptions += 1
                } else {
                    report.accepted += 1
                }
            }
        } else {
            report.skipped += 1;
            report.unsupported_exceptions += usize::from(line.starts_with("@@"));
            if line.starts_with("@@") && matches!(format, Format::AutoProxy) {
                if let Some(host) = conservative_exception(line) {
                    report.exceptions += usize::from(entries.insert(format!("!{host}")));
                } else {
                    report.unresolved_exceptions += 1;
                }
            }
        }
    }
    if entries.len() > 50_000 {
        return Err(too_large());
    }
    if report.accepted == 0 {
        return Err(Error::new(Code::UnsupportedContent, "No supported entries"));
    }
    Ok(List {
        report,
        entries: entries.into_iter().collect(),
        format,
    })
}
