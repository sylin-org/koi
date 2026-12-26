//! KOI/2 local IPC syntax only. Accept a member line only after authenticating
//! the daemon on the private IPC channel and checking the expected identities.
use crate::sanitize_dns_label;

pub const MAX_LINE_BYTES: usize = 416;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Preface<'a> {
    Connect {
        name: &'a str,
        target: &'a str,
    },
    Member {
        name: &'a str,
        caller: &'a str,
        target: &'a str,
    },
    Accept {
        service: &'a str,
    },
}

impl<'a> Preface<'a> {
    pub fn parse(line: &'a str) -> Option<Self> {
        if line.len() > MAX_LINE_BYTES {
            return None;
        }
        let mut words = line.strip_prefix("KOI/2 ")?.strip_suffix('\n')?.split(' ');
        let action = words.next()?;
        let name = words.next()?;
        let result = match action {
            "accept" if service_label(name) => Self::Accept { service: name },
            "connect" if valid_name(name) => Self::Connect {
                name,
                target: words.next().filter(|s| valid_key_id(s))?,
            },
            "member" if valid_name(name) => Self::Member {
                name,
                caller: words.next().filter(|s| valid_key_id(s))?,
                target: words.next().filter(|s| valid_key_id(s))?,
            },
            _ => return None,
        };
        words.next().is_none().then_some(result)
    }

    pub fn line(self) -> String {
        match self {
            Self::Connect { name, target } => format!("KOI/2 connect {name} {target}\n"),
            Self::Member {
                name,
                caller,
                target,
            } => format!("KOI/2 member {name} {caller} {target}\n"),
            Self::Accept { service } => format!("KOI/2 accept {service}\n"),
        }
    }
}

fn label(value: &str) -> bool {
    !value.is_empty() && value == sanitize_dns_label(value)
}
pub fn valid_key_id(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn service_label(s: &str) -> bool {
    s != "koi"
        && s.len() <= 63
        && label(s)
        && s.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}
pub fn valid_name(s: &str) -> bool {
    let Some((prefix, rest)) = s.split_once('.') else {
        return false;
    };
    s.len() <= 253 && service_label(prefix) && rest.contains('.') && rest.split('.').all(label)
}

#[cfg(feature = "client")]
mod ipc;
#[cfg(feature = "client")]
pub use ipc::*;
