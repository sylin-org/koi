//! Kept rosters (ADR-048 section 8, plan Phase 6): each roster a member
//! adopted, with the time it adopted it, inside the named limit, so that
//! recovery can show what changed since a chosen date and list a machine
//! again as it was.
//!
//! The limit is the last roster adopted on each UTC day for 365 days and
//! the newest 64. A thief who signs many rosters in a day displaces only
//! that day and the newest 64, so a roster from before the theft stays
//! (L11). The frames live in their own private files, named by roster
//! hash; the journal holds the list, which is written before a file it no
//! longer names is deleted. A file the list does not name is never read.
//!
//! A member shows these only to the holder of a recovery-level key that its
//! current roster names (`crate::recovery`).

use std::{
    io::{self, Read},
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};

use crate::document::{self as doc, Hash, MAX_FRAME};

/// The newest kept rosters, whatever their day.
pub const NEWEST: usize = 64;
/// Days for which the last roster adopted that day is kept.
pub const DAYS: u64 = 365;
pub const MAX_KEPT: usize = NEWEST + DAYS as usize;
/// The most a member sends in one `kept` message: the newest that fit.
pub const MAX_KEPT_BYTES: usize = 32 * 1024 * 1024;
/// The folder, in the state folder, that holds the frames.
pub const FOLDER: &str = "roster-kept";
const DAY_MS: u64 = 24 * 60 * 60 * 1000;

/// One kept roster, as the journal lists it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    /// The roster hash, 64 hex digits; the file's name.
    pub hash: String,
    /// When this member adopted it, by its clock.
    pub adopted_ms: u64,
}

/// What stays of `entries`, oldest adoption first: the newest `NEWEST` and,
/// for each UTC day within `DAYS` of `now_ms`, the last adopted that day.
/// The order is kept.
pub fn select(entries: &[Entry], now_ms: u64) -> Vec<Entry> {
    let today = now_ms / DAY_MS;
    let first_day = today.saturating_sub(DAYS - 1);
    let mut keep = vec![false; entries.len()];
    for k in keep.iter_mut().rev().take(NEWEST) {
        *k = true;
    }
    let mut last_day = None;
    for (i, e) in entries.iter().enumerate().rev() {
        let day = e.adopted_ms / DAY_MS;
        if day >= first_day && day <= today && last_day.is_none_or(|d| day < d) {
            keep[i] = true;
            last_day = Some(day);
        }
    }
    entries
        .iter()
        .zip(keep)
        .filter(|(_, k)| *k)
        .map(|(e, _)| e.clone())
        .collect()
}

fn path(dir: &Path, hash: &str) -> Option<PathBuf> {
    let ok = hash.len() == 64 && hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    ok.then(|| dir.join(FOLDER).join(format!("{hash}.roster")))
}

/// Writes `frame`, whose roster hash is `hash`, as a kept roster.
pub fn write(dir: &Path, hash: &Hash, frame: &[u8]) -> io::Result<()> {
    koi_crypto::private::private_folder(&dir.join(FOLDER))?;
    let p = path(dir, &doc::hex(hash)).expect("hex");
    koi_crypto::private::write_private(&p, frame)
}

/// Reads the kept rosters `entries` names, newest first, up to
/// `MAX_KEPT_BYTES` in all. A file that is missing, too long or not
/// private is skipped: the reader checks each frame anyway.
pub fn read(dir: &Path, entries: &[Entry]) -> Vec<(u64, Vec<u8>)> {
    let mut out = Vec::new();
    let mut total = 0;
    for e in entries.iter().rev() {
        let Some(p) = path(dir, &e.hash) else {
            continue;
        };
        if koi_crypto::private::check_private(&[&p]).is_err() {
            continue;
        }
        let Ok(file) = std::fs::File::open(&p) else {
            continue;
        };
        let mut frame = Vec::new();
        if file
            .take(MAX_FRAME as u64 + 1)
            .read_to_end(&mut frame)
            .is_err()
            || frame.len() > MAX_FRAME
        {
            continue;
        }
        total += 12 + frame.len();
        if total > MAX_KEPT_BYTES {
            break;
        }
        out.push((e.adopted_ms, frame));
    }
    out
}

/// Deletes every kept file `entries` does not name.
pub fn prune(dir: &Path, entries: &[Entry]) {
    let Ok(list) = std::fs::read_dir(dir.join(FOLDER)) else {
        return;
    };
    for f in list.flatten() {
        let name = f.file_name();
        let name = name.to_string_lossy();
        let named = name
            .strip_suffix(".roster")
            .is_some_and(|h| entries.iter().any(|e| e.hash == h));
        if !named {
            let _ = std::fs::remove_file(f.path());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(day: u64, n: u64) -> Entry {
        Entry {
            hash: format!("{day:032x}{n:032x}"),
            adopted_ms: day * DAY_MS + n,
        }
    }

    /// L11: a thief who signs thousands of rosters on the days after the
    /// theft does not push out the last roster of each day before it.
    #[test]
    fn many_rosters_after_a_theft_keep_the_last_roster_of_each_day_before_it() {
        let mut entries: Vec<Entry> = (100..110).map(|d| at(d, 5)).collect();
        let before_theft = entries.last().unwrap().clone();
        for d in 110..113 {
            entries.extend((0..3000).map(|n| at(d, n)));
            entries = select(&entries, d * DAY_MS + 4000);
        }
        assert!(entries.len() <= MAX_KEPT);
        assert!(entries.contains(&before_theft));
        assert!((100..110).all(|d| entries.contains(&at(d, 5))));
        // A year on, the oldest days have gone and the bound holds.
        let later = select(&entries, (109 + DAYS) * DAY_MS);
        assert!(!later.contains(&at(100, 5)));
        assert!(later.contains(&at(110, 2999)));
    }
}
