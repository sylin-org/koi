//! Assess only link observations visible to this caller.
use koi_wire::{Answer, Coverage};
use serde::Serialize;
use serde_json::Value;
#[derive(Default, Serialize)]
pub(super) struct Peers {
    pub joined: usize,
    pub unreachable: Vec<String>,
    pub unresolved: usize,
    pub unproven: usize,
    pub complete: bool,
}
impl Peers {
    pub fn read(answer: Option<Answer<Value>>) -> Self {
        let Some(Answer {
            value: Value::Array(rows),
            coverage,
            ..
        }) = answer
        else {
            return Self::default();
        };
        let mut result = Self {
            complete: matches!(coverage, Coverage::Available),
            ..Self::default()
        };
        for row in rows {
            let (Some(state), Some(addr), Some(proven)) = (
                row["state"].as_str(),
                row["address"].as_str(),
                row["address_proven"].as_bool(),
            ) else {
                result.complete = false;
                continue;
            };
            if state == "joined" && proven && !addr.is_empty() {
                result.joined += 1;
                continue;
            }
            if addr.is_empty() {
                result.unresolved += 1;
            } else if state == "joined" {
                result.unproven += 1;
            }
            result.unreachable.push(
                row["peer_name"]
                    .as_str()
                    .unwrap_or("unnamed peer")
                    .to_owned(),
            );
        }
        result
    }
    pub fn detail(&self) -> String {
        let mut text = format!(
            "{} verified, {} pending or unreachable ({} without addresses, {} joined without proof)",
            self.joined,
            self.unreachable.len(),
            self.unresolved,
            self.unproven
        );
        if !self.complete {
            text.push_str(
                ". Incomplete observation. Check Operator access and daemon connectivity.",
            );
        }
        if !self.unreachable.is_empty() {
            text.push_str(". Inspect with koi ask links.");
        }
        text
    }
}
