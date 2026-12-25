use super::{TotpAction, fetch_local_http, http};
use crate::certmesh::node::approval::Change;
use serde_json::{Value, json};
use std::io::{BufRead, Read};
use zeroize::Zeroizing;

type Error = Box<dyn std::error::Error>;

fn code(reader: impl Read) -> Result<Zeroizing<String>, Error> {
    let mut raw = Zeroizing::new(String::new());
    std::io::BufReader::new(reader.take(9)).read_line(&mut raw)?;
    let digits = raw.trim_end_matches(['\r', '\n']);
    if digits.len() != 6 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err("expected six digits on stdin".into());
    }
    Ok(Zeroizing::new(digits.into()))
}

async fn call(url: &str, path: &str, body: Option<Value>) -> Result<Value, Error> {
    let bytes = body.map(|b| serde_json::to_vec(&b)).transpose()?;
    let method = if bytes.is_some() { "POST" } else { "GET" };
    let response = Zeroizing::new(
        fetch_local_http(url, method, &format!("/v1/certmesh/{path}"), bytes).await?,
    );
    Ok(serde_json::from_slice(&response)?)
}

pub(super) async fn run(url: &str, action: TotpAction) -> Result<(), Error> {
    http::local_endpoint(url).ok_or("approval requires a literal loopback http://address:port")?;
    let mut req = json!({});
    let path = match action {
        TotpAction::Status => {
            let result = call(url, "governance", None).await?;
            println!(
                "totp_enabled = {}",
                result["totp_enabled"]
                    .as_bool()
                    .ok_or("unsupported daemon")?
            );
            return Ok(());
        }
        TotpAction::Begin => {
            let result = call(url, "totp/begin", Some(req)).await?;
            eprintln!("Private enrollment URI. Keep out of recordings and logs.");
            println!(
                "{}",
                result["uri"].as_str().ok_or("missing enrollment URI")?
            );
            return Ok(());
        }
        TotpAction::Confirm => "totp/confirm".to_string(),
        TotpAction::Disable => "totp/disable".to_string(),
        TotpAction::Approve { file } => {
            let change: Change = serde_json::from_reader(std::fs::File::open(file)?.take(65537))?;
            req = serde_json::to_value(change)?;
            let preview = call(url, "totp/preview", Some(req.clone())).await?;
            eprintln!("{}", serde_json::to_string_pretty(&preview)?);
            for key in ["roster_hash", "proposal_hash"] {
                req[key] = json!(preview[key].as_str().ok_or("incomplete proposal")?);
            }
            req.as_object_mut()
                .ok_or("invalid approval request")?
                .remove("action")
                .and_then(|v| v.as_str().map(str::to_owned))
                .ok_or("missing approval action")?
        }
    };
    eprintln!(
        "Enter a fresh six-digit code for {path} (terminal input may echo), or cancel with Ctrl+C."
    );
    let otp = code(std::io::stdin().lock())?;
    req["otp"] = json!(otp.as_str());
    call(url, &path, Some(req)).await?;
    println!("Approved {path}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    #[test]
    fn totp_stdin_preserves_leading_zero_and_argv_rejects_codes() {
        assert_eq!(code("001234\r\n".as_bytes()).unwrap().as_str(), "001234");
        for input in ["1234567", "12", "123456 ", "abc123"] {
            assert!(code(input.as_bytes()).is_err());
        }
        assert!(super::super::Cli::try_parse_from(["koi", "totp", "disable", "123456"]).is_err());
        assert!(
            super::super::Cli::try_parse_from(["koi", "totp", "approve", "change.json"]).is_ok()
        );
    }
}
