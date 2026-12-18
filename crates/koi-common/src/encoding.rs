pub fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

pub fn hex_decode(input: &str) -> Result<Vec<u8>, String> {
    let input = input.trim();
    if !input.len().is_multiple_of(2) {
        return Err("hex string must have even length".to_string());
    }

    let mut out = Vec::with_capacity(input.len() / 2);
    let bytes = input.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let hi = (bytes[i] as char).to_digit(16);
        let lo = (bytes[i + 1] as char).to_digit(16);
        let Some(hi) = hi else {
            return Err(format!("invalid hex character: {}", bytes[i] as char));
        };
        let Some(lo) = lo else {
            return Err(format!("invalid hex character: {}", bytes[i + 1] as char));
        };
        out.push(((hi << 4) | lo) as u8);
    }
    Ok(out)
}

/// `text` as a PowerShell single-quoted string. PowerShell ends such a
/// string at any of five quote characters, the curly ones too, so each is
/// doubled; doubled, each stands for itself.
pub fn powershell_literal(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('\'');
    for c in text.chars() {
        if matches!(c, '\'' | '\u{2018}' | '\u{2019}' | '\u{201A}' | '\u{201B}') {
            out.push(c);
        }
        out.push(c);
    }
    out.push('\'');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Review: a path with a quote of any kind PowerShell reads, the curly
    /// ones too, reaches PowerShell as itself and runs nothing.
    #[cfg(windows)]
    #[test]
    fn a_path_with_any_quote_reaches_powershell_as_itself() {
        let path = "C:\\Koi\u{2019}; Write-Output INJECTED; \u{2018}x'y\u{201A}\u{201B}\\koi.exe";
        let script = format!(
            "\u{FEFF}[Console]::OutputEncoding = [Text.Encoding]::UTF8; Write-Output {}",
            powershell_literal(path)
        );
        let file = std::env::temp_dir().join(format!(
            "koi-quote-{}-{}.ps1",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::write(&file, script).unwrap();
        let out = std::process::Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
            ])
            .arg(&file)
            .output()
            .unwrap();
        let _ = std::fs::remove_file(&file);
        let said = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "{said}");
        assert_eq!(said.trim_end(), path);
    }
}
