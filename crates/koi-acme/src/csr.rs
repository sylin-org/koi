//! The names a certificate request asks for.

use crate::AcmeError;

/// Check a PEM certificate request's own signature, then return the DNS names
/// it asks for: its subject common names and its DNS alternative names,
/// lowercased, sorted and without duplicates.
pub fn requested_names(csr_pem: &str) -> Result<Vec<String>, AcmeError> {
    use x509_parser::prelude::*;

    // `x509_parser::prelude::*` brings its own `pem` module into scope.
    let parsed = ::pem::parse(csr_pem).map_err(|e| AcmeError::Invalid(e.to_string()))?;
    let (_, csr) = X509CertificationRequest::from_der(parsed.contents())
        .map_err(|e| AcmeError::Invalid(format!("CSR parse: {e}")))?;
    csr.verify_signature()
        .map_err(|e| AcmeError::Invalid(format!("CSR signature: {e}")))?;

    let mut names = Vec::new();
    for cn in csr.certification_request_info.subject.iter_common_name() {
        if let Ok(s) = cn.as_str() {
            names.push(s.to_lowercase());
        }
    }
    if let Some(exts) = csr.requested_extensions() {
        for ext in exts {
            if let ParsedExtension::SubjectAlternativeName(san) = ext {
                for gn in &san.general_names {
                    if let GeneralName::DNSName(dns) = gn {
                        names.push(dns.to_lowercase());
                    }
                }
            }
        }
    }
    names.sort();
    names.dedup();
    Ok(names)
}

/// Whether an authorized name covers a requested name. `*.zone` covers one
/// label in front of `zone`; otherwise the names must be equal, ignoring case
/// and a trailing dot.
pub fn names_match(authorized: &str, requested: &str) -> bool {
    let authorized = authorized.trim_end_matches('.').to_lowercase();
    let requested = requested.trim_end_matches('.').to_lowercase();
    if authorized == requested {
        return true;
    }
    if let Some(base) = authorized.strip_prefix("*.") {
        if let Some(prefix) = requested.strip_suffix(&format!(".{base}")) {
            return !prefix.is_empty() && !prefix.contains('.');
        }
    }
    false
}

/// Wrap DER request bytes as PEM.
pub fn der_to_pem(csr_der: &[u8]) -> String {
    pem::encode(&pem::Pem::new("CERTIFICATE REQUEST", csr_der.to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{CertificateParams, KeyPair};

    fn make_csr(names: &[&str]) -> String {
        let key = KeyPair::generate().unwrap();
        let dns: Vec<String> = names.iter().map(|s| s.to_string()).collect();
        let mut params = CertificateParams::new(dns).unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, names[0]);
        params.serialize_request(&key).unwrap().pem().unwrap()
    }

    #[test]
    fn requested_names_are_the_common_name_and_the_dns_names() {
        let names = requested_names(&make_csr(&["host-a.lan", "extra.lan"])).unwrap();
        assert_eq!(
            names,
            vec!["extra.lan".to_string(), "host-a.lan".to_string()]
        );
    }

    #[test]
    fn a_request_whose_signature_does_not_verify_is_refused() {
        let pem_text = make_csr(&["host-a.lan"]);
        let parsed = ::pem::parse(&pem_text).unwrap();
        let mut der = parsed.contents().to_vec();
        let last = der.len() - 1;
        der[last] ^= 0x01;
        assert!(matches!(
            requested_names(&der_to_pem(&der)),
            Err(AcmeError::Invalid(_))
        ));
    }

    #[test]
    fn names_match_exact() {
        assert!(names_match("grafana.lan", "grafana.lan"));
        assert!(names_match("grafana.lan", "Grafana.LAN."));
        assert!(!names_match("grafana.lan", "evil.lan"));
    }

    #[test]
    fn names_match_wildcard() {
        assert!(names_match("*.lan", "host.lan"));
        assert!(!names_match("*.lan", "a.b.lan"), "wildcard is single-label");
        assert!(!names_match("*.lan", "lan"));
    }
}
