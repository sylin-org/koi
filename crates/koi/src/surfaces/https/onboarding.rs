use super::*;

/// Renders a crisp, zero-dependency inline SVG QR code for `content`.
pub fn render_qr_svg(content: &str) -> Result<String, String> {
    use qrcode::QrCode;
    use qrcode::render::svg;

    let code = QrCode::new(content.as_bytes()).map_err(|e| format!("QR encode failed: {e}"))?;
    let image = code
        .render::<svg::Color<'_>>()
        .min_dimensions(200, 200)
        .quiet_zone(true)
        .dark_color(svg::Color("#0b0f17"))
        .light_color(svg::Color("#ffffff"))
        .build();
    Ok(image)
}

/// Renders a standalone Night-Garden Recovery QR Card SVG designed to be screenshotted
/// onto a phone or saved as a file.
pub fn render_recovery_card_svg(
    space_name: &str,
    suffix: &str,
    qr_payload: &str,
    encrypted: bool,
) -> Result<String, String> {
    use qrcode::QrCode;
    use qrcode::render::svg;

    let code = QrCode::new(qr_payload.as_bytes()).map_err(|e| format!("QR encode failed: {e}"))?;
    let raw_qr = code
        .render::<svg::Color<'_>>()
        .min_dimensions(260, 260)
        .max_dimensions(260, 260)
        .quiet_zone(true)
        .dark_color(svg::Color("#0b0f17"))
        .light_color(svg::Color("#ffffff"))
        .build();
    // Strip the outer XML header if present so we can embed the inner <svg> cleanly.
    let inner_qr = raw_qr.find("<svg").map(|i| &raw_qr[i..]).unwrap_or(&raw_qr);

    let safe_space = xml_escape(space_name);
    let safe_suffix = xml_escape(suffix);
    let badge_text = if encrypted {
        "PASSPHRASE-ENCRYPTED · SCREENSHOT SAFE"
    } else {
        "UNENCRYPTED VAULT TOKEN · KEEP SECRET"
    };
    let badge_color = if encrypted { "#2dd4bf" } else { "#f59e0b" };
    let footer = if encrypted {
        "Scan or paste token + enter your passphrase in Koi Calm Recovery"
    } else {
        "Store in 1Password / Bitwarden or print — anyone with this QR controls the space"
    };

    Ok(format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" width="420" height="520" viewBox="0 0 420 520">
  <rect width="420" height="520" rx="20" fill="#0b0f17" stroke="#223047" stroke-width="2"/>
  <text x="28" y="42" fill="#2dd4bf" font-family="ui-monospace,SFMono-Regular,Consolas,monospace" font-size="11" letter-spacing="2">KOI CERTMESH · ADR-048 RECOVERY CARD</text>
  <text x="28" y="74" fill="#f1f5f9" font-family="system-ui,-apple-system,Segoe UI,sans-serif" font-size="24" font-weight="600">{safe_space}</text>
  <text x="28" y="98" fill="#94a3b8" font-family="ui-monospace,SFMono-Regular,Consolas,monospace" font-size="13">*.{safe_suffix}</text>
  <rect x="28" y="114" width="364" height="26" rx="6" fill="#131c2b" stroke="{badge_color}" stroke-opacity="0.45"/>
  <text x="210" y="131" text-anchor="middle" fill="{badge_color}" font-family="ui-monospace,SFMono-Regular,Consolas,monospace" font-size="10.5" font-weight="600" letter-spacing="1">{badge_text}</text>
  <rect x="70" y="158" width="280" height="280" rx="14" fill="#ffffff"/>
  <g transform="translate(80,168)">{inner_qr}</g>
  <text x="210" y="468" text-anchor="middle" fill="#cbd5e1" font-family="system-ui,-apple-system,Segoe UI,sans-serif" font-size="12">{footer}</text>
  <text x="210" y="492" text-anchor="middle" fill="#64748b" font-family="ui-monospace,SFMono-Regular,Consolas,monospace" font-size="10">PBKDF2-HMAC-SHA256 (210k) + AES-256-GCM · ML-DSA-65 Offline Authority</text>
</svg>"##
    ))
}

/// Renders an Apple Configuration Profile (`.mobileconfig`) installing the space's
/// name-constrained Web Root CA on iOS, iPadOS, and macOS in two taps.
pub fn render_apple_mobileconfig(
    space_name: &str,
    suffix: &str,
    root_cert_pem: &str,
) -> Result<String, String> {
    render_apple_mobileconfig_with_doh(space_name, suffix, root_cert_pem, None, None)
}

/// Renders an Apple Configuration Profile (`.mobileconfig`) installing the space's
/// name-constrained Web Root CA and — when `doh_url` and `lan_ip` are supplied — a
/// scoped `com.apple.dnsSettings.managed` DNS-over-HTTPS payload matching `*.<suffix>`.
pub fn render_apple_mobileconfig_with_doh(
    space_name: &str,
    suffix: &str,
    root_cert_pem: &str,
    doh_url: Option<&str>,
    lan_ip: Option<&str>,
) -> Result<String, String> {
    let der_b64: String = root_cert_pem
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("-----"))
        .collect();
    if der_b64.is_empty() {
        return Err("Web Root PEM does not contain certificate data".to_owned());
    }
    let digest = sha256_hex(root_cert_pem.as_bytes());
    let profile_uuid = deterministic_uuid(&digest, "profile");
    let cert_uuid = deterministic_uuid(&digest, "cert");
    let safe_space = xml_escape(space_name);
    let safe_suffix = xml_escape(suffix);

    let dns_payload = if let (Some(url), Some(ip)) = (doh_url, lan_ip) {
        let dns_uuid = deterministic_uuid(&digest, "dns");
        let safe_url = xml_escape(url);
        let safe_ip = xml_escape(ip);
        format!(
            r#"
    <dict>
      <key>DNSSettings</key>
      <dict>
        <key>DNSProtocol</key>
        <string>HTTPS</string>
        <key>ServerAddresses</key>
        <array>
          <string>{safe_ip}</string>
        </array>
        <key>ServerURL</key>
        <string>{safe_url}</string>
      </dict>
      <key>OnDemandRules</key>
      <array>
        <dict>
          <key>Action</key>
          <string>EvaluateConnection</string>
          <key>ActionParameters</key>
          <array>
            <dict>
              <key>DomainAction</key>
              <string>ConnectIfNeeded</string>
              <key>Domains</key>
              <array>
                <string>{safe_suffix}</string>
              </array>
            </dict>
          </array>
        </dict>
      </array>
      <key>PayloadDescription</key>
      <string>Scoped DNS-over-HTTPS for *.{safe_suffix} via Koi ({safe_space})</string>
      <key>PayloadDisplayName</key>
      <string>Koi Local DNS (*.{safe_suffix})</string>
      <key>PayloadIdentifier</key>
      <string>org.sylin.koi.webroot.{safe_suffix}.dns</string>
      <key>PayloadType</key>
      <string>com.apple.dnsSettings.managed</string>
      <key>PayloadUUID</key>
      <string>{dns_uuid}</string>
      <key>PayloadVersion</key>
      <integer>1</integer>
    </dict>"#
        )
    } else {
        String::new()
    };

    Ok(format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadContent</key>
  <array>
    <dict>
      <key>PayloadCertificateFileName</key>
      <string>koi-{safe_suffix}.crt</string>
      <key>PayloadContent</key>
      <data>{der_b64}</data>
      <key>PayloadDescription</key>
      <string>Name-constrained local Web Root CA for *.{safe_suffix} ({safe_space})</string>
      <key>PayloadDisplayName</key>
      <string>Koi Web Root ({safe_space} · *.{safe_suffix})</string>
      <key>PayloadIdentifier</key>
      <string>org.sylin.koi.webroot.{safe_suffix}.cert</string>
      <key>PayloadType</key>
      <string>com.apple.security.root</string>
      <key>PayloadUUID</key>
      <string>{cert_uuid}</string>
      <key>PayloadVersion</key>
      <integer>1</integer>
    </dict>{dns_payload}
  </array>
  <key>PayloadDescription</key>
  <string>Installs the Koi local Web Root CA strictly name-constrained to *.{safe_suffix}. Never trusts public internet domains.</string>
  <key>PayloadDisplayName</key>
  <string>Koi Local HTTPS ({safe_space} · *.{safe_suffix})</string>
  <key>PayloadIdentifier</key>
  <string>org.sylin.koi.webroot.{safe_suffix}</string>
  <key>PayloadOrganization</key>
  <string>Koi Mesh ({safe_space})</string>
  <key>PayloadRemovalDisallowed</key>
  <false/>
  <key>PayloadType</key>
  <string>Configuration</string>
  <key>PayloadUUID</key>
  <string>{profile_uuid}</string>
  <key>PayloadVersion</key>
  <integer>1</integer>
</dict>
</plist>
"#
    ))
}

/// Builds the complete Phone, Tablet & Router onboarding payload (iOS `.mobileconfig` QR,
/// Android `.crt` QR, and Pi-hole / AdGuard / Unbound split-DNS snippets).
pub fn build_onboarding_qr(info: &HttpsInfoResponse) -> Result<OnboardingQrResponse, String> {
    let space_name = info
        .space_name
        .clone()
        .ok_or_else(|| "no active Certmesh space".to_owned())?;
    let suffix = info
        .suffix
        .clone()
        .ok_or_else(|| "no active space suffix".to_owned())?;
    let lan_ip = info
        .lan_ip
        .clone()
        .ok_or_else(|| "no eligible LAN interface".to_owned())?;
    // Use the Pond HTTP LAN port for initial certificate bootstrap so phones can fetch
    // the Web Root CA profile before they trust HTTPS.
    let pond_port = info
        .pond_port
        .ok_or_else(|| "Pond is not listening on the LAN".to_owned())?;
    let dns_port = 53u16;
    let ios_url = format!("http://{lan_ip}:{pond_port}{APPLE_PROFILE_PATH}");
    let android_url = format!("http://{lan_ip}:{pond_port}{WEB_ROOT_PATH}");
    let ios_qr_svg = render_qr_svg(&ios_url)?;
    let android_qr_svg = render_qr_svg(&android_url)?;

    let pihole_snippet =
        format!("# /etc/dnsmasq.d/99-koi-{suffix}.conf\nserver=/{suffix}/{lan_ip}#{dns_port}");
    let adguard_snippet = format!("[/{suffix}/]{lan_ip}:{dns_port}");
    let unbound_snippet =
        format!("forward-zone:\n  name: \"{suffix}.\"\n  forward-addr: {lan_ip}@{dns_port}");

    Ok(OnboardingQrResponse {
        space_name,
        suffix,
        lan_ip,
        pond_port,
        dns_port,
        ios_url,
        ios_qr_svg,
        android_url,
        android_qr_svg,
        pihole_snippet,
        adguard_snippet,
        unbound_snippet,
    })
}

fn deterministic_uuid(seed_hex: &str, salt: &str) -> String {
    let h = sha256_hex(format!("{seed_hex}:{salt}").as_bytes());
    format!(
        "{}-{}-4{}-a{}-{}",
        &h[0..8],
        &h[8..12],
        &h[13..16],
        &h[17..20],
        &h[20..32]
    )
    .to_ascii_uppercase()
}

fn xml_escape(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}
