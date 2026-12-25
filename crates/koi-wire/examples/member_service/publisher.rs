use koi_wire::{
    ClientError, ExposurePolicy, KoiClient, Lifetime, Locality, OfferSpec, ReadinessMode,
    ReadinessReport, ReplaceOffersRequest, endpoint_id_for,
};

pub struct Publisher {
    port: u16,
    instance: Option<String>,
    generation: String,
}

impl Publisher {
    pub fn new(port: u16) -> Self {
        Self {
            port,
            instance: None,
            generation: format!(
                "{}-{port}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_nanos()
            ),
        }
    }

    // True means the session changed. Save the instance only after both writes.
    pub async fn refresh(&mut self, koi: &KoiClient) -> Result<bool, ClientError> {
        let instance = koi.status().await?.instance_id;
        let changed = self.instance.as_ref() != Some(&instance);
        let owner = "example-member";
        let address = "127.0.0.1";
        if changed {
            koi.replace_offers(&ReplaceOffersRequest {
                owner: owner.into(),
                offers: vec![OfferSpec {
                    stable_id: "demo".into(),
                    service_name: "demo".into(),
                    kind: "_http._tcp".into(),
                    generation: self.generation.clone(),
                    host: "localhost".into(),
                    address: address.into(),
                    port: self.port,
                    scheme: "http".into(),
                    project: String::new(),
                    origin: "app".into(),
                    locality: Locality::Loopback,
                    exposure: ExposurePolicy::MeshHttps,
                    network_scope: "loopback".into(),
                    lifetime: Lifetime::Session,
                    lease_ttl_ms: None,
                    readiness: ReadinessMode::Reported,
                }],
            })
            .await?;
        }
        let report = ReadinessReport {
            endpoint_id: endpoint_id_for(owner, "demo", address, self.port),
            generation: self.generation.clone(),
            observer: owner.into(),
            kind: "readiness".into(),
            ok: true,
            detail: "listening".into(),
            ttl_ms: 15_000,
        };
        if let Err(e) = koi.report_readiness(&report).await {
            self.instance = None;
            return Err(e);
        }
        self.instance = Some(instance);
        Ok(changed)
    }
}
