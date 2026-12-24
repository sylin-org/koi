use super::*;
use serde_json::Value;
use std::fs;
use zeroize::Zeroizing;

#[tokio::test]
async fn sealing_migrates_legacy_before_publication_and_fails_closed() {
    for version in [1, 2] {
        let (tmp, plain) = temp();
        let node = start(Kernel::new(), "keeper", Some(plain.clone()));
        node.found_space(create()).unwrap();
        let id = node.local_key_id();
        node.shutdown().await;
        let path = plain.path(CERTMESH_JOURNAL_FILE);
        let (_, old) = plain
            .read_versioned::<Value>(CERTMESH_JOURNAL_FILE, 1)
            .unwrap()
            .unwrap();
        plain
            .write_versioned(CERTMESH_JOURNAL_FILE, version, &old)
            .unwrap();
        let sealed = Arc::new(
            StateDir::open(tmp.path())
                .unwrap()
                .with_journal_key(Zeroizing::new([33; 32])),
        );
        let kernel = Kernel::new();
        assert_eq!(
            kernel.status().key_sealing,
            Some(koi_wire::KeySealing::FilesystemOnly)
        );
        kernel.attach_state_dir(sealed.clone()).unwrap();
        let node = start(kernel.clone(), "keeper", Some(sealed.clone()));
        assert_eq!(node.local_key_id(), id);
        assert_eq!(
            kernel.status().key_sealing,
            Some(koi_wire::KeySealing::Sealed)
        );
        assert_eq!(
            serde_json::to_value(kernel.status()).unwrap()["key_sealing"],
            "sealed"
        );
        let check = || {
            let bytes = fs::read(&path).unwrap();
            let text = std::str::from_utf8(&bytes).unwrap();
            assert!(
                !text.contains("-----BEGIN")
                    && !text.contains("pkcs8")
                    && !text.contains("local_name")
            );
            for name in ["machine_key_pkcs8_b64", "operator_key_pkcs8_b64"] {
                let b64 = old[name].as_str().unwrap();
                let raw = BASE64.decode(b64).unwrap();
                assert!(!text.contains(b64));
                assert!(!bytes.windows(raw.len()).any(|s| s == raw));
            }
            let v: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(v["schema_version"], 3);
            v["payload"]["nonce"].clone()
        };
        let nonce = check();
        node.trust_network_fingerprint("example".into()).unwrap();
        assert_ne!(nonce, check());
        node.shutdown().await;
        let restored = start(Kernel::new(), "keeper", Some(sealed.clone()));
        assert_eq!(restored.local_key_id(), id);
        assert!(restored.governance_status().has_operator_key);
        assert_eq!(restored.trusted_networks(), ["example"]);
        restored.shutdown().await;

        let reject = |dir: Arc<StateDir>| {
            let prior = fs::read(&path).unwrap();
            let kernel = Kernel::new();
            assert!(
                CertmeshNode::start(loopback_ephemeral(), "keeper", kernel.clone(), Some(dir))
                    .is_err()
            );
            assert!(kernel.store().machines.snapshot().rows.is_empty());
            assert_eq!(fs::read(&path).unwrap(), prior);
        };
        assert!(CertmeshNode::check_unsealed(&plain).is_err());
        reject(plain.clone());
        reject(Arc::new(
            StateDir::open(tmp.path())
                .unwrap()
                .with_journal_key(Zeroizing::new([34; 32])),
        ));
        let (_, mut payload) = plain
            .read_versioned::<Value>(CERTMESH_JOURNAL_FILE, 3)
            .unwrap()
            .unwrap();
        // Recompute the outer checksum. Only the AEAD can reject this edit.
        let mut bytes = BASE64
            .decode(payload["ciphertext"].as_str().unwrap())
            .unwrap();
        bytes[0] ^= 1;
        payload["ciphertext"] = BASE64.encode(bytes).into();
        plain
            .write_versioned(CERTMESH_JOURNAL_FILE, 3, &payload)
            .unwrap();
        reject(sealed);
    }
}
