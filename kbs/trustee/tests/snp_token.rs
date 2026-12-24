// The KBS workflow appends this file to the patched `attestation-service/src/ear_token/broker.rs`.
// The test issues a token for Trustee's own SNP evidence, with the policy and claims path of the image.
// It writes `$TOKEN_OUT.jwt` and `$TOKEN_OUT.pem`, which the `triton machine verify` tests read.
#[cfg(test)]
mod snp_token {
    use super::*;
    use crate::{AS_POLICY_STORAGE_NAMESPACE, TeeClaims, ear_token::TokenSignerConfig, rvps};
    use kbs_types::Tee;
    use key_value_storage::{
        KeyValueStorageType, KvStorageProvider, StorageBackendConfig, StorageProvider as _,
    };
    use verifier::{InitDataHash, ReportData};

    #[tokio::test(flavor = "multi_thread")]
    async fn issue() {
        let out = std::env::var("TOKEN_OUT").expect("TOKEN_OUT");
        let group = EcGroup::from_curve_name(Nid::SECP384R1).unwrap();
        let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
        let key_file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(key_file.path(), key.private_key_to_pem_pkcs8().unwrap()).unwrap();
        let config = EarTokenConfiguration {
            signer: Some(TokenSignerConfig {
                key_path: key_file.path().to_str().unwrap().to_string(),
                cert_url: None,
                cert_path: None,
            }),
            ..Default::default()
        };

        let memory = KeyValueStorageType::Memory;
        let provider = KvStorageProvider::new(StorageBackendConfig {
            storage_type: memory,
            ..Default::default()
        });
        let policies = provider
            .get_or_register_with_type(AS_POLICY_STORAGE_NAMESPACE, memory)
            .await
            .unwrap();
        let broker = EarAttestationTokenBroker::new(config, policies)
            .await
            .unwrap();
        let rvps = rvps::initialize_rvps_client(&Default::default(), provider.clone(), memory)
            .await
            .unwrap();

        let evidence =
            serde_json::from_slice(include_bytes!("../../tests/e2e/evidence.json")).unwrap();
        let claims = verifier::to_verifier(&Tee::Snp, None, provider)
            .await
            .unwrap()
            .evaluate(
                evidence,
                &ReportData::NotProvided,
                &InitDataHash::NotProvided,
            )
            .await
            .unwrap();
        let tee_claims = claims
            .into_iter()
            .map(|(claims, tee_class)| TeeClaims {
                tee: Tee::Snp,
                tee_class,
                claims,
                runtime_data_claims: json!({"tee-pubkey": {"kty": "EC"}}),
                init_data_claims: json!({"triton.machine": "0123456789abcdef", "triton.owner": "acct-1"}),
            })
            .collect();
        let token = broker
            .issue(tee_claims, vec!["default".into()], Some(rvps))
            .await
            .unwrap();
        std::fs::write(format!("{out}.jwt"), token).unwrap();
        std::fs::write(format!("{out}.pem"), key.public_key_to_pem().unwrap()).unwrap();
    }
}
