#[cfg(feature = "tls")]
mod tlstests {
    use std::sync::Arc;

    use rustls::{RootCertStore, pki_types::UnixTime, server::WebPkiClientVerifier};
    use wiremock::tls_certs::{MockServerTlsConfig, MockTlsCertificates};

    #[async_std::test]
    async fn test_tls_basic() {
        let certs = MockTlsCertificates::random();
        let server_params = certs.server_cert.params();

        let mock_server = wiremock::MockServer::builder()
            .start_https(certs.get_server_config())
            .await;
        let uri = mock_server.uri();
        let port = mock_server.address().port();

        assert_eq!(uri, format!("https://127.0.0.1:{}", port));
        assert!(
            server_params
                .extended_key_usages
                .contains(&rcgen::ExtendedKeyUsagePurpose::ServerAuth)
        );
        assert!((server_params.not_after - server_params.not_before).whole_days() <= 31);
    }

    #[async_std::test]
    async fn test_tls_invalid() {
        let certs = MockTlsCertificates::random();

        let mock_server = wiremock::MockServer::builder()
            .start_https(certs.get_server_config())
            .await;
        let uri = mock_server.uri();

        let client = reqwest::Client::builder()
            .use_rustls_tls() // It fails on MacOS with native-tls no mattter what, so use rustls.
            .build()
            .expect("Failed to build HTTP client");

        client
            .get(uri.clone())
            .send()
            .await
            .expect_err("Expected request to fail due to invalid TLS certificate");
    }

    #[async_std::test]
    async fn test_tls_anonymous() {
        let certs = MockTlsCertificates::random();

        let mock_server = wiremock::MockServer::builder()
            .start_https(certs.get_server_config())
            .await;
        let uri = mock_server.uri();

        let reqwest_root_certificate =
            reqwest::Certificate::from_der(certs.get_root_ca_cert().der())
                .expect("Failed to create certificate from DER");
        let client = reqwest::Client::builder()
            .add_root_certificate(reqwest_root_certificate)
            .build()
            .expect("Failed to build HTTP client");

        client
            .get(uri.clone())
            .send()
            .await
            .expect("Failed to send request to the mock server");
    }

    #[async_std::test]
    async fn test_tls_with_client_cert() {
        let certs = MockTlsCertificates::random();

        let mock_server = wiremock::MockServer::builder()
            .start_https(certs.get_server_config())
            .await;
        let uri = mock_server.uri();

        let reqwest_root_certificate =
            reqwest::Certificate::from_der(certs.get_root_ca_cert().der())
                .expect("Failed to create certificate from DER");
        let (client_cert, client_key) = certs.generate_client_cert("johnny@house-of-leaves.test");

        let mut roots = RootCertStore::empty();
        roots
            .add(certs.get_root_ca_cert().der().clone())
            .expect("Failed to add root certificate");
        let verifier = WebPkiClientVerifier::builder(Arc::new(roots))
            .build()
            .expect("Failed to build client certificate verifier");
        verifier
            .verify_client_cert(client_cert.der(), &[], UnixTime::now())
            .expect("Client certificate should chain to the generated root CA");

        let client_cert_pem = client_cert.pem();
        let client_key_pem = client_key.serialize_pem();
        let client_cert =
            reqwest::Identity::from_pem((client_cert_pem + &client_key_pem).as_bytes())
                .expect("Failed to create Identity from PEM");
        let client = reqwest::Client::builder()
            .add_root_certificate(reqwest_root_certificate)
            .identity(client_cert)
            .use_rustls_tls() // It fails on MacOS with native-tls no mattter what, so use rustls.
            .build()
            .expect("Failed to build HTTP client");

        client
            .get(uri.clone())
            .send()
            .await
            .expect("Failed to send request to the mock server");
    }

    #[async_std::test]
    async fn test_tls_from_file() {
        let root_cert_pem = include_bytes!("fixtures/tls/rootCA.crt").to_vec();
        let server_cert_pem = include_bytes!("fixtures/tls/server.crt").to_vec();
        let server_key_pem = include_bytes!("fixtures/tls/server.key").to_vec();
        let server_fullchain_pem = [server_cert_pem, root_cert_pem.clone()].concat();
        let mock_server_tls_config =
            MockServerTlsConfig::from_pem(root_cert_pem, server_fullchain_pem, server_key_pem);

        assert_eq!(mock_server_tls_config.server_cert_chain_der.len(), 2);

        let mock_server = wiremock::MockServer::builder()
            .start_https(mock_server_tls_config)
            .await;
        let uri = mock_server.uri();

        let root_cert = reqwest::Certificate::from_pem(include_bytes!("fixtures/tls/rootCA.crt"))
            .expect("Failed to create certificate from PEM");
        let client = reqwest::Client::builder()
            .add_root_certificate(root_cert)
            .use_rustls_tls() // It fails on MacOS with native-tls no mattter what, so use rustls.
            .build()
            .expect("Failed to build HTTP client");

        client
            .get(uri.clone())
            .send()
            .await
            .expect("Failed to send request to the mock server");
    }
}
