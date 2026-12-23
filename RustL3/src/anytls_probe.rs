use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error, RootCertStore, SignatureScheme};

#[derive(Debug)]
struct InsecureServerCertVerifier {
    supported_schemes: Vec<SignatureScheme>,
}

impl InsecureServerCertVerifier {
    fn new(provider: &rustls::crypto::CryptoProvider) -> Self {
        Self {
            supported_schemes: provider
                .signature_verification_algorithms
                .supported_schemes(),
        }
    }
}

impl ServerCertVerifier for InsecureServerCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported_schemes.clone()
    }
}

/// Builds a `rustls::ClientConfig` backed by the `ring` crypto provider.
/// When `insecure` is `true` (e.g. GLaDOS `insecure=1` nodes), certificate chain
/// verification is skipped while keeping TLS encryption active.
pub fn build_rustls_config(insecure: bool, alpn_protocols: &[&str]) -> Result<Arc<ClientConfig>, rustls::Error> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = if insecure {
        let verifier = Arc::new(InsecureServerCertVerifier::new(&provider));
        ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth()
    } else {
        let mut root_store = RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_root_certificates(root_store)
            .with_no_client_auth()
    };

    config.alpn_protocols = alpn_protocols
        .iter()
        .map(|proto| proto.as_bytes().to_vec())
        .collect();
    Ok(Arc::new(config))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rustls_ring_strict_and_insecure_configs() {
        let strict_cfg = build_rustls_config(false, &["h2", "http/1.1"]).expect("strict tls config");
        assert_eq!(strict_cfg.alpn_protocols.len(), 2);
        let _strict_connector = tokio_rustls::TlsConnector::from(strict_cfg);

        let insecure_cfg = build_rustls_config(true, &["h2", "http/1.1"]).expect("insecure tls config");
        assert_eq!(insecure_cfg.alpn_protocols.len(), 2);
        let _insecure_connector = tokio_rustls::TlsConnector::from(insecure_cfg);
    }

    #[test]
    fn test_repr_c_abi_sizes() {
        assert_eq!(
            std::mem::size_of::<crate::DSVPNL3Result>(),
            2 * std::mem::size_of::<usize>()
        );
        assert_eq!(
            std::mem::size_of::<crate::v4_engine::DSVPNV4Stats>(),
            21 * std::mem::size_of::<u64>()
        );
    }
}
