// Copyright 2026 LiveKit, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! TLS configurations that trust [`crate::extra_root_certificates`] on top of the
//! built-in roots. Without extra roots, every function returns `None` and the
//! transport keeps its default configuration.

use crate::TransportError;

/// A reqwest client trusting the extra roots on top of the built-in ones; `None`
/// when there are none.
pub(super) fn http_client_with_extra_roots() -> Result<Option<reqwest::Client>, TransportError> {
    let extra = crate::extra_root_certificates();
    if extra.is_empty() {
        return Ok(None);
    }

    let mut builder = reqwest::Client::builder();
    for der in &extra {
        match reqwest::Certificate::from_der(der) {
            Ok(certificate) => builder = builder.add_root_certificate(certificate),
            Err(e) => log::warn!("skipping an extra root certificate: {e}"),
        }
    }
    builder.build().map(Some).map_err(|e| TransportError::Other(e.to_string()))
}

#[cfg(any(feature = "rustls-tls-native-roots", feature = "rustls-tls-webpki-roots"))]
mod rustls_roots {
    use std::sync::Arc;
    use tokio_rustls::rustls::{self, pki_types::CertificateDer, RootCertStore};

    /// Adds the extra roots to `store`; returns how many were added.
    pub(crate) fn add_extra_roots(store: &mut RootCertStore) -> usize {
        let mut added = 0;
        for der in crate::extra_root_certificates() {
            match store.add(CertificateDer::from(der)) {
                Ok(()) => added += 1,
                Err(e) => log::warn!("skipping an extra root certificate: {e}"),
            }
        }
        added
    }

    /// The built-in roots of the TLS feature, plus the extra ones; `None` when no
    /// extra root is set, so the caller keeps its default configuration.
    pub(crate) fn rustls_config_with_extra_roots() -> Option<Arc<rustls::ClientConfig>> {
        let mut roots = RootCertStore::empty();
        if add_extra_roots(&mut roots) == 0 {
            return None;
        }

        #[cfg(feature = "rustls-tls-webpki-roots")]
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        #[cfg(feature = "rustls-tls-native-roots")]
        roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);

        // ring: the provider of the rest of the transport (see livekit-api's http_client).
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .ok()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Some(Arc::new(config))
    }
}

#[cfg(any(feature = "rustls-tls-native-roots", feature = "rustls-tls-webpki-roots"))]
pub(super) use rustls_roots::{add_extra_roots, rustls_config_with_extra_roots};

#[cfg(test)]
mod tests {
    #[test]
    fn pem_bundle_is_split_into_der_certificates() {
        // Two blocks, wrapped at 64 columns or not, surrounded by text.
        let pem = "intro\n-----BEGIN CERTIFICATE-----\nAAEC\nAw==\n-----END CERTIFICATE-----\n\
                   -----BEGIN CERTIFICATE-----\n/w==\n-----END CERTIFICATE-----\n";
        assert_eq!(crate::pem_certificates(pem), vec![vec![0, 1, 2, 3], vec![255]]);
    }

    #[test]
    fn no_extra_roots_keeps_the_default_configuration() {
        crate::set_extra_root_certificates(Vec::new());
        if std::env::var(crate::EXTRA_CA_CERTS_ENV).is_err() {
            assert!(super::http_client_with_extra_roots().unwrap().is_none());
        }
    }
}
