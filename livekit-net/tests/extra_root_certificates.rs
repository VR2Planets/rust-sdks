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

//! Against a real server whose certificate is signed by a private CA, unknown to
//! the built-in roots. Ignored by default; run with:
//!
//! ```sh
//! LIVEKIT_TEST_PRIVATE_CA_URL=wss://server.internal/rtc \
//! LIVEKIT_TEST_PRIVATE_CA_PEM=/path/to/ca.pem \
//! cargo test -p livekit-net --features native,rustls-tls-native-roots -- --ignored
//! ```

#![cfg(feature = "native")]

use livekit_net::{TransportError, WsClient};

fn server() -> Option<(String, String)> {
    Some((
        std::env::var("LIVEKIT_TEST_PRIVATE_CA_URL").ok()?,
        std::fs::read_to_string(std::env::var("LIVEKIT_TEST_PRIVATE_CA_PEM").ok()?).ok()?,
    ))
}

/// Connects without a token: once TLS succeeds, the server answers the upgrade
/// with an HTTP error, which the transport reports as `TransportError::Http`.
async fn connect(url: &str) -> Result<(), TransportError> {
    let client = livekit_net::testing::native_ws_client();
    client.connect(url.to_string(), Vec::new(), 5_000).await.map(|_| ())
}

#[tokio::test]
#[ignore = "needs a server signed by a private CA"]
async fn a_private_ca_is_trusted_once_added_and_only_then() {
    let Some((url, pem)) = server() else {
        panic!("set LIVEKIT_TEST_PRIVATE_CA_URL and LIVEKIT_TEST_PRIVATE_CA_PEM");
    };

    livekit_net::set_extra_root_certificates(Vec::new());
    match connect(&url).await {
        Err(TransportError::Connection(message)) => {
            assert!(message.to_lowercase().contains("certificate"), "{message}")
        }
        other => panic!("the private CA should be refused by default: {other:?}"),
    }

    livekit_net::set_extra_root_certificates(livekit_net::pem_certificates(&pem));
    match connect(&url).await {
        Ok(()) | Err(TransportError::Http { .. }) => {}
        other => panic!("the private CA should be trusted once added: {other:?}"),
    }

    let https = url.replacen("wss://", "https://", 1).replacen("/rtc", "/", 1);
    let http = livekit_net::testing::native_http_client();
    let response = http.request(livekit_net::HttpMethod::Get, https, Vec::new(), None).await;
    assert!(response.is_ok(), "HTTP through the added CA: {response:?}");

    livekit_net::set_extra_root_certificates(Vec::new());
}
