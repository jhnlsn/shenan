//! Integration tests: full send/receive cycle through an in-process relay.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{SinkExt, StreamExt};
use sha2::{Digest, Sha256};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

use shenan_proto::{channel, payload, ssh, wire};
use shenan_relay::config::RelayConfig;
use shenan_relay::github::GitHubKeyCache;

type WsSink = SplitSink<WebSocketStream<MaybeTlsStream<TcpStream>>, Message>;
type WsStream = SplitStream<WebSocketStream<MaybeTlsStream<TcpStream>>>;

/// Build a test relay config with generous limits.
fn test_config() -> RelayConfig {
    RelayConfig {
        bind: "127.0.0.1:0".to_string(),
        tls_cert: None,
        tls_key: None,
        allow_plaintext: true,
        admission_window: Duration::from_secs(30),
        session_expiry: Duration::from_secs(60),
        max_payload_size: 1024 * 1024,
        rate_limit_auth: 1000,
        log_level: "warn".to_string(),
    }
}

/// Create a GitHubKeyCache pre-populated with test keys (no real HTTP calls).
fn test_cache(users: &[(&str, &SigningKey)]) -> Arc<GitHubKeyCache> {
    let cache = GitHubKeyCache::new(Duration::from_secs(3600));
    for (username, signing_key) in users {
        let vk = signing_key.verifying_key();
        let wire_bytes = ssh::ed25519_to_ssh_wire(&vk.to_bytes());
        let b64 = base64::engine::general_purpose::STANDARD.encode(&wire_bytes);
        let line = format!("ssh-ed25519 {b64} {username}@test");
        let keys = ssh::parse_ed25519_keys_required(&line).unwrap();
        cache.insert(username, keys);
    }
    Arc::new(cache)
}

/// Connect a WebSocket client to the relay and run through the auth handshake.
/// Returns the split (sink, stream) in authenticated state.
async fn connect_and_auth(
    url: &str,
    signing_key: &SigningKey,
    username: &str,
) -> (WsSink, WsStream) {
    let (ws, _) = tokio_tungstenite::connect_async(url).await.unwrap();
    let (mut sink, mut stream) = ws.split();

    // Send hello
    let hello = wire::Message::Hello {
        version: wire::PROTOCOL_VERSION,
        user: username.to_string(),
    };
    sink.send(Message::text(hello.to_json().unwrap()))
        .await
        .unwrap();

    // Receive challenge
    let challenge_text = read_text(&mut stream).await;
    let nonce_hex = match wire::Message::from_json(&challenge_text).unwrap() {
        wire::Message::Challenge {
            nonce,
            pubkey_fingerprints,
        } => {
            assert!(
                !pubkey_fingerprints.is_empty(),
                "challenge should include at least one pubkey fingerprint"
            );
            nonce
        }
        other => panic!("expected challenge, got: {other:?}"),
    };

    // Sign nonce
    let nonce_bytes = hex::decode(&nonce_hex).unwrap();
    let hash = Sha256::digest(&nonce_bytes);
    let signature = signing_key.sign(&hash);

    let auth = wire::Message::Auth {
        signature: base64::engine::general_purpose::STANDARD.encode(signature.to_bytes()),
    };
    sink.send(Message::text(auth.to_json().unwrap()))
        .await
        .unwrap();

    // Wait for authenticated
    let auth_resp = read_text(&mut stream).await;
    match wire::Message::from_json(&auth_resp).unwrap() {
        wire::Message::Authenticated => {}
        other => panic!("expected authenticated, got: {other:?}"),
    }

    (sink, stream)
}

/// Send a channel join message and return the response.
async fn send_channel_join(
    sink: &mut WsSink,
    stream: &mut WsStream,
    signing_key: &SigningKey,
    sender_pub: &ed25519_dalek::VerifyingKey,
    recipient_pub: &ed25519_dalek::VerifyingKey,
    window: u64,
) -> wire::Message {
    let token = channel::derive_token(signing_key, sender_pub, recipient_pub, window);
    let proof = channel::sign_token(signing_key, &token);
    let my_pub_wire = ssh::ed25519_to_ssh_wire(&signing_key.verifying_key().to_bytes());

    let channel_msg = wire::Message::Channel {
        token: hex::encode(*token),
        proof: base64::engine::general_purpose::STANDARD.encode(proof.to_bytes()),
        pubkey: base64::engine::general_purpose::STANDARD.encode(&my_pub_wire),
    };

    sink.send(Message::text(channel_msg.to_json().unwrap()))
        .await
        .unwrap();

    let resp = read_text(stream).await;
    wire::Message::from_json(&resp).unwrap()
}

async fn read_text(stream: &mut WsStream) -> String {
    loop {
        match stream.next().await {
            Some(Ok(Message::Text(t))) => return t.to_string(),
            Some(Ok(Message::Ping(_))) | Some(Ok(Message::Pong(_))) => continue,
            Some(Ok(Message::Close(_))) => panic!("connection closed unexpectedly"),
            Some(Ok(other)) => panic!("expected text, got: {other:?}"),
            Some(Err(e)) => panic!("ws error: {e}"),
            None => panic!("stream ended"),
        }
    }
}

async fn read_binary(stream: &mut WsStream) -> Vec<u8> {
    loop {
        match stream.next().await {
            Some(Ok(Message::Binary(data))) => return data.to_vec(),
            Some(Ok(Message::Ping(_))) | Some(Ok(Message::Pong(_))) => continue,
            Some(Ok(Message::Close(_))) => panic!("connection closed unexpectedly"),
            Some(Ok(other)) => panic!("expected binary, got: {other:?}"),
            Some(Err(e)) => panic!("ws error: {e}"),
            None => panic!("stream ended"),
        }
    }
}

// ── Tests ──

#[tokio::test]
async fn full_send_receive_cycle() {
    // Generate test keypairs
    let alice_key = SigningKey::generate(&mut rand::rng());
    let bob_key = SigningKey::generate(&mut rand::rng());

    let alice_pub = alice_key.verifying_key();
    let bob_pub = bob_key.verifying_key();

    // Start relay with pre-populated cache
    let cache = test_cache(&[("alice", &alice_key), ("bob", &bob_key)]);
    let (addr, _handle) = shenan_relay::server::run_test(test_config(), cache)
        .await
        .unwrap();
    let url = format!("ws://{addr}");

    // Build encrypted payload (alice → bob)
    let mut secrets = BTreeMap::new();
    secrets.insert("API_KEY".to_string(), "sk-secret-123".to_string());
    secrets.insert(
        "DB_URL".to_string(),
        "postgres://localhost/mydb".to_string(),
    );

    let sender_fingerprint = {
        let wire = ssh::ed25519_to_ssh_wire(&alice_pub.to_bytes());
        let hash = Sha256::digest(&wire);
        let b64 = base64::engine::general_purpose::STANDARD.encode(hash);
        format!("SHA256:{}", b64.trim_end_matches('='))
    };

    let payload_obj = payload::Payload::new(secrets.clone(), sender_fingerprint);
    let encrypted = payload::encrypt(&payload_obj, &bob_pub).unwrap();

    let window = channel::current_window();

    // Connect and authenticate both parties
    let (mut alice_sink, mut alice_stream) = connect_and_auth(&url, &alice_key, "alice").await;
    let (mut bob_sink, mut bob_stream) = connect_and_auth(&url, &bob_key, "bob").await;

    // Alice joins channel first (sender) — alice is sender, bob is recipient
    let alice_resp = send_channel_join(
        &mut alice_sink,
        &mut alice_stream,
        &alice_key,
        &alice_pub,
        &bob_pub,
        window,
    )
    .await;

    match alice_resp {
        wire::Message::Waiting { .. } => {} // expected: first arrival waits
        other => panic!("expected waiting, got: {other:?}"),
    }

    // Bob joins channel (receiver)
    let bob_resp = send_channel_join(
        &mut bob_sink,
        &mut bob_stream,
        &bob_key,
        &alice_pub,
        &bob_pub,
        window,
    )
    .await;

    match bob_resp {
        wire::Message::Connected => {} // expected: second arrival triggers pipe
        other => panic!("expected connected, got: {other:?}"),
    }

    // Alice should also get connected
    let alice_connected = read_text(&mut alice_stream).await;
    match wire::Message::from_json(&alice_connected).unwrap() {
        wire::Message::Connected => {}
        other => panic!("expected connected for alice, got: {other:?}"),
    }

    // Alice sends encrypted payload
    alice_sink
        .send(Message::binary(encrypted.clone()))
        .await
        .unwrap();

    // Bob receives the binary payload
    let received_data = read_binary(&mut bob_stream).await;
    assert_eq!(
        received_data, encrypted,
        "payload should arrive byte-for-byte identical"
    );

    // Bob sends received ACK
    let ack = wire::Message::Received;
    bob_sink
        .send(Message::text(ack.to_json().unwrap()))
        .await
        .unwrap();

    // Alice receives ACK
    let alice_ack = read_text(&mut alice_stream).await;
    match wire::Message::from_json(&alice_ack).unwrap() {
        wire::Message::Received => {}
        other => panic!("expected received ack, got: {other:?}"),
    }

    // Decrypt and verify the payload
    let decrypted = payload::decrypt(&received_data, &bob_key).unwrap();
    assert_eq!(decrypted.secrets, secrets);
    assert_eq!(decrypted.version, 1);
}

#[tokio::test]
async fn wrong_version_rejected() {
    let alice_key = SigningKey::generate(&mut rand::rng());
    let cache = test_cache(&[("alice", &alice_key)]);
    let (addr, _handle) = shenan_relay::server::run_test(test_config(), cache)
        .await
        .unwrap();
    let url = format!("ws://{addr}");

    let (ws, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
    let (mut sink, mut stream) = ws.split();

    // Send hello with wrong version
    let hello = wire::Message::Hello {
        version: 99,
        user: "alice".to_string(),
    };
    sink.send(Message::text(hello.to_json().unwrap()))
        .await
        .unwrap();

    let resp = read_text(&mut stream).await;
    match wire::Message::from_json(&resp).unwrap() {
        wire::Message::Error { code, .. } => {
            assert_eq!(code, wire::error_codes::UNSUPPORTED_VERSION);
        }
        other => panic!("expected error, got: {other:?}"),
    }
}

#[tokio::test]
async fn auth_with_wrong_key_rejected() {
    let alice_key = SigningKey::generate(&mut rand::rng());
    let imposter_key = SigningKey::generate(&mut rand::rng());

    // Cache has alice's real key
    let cache = test_cache(&[("alice", &alice_key)]);
    let (addr, _handle) = shenan_relay::server::run_test(test_config(), cache)
        .await
        .unwrap();
    let url = format!("ws://{addr}");

    let (ws, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
    let (mut sink, mut stream) = ws.split();

    // Send hello as alice
    let hello = wire::Message::Hello {
        version: wire::PROTOCOL_VERSION,
        user: "alice".to_string(),
    };
    sink.send(Message::text(hello.to_json().unwrap()))
        .await
        .unwrap();

    // Get challenge
    let challenge_text = read_text(&mut stream).await;
    let nonce_hex = match wire::Message::from_json(&challenge_text).unwrap() {
        wire::Message::Challenge { nonce, .. } => nonce,
        other => panic!("expected challenge, got: {other:?}"),
    };

    // Sign with imposter's key (wrong key)
    let nonce_bytes = hex::decode(&nonce_hex).unwrap();
    let hash = Sha256::digest(&nonce_bytes);
    let signature = imposter_key.sign(&hash);

    let auth = wire::Message::Auth {
        signature: base64::engine::general_purpose::STANDARD.encode(signature.to_bytes()),
    };
    sink.send(Message::text(auth.to_json().unwrap()))
        .await
        .unwrap();

    let resp = read_text(&mut stream).await;
    match wire::Message::from_json(&resp).unwrap() {
        wire::Message::Error { code, .. } => {
            assert_eq!(code, wire::error_codes::AUTH_FAILED);
        }
        other => panic!("expected auth error, got: {other:?}"),
    }
}

#[tokio::test]
async fn same_pubkey_both_sides_allowed() {
    // Alice sends to herself (self-send)
    let alice_key = SigningKey::generate(&mut rand::rng());
    let alice_pub = alice_key.verifying_key();

    let cache = test_cache(&[("alice", &alice_key), ("alice2", &alice_key)]);
    let (addr, _handle) = shenan_relay::server::run_test(test_config(), cache)
        .await
        .unwrap();
    let url = format!("ws://{addr}");

    let window = channel::current_window();

    // Connect two sessions with same key
    let (mut sink_a, mut stream_a) = connect_and_auth(&url, &alice_key, "alice").await;
    let (mut sink_b, mut stream_b) = connect_and_auth(&url, &alice_key, "alice2").await;

    // First joins channel
    let resp_a = send_channel_join(
        &mut sink_a,
        &mut stream_a,
        &alice_key,
        &alice_pub,
        &alice_pub,
        window,
    )
    .await;
    assert!(matches!(resp_a, wire::Message::Waiting { .. }));

    // Second joins with same pubkey — should now be accepted (self-send)
    let token = channel::derive_token(&alice_key, &alice_pub, &alice_pub, window);
    let proof = channel::sign_token(&alice_key, &token);
    let my_pub_wire = ssh::ed25519_to_ssh_wire(&alice_key.verifying_key().to_bytes());

    let channel_msg = wire::Message::Channel {
        token: hex::encode(*token),
        proof: base64::engine::general_purpose::STANDARD.encode(proof.to_bytes()),
        pubkey: base64::engine::general_purpose::STANDARD.encode(&my_pub_wire),
    };
    sink_b
        .send(Message::text(channel_msg.to_json().unwrap()))
        .await
        .unwrap();

    let resp = read_text(&mut stream_b).await;
    match wire::Message::from_json(&resp).unwrap() {
        wire::Message::Connected => {}
        other => panic!("expected Connected for same-pubkey self-send, got: {other:?}"),
    }
}

#[tokio::test]
async fn payload_too_large_rejected() {
    let alice_key = SigningKey::generate(&mut rand::rng());
    let bob_key = SigningKey::generate(&mut rand::rng());
    let alice_pub = alice_key.verifying_key();
    let bob_pub = bob_key.verifying_key();

    let cache = test_cache(&[("alice", &alice_key), ("bob", &bob_key)]);

    // Config with tiny max payload
    let mut config = test_config();
    config.max_payload_size = 64;

    let (addr, _handle) = shenan_relay::server::run_test(config, cache).await.unwrap();
    let url = format!("ws://{addr}");

    let window = channel::current_window();

    let (mut alice_sink, mut alice_stream) = connect_and_auth(&url, &alice_key, "alice").await;
    let (mut bob_sink, mut bob_stream) = connect_and_auth(&url, &bob_key, "bob").await;

    // Alice joins first
    let _ = send_channel_join(
        &mut alice_sink,
        &mut alice_stream,
        &alice_key,
        &alice_pub,
        &bob_pub,
        window,
    )
    .await;

    // Bob joins — both get connected
    let _ = send_channel_join(
        &mut bob_sink,
        &mut bob_stream,
        &bob_key,
        &alice_pub,
        &bob_pub,
        window,
    )
    .await;

    // Read alice's connected message
    let _ = read_text(&mut alice_stream).await;

    // Alice sends oversized payload
    let big_payload = vec![0u8; 128];
    alice_sink.send(Message::binary(big_payload)).await.unwrap();

    let resp = read_text(&mut alice_stream).await;
    match wire::Message::from_json(&resp).unwrap() {
        wire::Message::Error { code, .. } => {
            assert_eq!(code, wire::error_codes::PAYLOAD_TOO_LARGE);
        }
        other => panic!("expected payload_too_large, got: {other:?}"),
    }
}

#[tokio::test]
async fn payload_too_large_closes_peer_socket() {
    let alice_key = SigningKey::generate(&mut rand::rng());
    let bob_key = SigningKey::generate(&mut rand::rng());
    let alice_pub = alice_key.verifying_key();
    let bob_pub = bob_key.verifying_key();

    let cache = test_cache(&[("alice", &alice_key), ("bob", &bob_key)]);

    let mut config = test_config();
    config.max_payload_size = 64;

    let (addr, _handle) = shenan_relay::server::run_test(config, cache).await.unwrap();
    let url = format!("ws://{addr}");

    let window = channel::current_window();

    let (mut alice_sink, mut alice_stream) = connect_and_auth(&url, &alice_key, "alice").await;
    let (mut bob_sink, mut bob_stream) = connect_and_auth(&url, &bob_key, "bob").await;

    let _ = send_channel_join(
        &mut alice_sink,
        &mut alice_stream,
        &alice_key,
        &alice_pub,
        &bob_pub,
        window,
    )
    .await;
    let _ = send_channel_join(
        &mut bob_sink,
        &mut bob_stream,
        &bob_key,
        &alice_pub,
        &bob_pub,
        window,
    )
    .await;
    let _ = read_text(&mut alice_stream).await;

    alice_sink
        .send(Message::binary(vec![0u8; 128]))
        .await
        .unwrap();

    let alice_resp = read_text(&mut alice_stream).await;
    match wire::Message::from_json(&alice_resp).unwrap() {
        wire::Message::Error { code, .. } => {
            assert_eq!(code, wire::error_codes::PAYLOAD_TOO_LARGE);
        }
        other => panic!("expected payload_too_large, got: {other:?}"),
    }

    let bob_msg = tokio::time::timeout(Duration::from_millis(100), bob_stream.next())
        .await
        .expect("peer socket should be closed promptly after payload limit is exceeded");
    assert!(
        matches!(bob_msg, Some(Ok(Message::Close(_)))),
        "expected peer close frame, got {bob_msg:?}"
    );
}

#[tokio::test]
async fn malformed_json_rejected() {
    let alice_key = SigningKey::generate(&mut rand::rng());
    let cache = test_cache(&[("alice", &alice_key)]);
    let (addr, _handle) = shenan_relay::server::run_test(test_config(), cache)
        .await
        .unwrap();
    let url = format!("ws://{addr}");

    let (ws, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
    let (mut sink, mut stream) = ws.split();

    sink.send(Message::text("{not-json")).await.unwrap();

    let resp = read_text(&mut stream).await;
    match wire::Message::from_json(&resp).unwrap() {
        wire::Message::Error { code, message } => {
            assert_eq!(code, wire::error_codes::INTERNAL_ERROR);
            assert_eq!(message.as_deref(), Some("invalid message format"));
        }
        other => panic!("expected internal_error, got: {other:?}"),
    }
}

#[tokio::test]
async fn channel_before_auth_rejected() {
    let alice_key = SigningKey::generate(&mut rand::rng());
    let cache = test_cache(&[("alice", &alice_key)]);
    let (addr, _handle) = shenan_relay::server::run_test(test_config(), cache)
        .await
        .unwrap();
    let url = format!("ws://{addr}");

    let (ws, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
    let (mut sink, mut stream) = ws.split();

    let msg = wire::Message::Channel {
        token: "00".repeat(32),
        proof: "ZmFrZQ==".into(),
        pubkey: "ZmFrZQ==".into(),
    };
    sink.send(Message::text(msg.to_json().unwrap()))
        .await
        .unwrap();

    let resp = read_text(&mut stream).await;
    match wire::Message::from_json(&resp).unwrap() {
        wire::Message::Error { code, message } => {
            assert_eq!(code, wire::error_codes::AUTH_FAILED);
            assert_eq!(message.as_deref(), Some("unexpected message"));
        }
        other => panic!("expected auth_failed, got: {other:?}"),
    }
}

#[tokio::test]
async fn auth_before_hello_rejected() {
    let alice_key = SigningKey::generate(&mut rand::rng());
    let cache = test_cache(&[("alice", &alice_key)]);
    let (addr, _handle) = shenan_relay::server::run_test(test_config(), cache)
        .await
        .unwrap();
    let url = format!("ws://{addr}");

    let (ws, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
    let (mut sink, mut stream) = ws.split();

    let msg = wire::Message::Auth {
        signature: base64::engine::general_purpose::STANDARD.encode([0u8; 64]),
    };
    sink.send(Message::text(msg.to_json().unwrap()))
        .await
        .unwrap();

    let resp = read_text(&mut stream).await;
    match wire::Message::from_json(&resp).unwrap() {
        wire::Message::Error { code, message } => {
            assert_eq!(code, wire::error_codes::AUTH_FAILED);
            assert_eq!(message.as_deref(), Some("unexpected message"));
        }
        other => panic!("expected auth_failed, got: {other:?}"),
    }
}

#[tokio::test]
async fn invalid_auth_signature_base64_rejected() {
    let alice_key = SigningKey::generate(&mut rand::rng());
    let cache = test_cache(&[("alice", &alice_key)]);
    let (addr, _handle) = shenan_relay::server::run_test(test_config(), cache)
        .await
        .unwrap();
    let url = format!("ws://{addr}");

    let (ws, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
    let (mut sink, mut stream) = ws.split();

    let hello = wire::Message::Hello {
        version: wire::PROTOCOL_VERSION,
        user: "alice".to_string(),
    };
    sink.send(Message::text(hello.to_json().unwrap()))
        .await
        .unwrap();
    let _ = read_text(&mut stream).await; // challenge

    let msg = wire::Message::Auth {
        signature: "%%%not-base64%%%".to_string(),
    };
    sink.send(Message::text(msg.to_json().unwrap()))
        .await
        .unwrap();

    let resp = read_text(&mut stream).await;
    match wire::Message::from_json(&resp).unwrap() {
        wire::Message::Error { code, .. } => assert_eq!(code, wire::error_codes::AUTH_FAILED),
        other => panic!("expected auth_failed, got: {other:?}"),
    }
}

#[tokio::test]
async fn invalid_channel_fields_rejected() {
    let alice_key = SigningKey::generate(&mut rand::rng());
    let bob_key = SigningKey::generate(&mut rand::rng());
    let alice_pub = alice_key.verifying_key();
    let bob_pub = bob_key.verifying_key();

    let cache = test_cache(&[("alice", &alice_key), ("bob", &bob_key)]);
    let (addr, _handle) = shenan_relay::server::run_test(test_config(), cache)
        .await
        .unwrap();
    let url = format!("ws://{addr}");

    let window = channel::current_window();
    let token = channel::derive_token(&alice_key, &alice_pub, &bob_pub, window);
    let proof = channel::sign_token(&alice_key, &token);

    // Invalid token
    let (mut sink, mut stream) = connect_and_auth(&url, &alice_key, "alice").await;
    let bad_token_msg = wire::Message::Channel {
        token: "deadbeef".to_string(),
        proof: base64::engine::general_purpose::STANDARD.encode(proof.to_bytes()),
        pubkey: base64::engine::general_purpose::STANDARD
            .encode(ssh::ed25519_to_ssh_wire(&alice_pub.to_bytes())),
    };
    sink.send(Message::text(bad_token_msg.to_json().unwrap()))
        .await
        .unwrap();
    let resp = read_text(&mut stream).await;
    match wire::Message::from_json(&resp).unwrap() {
        wire::Message::Error { code, message } => {
            assert_eq!(code, wire::error_codes::AUTH_FAILED);
            assert_eq!(message.as_deref(), Some("invalid token"));
        }
        other => panic!("expected invalid token error, got: {other:?}"),
    }

    // Invalid proof
    let (mut sink, mut stream) = connect_and_auth(&url, &alice_key, "alice").await;
    let bad_proof_msg = wire::Message::Channel {
        token: hex::encode(*token),
        proof: "***bad***".to_string(),
        pubkey: base64::engine::general_purpose::STANDARD
            .encode(ssh::ed25519_to_ssh_wire(&alice_pub.to_bytes())),
    };
    sink.send(Message::text(bad_proof_msg.to_json().unwrap()))
        .await
        .unwrap();
    let resp = read_text(&mut stream).await;
    match wire::Message::from_json(&resp).unwrap() {
        wire::Message::Error { code, message } => {
            assert_eq!(code, wire::error_codes::AUTH_FAILED);
            assert_eq!(message.as_deref(), Some("invalid proof"));
        }
        other => panic!("expected invalid proof error, got: {other:?}"),
    }

    // Invalid pubkey
    let (mut sink, mut stream) = connect_and_auth(&url, &alice_key, "alice").await;
    let bad_pubkey_msg = wire::Message::Channel {
        token: hex::encode(*token),
        proof: base64::engine::general_purpose::STANDARD.encode(proof.to_bytes()),
        pubkey: "%%%bad%%%".to_string(),
    };
    sink.send(Message::text(bad_pubkey_msg.to_json().unwrap()))
        .await
        .unwrap();
    let resp = read_text(&mut stream).await;
    match wire::Message::from_json(&resp).unwrap() {
        wire::Message::Error { code, message } => {
            assert_eq!(code, wire::error_codes::AUTH_FAILED);
            assert_eq!(message.as_deref(), Some("invalid pubkey"));
        }
        other => panic!("expected invalid pubkey error, got: {other:?}"),
    }
}

#[tokio::test]
async fn raw_32_byte_pubkey_channel_join_works() {
    let alice_key = SigningKey::generate(&mut rand::rng());
    let bob_key = SigningKey::generate(&mut rand::rng());
    let alice_pub = alice_key.verifying_key();
    let bob_pub = bob_key.verifying_key();

    let cache = test_cache(&[("alice", &alice_key), ("bob", &bob_key)]);
    let (addr, _handle) = shenan_relay::server::run_test(test_config(), cache)
        .await
        .unwrap();
    let url = format!("ws://{addr}");

    let window = channel::current_window();

    let (mut alice_sink, mut alice_stream) = connect_and_auth(&url, &alice_key, "alice").await;
    let (mut bob_sink, mut bob_stream) = connect_and_auth(&url, &bob_key, "bob").await;

    let alice_token = channel::derive_token(&alice_key, &alice_pub, &bob_pub, window);
    let alice_proof = channel::sign_token(&alice_key, &alice_token);
    let alice_join = wire::Message::Channel {
        token: hex::encode(*alice_token),
        proof: base64::engine::general_purpose::STANDARD.encode(alice_proof.to_bytes()),
        pubkey: base64::engine::general_purpose::STANDARD.encode(alice_pub.to_bytes()),
    };
    alice_sink
        .send(Message::text(alice_join.to_json().unwrap()))
        .await
        .unwrap();
    let alice_resp = read_text(&mut alice_stream).await;
    assert!(matches!(
        wire::Message::from_json(&alice_resp).unwrap(),
        wire::Message::Waiting { .. }
    ));

    let bob_token = channel::derive_token(&bob_key, &alice_pub, &bob_pub, window);
    let bob_proof = channel::sign_token(&bob_key, &bob_token);
    let bob_join = wire::Message::Channel {
        token: hex::encode(*bob_token),
        proof: base64::engine::general_purpose::STANDARD.encode(bob_proof.to_bytes()),
        pubkey: base64::engine::general_purpose::STANDARD.encode(bob_pub.to_bytes()),
    };
    bob_sink
        .send(Message::text(bob_join.to_json().unwrap()))
        .await
        .unwrap();

    let bob_resp = read_text(&mut bob_stream).await;
    let alice_connected = read_text(&mut alice_stream).await;
    assert!(matches!(
        wire::Message::from_json(&bob_resp).unwrap(),
        wire::Message::Connected
    ));
    assert!(matches!(
        wire::Message::from_json(&alice_connected).unwrap(),
        wire::Message::Connected
    ));
}

#[tokio::test]
async fn rate_limit_enforced_per_ip() {
    let alice_key = SigningKey::generate(&mut rand::rng());
    let cache = test_cache(&[("alice", &alice_key)]);
    let mut config = test_config();
    config.rate_limit_auth = 1;
    let (addr, _handle) = shenan_relay::server::run_test(config, cache).await.unwrap();
    let url = format!("ws://{addr}");

    let (ws1, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
    let (mut sink1, mut stream1) = ws1.split();
    let hello = wire::Message::Hello {
        version: wire::PROTOCOL_VERSION,
        user: "alice".to_string(),
    };
    sink1
        .send(Message::text(hello.to_json().unwrap()))
        .await
        .unwrap();
    let first = read_text(&mut stream1).await;
    assert!(matches!(
        wire::Message::from_json(&first).unwrap(),
        wire::Message::Challenge { .. }
    ));

    let (ws2, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
    let (mut sink2, mut stream2) = ws2.split();
    sink2
        .send(Message::text(hello.to_json().unwrap()))
        .await
        .unwrap();
    let second = read_text(&mut stream2).await;
    match wire::Message::from_json(&second).unwrap() {
        wire::Message::Error { code, .. } => assert_eq!(code, wire::error_codes::RATE_LIMITED),
        other => panic!("expected rate_limited, got: {other:?}"),
    }
}

#[tokio::test]
async fn session_expiry_blocks_channel_join() {
    let alice_key = SigningKey::generate(&mut rand::rng());
    let bob_key = SigningKey::generate(&mut rand::rng());
    let alice_pub = alice_key.verifying_key();
    let bob_pub = bob_key.verifying_key();

    let cache = test_cache(&[("alice", &alice_key), ("bob", &bob_key)]);
    let mut config = test_config();
    config.session_expiry = Duration::from_millis(10);
    let (addr, _handle) = shenan_relay::server::run_test(config, cache).await.unwrap();
    let url = format!("ws://{addr}");

    let (mut sink, mut stream) = connect_and_auth(&url, &alice_key, "alice").await;
    tokio::time::sleep(Duration::from_millis(30)).await;

    let window = channel::current_window();
    let token = channel::derive_token(&alice_key, &alice_pub, &bob_pub, window);
    let proof = channel::sign_token(&alice_key, &token);
    let msg = wire::Message::Channel {
        token: hex::encode(*token),
        proof: base64::engine::general_purpose::STANDARD.encode(proof.to_bytes()),
        pubkey: base64::engine::general_purpose::STANDARD
            .encode(ssh::ed25519_to_ssh_wire(&alice_pub.to_bytes())),
    };
    sink.send(Message::text(msg.to_json().unwrap()))
        .await
        .unwrap();

    let resp = read_text(&mut stream).await;
    match wire::Message::from_json(&resp).unwrap() {
        wire::Message::Error { code, message } => {
            assert_eq!(code, wire::error_codes::AUTH_FAILED);
            assert_eq!(message.as_deref(), Some("session expired"));
        }
        other => panic!("expected session expired error, got: {other:?}"),
    }
}

#[tokio::test]
async fn first_party_disconnect_removes_pending_channel() {
    let alice_key = SigningKey::generate(&mut rand::rng());
    let bob_key = SigningKey::generate(&mut rand::rng());
    let alice_pub = alice_key.verifying_key();
    let bob_pub = bob_key.verifying_key();

    let cache = test_cache(&[("alice", &alice_key), ("bob", &bob_key)]);
    let (addr, _handle) = shenan_relay::server::run_test(test_config(), cache)
        .await
        .unwrap();
    let url = format!("ws://{addr}");

    let window = channel::current_window();

    let (mut alice_sink, mut alice_stream) = connect_and_auth(&url, &alice_key, "alice").await;
    let alice_resp = send_channel_join(
        &mut alice_sink,
        &mut alice_stream,
        &alice_key,
        &alice_pub,
        &bob_pub,
        window,
    )
    .await;
    assert!(matches!(alice_resp, wire::Message::Waiting { .. }));

    alice_sink.send(Message::Close(None)).await.unwrap();
    drop(alice_sink);
    drop(alice_stream);
    tokio::time::sleep(Duration::from_millis(20)).await;

    let (mut bob_sink, mut bob_stream) = connect_and_auth(&url, &bob_key, "bob").await;
    let bob_resp = send_channel_join(
        &mut bob_sink,
        &mut bob_stream,
        &bob_key,
        &alice_pub,
        &bob_pub,
        window,
    )
    .await;

    assert!(
        matches!(bob_resp, wire::Message::Waiting { .. }),
        "bob should become the first waiter after alice disconnects, got {bob_resp:?}"
    );
}

#[tokio::test]
async fn invalid_second_arrival_drops_both_connections() {
    let alice_key = SigningKey::generate(&mut rand::rng());
    let bob_key = SigningKey::generate(&mut rand::rng());
    let imposter_key = SigningKey::generate(&mut rand::rng());
    let alice_pub = alice_key.verifying_key();
    let bob_pub = bob_key.verifying_key();

    let cache = test_cache(&[("alice", &alice_key), ("bob", &bob_key)]);
    let (addr, _handle) = shenan_relay::server::run_test(test_config(), cache)
        .await
        .unwrap();
    let url = format!("ws://{addr}");

    let window = channel::current_window();

    let (mut alice_sink, mut alice_stream) = connect_and_auth(&url, &alice_key, "alice").await;
    let alice_resp = send_channel_join(
        &mut alice_sink,
        &mut alice_stream,
        &alice_key,
        &alice_pub,
        &bob_pub,
        window,
    )
    .await;
    assert!(matches!(alice_resp, wire::Message::Waiting { .. }));

    let (mut bob_sink, mut bob_stream) = connect_and_auth(&url, &bob_key, "bob").await;
    let token = channel::derive_token(&bob_key, &alice_pub, &bob_pub, window);
    let invalid_proof = channel::sign_token(&imposter_key, &token);
    let bob_pub_wire = ssh::ed25519_to_ssh_wire(&bob_pub.to_bytes());
    let bad_join = wire::Message::Channel {
        token: hex::encode(*token),
        proof: base64::engine::general_purpose::STANDARD.encode(invalid_proof.to_bytes()),
        pubkey: base64::engine::general_purpose::STANDARD.encode(&bob_pub_wire),
    };
    bob_sink
        .send(Message::text(bad_join.to_json().unwrap()))
        .await
        .unwrap();

    let bob_resp = read_text(&mut bob_stream).await;
    match wire::Message::from_json(&bob_resp).unwrap() {
        wire::Message::Error { code, .. } => assert_eq!(code, wire::error_codes::AUTH_FAILED),
        other => panic!("expected auth_failed for invalid second arrival, got {other:?}"),
    }

    let alice_resp = tokio::time::timeout(Duration::from_millis(100), read_text(&mut alice_stream))
        .await
        .expect("first waiter should receive a terminal error after invalid second arrival");
    match wire::Message::from_json(&alice_resp).unwrap() {
        wire::Message::Error { code, .. } => assert_eq!(code, wire::error_codes::AUTH_FAILED),
        other => panic!("expected auth_failed for first waiter, got {other:?}"),
    }
}

/// Create a cache where a user has multiple keys registered.
fn test_cache_multi(users: &[(&str, &[&SigningKey])]) -> Arc<GitHubKeyCache> {
    let cache = GitHubKeyCache::new(Duration::from_secs(3600));
    for (username, signing_keys) in users {
        let mut keys = Vec::new();
        for sk in *signing_keys {
            let vk = sk.verifying_key();
            let wire_bytes = ssh::ed25519_to_ssh_wire(&vk.to_bytes());
            let b64 = base64::engine::general_purpose::STANDARD.encode(&wire_bytes);
            let line = format!("ssh-ed25519 {b64} {username}@test");
            let parsed = ssh::parse_ed25519_keys_required(&line).unwrap();
            keys.extend(parsed);
        }
        cache.insert(username, keys);
    }
    Arc::new(cache)
}

#[tokio::test]
async fn multi_key_auth_succeeds_with_any_key() {
    // Bob has two keys; he authenticates with the second one
    let alice_key = SigningKey::generate(&mut rand::rng());
    let bob_key_1 = SigningKey::generate(&mut rand::rng());
    let bob_key_2 = SigningKey::generate(&mut rand::rng());

    let cache = test_cache_multi(&[("alice", &[&alice_key]), ("bob", &[&bob_key_1, &bob_key_2])]);
    let (addr, _handle) = shenan_relay::server::run_test(test_config(), cache)
        .await
        .unwrap();
    let url = format!("ws://{addr}");

    // Bob authenticates with key_2 — relay should accept since key_2 is in his list
    let (_bob_sink, _bob_stream) = connect_and_auth(&url, &bob_key_2, "bob").await;
    // If we get here without panic, auth succeeded
}

#[tokio::test]
async fn multi_key_send_receive_cycle() {
    // Alice (1 key) sends to Bob (2 keys). Bob uses key_2 for the session.
    let alice_key = SigningKey::generate(&mut rand::rng());
    let bob_key_1 = SigningKey::generate(&mut rand::rng());
    let bob_key_2 = SigningKey::generate(&mut rand::rng());

    let alice_pub = alice_key.verifying_key();
    let bob_pub_2 = bob_key_2.verifying_key();

    let cache = test_cache_multi(&[("alice", &[&alice_key]), ("bob", &[&bob_key_1, &bob_key_2])]);
    let (addr, _handle) = shenan_relay::server::run_test(test_config(), cache)
        .await
        .unwrap();
    let url = format!("ws://{addr}");

    // Build encrypted payload for bob's key_2
    let mut secrets = BTreeMap::new();
    secrets.insert("TOKEN".to_string(), "multi-key-test".to_string());

    let sender_fingerprint = {
        let wire = ssh::ed25519_to_ssh_wire(&alice_pub.to_bytes());
        let hash = Sha256::digest(&wire);
        let b64 = base64::engine::general_purpose::STANDARD.encode(hash);
        format!("SHA256:{}", b64.trim_end_matches('='))
    };

    let payload_obj = payload::Payload::new(secrets.clone(), sender_fingerprint);
    let encrypted = payload::encrypt(&payload_obj, &bob_pub_2).unwrap();

    let window = channel::current_window();

    // Connect both parties (bob uses key_2)
    let (mut alice_sink, mut alice_stream) = connect_and_auth(&url, &alice_key, "alice").await;
    let (mut bob_sink, mut bob_stream) = connect_and_auth(&url, &bob_key_2, "bob").await;

    // Alice joins channel (sender→recipient using bob's key_2)
    let alice_resp = send_channel_join(
        &mut alice_sink,
        &mut alice_stream,
        &alice_key,
        &alice_pub,
        &bob_pub_2,
        window,
    )
    .await;
    assert!(matches!(alice_resp, wire::Message::Waiting { .. }));

    // Bob joins with key_2
    let bob_resp = send_channel_join(
        &mut bob_sink,
        &mut bob_stream,
        &bob_key_2,
        &alice_pub,
        &bob_pub_2,
        window,
    )
    .await;
    assert!(matches!(bob_resp, wire::Message::Connected));

    // Alice gets connected
    let alice_connected = read_text(&mut alice_stream).await;
    assert!(matches!(
        wire::Message::from_json(&alice_connected).unwrap(),
        wire::Message::Connected
    ));

    // Alice sends encrypted payload
    alice_sink
        .send(Message::binary(encrypted.clone()))
        .await
        .unwrap();

    // Bob receives and decrypts
    let received_data = read_binary(&mut bob_stream).await;
    assert_eq!(received_data, encrypted);

    let decrypted = payload::decrypt(&received_data, &bob_key_2).unwrap();
    assert_eq!(decrypted.secrets, secrets);

    // Bob ACKs
    bob_sink
        .send(Message::text(wire::Message::Received.to_json().unwrap()))
        .await
        .unwrap();

    let alice_ack = read_text(&mut alice_stream).await;
    assert!(matches!(
        wire::Message::from_json(&alice_ack).unwrap(),
        wire::Message::Received
    ));
}

#[tokio::test]
async fn two_simultaneous_channels_dont_cross() {
    // Alice↔Bob and Carol↔Dave form two independent pipes on the same relay concurrently.
    // Each sender transmits a distinct payload; verify each receiver gets only their own payload.
    let alice_key = SigningKey::generate(&mut rand::rng());
    let bob_key = SigningKey::generate(&mut rand::rng());
    let carol_key = SigningKey::generate(&mut rand::rng());
    let dave_key = SigningKey::generate(&mut rand::rng());

    let alice_pub = alice_key.verifying_key();
    let bob_pub = bob_key.verifying_key();
    let carol_pub = carol_key.verifying_key();
    let dave_pub = dave_key.verifying_key();

    let cache = test_cache(&[
        ("alice", &alice_key),
        ("bob", &bob_key),
        ("carol", &carol_key),
        ("dave", &dave_key),
    ]);
    let (addr, _handle) = shenan_relay::server::run_test(test_config(), cache)
        .await
        .unwrap();
    let url = format!("ws://{addr}");

    // Distinct payloads — different bytes so a mix-up is detectable.
    let payload_ab: Vec<u8> = (0u8..=63).collect();
    let payload_cd: Vec<u8> = (128u8..=191).collect();

    let window = channel::current_window();

    // Connect all four parties concurrently.
    let (
        (mut alice_sink, mut alice_stream),
        (mut bob_sink, mut bob_stream),
        (mut carol_sink, mut carol_stream),
        (mut dave_sink, mut dave_stream),
    ) = tokio::join!(
        connect_and_auth(&url, &alice_key, "alice"),
        connect_and_auth(&url, &bob_key, "bob"),
        connect_and_auth(&url, &carol_key, "carol"),
        connect_and_auth(&url, &dave_key, "dave"),
    );

    // Both pairs join their respective channels concurrently.
    let (alice_resp, carol_resp) = tokio::join!(
        send_channel_join(
            &mut alice_sink,
            &mut alice_stream,
            &alice_key,
            &alice_pub,
            &bob_pub,
            window,
        ),
        send_channel_join(
            &mut carol_sink,
            &mut carol_stream,
            &carol_key,
            &carol_pub,
            &dave_pub,
            window,
        ),
    );
    assert!(matches!(alice_resp, wire::Message::Waiting { .. }));
    assert!(matches!(carol_resp, wire::Message::Waiting { .. }));

    // Second arrivals: Bob and Dave join concurrently, completing both pipes.
    let (bob_resp, dave_resp) = tokio::join!(
        send_channel_join(
            &mut bob_sink,
            &mut bob_stream,
            &bob_key,
            &alice_pub,
            &bob_pub,
            window,
        ),
        send_channel_join(
            &mut dave_sink,
            &mut dave_stream,
            &dave_key,
            &carol_pub,
            &dave_pub,
            window,
        ),
    );
    assert!(matches!(bob_resp, wire::Message::Connected));
    assert!(matches!(dave_resp, wire::Message::Connected));

    // First arrivals also receive Connected.
    let (alice_connected, carol_connected) =
        tokio::join!(read_text(&mut alice_stream), read_text(&mut carol_stream),);
    assert!(matches!(
        wire::Message::from_json(&alice_connected).unwrap(),
        wire::Message::Connected
    ));
    assert!(matches!(
        wire::Message::from_json(&carol_connected).unwrap(),
        wire::Message::Connected
    ));

    // Both senders transmit their payloads concurrently.
    let (ab_send, cd_send) = tokio::join!(
        alice_sink.send(Message::binary(payload_ab.clone())),
        carol_sink.send(Message::binary(payload_cd.clone())),
    );
    ab_send.unwrap();
    cd_send.unwrap();

    // Both receivers read concurrently.
    let (bob_data, dave_data) =
        tokio::join!(read_binary(&mut bob_stream), read_binary(&mut dave_stream));

    // No cross-contamination: each receiver gets exactly their sender's payload.
    assert_eq!(bob_data, payload_ab, "Bob received wrong payload");
    assert_eq!(dave_data, payload_cd, "Dave received wrong payload");
    assert_ne!(bob_data, dave_data, "payloads must be distinct");
}
