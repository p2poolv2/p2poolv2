// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::stratum::difficulty_adjuster::DifficultyAdjusterTrait;
use crate::stratum::error::Error;
use crate::stratum::messages::{Message, MiningConfigure, Request, Response};
use crate::stratum::session::Session;
use tracing::debug;

/// Handle the "mining.configure" message.
///
/// For the version-rolling extension the reply mask is the BIP 310
/// intersection of the configured server mask and the miner's offer. A
/// successful negotiation replaces `session.version_mask` and sets
/// `session.version_rolling_active`. A malformed offer, a missing or
/// malformed required `version-rolling.min-bit-count`, or an empty
/// intersection gets a `{"version-rolling": false}` decline and leaves both
/// the active flag and the session mask unchanged. Every requested
/// extension gets a BIP 310 result; unsupported extensions report false.
pub async fn handle_configure<'a, D: DifficultyAdjusterTrait>(
    request: Request<'a>,
    session: &mut Session<D>,
) -> Result<Vec<Message<'a>>, Error> {
    debug!("Handling mining.configure message");
    match request {
        Request::MiningConfigureRequest(configure) => {
            debug!("Received mining.configure request: {:?}", configure);
            handle_mining_configure(configure, session)
        }
        _ => Err(Error::InvalidParams(
            "Invalid method for mining.configure".into(),
        )),
    }
}

fn handle_mining_configure<'a>(
    request: MiningConfigure<'a>,
    session: &mut Session<impl DifficultyAdjusterTrait>,
) -> Result<Vec<Message<'a>>, Error> {
    //* Build one BIP 310 result per requested extension.
    let MiningConfigure { id, params, .. } = request;
    let (extensions, configure_params) = &params;
    let mut result = serde_json::Map::new();
    // minimum-difficulty and subscribe-extranonce support is intended for
    // another PR; report them unsupported so every requested extension still
    // receives a BIP 310 result.
    for extension in extensions {
        if extension != "version-rolling" {
            result.insert(extension.clone(), serde_json::Value::Bool(false));
        }
    }

    if extensions
        .iter()
        .any(|extension| extension.as_str() == "version-rolling")
    {
        //* Parse the required min-bit-count from the raw extension params.
        let min_bit_count = configure_params
            .get("version-rolling.min-bit-count")
            .and_then(serde_json::Value::as_u64)
            .and_then(|value| u32::try_from(value).ok());

        //* Parse the miner's offered mask, treating an absent mask as
        //* ffffffff and any malformed present mask as a decline.
        let miner_mask = match configure_params.get("version-rolling.mask") {
            None => Some(u32::MAX),
            Some(serde_json::Value::String(mask))
                if mask.len() == 8 && mask.bytes().all(|byte| byte.is_ascii_hexdigit()) =>
            {
                u32::from_str_radix(mask, 16).ok()
            }
            Some(_) => None,
        };

        match (min_bit_count, miner_mask) {
            (Some(min_bit_count), Some(miner_mask)) => {
                //* Decline when no bits are common; a declined offer leaves
                //* the active flag and the session mask unchanged.
                let negotiated = session.configured_version_mask & miner_mask;
                if negotiated == 0 {
                    result.insert(
                        "version-rolling".to_string(),
                        serde_json::Value::Bool(false),
                    );
                } else {
                    if negotiated.count_ones() < min_bit_count {
                        debug!(
                            "Negotiated version rolling mask {negotiated:08x} has {} bits, miner requested minimum {min_bit_count}",
                            negotiated.count_ones()
                        );
                    }
                    //* Store the negotiated mask, activate version rolling,
                    //* and reply with the mask padded to eight hex digits.
                    session.version_mask = negotiated;
                    session.version_rolling_active = true;
                    result.insert("version-rolling".to_string(), serde_json::Value::Bool(true));
                    result.insert(
                        "version-rolling.mask".to_string(),
                        serde_json::Value::String(format!("{negotiated:08x}")),
                    );
                }
            }
            _ => {
                debug!(
                    "Declining version-rolling: missing or malformed version-rolling.min-bit-count or mask"
                );
                result.insert(
                    "version-rolling".to_string(),
                    serde_json::Value::Bool(false),
                );
            }
        }
    }

    Ok(vec![Message::Response(Response::new_ok(
        Some(id),
        serde_json::Value::Object(result),
    ))])
}

#[cfg(test)]
mod mining_configure_response_tests {
    use p2poolv2_config::DEFAULT_VERSION_MASK;

    use std::borrow::Cow;

    use super::*;
    use crate::{
        stratum::difficulty_adjuster::DifficultyAdjuster,
        stratum::messages::{Id, Message, MiningConfigure},
    };

    #[tokio::test]
    async fn test_handle_configure_valid_request() {
        let message = MiningConfigure::new_version_rolling_configure(
            1,
            Some("ffffffff".to_string()),
            Some(0),
            None,
        );

        let mut session =
            Session::<DifficultyAdjuster>::new(1, 1, Some(1000), DEFAULT_VERSION_MASK);

        let result = handle_configure(message, &mut session).await;
        assert!(result.is_ok());
        let messages = result.unwrap();
        assert_eq!(messages.len(), 1);

        match &messages[0] {
            Message::Response(response) => {
                assert_eq!(response.id, Some(Id::Number(1)));
                assert!(response.error.is_none());
                assert!(response.result.is_some());
                let result = response.result.as_ref().unwrap();
                assert_eq!(
                    result,
                    &serde_json::json!({
                        "version-rolling": true,
                        "version-rolling.mask": "1fffffe0"
                    })
                );
            }
            _ => panic!("Expected a Response message"),
        }
        assert!(session.version_rolling_active);
        assert_eq!(session.version_mask, DEFAULT_VERSION_MASK);
    }

    #[tokio::test]
    async fn test_configure_replies_bip320_offer_to_bip323_server() {
        let message = MiningConfigure::new_version_rolling_configure(
            1,
            Some("1fffe000".to_string()),
            Some(0),
            None,
        );

        let mut session = Session::<DifficultyAdjuster>::new(1, 1, None, 0x1fffffe0);

        let result = handle_configure(message, &mut session).await;
        assert!(result.is_ok());
        let messages = result.unwrap();
        assert_eq!(messages.len(), 1);

        match &messages[0] {
            Message::Response(response) => {
                assert_eq!(response.id, Some(Id::Number(1)));
                assert!(response.error.is_none());
                assert_eq!(
                    response.result.as_ref().unwrap(),
                    &serde_json::json!({
                        "version-rolling": true,
                        "version-rolling.mask": "1fffe000"
                    })
                );
            }
            _ => panic!("Expected a Response message"),
        }
        assert_eq!(session.version_mask, 0x1fffe000);
        assert_eq!(session.configured_version_mask, 0x1fffffe0);
        assert!(session.version_rolling_active);
    }

    #[tokio::test]
    async fn test_configure_replies_server_mask_when_miner_omits_mask() {
        let message = MiningConfigure::new_version_rolling_configure(1, None, Some(0), None);

        let mut session = Session::<DifficultyAdjuster>::new(1, 1, None, 0x1fffffe0);

        let result = handle_configure(message, &mut session).await;
        assert!(result.is_ok());
        let messages = result.unwrap();
        assert_eq!(messages.len(), 1);

        match &messages[0] {
            Message::Response(response) => {
                assert!(response.error.is_none());
                assert_eq!(
                    response.result.as_ref().unwrap(),
                    &serde_json::json!({
                        "version-rolling": true,
                        "version-rolling.mask": "1fffffe0"
                    })
                );
            }
            _ => panic!("Expected a Response message"),
        }
        assert_eq!(session.version_mask, 0x1fffffe0);
        assert_eq!(session.configured_version_mask, 0x1fffffe0);
        assert!(session.version_rolling_active);
    }

    #[tokio::test]
    async fn test_configure_declines_without_min_bit_count() {
        let message = MiningConfigure::new_version_rolling_configure(
            1,
            Some("1fffffe0".to_string()),
            None,
            None,
        );

        let mut session = Session::<DifficultyAdjuster>::new(1, 1, None, 0x1fffffe0);

        let result = handle_configure(message, &mut session).await;
        assert!(result.is_ok());
        let messages = result.unwrap();
        assert_eq!(messages.len(), 1);

        match &messages[0] {
            Message::Response(response) => {
                assert_eq!(
                    response.result.as_ref().unwrap(),
                    &serde_json::json!({ "version-rolling": false })
                );
            }
            _ => panic!("Expected a Response message"),
        }
        assert_eq!(session.version_mask, 0x1fffffe0);
        assert_eq!(session.configured_version_mask, 0x1fffffe0);
        assert!(!session.version_rolling_active);
    }

    #[tokio::test]
    async fn test_configure_reports_unsupported_extensions_as_false() {
        let request = Request::MiningConfigureRequest(MiningConfigure {
            id: Id::Number(1),
            method: Cow::Owned("mining.configure".to_string()),
            params: (
                vec![
                    "minimum-difficulty".to_string(),
                    "subscribe-extranonce".to_string(),
                ],
                serde_json::json!({
                    "minimum-difficulty.value": 100
                })
                .as_object()
                .unwrap()
                .clone(),
            ),
        });

        let mut session = Session::<DifficultyAdjuster>::new(1, 1, None, 0x1fffffe0);

        let result = handle_configure(request, &mut session).await;
        assert!(result.is_ok());
        let messages = result.unwrap();
        assert_eq!(messages.len(), 1);

        match &messages[0] {
            Message::Response(response) => {
                assert!(response.error.is_none());
                assert_eq!(
                    response.result.as_ref().unwrap(),
                    &serde_json::json!({
                        "minimum-difficulty": false,
                        "subscribe-extranonce": false
                    })
                );
            }
            _ => panic!("Expected a Response message"),
        }
        assert_eq!(session.version_mask, 0x1fffffe0);
        assert_eq!(session.configured_version_mask, 0x1fffffe0);
        assert!(!session.version_rolling_active);
    }

    #[tokio::test]
    async fn test_configure_reports_other_extensions_with_version_rolling() {
        let request = Request::MiningConfigureRequest(MiningConfigure {
            id: Id::Number(1),
            method: Cow::Owned("mining.configure".to_string()),
            params: (
                vec![
                    "minimum-difficulty".to_string(),
                    "version-rolling".to_string(),
                ],
                serde_json::json!({
                    "minimum-difficulty.value": 100,
                    "version-rolling.mask": "1fffe000",
                    "version-rolling.min-bit-count": 0
                })
                .as_object()
                .unwrap()
                .clone(),
            ),
        });

        let mut session = Session::<DifficultyAdjuster>::new(1, 1, None, 0x1fffffe0);

        let result = handle_configure(request, &mut session).await;
        assert!(result.is_ok());
        let messages = result.unwrap();
        assert_eq!(messages.len(), 1);

        match &messages[0] {
            Message::Response(response) => {
                assert!(response.error.is_none());
                assert_eq!(
                    response.result.as_ref().unwrap(),
                    &serde_json::json!({
                        "minimum-difficulty": false,
                        "version-rolling": true,
                        "version-rolling.mask": "1fffe000"
                    })
                );
            }
            _ => panic!("Expected a Response message"),
        }
        assert_eq!(session.version_mask, 0x1fffe000);
        assert_eq!(session.configured_version_mask, 0x1fffffe0);
        assert!(session.version_rolling_active);
    }

    #[tokio::test]
    async fn test_configure_declines_when_intersection_is_zero() {
        let message = MiningConfigure::new_version_rolling_configure(
            1,
            Some("00000001".to_string()),
            Some(0),
            None,
        );

        let mut session = Session::<DifficultyAdjuster>::new(1, 1, None, 0x1fffffe0);

        let result = handle_configure(message, &mut session).await;
        assert!(result.is_ok());
        let messages = result.unwrap();
        assert_eq!(messages.len(), 1);

        match &messages[0] {
            Message::Response(response) => {
                assert_eq!(
                    response.result.as_ref().unwrap(),
                    &serde_json::json!({ "version-rolling": false })
                );
            }
            _ => panic!("Expected a Response message"),
        }
        assert_eq!(session.version_mask, 0x1fffffe0);
        assert_eq!(session.configured_version_mask, 0x1fffffe0);
        assert!(!session.version_rolling_active);
    }

    #[tokio::test]
    async fn test_configure_declines_short_mask() {
        let message = MiningConfigure::new_version_rolling_configure(
            1,
            Some("fffe000".to_string()),
            Some(0),
            None,
        );

        let mut session = Session::<DifficultyAdjuster>::new(1, 1, None, 0x1fffffe0);

        let result = handle_configure(message, &mut session).await;
        assert!(result.is_ok());
        let messages = result.unwrap();
        assert_eq!(messages.len(), 1);

        match &messages[0] {
            Message::Response(response) => {
                assert_eq!(
                    response.result.as_ref().unwrap(),
                    &serde_json::json!({ "version-rolling": false })
                );
            }
            _ => panic!("Expected a Response message"),
        }
        assert_eq!(session.version_mask, 0x1fffffe0);
        assert_eq!(session.configured_version_mask, 0x1fffffe0);
        assert!(!session.version_rolling_active);
    }

    #[tokio::test]
    async fn test_configure_declines_sign_prefixed_mask() {
        let message = MiningConfigure::new_version_rolling_configure(
            1,
            Some("+1ffffe0".to_string()),
            Some(0),
            None,
        );

        let mut session = Session::<DifficultyAdjuster>::new(1, 1, None, 0x1fffffe0);

        let result = handle_configure(message, &mut session).await;
        assert!(result.is_ok());
        let messages = result.unwrap();
        assert_eq!(messages.len(), 1);

        match &messages[0] {
            Message::Response(response) => {
                assert_eq!(
                    response.result.as_ref().unwrap(),
                    &serde_json::json!({ "version-rolling": false })
                );
            }
            _ => panic!("Expected a Response message"),
        }
        assert_eq!(session.version_mask, 0x1fffffe0);
        assert_eq!(session.configured_version_mask, 0x1fffffe0);
        assert!(!session.version_rolling_active);
    }

    #[tokio::test]
    async fn test_configure_pads_reply_mask_to_eight_hex_chars() {
        let message = MiningConfigure::new_version_rolling_configure(
            1,
            Some("ffffffff".to_string()),
            Some(0),
            None,
        );

        let mut session = Session::<DifficultyAdjuster>::new(1, 1, None, 0x0fff0000);

        let result = handle_configure(message, &mut session).await;
        assert!(result.is_ok());
        let messages = result.unwrap();
        assert_eq!(messages.len(), 1);

        match &messages[0] {
            Message::Response(response) => {
                assert_eq!(
                    response.result.as_ref().unwrap(),
                    &serde_json::json!({
                        "version-rolling": true,
                        "version-rolling.mask": "0fff0000"
                    })
                );
            }
            _ => panic!("Expected a Response message"),
        }
        assert_eq!(session.version_mask, 0x0fff0000);
        assert!(session.version_rolling_active);
    }

    #[tokio::test]
    async fn test_configure_accepts_raw_unsupported_parameter_types() {
        let request: Request = serde_json::from_str(
            r#"{"id":1,"method":"mining.configure","params":[["minimum-difficulty","version-rolling","unknown-extension"],{"minimum-difficulty.value":1.5,"version-rolling.mask":"1fffe000","version-rolling.min-bit-count":2,"unknown-extension.value":{"nested":[true,null]},"unknown-extension.text":"ignored"}]}"#,
        )
        .unwrap();

        let mut session = Session::<DifficultyAdjuster>::new(1, 1, None, 0x1fffffe0);

        let result = handle_configure(request, &mut session).await;
        assert!(result.is_ok());
        let messages = result.unwrap();
        assert_eq!(messages.len(), 1);

        match &messages[0] {
            Message::Response(response) => {
                assert!(response.error.is_none());
                assert_eq!(
                    response.result.as_ref().unwrap(),
                    &serde_json::json!({
                        "minimum-difficulty": false,
                        "unknown-extension": false,
                        "version-rolling": true,
                        "version-rolling.mask": "1fffe000"
                    })
                );
            }
            _ => panic!("Expected a Response message"),
        }
        assert!(session.version_rolling_active);
        assert_eq!(session.version_mask, 0x1fffe000);
        assert_eq!(session.configured_version_mask, 0x1fffffe0);
    }

    #[tokio::test]
    async fn test_configure_declines_fractional_raw_min_bit_count() {
        let request: Request = serde_json::from_str(
            r#"{"id":1,"method":"mining.configure","params":[["version-rolling"],{"version-rolling.mask":"1fffe000","version-rolling.min-bit-count":1.5}]}"#,
        )
        .unwrap();
        let mut session = Session::<DifficultyAdjuster>::new(1, 1, None, 0x1fffffe0);

        let result = handle_configure(request, &mut session).await;
        assert!(result.is_ok());
        let messages = result.unwrap();
        assert_eq!(messages.len(), 1);

        match &messages[0] {
            Message::Response(response) => {
                assert_eq!(
                    response.result.as_ref().unwrap(),
                    &serde_json::json!({ "version-rolling": false })
                );
            }
            _ => panic!("Expected a Response message"),
        }
        assert!(!session.version_rolling_active);
        assert_eq!(session.version_mask, 0x1fffffe0);
        assert_eq!(session.configured_version_mask, 0x1fffffe0);
    }

    #[tokio::test]
    async fn test_configure_declines_non_string_raw_mask() {
        let request: Request = serde_json::from_str(
            r#"{"id":1,"method":"mining.configure","params":[["version-rolling"],{"version-rolling.mask":123,"version-rolling.min-bit-count":0}]}"#,
        )
        .unwrap();
        let mut session = Session::<DifficultyAdjuster>::new(1, 1, None, 0x1fffffe0);

        let result = handle_configure(request, &mut session).await;
        assert!(result.is_ok());
        let messages = result.unwrap();
        assert_eq!(messages.len(), 1);

        match &messages[0] {
            Message::Response(response) => {
                assert_eq!(
                    response.result.as_ref().unwrap(),
                    &serde_json::json!({ "version-rolling": false })
                );
            }
            _ => panic!("Expected a Response message"),
        }
        assert!(!session.version_rolling_active);
        assert_eq!(session.version_mask, 0x1fffffe0);
        assert_eq!(session.configured_version_mask, 0x1fffffe0);
    }

    #[tokio::test]
    async fn test_configure_declined_offer_preserves_negotiated_version_rolling() {
        let mut session = Session::<DifficultyAdjuster>::new(1, 1, None, 0x1fffffe0);

        let successful = MiningConfigure::new_version_rolling_configure(
            1,
            Some("1fffe000".to_string()),
            Some(0),
            None,
        );
        let result = handle_configure(successful, &mut session).await;
        assert!(result.is_ok());
        assert!(session.version_rolling_active);
        assert_eq!(session.version_mask, 0x1fffe000);

        let declined = MiningConfigure::new_version_rolling_configure(
            2,
            Some("ffffffff".to_string()),
            None,
            None,
        );
        let result = handle_configure(declined, &mut session).await;
        assert!(result.is_ok());
        let messages = result.unwrap();
        assert_eq!(messages.len(), 1);

        match &messages[0] {
            Message::Response(response) => {
                assert_eq!(
                    response.result.as_ref().unwrap(),
                    &serde_json::json!({ "version-rolling": false })
                );
            }
            _ => panic!("Expected a Response message"),
        }
        assert!(session.version_rolling_active);
        assert_eq!(session.version_mask, 0x1fffe000);
        assert_eq!(session.configured_version_mask, 0x1fffffe0);
    }
}
