// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

/// Custom implementation of Stratum messages with JSON-RPC serialization
use std::borrow::Cow;
use std::vec;

use crate::stratum::error::StratumErrorCode;
use serde::de::Error as DeserializeError;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Value, json};

/// JSON-RPC ID can be a number, string, or null.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Id {
    Number(u64),
    String(String),
    None(()),
}

impl From<()> for Id {
    fn from(_val: ()) -> Self {
        Id::None(())
    }
}

impl From<i64> for Id {
    fn from(val: i64) -> Self {
        Id::Number(val as u64)
    }
}

impl From<String> for Id {
    fn from(val: String) -> Self {
        Id::String(val)
    }
}

impl PartialEq for Id {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Id::Number(a), Id::Number(b)) => a == b,
            (Id::String(a), Id::String(b)) => a == b,
            (Id::None(_), Id::None(_)) => true,
            _ => false,
        }
    }
}

/// StratumError represents the error structure in Stratum responses
#[derive(Debug, Clone, Deserialize)]
pub struct Error<'a> {
    pub code: i32,
    #[serde(borrow)]
    pub message: Cow<'a, str>,
    pub data: Option<Value>,
}

// Serialize as the standard 3-element array: [code, message, null]
impl Serialize for Error<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        use serde::ser::SerializeSeq;
        let mut seq = serializer.serialize_seq(Some(3))?;
        seq.serialize_element(&self.code)?;
        seq.serialize_element(&self.message)?;
        seq.serialize_element(&self.data.clone().unwrap_or(json!("")))?;
        seq.end()
    }
}

/// Message type capturing all possible stratum message types.
/// This allows our message handlers to return any of the types and be able to send updates to clients as required.
#[derive(Debug, Clone, Serialize)]
#[serde(untagged)]
pub enum Message<'a> {
    Request(Request<'a>),
    Response(Response<'a>),
    Notify(Notify),
    SetDifficulty(SetDifficultyNotification<'a>),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged, bound(deserialize = "'de: 'a"))]
pub enum Request<'a> {
    SimpleRequest(SimpleRequest<'a>),
    MiningConfigureRequest(MiningConfigure<'a>),
    SuggestDifficultyRequest(SuggestDifficulty<'a>),
}

/// Request represents a Stratum request message from client to the server
/// The params in this message are all strings
///
/// We are not using enum to capture the different request types, as we want to remain flexible
/// for handling the diverse Stratum client implementations out there.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimpleRequest<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<Id>,
    #[serde(borrow)]
    pub method: Cow<'a, str>,
    #[serde(borrow, default)]
    pub params: Cow<'a, Vec<Option<String>>>,
}

/// Suggested difficulty request uses a vector of integers of size one as params
/// This is different from SimpleRequest using a vector of string.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SuggestDifficulty<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<Id>,
    #[serde(borrow)]
    pub method: Cow<'a, str>,
    #[serde(borrow, default)]
    pub params: Cow<'a, Vec<u64>>,
}

/// Struct for mining.configure messages
/// These messages have mixed types in params and those are defined in MiningConfigureParams.
///
/// mining.configure params example:
/// params: [["minimum-difficulty", "version-rolling"], {<min diff object>, {version rolling object}}]
/// Ref: https://github.com/bitcoin/bips/blob/master/bip-0310.mediawiki
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct MiningConfigure<'a> {
    pub id: Id,
    #[serde(borrow)]
    pub method: Cow<'a, String>,
    #[serde(borrow)]
    pub params: Cow<'a, (Vec<String>, MiningConfigureParams<'a>)>,
}

/// The object part of the mining.configure messages
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct MiningConfigureParams<'a> {
    #[serde(
        rename = "minimum-difficulty.value",
        skip_serializing_if = "Option::is_none"
    )]
    pub minimum_difficulty_value: Option<u32>,

    #[serde(
        rename = "version-rolling.mask",
        skip_serializing_if = "Option::is_none",
        borrow
    )]
    pub version_rolling_mask: Cow<'a, Option<String>>,

    #[serde(
        rename = "version-rolling.min-bit-count",
        skip_serializing_if = "Option::is_none",
        default,
        deserialize_with = "deserialize_min_bit_count"
    )]
    pub version_rolling_min_bit_count: Option<u32>,
}

/// The two forms of `version-rolling.min-bit-count` that miners send.
#[derive(Deserialize)]
#[serde(untagged)]
enum MinBitCount {
    Number(u32),
    Hex(String),
}

/// Reads `version-rolling.min-bit-count` as a number, as BIP310 defines it,
/// or, for compatibility, as a string. Proto rigs send a string such as
/// "00000010". The string is read as hex, like `version-rolling.mask`.
fn deserialize_min_bit_count<'de, D>(deserializer: D) -> Result<Option<u32>, D::Error>
where
    D: Deserializer<'de>,
{
    let count = Option::<MinBitCount>::deserialize(deserializer)?;
    count
        .map(|value| match value {
            MinBitCount::Number(count) => Ok(count),
            MinBitCount::Hex(hex) => {
                u32::from_str_radix(&hex, 16).map_err(DeserializeError::custom)
            }
        })
        .transpose()
}

/// Response represents a Stratum response message from the server to the client
/// We use Value in result to allow for different types of responses.
/// TODO: Consider using various Response types to avoiding using Value (which will result in memory allocations)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Response<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<Id>, // Should match the id from the request
    pub result: Option<Value>,
    #[serde(borrow)]
    pub error: Option<Error<'a>>,
}

/// The mining.notify message is used to notify the client of new work
/// The params is an array of strings and one element is a nested array of strings (the merkle branches)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Notify {
    pub method: String,
    pub params: NotifyParams,
}

/// mining.set_difficulty message is used to notify the client of a change in difficulty
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SetDifficultyNotification<'a> {
    #[serde(borrow)]
    pub method: Cow<'a, str>,
    pub params: Vec<u64>,
}

/// NotifyParams represents the parameters for the mining.notify message
/// It includes job_id, prevhash, coinbase1, coinbase2, merkle_branches,
/// version, nbits, ntime, and clean_jobs
#[derive(Debug, Clone)]
pub struct NotifyParams {
    pub job_id: String,
    pub prevhash: String,
    pub coinbase1: String,
    pub coinbase2: String,
    pub merkle_branches: Vec<String>,
    pub version: String,
    pub nbits: String,
    pub ntime: String,
    pub clean_jobs: bool,
}

// Custom serializer to output an array format instead of keyed object
impl Serialize for NotifyParams {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        use serde::ser::SerializeSeq;

        let mut seq = serializer.serialize_seq(Some(9))?;
        seq.serialize_element(&self.job_id)?;
        seq.serialize_element(&self.prevhash)?;
        seq.serialize_element(&self.coinbase1)?;
        seq.serialize_element(&self.coinbase2)?;
        seq.serialize_element(&self.merkle_branches)?;
        seq.serialize_element(&self.version)?;
        seq.serialize_element(&self.nbits)?;
        seq.serialize_element(&self.ntime)?;
        seq.serialize_element(&self.clean_jobs)?;
        seq.end()
    }
}

// Custom deserializer to parse the array format into NotifyParams
impl<'de> Deserialize<'de> for NotifyParams {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let vec: Vec<Value> = Vec::deserialize(deserializer)?;
        if vec.len() != 9 {
            return Err(serde::de::Error::custom("Invalid number of fields"));
        }

        Ok(NotifyParams {
            job_id: vec[0].as_str().unwrap_or_default().to_string(),
            prevhash: vec[1].as_str().unwrap_or_default().to_string(),
            coinbase1: vec[2].as_str().unwrap_or_default().to_string(),
            coinbase2: vec[3].as_str().unwrap_or_default().to_string(),
            merkle_branches: vec
                .get(4)
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .map(|v| v.as_str().unwrap_or_default().to_string())
                        .collect()
                })
                .unwrap_or_default(),
            version: vec[5].as_str().unwrap_or_default().to_string(),
            nbits: vec[6].as_str().unwrap_or_default().to_string(),
            ntime: vec[7].as_str().unwrap_or_default().to_string(),
            clean_jobs: vec[8].as_bool().unwrap_or(false),
        })
    }
}

/// Request represents a Stratum request message from client to the server
/// It includes the id, method, and params
/// The methods supported are mining.subscribe, mining.authorize, and mining.submit
impl SimpleRequest<'_> {
    /// Creates a new subscribe message with an optional id and params
    /// If no params are provided, it defaults to an empty array
    /// If no id is provided, it defaults to None
    /// The user agent and version are concatenated with a slash
    pub fn new_subscribe(
        id: u64,
        user_agent: String,
        version: String,
        extra_nonce: Option<String>,
    ) -> Self {
        let user_agent_param = user_agent + "/" + &version;
        let mut params = vec![(Some(user_agent_param))];
        if extra_nonce.is_some() {
            params.push(extra_nonce);
        }
        SimpleRequest {
            id: Some(Id::Number(id)),
            method: Cow::Owned("mining.subscribe".to_string()),
            params: Cow::Owned(params),
        }
    }

    /// Creates a new authorize message
    /// If no id is provided, it defaults to None
    /// The username and password are passed as parameters
    pub fn new_authorize(id: u64, username: String, password: Option<String>) -> Self {
        let mut params = vec![(Some(username))];
        if let Some(password) = password {
            params.push(Some(password));
        }
        SimpleRequest {
            id: Some(Id::Number(id)),
            method: Cow::Owned("mining.authorize".to_string()),
            params: Cow::Owned(params),
        }
    }

    /// Creates a new submit message
    /// The server never creates this message, but it is used by the client to submit work
    pub fn new_submit(
        id: u64,
        username: String,
        job_id: String,
        extra_nonce2: String,
        n_time: String,
        nonce: String,
    ) -> Self {
        let params = vec![
            Some(username),
            Some(job_id),
            Some(extra_nonce2),
            Some(n_time),
            Some(nonce),
        ];
        SimpleRequest {
            id: Some(Id::Number(id)),
            method: Cow::Owned("mining.submit".to_string()),
            params: Cow::Owned(params),
        }
    }
}

impl<'a> MiningConfigure<'a> {
    /// Create a new mining.configure message for version-rolling
    pub fn new_version_rolling_configure(
        id: u64,
        version_rolling_mask: Option<String>,
        version_rolling_min_bit_count: Option<u32>,
        minimum_difficulty_value: Option<u32>,
    ) -> Request<'a> {
        let params = (
            vec!["version-rolling".to_string()],
            MiningConfigureParams {
                minimum_difficulty_value,
                version_rolling_mask: Cow::Owned(version_rolling_mask),
                version_rolling_min_bit_count,
            },
        );

        Request::MiningConfigureRequest(MiningConfigure {
            id: Id::Number(id),
            method: Cow::Owned("mining.configure".to_string()),
            params: Cow::Owned(params),
        })
    }
}

/// Response represents a Stratum response message from the server to the client
/// Supported responses are set_difficulty (in response to subscribe), ok and error.
impl Response<'_> {
    pub fn new_set_difficulty_response(
        id: Option<Id>,
        difficulty: u64,
        extra_nonce: String,
        extra_nonce_size: u8,
    ) -> Self {
        let response_details = vec![
            json!("mining.set_difficulty"),
            json!(difficulty),
            json!(extra_nonce),
            json!(extra_nonce_size),
        ];
        Response {
            id,
            result: Some(Value::Array(response_details)),
            error: None,
        }
    }

    pub fn new_ok(id: Option<Id>, result: Value) -> Self {
        Response {
            id,
            result: Some(result),
            error: None,
        }
    }

    pub fn new_error(id: Option<Id>, error_code: StratumErrorCode) -> Self {
        Response {
            id,
            result: None,
            error: Some(Error {
                // SAFETY: [StratumErrorCode] is repr(i32)
                code: error_code as i32,
                message: Cow::Owned(error_code.to_string()),
                data: None,
            }),
        }
    }

    /// Override the default error message with a custom one.
    pub fn with_message(mut self, msg: String) -> Self {
        if let Some(ref mut error) = self.error {
            error.message = Cow::Owned(msg);
        }
        self
    }
}

/// Notify represents a Stratum notification message from the server to the client
/// It is used to notify the client of new work and changes in difficulty
impl Notify {
    /// Creates a new notify message with the given parameters
    pub fn new_notify(params: NotifyParams) -> Self {
        Notify {
            method: "mining.notify".to_string(),
            params,
        }
    }
}

impl SetDifficultyNotification<'_> {
    /// Creates a new set_difficulty notification with the given parameters
    pub fn new(difficulty: u64) -> Self {
        SetDifficultyNotification {
            method: Cow::Borrowed("mining.set_difficulty"),
            params: vec![difficulty],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_new_subscribe() {
        let message = SimpleRequest::new_subscribe(1, "agent".to_string(), "1.0".to_string(), None);
        let serialized_message = serde_json::to_string(&message).unwrap();
        assert_eq!(
            serialized_message,
            r#"{"id":1,"method":"mining.subscribe","params":["agent/1.0"]}"#
        );

        let message = SimpleRequest::new_subscribe(
            42,
            "agent".to_string(),
            "1.0".to_string(),
            Some("extra_nonce".to_string()),
        );

        let serialized_message = serde_json::to_string(&message).unwrap();
        assert_eq!(
            serialized_message,
            r#"{"id":42,"method":"mining.subscribe","params":["agent/1.0","extra_nonce"]}"#
        );
    }

    #[test]
    fn test_new_subscribe_from_luxminer() {
        let message = serde_json::from_str::<Request>(
            r#"{"id":2,"method":"mining.subscribe","params":["Antminer S19k Pro|LUXminer 2025.7.10.152155-6e13fb74|BHB56903|Unknown|Unknown|",null,"test.hydrapool.org:3333",null]}"#,
        ).unwrap();
        let request = match message {
            Request::SimpleRequest(req) => req,
            _ => panic!("Expected SimpleRequest"),
        };

        assert_eq!(request.id, Some(Id::Number(2)), "Expected id to be 2");

        assert_eq!(
            request.method,
            Cow::Borrowed("mining.subscribe"),
            "Expected method to be 'mining.subscribe'"
        );

        assert_eq!(
            request.params[0],
            Some(
                "Antminer S19k Pro|LUXminer 2025.7.10.152155-6e13fb74|BHB56903|Unknown|Unknown|"
                    .into()
            )
        );
        assert_eq!(request.params[1], None);
        assert_eq!(request.params[2], Some("test.hydrapool.org:3333".into()));
        assert_eq!(request.params[3], None);
    }

    #[test]
    fn test_new_authorize() {
        let message =
            SimpleRequest::new_authorize(1, "username".to_string(), Some("password".to_string()));

        let serialized_message = serde_json::to_string(&message).unwrap();
        assert_eq!(
            serialized_message,
            r#"{"id":1,"method":"mining.authorize","params":["username","password"]}"#
        );

        let message =
            SimpleRequest::new_authorize(1, "username".to_string(), Some("password".to_string()));

        let serialized_message = serde_json::to_string(&message).unwrap();
        assert_eq!(
            serialized_message,
            r#"{"id":1,"method":"mining.authorize","params":["username","password"]}"#
        );
    }

    #[test]
    fn test_new_submit() {
        let message = SimpleRequest::new_submit(
            1,
            "worker_name".to_string(),
            "job_id".to_string(),
            "extra_nonce2".to_string(),
            "ntime".to_string(),
            "nonce".to_string(),
        );
        let serialized_message = serde_json::to_string(&message).unwrap();
        assert_eq!(
            serialized_message,
            r#"{"id":1,"method":"mining.submit","params":["worker_name","job_id","extra_nonce2","ntime","nonce"]}"#
        );

        let message = SimpleRequest::new_submit(
            5,
            "worker_name".to_string(),
            "job_id".to_string(),
            "extra_nonce2".to_string(),
            "ntime".to_string(),
            "nonce".to_string(),
        );
        let serialized_message = serde_json::to_string(&message).unwrap();
        assert_eq!(
            serialized_message,
            r#"{"id":5,"method":"mining.submit","params":["worker_name","job_id","extra_nonce2","ntime","nonce"]}"#
        );
    }

    #[test]
    fn test_new_notify() {
        let notify_params = NotifyParams {
            job_id: "job_id".to_string(),
            prevhash: "prevhash".to_string(),
            coinbase1: "coinbase1".to_string(),
            coinbase2: "coinbase2".to_string(),
            merkle_branches: vec!["branch1".to_string(), "branch2".to_string()],
            version: "version".to_string(),
            nbits: "nbits".to_string(),
            ntime: "ntime".to_string(),
            clean_jobs: true,
        };

        let message = Notify::new_notify(notify_params);
        let serialized_message = serde_json::to_string(&message).unwrap();
        assert_eq!(
            serialized_message,
            r#"{"method":"mining.notify","params":["job_id","prevhash","coinbase1","coinbase2",["branch1","branch2"],"version","nbits","ntime",true]}"#
        );

        let message = serde_json::from_str::<Notify>(
            r#"{"method":"mining.notify","params":["job_id","prevhash","coinbase1","coinbase2",["branch1","branch2"],"version","nbits","ntime",true]}"#,
        );
        assert!(message.is_ok());
        assert_eq!(
            message.unwrap().params.merkle_branches.len(),
            2,
            "Expected two merkle branches"
        );

        let message = serde_json::from_str::<Notify>(
            r#"{"method":"mining.notify","params":["184678627bb03d4b","00000000044a23dd986cd2562a5bbad49b42e2dd5068adb4aa57e50bff8d2997","00000020010000000000000000000000000000000000000000000000000000000000000000ffffffff25029c0001000401f342680470a418280c","085032506f6f6c7632ffffffff0200f2052a01000000160014274466e754a1c12d0a2d2cc34ceb70d8e017053a0000000000000000266a24aa21a9ede2f61c3f71d1defd3fa999dfa36953755c690689799962b48bebd836974e8cf900000000",[],"20000000","1e0377ae","6842f301",true]}"#,
        );
        assert!(message.is_ok());
        assert_eq!(
            message.unwrap().params.merkle_branches.len(),
            0,
            "Expected empty merkle branches"
        );

        let notify_str =
            include_str!("../../../p2poolv2_tests/test_data/validation/stratum/a/notify.json");
        let notify: Notify = serde_json::from_str(notify_str).unwrap();
        assert_eq!(notify.method, "mining.notify");
        assert_eq!(
            notify.params.merkle_branches.len(),
            0,
            "Expected empty merkle branches"
        );
    }

    #[test]
    fn test_new_set_difficulty_response() {
        // Test with numeric ID
        let response = Response::new_set_difficulty_response(
            Some(Id::Number(123)),
            500,
            "extranonce_value".to_string(),
            8,
        );
        let serialized = serde_json::to_string(&response).unwrap();
        assert!(serialized.contains(r#""id":123"#));
        assert!(serialized.contains(r#""mining.set_difficulty""#));
        assert!(serialized.contains("500"));
        assert!(serialized.contains(r#""extranonce_value""#));
        assert!(serialized.contains("8"));

        // Test with string ID
        let response = Response::new_set_difficulty_response(
            Some(Id::String("test-id".to_string())),
            1000,
            "nonce42".to_string(),
            4,
        );
        let serialized = serde_json::to_string(&response).unwrap();
        assert!(serialized.contains(r#""id":"test-id""#));
        assert!(serialized.contains("1000"));
        assert!(serialized.contains(r#""nonce42""#));
        assert!(serialized.contains("4"));
    }

    #[test]
    fn test_new_set_difficulty_notification() {
        let message = SetDifficultyNotification::new(1000);
        let serialized_message = serde_json::to_string(&message).unwrap();
        assert_eq!(
            serialized_message,
            r#"{"method":"mining.set_difficulty","params":[1000]}"#
        );
    }

    #[test]
    fn test_error_serialization() {
        let error = Error {
            code: -1,
            message: Cow::Owned("An error occurred".to_string()),
            data: Some(json!("Additional error data")),
        };
        let serialized_error = serde_json::to_string(&error).unwrap();
        assert_eq!(
            serialized_error,
            r#"[-1,"An error occurred","Additional error data"]"#
        );
    }

    #[test]
    fn test_id_serialization_handle_non_numbers() {
        let id_number = Id::Number(42);
        let serialized_id_number = serde_json::to_string(&id_number).unwrap();
        assert_eq!(serialized_id_number, "42");

        let id_string = Id::String("test".to_string());
        let serialized_id_string = serde_json::to_string(&id_string).unwrap();
        assert_eq!(serialized_id_string, r#""test""#);

        let id_none = Id::None(());
        let serialized_id_none = serde_json::to_string(&id_none).unwrap();
        assert_eq!(serialized_id_none, "null");
    }

    #[test]
    fn test_id_variants() {
        // Test number ID
        let json = r#"{"id":123,"method":"test","params":[]}"#;
        let message: SimpleRequest = serde_json::from_str(json).unwrap();
        assert_eq!(message.id, Some(Id::Number(123)));

        // Test string ID
        let json = r#"{"id":"abc","method":"test","params":[]}"#;
        let message: SimpleRequest = serde_json::from_str(json).unwrap();
        assert_eq!(message.id, Some(Id::String("abc".to_string())));

        // Test null ID
        let json = r#"{"id":null,"method":"test","params":[]}"#;
        let message: SimpleRequest = serde_json::from_str(json).unwrap();
        assert_eq!(message.id, None);
    }

    #[test]
    fn test_id_conversions() {
        // From ()
        let id_none = Id::from(());
        assert!(matches!(id_none, Id::None(())));

        // From i64
        let id_number = Id::from(42i64);
        assert!(matches!(id_number, Id::Number(42)));

        // From String
        let id_string = Id::from("test".to_string());
        assert!(matches!(id_string, Id::String(ref s) if s == "test"));

        // PartialEq tests
        assert_eq!(Id::Number(42), Id::Number(42));
        assert_ne!(Id::Number(42), Id::Number(43));
        assert_eq!(
            Id::String("test".to_string()),
            Id::String("test".to_string())
        );
        assert_ne!(
            Id::String("test".to_string()),
            Id::String("other".to_string())
        );
        assert_eq!(Id::None(()), Id::None(()));
        assert_ne!(Id::Number(42), Id::String("42".to_string()));
        assert_ne!(Id::None(()), Id::Number(0));
    }

    #[test]
    fn test_response_creation() {
        // Test new_ok
        let response = Response::new_ok(Some(Id::Number(1)), json!("success"));
        assert_eq!(response.id, Some(Id::Number(1)));
        assert_eq!(response.result, Some(json!("success")));
        assert!(response.error.is_none());

        // Test new_error
        let response = Response::new_error(
            Some(Id::String("abc".to_string())),
            StratumErrorCode::MethodNotFound,
        );
        assert_eq!(response.id, Some(Id::String("abc".to_string())));
        assert!(response.result.is_none());
        assert!(response.error.is_some());
        assert_eq!(response.error.as_ref().unwrap().code, -32601);
        assert_eq!(response.error.as_ref().unwrap().message, "Method not found");

        // Test new_set_difficulty
        let response = Response::new_set_difficulty_response(
            Some(Id::Number(2)),
            500,
            "abc123".to_string(),
            4,
        );
        assert_eq!(response.id, Some(Id::Number(2)));
        assert!(response.result.is_some());
        assert!(response.error.is_none());

        if let Some(Value::Array(arr)) = response.result {
            assert_eq!(arr.len(), 4);
            assert_eq!(arr[0], json!("mining.set_difficulty"));
            assert_eq!(arr[1], json!(500));
            assert_eq!(arr[2], json!("abc123"));
            assert_eq!(arr[3], json!(4));
        } else {
            panic!("Expected array result");
        }
    }

    #[test]
    fn test_new_version_rolling_configure() {
        let message =
            MiningConfigure::new_version_rolling_configure(42, Some("00000fff".into()), None, None);
        let serialized_message = serde_json::to_string(&message).unwrap();
        assert_eq!(
            serialized_message,
            r#"{"id":42,"method":"mining.configure","params":[["version-rolling"],{"version-rolling.mask":"00000fff"}]}"#
        );
    }

    #[test]
    fn test_parse_configure_with_numeric_min_bit_count() {
        let json = r#"{"id":1,"method":"mining.configure","params":[["version-rolling"],{"version-rolling.mask":"1fffe000","version-rolling.min-bit-count":2}]}"#;
        let request: Request = serde_json::from_str(json).unwrap();
        assert!(matches!(
            request,
            Request::MiningConfigureRequest(configure)
                if configure.params.1.version_rolling_min_bit_count == Some(2)
        ));
    }

    #[test]
    fn test_parse_configure_rejects_non_hex_min_bit_count() {
        let json = r#"{"id":1,"method":"mining.configure","params":[["version-rolling"],{"version-rolling.mask":"1fffe000","version-rolling.min-bit-count":"sixteen"}]}"#;
        let result = serde_json::from_str::<Request>(json);
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_configure_with_hex_string_min_bit_count() {
        let json = r#"{"id":1,"method":"mining.configure","params":[["version-rolling"],{"version-rolling.mask":"1fffe000","version-rolling.min-bit-count":"00000010"}]}"#;
        let request: Request = serde_json::from_str(json).unwrap();
        assert!(matches!(
            request,
            Request::MiningConfigureRequest(configure)
                if configure.params.1.version_rolling_min_bit_count == Some(16)
        ));
    }
}
