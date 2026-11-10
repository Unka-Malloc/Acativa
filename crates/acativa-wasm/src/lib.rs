#[cfg(any(target_arch = "wasm32", test))]
use std::collections::BTreeMap;

use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

pub const PROTOCOL: &str = "acativa.kernel.v1";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    protocol: String,
    operation: String,
    payload: serde_json::Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Describe {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Dispatch {
    intent: acativa::DispatchIntent,
    gate: acativa::DispatchGate,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Claim {
    intent: acativa::DispatchIntent,
    existing: Option<acativa::ClaimLease>,
    progress: acativa::EffectProgress,
    owner: String,
    now_unix_ms: i64,
    lease_until_unix_ms: i64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Recover {
    lease: acativa::ClaimLease,
    progress: acativa::EffectProgress,
    now_unix_ms: i64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Settle {
    lease: acativa::ClaimLease,
    progress: acativa::EffectProgress,
    recorded_output_digest: Option<String>,
    completion: acativa::EffectCompletion,
}

fn payload<T: DeserializeOwned>(value: Value) -> Result<T, &'static str> {
    if !value.is_object() {
        return Err("invalid_payload");
    }
    serde_json::from_value(value).map_err(|_| "invalid_payload")
}

#[derive(Default)]
pub struct Kernel;

impl Kernel {
    pub fn new() -> Self {
        Self
    }

    pub fn handle(&mut self, input: &[u8]) -> Vec<u8> {
        let body = match self.respond(input) {
            Ok(result) => json!({"protocol": PROTOCOL, "result": result}),
            Err(code) => json!({"protocol": PROTOCOL, "error": {"code": code}}),
        };
        serde_json::to_vec(&body).unwrap_or_else(|_| {
            json!({"protocol": PROTOCOL, "error": {"code": "encoding_failed"}})
                .to_string()
                .into_bytes()
        })
    }

    fn respond(&mut self, input: &[u8]) -> Result<Value, &'static str> {
        let request: Request = serde_json::from_slice(input).map_err(|_| "invalid_request")?;
        if request.protocol != PROTOCOL {
            return Err("protocol_mismatch");
        }
        let operation = request.operation.as_str();
        let value = request.payload;
        match operation {
            "describe" => {
                let _: Describe = payload(value)?;
                Ok(json!({
                    "protocol": PROTOCOL,
                    "version": env!("CARGO_PKG_VERSION"),
                    "abi": 1,
                    "operations": ["describe", "dispatch", "claim", "recover", "settle"]
                }))
            }
            "dispatch" => {
                let req: Dispatch = payload(value)?;
                Ok(match req.gate.evaluate(&req.intent) {
                    acativa::DispatchDecision::Dispatch => json!({"decision": "dispatch"}),
                    acativa::DispatchDecision::Refuse(reason) => {
                        json!({"decision": "refuse", "reason": reason})
                    }
                })
            }
            "claim" => {
                let req: Claim = payload(value)?;
                serde_json::to_value(acativa::claim_effect(
                    &req.intent,
                    req.existing.as_ref(),
                    req.progress,
                    &req.owner,
                    req.now_unix_ms,
                    req.lease_until_unix_ms,
                ))
                .map_err(|_| "encoding_failed")
            }
            "recover" => {
                let req: Recover = payload(value)?;
                serde_json::to_value(acativa::recover_claim(
                    &req.lease,
                    req.progress,
                    req.now_unix_ms,
                ))
                .map_err(|_| "encoding_failed")
            }
            "settle" => {
                let req: Settle = payload(value)?;
                serde_json::to_value(acativa::settle_effect(
                    &req.lease,
                    req.progress,
                    req.recorded_output_digest.as_deref(),
                    &req.completion,
                ))
                .map_err(|_| "encoding_failed")
            }
            _ => Err("unsupported_operation"),
        }
    }
}

#[cfg(any(target_arch = "wasm32", test))]
#[derive(Default)]
struct State {
    kernel: Kernel,
    buffers: BTreeMap<u32, Box<[u8]>>,
}

#[cfg(any(target_arch = "wasm32", test))]
fn sb_alloc(state: &mut State, len: u32) -> u32 {
    let mut bytes = vec![0u8; usize::try_from(len).unwrap_or(1).max(1)].into_boxed_slice();
    let ptr = bytes.as_mut_ptr() as u32;
    state.buffers.insert(ptr, bytes);
    ptr
}

#[cfg(any(target_arch = "wasm32", test))]
fn sb_call(state: &mut State, ptr: u32, len: u32) -> u64 {
    let Some(input) = state.buffers.remove(&ptr) else {
        return 0;
    };
    let len = len as usize;
    if len > input.len() {
        return 0;
    }
    let mut output = state.kernel.handle(&input[..len]).into_boxed_slice();
    let out_ptr = output.as_mut_ptr() as u32;
    let out_len = output.len() as u64;
    state.buffers.insert(out_ptr, output);
    (out_len << 32) | u64::from(out_ptr)
}

#[cfg(any(target_arch = "wasm32", test))]
fn sb_release(state: &mut State, ptr: u32) {
    state.buffers.remove(&ptr);
}

#[cfg(target_arch = "wasm32")]
mod abi {
    use std::cell::RefCell;

    use super::{State, sb_alloc as alloc_impl, sb_call as call_impl, sb_release as release_impl};

    thread_local! {
        static STATE: RefCell<State> = RefCell::new(State::default());
    }

    fn with<R>(f: impl FnOnce(&mut State) -> R) -> R {
        STATE.with(|state| f(&mut state.borrow_mut()))
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn sb_abi_version() -> u32 {
        1
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn sb_alloc(len: u32) -> u32 {
        with(|state| alloc_impl(state, len))
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn sb_call(ptr: u32, len: u32) -> u64 {
        with(|state| call_impl(state, ptr, len))
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn sb_release(ptr: u32) {
        with(|state| release_impl(state, ptr))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call(request: Value) -> Value {
        let mut kernel = Kernel::new();
        let out = kernel.handle(serde_json::to_string(&request).unwrap().as_bytes());
        serde_json::from_slice(&out).unwrap()
    }

    #[test]
    fn describe_reports_abi_and_operations() {
        let response = call(json!({
            "protocol": PROTOCOL, "operation": "describe", "payload": {}
        }));
        assert_eq!(response["protocol"], PROTOCOL);
        assert_eq!(response["result"]["abi"], 1);
        assert_eq!(
            response["result"]["operations"],
            json!(["describe", "dispatch", "claim", "recover", "settle"])
        );
    }

    #[test]
    fn malformed_and_mismatched_requests_get_static_codes() {
        let mut kernel = Kernel::new();
        let out = kernel.handle(b"not-json-sentinel-xyz");
        let response: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(response["error"]["code"], "invalid_request");
        assert!(!String::from_utf8(out).unwrap().contains("sentinel"));
        let response = call(json!({"protocol": "other", "operation": "describe", "payload": {}}));
        assert_eq!(response["error"]["code"], "protocol_mismatch");
        let response = call(json!({"protocol": PROTOCOL, "operation": "nope", "payload": {}}));
        assert_eq!(response["error"]["code"], "unsupported_operation");
        let response =
            call(json!({"protocol": PROTOCOL, "operation": "describe", "payload": null}));
        assert_eq!(response["error"]["code"], "invalid_payload");
    }

    #[test]
    fn buffer_lifecycle_is_owned() {
        let mut state = State::default();
        let ptr = sb_alloc(&mut state, 4);
        assert!(state.buffers.contains_key(&ptr));
        assert_eq!(sb_call(&mut state, ptr, 8), 0);
        assert!(!state.buffers.contains_key(&ptr));
        assert_eq!(sb_call(&mut state, 0xdead_beef, 1), 0);
        let request = json!({"protocol": PROTOCOL, "operation": "describe", "payload": {}});
        let bytes = serde_json::to_vec(&request).unwrap();
        let ptr = sb_alloc(&mut state, bytes.len() as u32);
        state.buffers.get_mut(&ptr).unwrap()[..bytes.len()].copy_from_slice(&bytes);
        let packed = sb_call(&mut state, ptr, bytes.len() as u32);
        let out_ptr = packed as u32;
        let out_len = (packed >> 32) as usize;
        assert!(!state.buffers.contains_key(&ptr));
        let output = state.buffers[&out_ptr].clone();
        assert_eq!(output.len(), out_len);
        let response: Value = serde_json::from_slice(&output).unwrap();
        assert_eq!(response["result"]["abi"], 1);
        sb_release(&mut state, out_ptr);
        assert!(!state.buffers.contains_key(&out_ptr));
        sb_release(&mut state, out_ptr);
    }
}
