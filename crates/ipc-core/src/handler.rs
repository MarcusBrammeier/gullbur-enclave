use std::collections::HashMap;
use std::sync::Arc;

use ipc_protocol::{JsonRpcError, JsonRpcRequest, JsonRpcResponse, RpcError};

pub type HandlerFn = Arc<
    dyn Fn(
            serde_json::Value,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<serde_json::Value, RpcError>> + Send>,
        > + Send
        + Sync,
>;

pub enum DispatchResult {
    Success(JsonRpcResponse),
    Error(JsonRpcError),
}

/// Consulted on every dispatch before the handler runs (the default-deny
/// authorization table). Receives the method name and the raw `params` value (so the guard
/// can check a per-call capability token carried in `params.__capability`). Returning `Err`
/// short-circuits the request; the handler never runs.
pub type DispatchGuard =
    Arc<dyn Fn(&str, &serde_json::Value) -> Result<(), RpcError> + Send + Sync>;

/// Reserved params key carrying the per-call capability token. Stripped from the params
/// handed to the handler after the guard has checked it.
pub const CAPABILITY_PARAM: &str = "__capability";

/// Server-set marker inserted into handler params when the request carried a
/// `__capability` key that passed the dispatch guard. Handlers use it to make
/// approval mandatory for capability-token-authenticated calls even when the
/// caller omits `origin`. Any caller-supplied value is stripped before dispatch,
/// so the marker cannot be spoofed.
pub const CAPABILITY_AUTHENTICATED_PARAM: &str = "__capability_authenticated";

pub struct MessageHandler {
    handlers: HashMap<String, HandlerFn>,
    guard: Option<DispatchGuard>,
}

impl MessageHandler {
    pub fn new() -> Self {
        Self {
            handlers: HashMap::new(),
            guard: None,
        }
    }

    /// Install the dispatch guard. Unknown methods still answer `method not found`; a known
    /// method the guard rejects answers the guard's error.
    pub fn set_guard(&mut self, guard: DispatchGuard) {
        self.guard = Some(guard);
    }

    /// Every registered method name, sorted. Used by the auth-table registry test.
    pub fn method_names(&self) -> Vec<&str> {
        let mut names: Vec<&str> = self.handlers.keys().map(String::as_str).collect();
        names.sort_unstable();
        names
    }

    pub fn register<F, Fut>(&mut self, method: &str, handler: F)
    where
        F: Fn(serde_json::Value) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = Result<serde_json::Value, RpcError>> + Send + 'static,
    {
        self.handlers.insert(
            method.to_string(),
            Arc::new(move |params| Box::pin(handler(params))),
        );
    }

    pub async fn dispatch(&self, request: JsonRpcRequest) -> DispatchResult {
        let id = request.id;
        let Some(handler) = self.handlers.get(&request.method) else {
            return DispatchResult::Error(JsonRpcError::new(RpcError::method_not_found(), id));
        };
        if let Some(guard) = &self.guard {
            let params_for_guard = request.params.as_ref().unwrap_or(&serde_json::Value::Null);
            if let Err(e) = guard(&request.method, params_for_guard) {
                return DispatchResult::Error(JsonRpcError::new(e, id));
            }
        }
        let mut params = request.params.unwrap_or(serde_json::Value::Null);
        // The capability token is a guard input, not handler input: strip the reserved
        // key once the guard has passed so handlers never see it. When the token was
        // present (and the guard accepted it), record that the call was authenticated
        // by a capability token for the handler's approval-gate decision. Clear any
        // caller-supplied marker first so it cannot be spoofed.
        if let Some(object) = params.as_object_mut() {
            let authenticated = object.remove(CAPABILITY_PARAM).is_some();
            object.remove(CAPABILITY_AUTHENTICATED_PARAM);
            if authenticated {
                object.insert(
                    CAPABILITY_AUTHENTICATED_PARAM.to_string(),
                    serde_json::Value::Bool(true),
                );
            }
        }
        match handler(params).await {
            Ok(result) => DispatchResult::Success(JsonRpcResponse::new(result, id)),
            Err(e) => DispatchResult::Error(JsonRpcError::new(e, id)),
        }
    }
}

impl Default for MessageHandler {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ipc_protocol::JsonRpcRequest;

    #[tokio::test]
    async fn test_handler_new_and_method_not_found() {
        let handler = MessageHandler::new();
        let req = JsonRpcRequest::new("unknown_method", None, 1);
        match handler.dispatch(req).await {
            DispatchResult::Error(err) => {
                assert_eq!(err.error.code, -32601);
                assert_eq!(err.id, 1);
            }
            _ => panic!("Expected Error for unknown method"),
        }
    }

    #[tokio::test]
    async fn test_handler_register_and_dispatch() {
        let mut handler = MessageHandler::new();
        handler.register("echo", |params| async move { Ok(params) });
        let req = JsonRpcRequest::new("echo", Some(serde_json::json!({"hello": "world"})), 42);
        match handler.dispatch(req).await {
            DispatchResult::Success(resp) => {
                assert_eq!(resp.id, 42);
                assert_eq!(resp.result, serde_json::json!({"hello": "world"}));
            }
            _ => panic!("Expected Success"),
        }
    }

    #[test]
    fn test_handler_new_is_empty() {
        let _handler = MessageHandler::new();
        // Verifies construction without error
    }

    #[tokio::test]
    async fn test_guard_receives_params_and_reserved_key_is_stripped() {
        let mut handler = MessageHandler::new();
        let seen = Arc::new(std::sync::Mutex::new(Vec::<serde_json::Value>::new()));
        let seen_guard = Arc::clone(&seen);
        handler.set_guard(Arc::new(move |_method, params| {
            seen_guard
                .lock()
                .expect("test invariant")
                .push(params.clone());
            Ok(())
        }));
        handler.register("echo", |params| async move { Ok(params) });

        let req = JsonRpcRequest::new(
            "echo",
            Some(serde_json::json!({"hello": "world", "__capability": "secret-token"})),
            1,
        );
        match handler.dispatch(req).await {
            DispatchResult::Success(resp) => {
                assert_eq!(
                    resp.result,
                    serde_json::json!({
                        "hello": "world",
                        "__capability_authenticated": true
                    }),
                    "handler must not see the reserved capability key, only the server-set marker"
                );
            }
            _ => panic!("Expected Success"),
        }
        let guarded = seen.lock().expect("test invariant").clone();
        assert_eq!(
            guarded,
            vec![serde_json::json!({"hello": "world", "__capability": "secret-token"})],
            "guard must receive the raw params including __capability"
        );
    }

    #[tokio::test]
    async fn test_call_without_capability_has_no_authenticated_marker_and_spoof_is_stripped() {
        let mut handler = MessageHandler::new();
        handler.register("echo", |params| async move { Ok(params) });
        let req = JsonRpcRequest::new("echo", Some(serde_json::json!({"hello": "world"})), 1);
        match handler.dispatch(req).await {
            DispatchResult::Success(resp) => {
                assert_eq!(resp.result, serde_json::json!({"hello": "world"}));
            }
            _ => panic!("Expected Success"),
        }
        let spoofed = JsonRpcRequest::new(
            "echo",
            Some(serde_json::json!({
                "hello": "world",
                "__capability_authenticated": true
            })),
            2,
        );
        match handler.dispatch(spoofed).await {
            DispatchResult::Success(resp) => {
                assert_eq!(
                    resp.result,
                    serde_json::json!({"hello": "world"}),
                    "caller-supplied marker must be stripped"
                );
            }
            _ => panic!("Expected Success"),
        }
    }

    #[tokio::test]
    async fn test_guard_sees_null_params_and_non_object_params_pass_through() {
        let mut handler = MessageHandler::new();
        let seen = Arc::new(std::sync::Mutex::new(Vec::<serde_json::Value>::new()));
        let seen_guard = Arc::clone(&seen);
        handler.set_guard(Arc::new(move |_method, params| {
            seen_guard
                .lock()
                .expect("test invariant")
                .push(params.clone());
            Ok(())
        }));
        handler.register("echo", |params| async move { Ok(params) });

        // No params → guard sees Null.
        let req = JsonRpcRequest::new("echo", None, 1);
        match handler.dispatch(req).await {
            DispatchResult::Success(resp) => assert_eq!(resp.result, serde_json::Value::Null),
            _ => panic!("Expected Success"),
        }
        // Array params pass through unchanged (nothing to strip).
        let req = JsonRpcRequest::new("echo", Some(serde_json::json!([1, 2, 3])), 2);
        match handler.dispatch(req).await {
            DispatchResult::Success(resp) => {
                assert_eq!(resp.result, serde_json::json!([1, 2, 3]))
            }
            _ => panic!("Expected Success"),
        }
        assert_eq!(
            seen.lock().expect("test invariant").clone(),
            vec![serde_json::Value::Null, serde_json::json!([1, 2, 3])]
        );
    }

    #[tokio::test]
    async fn test_guard_rejection_short_circuits_handler() {
        let mut handler = MessageHandler::new();
        handler.set_guard(Arc::new(|_method, _params| {
            Err(RpcError::new(-32002, "denied"))
        }));
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hits_body = Arc::clone(&hits);
        handler.register("echo", move |params| {
            let hits_body = Arc::clone(&hits_body);
            async move {
                hits_body.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(params)
            }
        });
        match handler
            .dispatch(JsonRpcRequest::new("echo", Some(serde_json::json!({})), 1))
            .await
        {
            DispatchResult::Error(e) => assert_eq!(e.error.code, -32002),
            _ => panic!("Expected Error"),
        }
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 0);
    }
}
