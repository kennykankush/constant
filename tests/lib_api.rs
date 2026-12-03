//! Smoke test verifying Constant's public Rust library surface (`constant::*`)
//! compiles and works cleanly from external crate consumers.

use std::io::Cursor;

use constant::adapters::{AdapterRegistry, RuntimeId};
use constant::alembic::ir::{ContentBlock, MessageEvent, SessionEvent, UniversalSession};
use constant::mcp;

#[test]
fn library_crate_exposes_adapters_ir_and_mcp_server() {
    // Adapter registry & validated RuntimeId
    let id = RuntimeId::parse("c").unwrap();
    assert_eq!(id.as_str(), "claude");
    let reg = AdapterRegistry::load(false);
    assert!(reg.resolve("codex").unwrap().capabilities.can_ask());
    assert!(reg.resolve("opencode").unwrap().capabilities.can_ask());

    // Neutral IR + Dry Master replay prompt compiler
    let mut session = UniversalSession::new("lib-smoke-1".into());
    session.events.push(SessionEvent::Message(MessageEvent {
        id: None,
        parent_id: None,
        role: "user".into(),
        timestamp: None,
        blocks: vec![ContentBlock::text("text", "Library smoke test turn.")],
        metadata: Default::default(),
    }));
    let prompt = constant::adapters::compile_dry_replay_prompt(
        &session,
        "Verify?",
        false,
        Some("cobalt-01"),
        None,
    );
    assert!(prompt.contains("Library smoke test turn."));
    assert!(prompt.contains("Verify?"));

    // Embedded MCP server loop directly over in-memory streams
    let req = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n";
    let mut out = Vec::new();
    mcp::serve(Cursor::new(req), &mut out).unwrap();
    let resp: serde_json::Value =
        serde_json::from_str(std::str::from_utf8(&out).unwrap().trim()).unwrap();
    assert_eq!(resp["id"], serde_json::json!(1));
    assert_eq!(resp["result"], serde_json::json!({}));
}
