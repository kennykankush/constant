//! Check the agent-facing contract without opening any runtime stores.
use serde_json::{Value, json};
use std::io::Cursor;
use std::process::Command;

fn rpc(method: &str, params: Value) -> Value {
    let request = json!({"jsonrpc":"2.0","id":1,"method":method,"params":params});
    let mut out = Vec::new();
    constant::mcp::serve(Cursor::new(format!("{request}\n")), &mut out).unwrap();
    serde_json::from_slice(&out).unwrap()
}

#[test]
fn guide_version_and_discovery_metadata_follow_the_binary() {
    let init = rpc("initialize", json!({"protocolVersion":"2025-06-18"}));
    let server = &init["result"];
    assert_eq!(server["serverInfo"]["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(server["capabilities"]["resources"]["subscribe"], false);
    let instructions = server["instructions"].as_str().unwrap();
    for term in [
        "constant_search",
        "constant_sessions",
        "next_cursor",
        "coverage.complete",
        "freshness.status",
        "constant://skill.md",
    ] {
        assert!(instructions.contains(term), "{term}");
    }

    let discovery = rpc("resources/list", json!({}));
    let resources = discovery["result"]["resources"].as_array().unwrap();
    assert_eq!(resources.len(), 1);
    let uri = &resources[0]["uri"];
    assert_eq!(uri, "constant://skill.md");
    let resource = rpc("resources/read", json!({"uri":uri}));
    let content = &resource["result"]["contents"][0];
    assert_eq!(content["uri"], *uri);
    assert_eq!(content["mimeType"], "text/markdown");
    let guide = content["text"].as_str().unwrap();
    let cli = Command::new(env!("CARGO_BIN_EXE_constant"))
        .arg("--skill")
        .env("CONSTANT_NO_UPDATE_CHECK", "1")
        .env_remove("CODEX_SQLITE_HOME")
        .env_remove("TRANSESSION_CODEX_HOME")
        .output()
        .unwrap();
    assert!(cli.status.success());
    assert_eq!(cli.stdout, guide.as_bytes());
    assert_eq!(guide, include_str!("../skills/constant/SKILL.md"));
    assert!(guide.contains(concat!("# Constant v", env!("CARGO_PKG_VERSION"))));
    let manifest: Value = serde_json::from_str(include_str!("../server.json")).unwrap();
    assert_eq!(manifest["version"], server["serverInfo"]["version"]);
    assert!(manifest["description"].as_str().unwrap().chars().count() <= 100);
    assert_eq!(
        manifest["_meta"]["io.modelcontextprotocol.registry/publisher-provided"]["localStdio"]["guide"],
        *uri
    );

    let cli = Command::new(env!("CARGO_BIN_EXE_constant"))
        .args(["mcp", "--help"])
        .env("CONSTANT_NO_UPDATE_CHECK", "1")
        .env_remove("CODEX_SQLITE_HOME")
        .env_remove("TRANSESSION_CODEX_HOME")
        .output()
        .unwrap();
    assert!(cli.status.success());
    let help = String::from_utf8(cli.stdout).unwrap();
    let catalog = rpc("tools/list", json!({}));
    let tools = catalog["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 12);
    for tool in tools {
        let name = tool["name"].as_str().unwrap();
        assert!(guide.contains(name) && help.contains(name), "{name}");
        assert_eq!(
            tool["inputSchema"]["properties"]["max_chars"]["type"], "integer",
            "{name}"
        );
    }
    let discovery = tools
        .iter()
        .find(|t| t["name"] == "constant_sessions")
        .unwrap();
    for key in [
        "contains",
        "include_archived",
        "cursor",
        "budget_ms",
        "scan_limit",
    ] {
        assert!(
            discovery["inputSchema"]["properties"][key].is_object(),
            "{key}"
        );
    }
}

#[test]
fn the_guide_resource_never_opens_a_caller_supplied_path() {
    for uri in [
        "file:///etc/hosts",
        "constant://skill.md/../Cargo.toml",
        "constant://session",
    ] {
        let res = rpc("resources/read", json!({"uri":uri}));
        assert_eq!(res["error"]["code"], -32002);
        assert!(res.get("result").is_none());
    }
    assert_eq!(rpc("resources/read", json!({}))["error"]["code"], -32602);
}
