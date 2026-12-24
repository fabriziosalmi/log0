// SPDX-FileCopyrightText: 2026 Fabrizio Salmi <https://github.com/fabriziosalmi>
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeSet;
use std::io::{self, BufRead, Write};
use std::path::Path;
use std::time::Instant;

use log0_core::{Database, QueryOptions, inspect_database};
use serde_json::{Value, json};

/// Runs a standards-compliant stdio JSON-RPC 2.0 MCP server exposing:
/// - `log0_inspect`: segment inventory, disk usage, time bounds, and inferred schemas
/// - `log0_templates`: deduplicated structural log templates across all segments (token-efficient AI overview)
/// - `log0_query`: execute any `log0` pipe query with pruning diagnostics
pub fn run_mcp(db_dir: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = stdout.lock();

    for line_res in stdin.lock().lines() {
        let line = line_res?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let req: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                let err = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32700, "message": format!("parse error: {e}") }
                });
                writeln!(out, "{err}")?;
                out.flush()?;
                continue;
            }
        };

        let id = req.get("id").cloned();
        let method = req.get("method").and_then(Value::as_str).unwrap_or("");
        let params = req.get("params").cloned().unwrap_or(Value::Null);

        // Notifications carry no `id` and require no response
        let Some(req_id) = id else {
            continue;
        };

        let resp = match method {
            "initialize" => json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": { "tools": {} },
                    "serverInfo": {
                        "name": "log0",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }
            }),
            "ping" => json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {}
            }),
            "tools/list" => json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "tools": [
                        {
                            "name": "log0_inspect",
                            "description": "Inspect log0 database segments, total rows, disk bytes/row, time bounds, and inferred typed schemas.",
                            "inputSchema": {
                                "type": "object",
                                "properties": {},
                                "additionalProperties": false
                            }
                        },
                        {
                            "name": "log0_templates",
                            "description": "List deduplicated structural log templates extracted across segments. Ideal for understanding millions of log lines in a few hundred tokens.",
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "limit": {
                                        "type": "integer",
                                        "description": "Maximum number of templates to return (default 100)."
                                    }
                                },
                                "additionalProperties": false
                            }
                        },
                        {
                            "name": "log0_query",
                            "description": "Execute a log0 pipe query (e.g. `msg~\"upstream timed out\" | count`, `* | topk 20 client_ip`, `stream=\"edge-eu-01/caddy-waf\" severity=error | histogram 5m`, or `status>=500 | limit 10`).",
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "query": {
                                        "type": "string",
                                        "description": "log0 pipe query expression."
                                    }
                                },
                                "required": ["query"],
                                "additionalProperties": false
                            }
                        }
                    ]
                }
            }),
            "tools/call" => handle_tool_call(db_dir, req_id, &params),
            _ => json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "error": { "code": -32601, "message": format!("method not found: {method}") }
            }),
        };

        writeln!(out, "{resp}")?;
        out.flush()?;
    }

    Ok(())
}

fn handle_tool_call(db_dir: &Path, req_id: Value, params: &Value) -> Value {
    let tool = params.get("name").and_then(Value::as_str).unwrap_or("");
    let args = params.get("arguments").cloned().unwrap_or(json!({}));

    let result: Result<Value, String> = match tool {
        "log0_inspect" => inspect_database(db_dir)
            .map(|r| serde_json::to_value(r).unwrap_or(Value::Null))
            .map_err(|e| e.to_string()),
        "log0_templates" => {
            let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(100) as usize;
            Database::open(db_dir)
                .map(|db| {
                    let mut set = BTreeSet::new();
                    for seg in &db.segments {
                        for entry in seg.manifest.templates.iter().skip(1) {
                            if !entry.pattern.is_empty() {
                                set.insert(entry.pattern.clone());
                            }
                        }
                    }
                    let total = set.len();
                    let templates: Vec<String> = set.into_iter().take(limit).collect();
                    json!({
                        "total_unique_templates": total,
                        "returned": templates.len(),
                        "templates": templates
                    })
                })
                .map_err(|e| e.to_string())
        }
        "log0_query" => {
            let Some(q) = args.get("query").and_then(Value::as_str) else {
                return mcp_tool_error(req_id, "missing required argument: query");
            };
            Database::open(db_dir)
                .and_then(|db| {
                    let t0 = Instant::now();
                    let (output, stats) = db.execute_query(q, QueryOptions::default())?;
                    let mut result = json!({
                        "query": q,
                        "query_ms": (t0.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0,
                        "blocks_scanned": stats.blocks_scanned,
                        "blocks_total": stats.blocks_total,
                        "bytes_read": stats.bytes_read,
                        "output": output
                    });
                    if !db.unreadable.is_empty() {
                        let n = db.unreadable.len();
                        result["warning"] =
                            format!("{n} segments cannot be read: rows are missing").into();
                    }
                    Ok(result)
                })
                .map_err(|e| e.to_string())
        }
        other => Err(format!("unknown tool: {other}")),
    };

    match result {
        Ok(payload) => json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "content": [{
                    "type": "text",
                    "text": serde_json::to_string_pretty(&payload).unwrap_or_default()
                }],
                "isError": false
            }
        }),
        Err(msg) => mcp_tool_error(req_id, &msg),
    }
}

fn mcp_tool_error(req_id: Value, msg: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": req_id,
        "result": {
            "content": [{ "type": "text", "text": msg }],
            "isError": true
        }
    })
}
