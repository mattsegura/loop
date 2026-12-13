// SPDX-License-Identifier: AGPL-3.0-only
use crate::profiles::Profile;
use anyhow::{anyhow, bail, ensure, Result};
use loop_pipe::{
    client::{connect_daemon, rpc_call},
    protocol::{
        b64_decode, read_json_line, write_json_line, DaemonData, DaemonRequest, MapMachine,
        MapTargetEntry, RunClientMsg, RunServerMsg,
    },
};
use serde_json::{json, Value};
use std::path::Path;

pub fn catalog() -> Vec<Value> {
    let field = |label: &str| json!({"type":"string","minLength":1,"description":label});
    let computer = field("Exact computer name or device ID from list_computers");
    let action = field("Exact ID from find_actions, including the computer");
    let tool = |name: &str,
                title: &str,
                description: &str,
                props: Value,
                required: &[&str],
                read: bool| {
        json!({
            "name":name,"title":title,"description":description,
            "inputSchema":{"type":"object","properties":props,"required":required,"additionalProperties":false},
            "annotations":{"readOnlyHint":read,"destructiveHint":!read,"idempotentHint":read,"openWorldHint":true}
        })
    };
    vec![
        tool("list_computers","Your computers","See My Loop and Shared with me, including offline computers.",json!({}),&[],true),
        tool("check_connection","Check a connection","Check if a computer answers and whether access is available.",json!({"computer":computer}),&["computer"],true),
        tool("list_access","What can I use?","See this agent’s current access and available tools.",json!({}),&[],true),
        tool("find_actions","Find a tool","Find shared commands and tool servers by name or description.",json!({"computer":computer,"query":field("Words to look for")}),&[],true),
        tool("get_action","View tool details","Inspect a command or list tools and input formats on an approved MCP server.",json!({"action":action}),&["action"],false),
        tool("run_action","Use a tool","Run one authorized command or call a named tool on a shared server. May change files. Check before retrying.",json!({
            "action":action, "args":{"type":"array","items":{"type":"string"},"maxItems":64,"description":"Separate command arguments, without shell quoting"},
            "tool":field("Name on a shared MCP server"),"input":{"type":"object","description":"Inputs for that MCP tool"},
            "operationId":field("Optional unique attempt ID to prevent duplicate execution")
        }), &["action"],false)
    ]
}

pub fn validate_args(name: &str, args: &Value) -> Result<()> {
    let tool = catalog()
        .into_iter()
        .find(|t| t["name"] == name)
        .ok_or_else(|| anyhow!("Unknown Loop tool"))?;
    let schema = &tool["inputSchema"];
    let values = args
        .as_object()
        .ok_or_else(|| anyhow!("Expected an object of inputs"))?;
    for key in schema["required"].as_array().unwrap() {
        ensure!(values.contains_key(key.as_str().unwrap()), "Missing {key}");
    }
    for (key, v) in values {
        let valid = match schema["properties"][key]["type"].as_str() {
            Some("string") => v
                .as_str()
                .is_some_and(|s| !s.trim().is_empty() && !s.contains('\0')),
            Some("object") => v.is_object(),
            Some("array") => v.as_array().is_some_and(|a| {
                a.len() <= 64
                    && a.iter().all(|s| {
                        s.as_str()
                            .is_some_and(|s| s.len() <= 16384 && !s.contains('\0'))
                    })
            }),
            _ => false,
        };
        ensure!(valid, "Unexpected or invalid input: {key}");
    }
    Ok(())
}

fn group(m: &MapMachine) -> &'static str {
    if m.loop_side.as_deref() == Some("yourLoop") {
        "My Loop"
    } else {
        "Shared with me"
    }
}
fn action_id(t: &MapTargetEntry) -> String {
    format!("{}/{}", t.machine, t.name)
}
fn action(t: &MapTargetEntry) -> Value {
    json!({"id":action_id(t),"computer":t.machine,"description":t.summary,
        "type":if t.kind=="mcp" {"Tool server"} else if t.kind=="shell" {"Full command access"} else {"Command"},
        "acceptsArguments":t.allow_args,"subcommands":t.allowed_subcommands,"expiresAt":t.expires_at})
}
fn may_show(p: &Profile, m: &MapMachine, t: &MapTargetEntry) -> bool {
    if !m.online
        || m.availability != "online"
        || m.endpoint_id != t.endpoint_id
        || m.name != t.machine
    {
        return false;
    }
    let allowed = group(m) == "My Loop"
        && p.scope
            .grants
            .iter()
            .any(|g| g.endpoint == t.endpoint_id && g.kind == t.kind && g.tool == t.name);
    if !allowed {
        return false;
    }
    match t.kind.as_str() {
        "cmd" => true,
        "mcp" => !t.allow_args,
        _ => false,
    }
}
fn computer(m: &MapMachine, tools: &[MapTargetEntry]) -> Value {
    let visible = tools
        .iter()
        .filter(|t| t.endpoint_id == m.endpoint_id)
        .collect::<Vec<_>>();
    let access = match m.availability.as_str() {
        "pending" => "Waiting for approval",
        "denied" | "revoked" => "No access",
        _ if !m.online => "Unavailable",
        _ if visible.is_empty() => "Nothing shared yet",
        _ if visible.iter().any(|t| t.kind == "shell") => "Full command access",
        _ => "Selected tools",
    };
    json!({"computer":m.name,"id":m.device_id,"group":group(m),
        "status":if m.online {"Online"} else {"Offline"},"access":access,
        "toolCount":if m.online {Some(visible.len())} else {None},
        "hint":if !m.online {Some("Check that this computer is awake and Loop is running.")} else {None}})
}

pub async fn execute(
    dir: &Path,
    agent: &str,
    p: &Profile,
    name: &str,
    args: &Value,
) -> Result<Value> {
    let filter = args["computer"].as_str();
    let probe = |path: std::path::PathBuf, peer: Option<String>| async move {
        let DaemonData::Map(data) =
            rpc_call(&path, &DaemonRequest::Map { query: None, peer }).await?
        else {
            bail!("Cannot list computers")
        };
        Ok::<_, anyhow::Error>(data)
    };
    let scope = &p.scope;
    let mut data = loop_pipe::protocol::MapReplyData {
        ok: true,
        machines: vec![],
        targets: vec![],
    };
    let mut endpoints = std::collections::BTreeSet::new();
    let mut probes = tokio::task::JoinSet::new();
    let filter_matches_cached = filter.is_some_and(|f| {
        scope.grants.iter().any(|grant| {
            grant.computer.eq_ignore_ascii_case(f)
                || loop_pipe::identity::short_device_id(&grant.endpoint).eq_ignore_ascii_case(f)
        })
    });
    for grant in &scope.grants {
        if filter_matches_cached
            && filter.is_some_and(|f| {
                !grant.computer.eq_ignore_ascii_case(f)
                    && !loop_pipe::identity::short_device_id(&grant.endpoint)
                        .eq_ignore_ascii_case(f)
            })
        {
            continue;
        }
        if endpoints.insert(&grant.endpoint) {
            probes.spawn(probe(dir.to_owned(), Some(grant.endpoint.clone())));
        }
    }
    while let Some(res) = probes.join_next().await {
        let map = res??;
        data.machines.extend(map.machines);
        data.targets.extend(map.targets);
    }
    dispatch(dir, agent, p, name, args, data).await
}

async fn dispatch(
    dir: &Path,
    agent: &str,
    p: &Profile,
    name: &str,
    args: &Value,
    mut data: loop_pipe::protocol::MapReplyData,
) -> Result<Value> {
    let filter = args["computer"].as_str();
    ensure!(
        data.machines.iter().all(|m| !m.endpoint_id.is_empty()),
        "Restart the background service with this build of Loop to use the plugin."
    );
    data.machines.retain(|m| {
        group(m) == "My Loop" && p.scope.grants.iter().any(|g| g.endpoint == m.endpoint_id)
    });
    if let Some(f) = filter {
        data.machines
            .retain(|m| m.name.eq_ignore_ascii_case(f) || m.device_id.eq_ignore_ascii_case(f));
        ensure!(
            data.machines.len() == 1,
            "Choose an exact computer name or device ID from list_computers."
        );
    }
    data.targets
        .retain(|t| data.machines.iter().any(|m| may_show(p, m, t)));
    data.machines.sort_by(|a, b| a.name.cmp(&b.name));
    data.targets.sort_by(|a, b| a.target.cmp(&b.target));
    let machines = data
        .machines
        .iter()
        .map(|m| computer(m, &data.targets))
        .collect::<Vec<_>>();
    match name {
        "list_computers" => return Ok(json!({"computers":machines})),
        "check_connection" => {
            return machines
                .into_iter()
                .next()
                .ok_or_else(|| anyhow!("Computer not found"))
        }
        "list_access" => {
            return Ok(
                json!({"agent":agent,"access":p.mode(),"expiresAt":p.scope.expires,
            "computers":machines,"actions":data.targets.iter().map(action).collect::<Vec<_>>()}),
            )
        }
        "find_actions" => {
            let query = args["query"].as_str().unwrap_or("").to_lowercase();
            let actions = data
                .targets
                .iter()
                .filter(|t| {
                    format!("{} {}", action_id(t), t.summary)
                        .to_lowercase()
                        .contains(&query)
                })
                .map(action)
                .collect::<Vec<_>>();
            return Ok(json!({"actions":actions}));
        }
        "get_action" | "run_action" => (),
        _ => bail!("Unknown tool"),
    }
    let id = args["action"].as_str().unwrap_or_default();
    let mut matches = data.targets.iter().filter(|t| action_id(t) == id);
    let t = matches.next().ok_or_else(|| {
        anyhow!("Tool unavailable. Check the connection and ask the owner about access.")
    })?;
    ensure!(
        matches.next().is_none(),
        "More than one match. Rename one of the computers first."
    );
    ensure!(
        loop_pipe::state::validate_target_name(&t.name)? == t.name,
        "Invalid tool name"
    );
    let route = format!("{}/{}", t.endpoint_id, t.name);
    if name == "get_action" {
        let mut info = action(t);
        if t.kind == "mcp" {
            info["tools"] = super::bridge::use_server(dir, &p.generation, &route, None).await?;
        }
        return Ok(info);
    }
    let reserve = || -> Result<()> {
        if let Some(op) = args["operationId"].as_str() {
            crate::agent::reserve(dir, op)?;
        }
        Ok(())
    };
    if t.kind == "mcp" {
        ensure!(
            args.get("args").is_none(),
            "Use tool and input for a tool server."
        );
        let tool = args["tool"]
            .as_str()
            .ok_or_else(|| anyhow!("Select a tool with get_action first."))?;
        reserve()?;
        return super::bridge::use_server(
            dir,
            &p.generation,
            &route,
            Some((
                tool,
                args.get("input").cloned().unwrap_or_else(|| json!({})),
            )),
        )
        .await;
    }
    ensure!(
        args.get("tool").is_none() && args.get("input").is_none(),
        "Use args for a command."
    );
    let argv: Vec<String> =
        serde_json::from_value(args.get("args").cloned().unwrap_or_else(|| json!([])))?;
    ensure!(
        argv.is_empty() || t.allow_args,
        "This tool takes no arguments."
    );
    ensure!(
        t.allowed_subcommands.is_empty()
            || argv
                .first()
                .is_some_and(|s| t.allowed_subcommands.contains(s)),
        "Choose an allowed subcommand."
    );
    ensure!(
        t.kind != "shell" || !argv.is_empty(),
        "Specify the program and arguments."
    );
    reserve()?;
    run_on(connect_daemon(dir).await?, route, argv, t.kind == "cmd").await
}

// Never attach command stdin to the JSON-RPC channel. Closing this socket cancels the run.
async fn run_on(
    mut stream: tokio::net::UnixStream,
    target: String,
    args: Vec<String>,
    checked: bool,
) -> Result<Value> {
    write_json_line(
        &mut stream,
        &if checked {
            DaemonRequest::RunCommand { target, args }
        } else {
            DaemonRequest::Run {
                target,
                args,
                pty: None,
            }
        },
    )
    .await?;
    write_json_line(&mut stream, &RunClientMsg::Eof).await?;
    let mut reader = tokio::io::BufReader::new(stream);
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let mut clipped = false;
    loop {
        let msg = read_json_line::<_, RunServerMsg>(&mut reader)
            .await?
            .ok_or_else(|| anyhow!("Connection closed. Check the outcome before retrying."))?;
        let append = |buf: &mut Vec<u8>, data: String| -> Result<bool> {
            let decoded = b64_decode(&data)?;
            let n = (32768 - buf.len()).min(decoded.len());
            buf.extend_from_slice(&decoded[..n]);
            Ok(n < decoded.len())
        };
        match msg {
            RunServerMsg::Stdout { data } => clipped |= append(&mut out, data)?,
            RunServerMsg::Stderr { data } => clipped |= append(&mut err, data)?,
            RunServerMsg::Exit {
                code,
                timed_out,
                truncated,
                error,
            } => {
                return Ok(json!({
                    "ok":code==0 && !timed_out && error.is_none(),"exitCode":code,"timedOut":timed_out,
                    "truncated":truncated || clipped,"stdout":String::from_utf8_lossy(&out),
                    "stderr":String::from_utf8_lossy(&err),"error":error
                }))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profiles::Scope;
    use loop_pipe::protocol::{b64_encode, MapReplyData};
    use tokio::net::UnixStream;
    fn fixture() -> (Profile, MapReplyData) {
        let p = Profile {
            generation: "a".repeat(24),
            owner: "a".repeat(64),
            scope: Scope {
                grants: vec![
                    crate::profiles::Grant {
                        endpoint: "a".repeat(64),
                        computer: "studio".into(),
                        tool: "greet".into(),
                        kind: "cmd".into(),
                    },
                    crate::profiles::Grant {
                        endpoint: "a".repeat(64),
                        computer: "studio".into(),
                        tool: "fs-mcp".into(),
                        kind: "mcp".into(),
                    },
                    crate::profiles::Grant {
                        endpoint: "c".repeat(64),
                        computer: "asleep".into(),
                        tool: "greet".into(),
                        kind: "cmd".into(),
                    },
                ],
                expires: None,
            },
        };
        let mut map = MapReplyData {
            ok: true,
            machines: vec![],
            targets: vec![],
        };
        for (key, name, side, state) in [
            ("a", "studio", "yourLoop", "online"),
            ("b", "outside", "otherLoop", "online"),
            ("c", "asleep", "yourLoop", "unreachable"),
            ("d", "guest", "otherLoop", "pending"),
        ] {
            let ep = key.repeat(64);
            map.machines.push(MapMachine {
                endpoint_id: ep.clone(),
                device_id: format!("dev_{key}"),
                name: name.into(),
                location: "remote".into(),
                loop_side: Some(side.into()),
                online: state != "unreachable",
                availability: state.into(),
                error: None,
            });
            for (tool, kind, allow_args) in [
                ("greet", "cmd", false),
                ("shell", "shell", true),
                ("web", "tcp", false),
                ("fs-mcp", "mcp", false),
                ("pipe", "pipe", false),
                ("mcp-any", "mcp", true),
            ] {
                map.targets.push(MapTargetEntry {
                    endpoint_id: ep.clone(),
                    share_mode: None,
                    target: format!("{name}/{tool}"),
                    machine: name.into(),
                    location: "remote".into(),
                    name: tool.into(),
                    kind: kind.into(),
                    summary: "example".into(),
                    allow_args,
                    allowed_subcommands: vec![],
                    expires_at: None,
                    ephemeral: false,
                });
            }
        }
        (p, map)
    }
    #[tokio::test]
    async fn ownership_availability_and_access_are_independent() {
        let (p, map) = fixture();
        let v = dispatch(Path::new("."), "tester", &p, "list_access", &json!({}), map)
            .await
            .unwrap();
        let ms = v["computers"].as_array().unwrap();
        let m = |n: &str| ms.iter().find(|m| m["computer"] == n).unwrap();
        assert_eq!(m("asleep")["status"], "Offline");
        assert_eq!(m("asleep")["group"], "My Loop");
        assert_eq!(m("studio")["access"], "Selected tools");
        assert_eq!(v["actions"].as_array().unwrap().len(), 2);
    }
    #[tokio::test]
    async fn selected_tools_are_enforced_before_dispatch() {
        let (mut p, map) = fixture();
        p.scope = Scope {
            grants: vec![
                crate::profiles::Grant {
                    endpoint: "a".repeat(64),
                    computer: "studio".into(),
                    tool: "greet".into(),
                    kind: "cmd".into(),
                },
                crate::profiles::Grant {
                    endpoint: "a".repeat(64),
                    computer: "studio".into(),
                    tool: "shell".into(),
                    kind: "shell".into(),
                },
            ],
            expires: None,
        };
        let call = async |name: &str, args: &Value| {
            dispatch(Path::new("."), "tester", &p, name, args, map.clone()).await
        };
        let v = call("list_access", &json!({})).await.unwrap();
        assert_eq!(v["computers"].as_array().unwrap().len(), 1);
        assert_eq!(v["actions"].as_array().unwrap().len(), 1);
        assert_eq!(v["actions"][0]["id"], "studio/greet");
        assert_eq!(
            call("get_action", &json!({"action":"studio/greet"}))
                .await
                .unwrap()["type"],
            "Command"
        );
        for id in [
            "studio/shell",
            "studio/mcp-demo",
            "outside/greet",
            "local/greet",
            "greet",
            "studio/../greet",
        ] {
            assert!(call("run_action", &json!({"action":id}))
                .await
                .unwrap_err()
                .to_string()
                .contains("unavailable"));
        }
        assert!(call(
            "run_action",
            &json!({"action":"studio/greet","args":["extra"]})
        )
        .await
        .unwrap_err()
        .to_string()
        .contains("no arguments"));
    }
    #[test]
    fn inputs_reject_privilege_and_type_changes() {
        assert!(validate_args("agents.trust", &json!({})).is_err());
        assert!(validate_args("list_access", &json!({"agent":"owner"})).is_err());
        assert!(validate_args("run_action", &json!({"action":"a/b","args":"echo"})).is_err());
        assert!(validate_args("get_action", &json!({})).is_err());
        assert!(validate_args("run_action", &json!({"action":"a/b","args":["one","two"]})).is_ok());
    }
    #[tokio::test]
    async fn command_uses_separate_arguments_eof_and_bounded_results() {
        let (client, server) = UnixStream::pair().unwrap();
        let worker = tokio::spawn(async move {
            let mut peer = tokio::io::BufReader::new(server);
            let req = read_json_line::<_, DaemonRequest>(&mut peer)
                .await
                .unwrap()
                .unwrap();
            assert!(
                matches!(req,DaemonRequest::Run{target,args,pty:None} if target=="node/tool" && args==["two words","$literal"])
            );
            assert!(matches!(
                read_json_line::<_, RunClientMsg>(&mut peer).await.unwrap(),
                Some(RunClientMsg::Eof)
            ));
            for msg in [
                RunServerMsg::Stdout {
                    data: b64_encode(&vec![b'x'; 34000]),
                },
                RunServerMsg::Stderr {
                    data: b64_encode(b"failure"),
                },
                RunServerMsg::Exit {
                    code: 3,
                    timed_out: false,
                    truncated: false,
                    error: None,
                },
            ] {
                write_json_line(peer.get_mut(), &msg).await.unwrap();
            }
        });
        let res = run_on(
            client,
            "node/tool".into(),
            vec!["two words".into(), "$literal".into()],
            false,
        )
        .await
        .unwrap();
        worker.await.unwrap();
        assert_eq!(res["ok"], false);
        assert_eq!(res["exitCode"], 3);
        assert_eq!(res["truncated"], true);
        assert_eq!(res["stdout"].as_str().unwrap().len(), 32768);
        assert_eq!(res["stderr"], "failure");
    }

    #[tokio::test]
    async fn remote_grant_pins_identity_membership_and_kind() {
        let (mut p, mut map) = fixture();
        p.owner = "e".repeat(64);
        let grant = crate::profiles::Grant {
            endpoint: "a".repeat(64),
            tool: "greet".into(),
            computer: "studio".into(),
            kind: "cmd".into(),
        };
        p.scope = Scope {
            grants: vec![grant],
            expires: None,
        };
        let root = Path::new(".");
        let search = async |map| {
            dispatch(root, "remote", &p, "find_actions", &json!({}), map)
                .await
                .unwrap()["actions"]
                .clone()
        };
        let visible = search(map.clone()).await;
        assert_eq!(visible.as_array().unwrap().len(), 1);
        assert_eq!(visible[0]["id"], "studio/greet");
        let mut replaced = map.clone();
        replaced.targets[0].kind = "shell".into();
        assert_eq!(search(replaced).await, json!([]));
        let mut departed = map.clone();
        departed.machines[0].loop_side = Some("otherLoop".into());
        assert_eq!(search(departed).await, json!([]));
        map.machines[0].endpoint_id = "f".repeat(64);
        assert_eq!(search(map).await, json!([]));
    }
}
