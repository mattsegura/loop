// SPDX-License-Identifier: AGPL-3.0-only
//! Owner-only terminal workflow. Never send a ticket or a permission change over MCP.
use crate::profiles;
use anyhow::{bail, ensure, Result};
use loop_pipe::{
    client::{rpc_call, start_daemon_background},
    network::Action,
    protocol::{DaemonData as Data, DaemonRequest as Req},
    state::parse_duration_secs,
};
use std::{
    io::{self, IsTerminal, Write},
    path::Path,
};

fn ask(prompt: &str) -> Result<String> {
    print!("{prompt} ");
    io::stdout().flush()?;
    let mut s = String::new();
    ensure!(io::stdin().read_line(&mut s)? > 0, "Setup closed");
    Ok(s.trim().to_owned())
}
async fn network(dir: &Path, action: Action) -> Result<Data> {
    rpc_call(dir, &Req::Network { action }).await
}
async fn choose(dir: &Path) -> Result<Vec<String>> {
    let Data::Targets(t) = rpc_call(dir, &Req::Targets).await? else {
        bail!("Could not load tools")
    };
    for item in t.targets.iter().filter(|t| t.kind == "pipe") {
        println!(
            "  {} · Raw stream. Add --mcp when sharing this pipe if it runs an MCP server.",
            item.name
        );
    }
    let mut count = 0;
    for item in t
        .targets
        .iter()
        .filter(|t| profiles::supported(&t.kind, t.allow_args))
    {
        println!(
            "  {}  ·  {}",
            item.name,
            if item.kind == "mcp" {
                "All tools on this server"
            } else if item.allow_args {
                "Command with arguments"
            } else {
                "Fixed command"
            }
        );
        count += 1;
    }
    ensure!(
        count > 0,
        "No tools exposed yet. Expose an installed command or MCP server with `loop expose`."
    );
    profiles::selected(dir, &ask("Which tools? Enter names separated by commas.")?).await
}
async fn agents(dir: &Path) -> Result<()> {
    profiles::command(dir, &[], false).await?;
    let choice = ask("1  Select tools    2  Remove access    3  Show connection settings    Enter  Back")?;
    if choice.is_empty() {
        return Ok(());
    }
    let name = ask("Agent name (codex, claude, or assistant for the default server)")?;
    profiles::validate(&name)?;
    let cmd = match choice.as_str() {
        "1" => {
            let tools = profiles::available(dir).await?;
            ensure!(
                !tools.is_empty(),
                "No tools exposed yet. Expose an installed command or MCP server with `loop expose`."
            );
            for g in &tools {
                println!(
                    "  {}/{}{}",
                    g.computer,
                    g.tool,
                    if g.kind == "mcp" {
                        " · Entire MCP server"
                    } else {
                        ""
                    }
                );
            }
            let chosen = ask("Which tools? Enter computer/tool names separated by commas.")?;
            let mut args = vec!["add".into(), name.clone(), "--only".into(), chosen];
            let ttl = ask("Access duration (e.g. 1h, or Enter for until removed)")?;
            if !ttl.is_empty() {
                args.extend(["--ttl".into(), ttl]);
            }
            args
        }
        "2" => vec!["revoke".into(), name.clone()],
        "3" => vec!["config".into(), name.clone()],
        _ => bail!("Choose 1, 2 or 3."),
    };
    profiles::command(dir, &cmd, false).await?;
    if choice == "1" {
        println!("Ready to use. The matching plugin connects automatically. For other clients, use these settings.");
        profiles::command(dir, &["config".into(), name], false).await?;
    }
    Ok(())
}
async fn share(dir: &Path) -> Result<()> {
    let n = match network(dir, Action::Status).await {
        Ok(Data::Network(n)) => n,
        Err(e) if e.to_string().contains("loop network create") => {
            network(dir, Action::Create).await?;
            network(dir, Action::Share { targets: vec![] }).await?;
            let Data::Network(n) = network(dir, Action::Status).await? else {
                bail!("Cannot load My Loop")
            };
            n
        }
        Err(e) => return Err(e),
        _ => bail!("Cannot load My Loop"),
    };
    println!("This changes sharing with your computers. Separate grants and local agents keep their own access.");
    if !n.individual.is_empty() {
        println!("Individual permissions for {}", n.individual.join(", "));
    }
    let change = match ask(
        "1  Connect only    2  Selected tools    3  Full command access    Enter  Back",
    )?
    .as_str()
    {
        "1" => Action::Share { targets: vec![] },
        "2" => Action::Share {
            targets: choose(dir).await?,
        },
        "3" => {
            let Data::Peers(peers) = rpc_call(dir, &Req::Peers).await? else {
                bail!("Cannot load grants")
            };
            ensure!(
                !peers
                    .peers
                    .iter()
                    .any(|p| p.full_access && p.grant_source.as_deref() == Some("individual")),
                "Review individual full-access grants with loop peers before adding shell access."
            );
            let Data::Targets(t) = rpc_call(dir, &Req::Targets).await? else {
                bail!("Cannot load tools")
            };
            println!("This lets computers in My Loop run arbitrary programs as your user and use all shared tools.");
            ensure!(ask("Type FULL to enable.")? == "FULL", "No changes made.");
            if !t.targets.iter().any(|t| t.kind == "shell") {
                ensure!(
                    !t.targets.iter().any(|t| t.name == "shell"),
                    "A different tool is already named shell."
                );
                rpc_call(
                    dir,
                    &Req::ExposeShell {
                        name: "shell".into(),
                        cwd: None,
                        timeout_secs: 300,
                        description: "Run a program with full command access".into(),
                        ttl_secs: None,
                        ephemeral: false,
                    },
                )
                .await?;
            }
            Action::ShareAll
        }
        "" => return Ok(()),
        _ => bail!("Choose 1, 2 or 3."),
    };
    network(dir, change).await?;
    println!("Sharing updated for My Loop.");
    Ok(())
}

async fn step(dir: &Path, choice: &str) -> Result<()> {
    match choice {
        "1" => {
            let name = ask(
                "Name a computer you own and trust to create its invitation (Enter to cancel).",
            )?;
            if name.is_empty() {
                return Ok(());
            }
            match network(dir, Action::Status).await {
                Err(e) if e.to_string().contains("loop network create") => {
                    network(dir, Action::Create).await?;
                    network(dir, Action::Share { targets: vec![] }).await?;
                    println!("Created My Loop. Nothing is shared through the new group yet.");
                }
                Err(e) => return Err(e),
                Ok(Data::Network(n)) if n.full_access => println!(
                    "This computer shares every exposed tool, including any shell, with My Loop."
                ),
                Ok(Data::Network(n)) => println!("Shared with My Loop: {}", n.shared.join(", ")),
                _ => bail!("Could not read My Loop"),
            }
            let Data::Invite(i) = network(dir, Action::Invite { name }).await? else {
                bail!("Missing invitation")
            };
            println!("On your other computer, open Loop setup and choose Accept an invitation. Paste this private one-use code within an hour.\n{}",i.ticket);
        }
        "2" => {
            let ticket = ask("Only join a personal Loop you own. Paste the private invitation here, never in chat.")?;
            if ticket.starts_with("loopnet1_") {
                network(dir, Action::JoinPrivate { ticket }).await?;
                println!("Connected. Choose Share with My Loop when ready. Existing individual grants are unchanged.");
            } else {
                let Data::Join(j) = rpc_call(dir, &Req::Join { ticket, name: None }).await? else {
                    bail!("Could not join")
                };
                println!("Connected to {} · {}", j.host_name, j.host_approval_status);
            }
        }
        "3" => share(dir).await?,
        "4" => agents(dir).await?,
        "6" => {
            let tools = choose(dir).await?;
            let ttl = ask("Create a private invitation for these tools. Enter a duration like 1h or 1d, or Enter to cancel.")?;
            if ttl.is_empty() {
                return Ok(());
            }
            let duration = parse_duration_secs(&ttl)?;
            println!(
                "This invitation is for a new connection. It gives access to {} for {ttl}.",
                tools.join(", ")
            );
            let Data::Invite(i) = rpc_call(
                dir,
                &Req::Invite {
                    ttl_hours: 1,
                    ttl_secs: Some(600),
                    max_uses: 1,
                    auto_allow: true,
                    only: Some(tools),
                    grant_ttl_secs: Some(duration),
                },
            )
            .await?
            else {
                bail!("Missing invite")
            };
            println!(
                "Give this one-use code privately to the recipient. It expires in ten minutes.\n{}",
                i.ticket
            );
        }
        "7" => {
            let Data::Peers(peers) = rpc_call(dir, &Req::Peers).await? else {
                bail!("Cannot load grants")
            };
            let members = match network(dir, Action::Status).await {
                Ok(Data::Network(n)) => n.members,
                Err(e) if e.to_string().contains("loop network create") => Default::default(),
                _ => bail!("Cannot check My Loop"),
            };
            let external: Vec<_> = peers
                .peers
                .iter()
                .filter(|p| !members.contains_key(&p.device_id) && p.status.as_str() == "allowed")
                .collect();
            for peer in &external {
                println!(
                    "  {} · {} · {}",
                    peer.name,
                    peer.device_id,
                    peer.allow_targets
                        .as_ref()
                        .map(|v| v.join(", "))
                        .unwrap_or_else(|| "All shared tools".into())
                );
            }
            if external.is_empty() {
                println!("No outside access.");
                return Ok(());
            }
            let id = ask(
                "Enter a device ID to disconnect it and remove its access, or Enter to go back.",
            )?;
            if id.is_empty() {
                return Ok(());
            }
            let peer = external
                .iter()
                .find(|p| p.device_id == id)
                .ok_or_else(|| anyhow::anyhow!("Choose a listed device."))?;
            rpc_call(
                dir,
                &Req::Revoke {
                    peer: peer.endpoint_id.clone(),
                },
            )
            .await?;
            println!("Access removed.");
        }
        _ => bail!("Choose a listed option."),
    }
    Ok(())
}

pub async fn wizard(dir: &Path, args: &[String], json: bool) -> Result<i32> {
    if args == ["--check"] {
        let upgrade = loop_pipe::state::NodeState::check_saved_state(dir)?;
        if json {
            crate::print_json(&serde_json::json!({"ok":true,"pairingImport":upgrade,"cloud":crate::auth::status_json(dir)}));
        } else if upgrade {
            println!("Saved pairings are compatible. First startup will make a private backup and leave tool sharing off.");
        } else {
            println!("Ready for setup.");
        }
        return Ok(0);
    }
    ensure!(
        !json && io::stdin().is_terminal() && io::stdout().is_terminal(),
        "Run `loop setup` in your own terminal."
    );
    let no_relay = args == ["--no-relay"];
    ensure!(
        args.is_empty() || no_relay,
        "Usage: loop setup [--no-relay]"
    );
    let st =
        start_daemon_background(dir, None, crate::env_relay_url().as_deref(), no_relay).await?;
    ensure!(st.plugin_ready,"A previous Loop build is running. When safe, stop it with `loop down` and restart setup.");
    let signed_in = crate::auth::is_signed_in(dir);
    println!(
        "Loop · {} · Online · OAuth {}",
        st.name,
        if signed_in { "Signed in" } else { "Not signed in" }
    );
    loop {
        println!("\n1  Sign in with Loop (OAuth)     2  Connect (Local P2P)     3  Share     4  My agents");
        let choice = match ask("Choose a number, or Enter to finish.")?.as_str() {
            "" | "q" => return Ok(0),
            "1" => {
                let origin = crate::auth::default_origin();
                match crate::auth::login_browser(dir, &origin, false).await {
                    Ok(s) => println!("Signed in to Loop ({}).", s.origin),
                    Err(e) => eprintln!("{e}"),
                }
                continue;
            }
            "2" => match ask("1  Connect another computer    2  Accept an invitation    Enter  Back")?.as_str() {
                "1" => "1",
                "2" => "2",
                _ => continue,
            },
            "3" => match ask("1  Share with My Loop    2  Share tools with someone else    3  Review outside access    Enter  Back")?.as_str() {
                "1" => "3",
                "2" => "6",
                "3" => "7",
                _ => continue,
            },
            "4" => "4",
            _ => continue,
        };
        if let Err(e) = step(dir, choice).await {
            eprintln!("{e}");
        }
    }
}
