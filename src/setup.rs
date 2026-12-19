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
        bail!("Could not load your apps")
    };
    for item in t.targets.iter().filter(|t| t.kind == "pipe") {
        println!(
            "  {} · Data stream. Add --mcp when you share it if it is an MCP app.",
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
                "MCP app"
            } else if matches!(item.kind.as_str(), "tcp" | "unix") {
                "Service on this computer"
            } else if item.allow_args {
                "Program with arguments"
            } else {
                "Program"
            }
        );
        count += 1;
    }
    ensure!(
        count > 0,
        "Nothing added yet. Add a program, an MCP app, or a service on this computer with `loop add`."
    );
    profiles::selected(dir, &ask("Which apps? Enter names separated by commas.")?).await
}
async fn agents(dir: &Path) -> Result<()> {
    profiles::command(dir, &[], false).await?;
    let choice = ask(
        "1  Limit an agent    2  Give an agent access to everything in your Loop    3  Block an agent    4  Show the settings for an agent    Enter  Back",
    )?;
    if choice.is_empty() {
        return Ok(());
    }
    if choice == "4" {
        let name = ask("Agent name (Enter for the default `loop mcp`, or for example codex/claude)")?;
        let cmd = if name.is_empty() {
            vec!["config".into()]
        } else {
            profiles::validate(&name)?;
            vec!["config".into(), name]
        };
        profiles::command(dir, &cmd, false).await?;
        return Ok(());
    }
    let name = ask(
        "Agent name (for example codex, claude, hosted, or assistant)",
    )?;
    profiles::validate(&name)?;
    let cmd = match choice.as_str() {
        "1" => {
            let tools = profiles::available(dir).await?;
            ensure!(
                !tools.is_empty(),
                "Nothing added yet. Add a program, an MCP app, or a service on this computer with `loop add`."
            );
            for g in &tools {
                println!(
                    "  {}/{}{}",
                    g.computer,
                    g.tool,
                    if g.kind == "mcp" {
                        " · MCP app"
                    } else if matches!(g.kind.as_str(), "tcp" | "unix") {
                        " · Service"
                    } else {
                        ""
                    }
                );
            }
            let chosen = ask("Which actions? Enter computer/action names separated by commas.")?;
            let mut args = vec![
                "add".into(),
                name.clone(),
                "--only".into(),
                chosen,
                "--replace".into(),
            ];
            let ttl = ask("How long? (for example 1h, or Enter to keep it until you change it)")?;
            if !ttl.is_empty() {
                args.extend(["--ttl".into(), ttl]);
            }
            args
        }
        "2" => {
            let mut args = vec!["allow".into(), name.clone()];
            let ttl = ask("How long? (for example 1h, or Enter for no end)")?;
            if !ttl.is_empty() {
                args.extend(["--ttl".into(), ttl]);
            }
            args
        }
        "3" => vec!["revoke".into(), name.clone()],
        _ => bail!("Choose 1, 2, 3, or 4."),
    };
    profiles::command(dir, &cmd, false).await?;
    if matches!(choice.as_str(), "1" | "2") {
        println!("Ready. Use these settings in your agent:");
        profiles::command(dir, &["config".into(), name], false).await?;
    }
    Ok(())
}
async fn share(dir: &Path) -> Result<()> {
    let n = match network(dir, Action::Status).await {
        Ok(Data::Network(n)) => n,
        Err(e) if e.to_string().contains("loop network create") => {
            network(dir, Action::Create).await?;
            let Data::Network(n) = network(dir, Action::Status).await? else {
                bail!("Cannot load My Loop")
            };
            n
        }
        Err(e) => return Err(e),
        _ => bail!("Cannot load My Loop"),
    };
    println!(
        "What other computers in your Loop can use here now: {}",
        if n.full_access {
            "In the loop (everything you add)".to_string()
        } else if n.shared.is_empty() {
            "Selected: nothing".to_string()
        } else {
            format!("Selected: {}", n.shared.join(", "))
        }
    );
    println!("This changes what your own computers can use here now. A computer you add later starts with full access; use this choice again to narrow it. Access that you gave to single computers and agents does not change.");
    if !n.individual.is_empty() {
        println!("Separate access for {}", n.individual.join(", "));
    }
    let change = match ask(
        "1  In the loop (everything you add)    2  Selected apps only    3  Nothing (stop sharing)    Enter  Back",
    )?
    .as_str()
    {
        "1" => Action::ShareAll,
        "2" => Action::Share {
            targets: choose(dir).await?,
        },
        "3" => Action::Share { targets: vec![] },
        "" => return Ok(()),
        _ => bail!("Choose 1, 2 or 3."),
    };
    network(dir, change).await?;
    println!("Access updated.");
    Ok(())
}

async fn step(dir: &Path, choice: &str) -> Result<()> {
    match choice {
        "1" => {
            let name = ask(
                "Name a computer that you own and trust, to make its invite code (Enter to cancel).",
            )?;
            if name.is_empty() {
                return Ok(());
            }
            match network(dir, Action::Status).await {
                Err(e) if e.to_string().contains("loop network create") => {
                    network(dir, Action::Create).await?;
                    println!("Your Loop is ready. Your computers have full access to everything you add.");
                }
                Err(e) => return Err(e),
                Ok(Data::Network(n)) if n.full_access => {
                    println!("In the loop: your computers can use everything you add here.")
                }
                Ok(Data::Network(n)) => println!(
                    "Your computers can use only: {}. The computer you add now starts with full access.",
                    if n.shared.is_empty() {
                        "nothing".to_string()
                    } else {
                        n.shared.join(", ")
                    }
                ),
                _ => bail!("Could not read your computers"),
            }
            let Data::Invite(i) = network(dir, Action::Invite { name }).await? else {
                bail!("Loop did not make an invite code")
            };
            println!("On your other computer, run `loop setup` and choose Accept an invitation. Paste this private code within an hour. It works once.\n{}",i.ticket);
        }
        "2" => {
            let ticket = ask("Only join a Loop that you own. Paste the private invite code here, never in a chat.")?;
            if ticket.starts_with("loopnet1_") {
                network(dir, Action::Join { ticket }).await?;
                println!("Joined your Loop (In the loop). Everything you add here is available to your other computers.");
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
            let ttl = ask("Make a private invite code for these apps. How long should access last? Enter a time like 1h or 1d, or Enter to cancel.")?;
            if ttl.is_empty() {
                return Ok(());
            }
            let duration = parse_duration_secs(&ttl)?;
            println!(
                "This invite code is for another computer. It gives access to {} for {ttl}.",
                tools.join(", ")
            );
            let Data::Invite(i) = rpc_call(
                dir,
                &Req::Invite {
                    ttl_secs: Some(600),
                    max_uses: 1,
                    auto_allow: true,
                    only: Some(tools),
                    all: false,
                    grant_ttl_secs: Some(duration),
                },
            )
            .await?
            else {
                bail!("Loop did not make an invite code")
            };
            println!(
                "Give this code privately to the person. It works once and expires in ten minutes.\n{}",
                i.ticket
            );
        }
        "7" => {
            let Data::Peers(peers) = rpc_call(dir, &Req::Peers).await? else {
                bail!("Cannot load the list of computers")
            };
            let members = match network(dir, Action::Status).await {
                Ok(Data::Network(n)) => n.members,
                Err(e) if e.to_string().contains("loop network create") => Default::default(),
                _ => bail!("Cannot check your computers"),
            };
            let external: Vec<_> = peers
                .peers
                .iter()
                .filter(|p| !members.contains_key(&p.device_id) && p.status.as_str() == "allowed")
                .collect();
            for peer in &external {
                let scope = if peer.full_access {
                    "In the loop (full access)".to_string()
                } else {
                    match peer.allow_targets.as_deref() {
                        Some(v) if !v.is_empty() => format!("Selected: {}", v.join(", ")),
                        _ => "Selected: nothing".to_string(),
                    }
                };
                println!("  {} · {} · {}", peer.name, peer.device_id, scope);
            }
            if external.is_empty() {
                println!("No computers with Selected access.");
                return Ok(());
            }
            let id = ask(
                "Enter a computer ID to remove its access, or Enter to go back.",
            )?;
            if id.is_empty() {
                return Ok(());
            }
            let peer = external
                .iter()
                .find(|p| p.device_id == id)
                .ok_or_else(|| anyhow::anyhow!("Choose a computer from the list."))?;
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
        loop_pipe::state::NodeState::check_saved_state(dir)?;
        if json {
            crate::print_json(
                &serde_json::json!({"ok":true,"cloud":crate::auth::status_json(dir)}),
            );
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
    ensure!(
        st.plugin_ready,
        "An older version of Loop is running. When it is safe, stop it with `loop down`, then run setup again."
    );
    let signed_in = crate::auth::is_signed_in(dir);
    println!(
        "Loop · {} · Running · {}",
        st.name,
        if signed_in {
            "Signed in"
        } else {
            "Not signed in"
        }
    );
    loop {
        println!("\n1  Sign in to Loop     2  Connect computers     3  Share     4  My agents");
        let choice = match ask("Choose a number, or Enter to finish.")?.as_str() {
            "" | "q" => return Ok(0),
            "1" => {
                let origin = crate::auth::default_origin();
                let _operation = crate::auth::account_lock(dir)?;
                match crate::auth::login_browser(dir, &origin, false, no_relay).await {
                    Ok(s) => {
                        crate::auth::save_session(dir, &s)?;
                        println!("Signed in to Loop ({}).", s.origin);
                        if s.paired_computer.is_some() {
                            println!("This computer is added. Check with loop network status.");
                        }
                    },
                    Err(e) => eprintln!("{e}"),
                }
                continue;
            }
            "2" => match ask("1  Connect another computer    2  Accept an invite code    Enter  Back")?.as_str() {
                "1" => "1",
                "2" => "2",
                _ => continue,
            },
            "3" => match ask("1  Access for your computers (In the loop)    2  Share Selected apps    3  Review Selected access    Enter  Back")?.as_str() {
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
