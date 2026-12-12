//! Guided local setup. Discovery and preview never invoke the chosen program.
use anyhow::{ensure, Context, Result};
use loop_pipe::{
    capability::ShareMode,
    extensions,
    operations::{control, Action},
};
use std::{
    io::{self, BufRead, Write},
    path::Path,
};

fn ask(prompt: &str) -> Result<String> {
    print!("{prompt}  ");
    io::stdout().flush()?;
    let mut line = String::new();
    ensure!(
        io::stdin().lock().read_line(&mut line)? > 0,
        "Setup cancelled"
    );
    ensure!(line.len() <= 16384, "Input is too long");
    Ok(line.trim().to_string())
}

pub async fn run(dir: &Path) -> Result<i32> {
    println!("Connect something to Loop\n\n  1  Installed application or fixed command\n  2  Reviewed extension directory\n  3  Folder, repository, MCP server or API\n  4  Local AI model\n  5  Another device\n  6  Isolated command with resource limits\n");
    match ask("Choose a number, or press Return to cancel")?.as_str() {
        "6" => return isolated(dir).await,
        "1" => {
            let program = ask("Executable name or path")?;
            let path = super::workflows::find_program(&program)?.canonicalize()?;
            let name = ask("Action name")?;
            let description = ask("What will the action do?")?;
            let mut args = vec![
                name,
                "--desc".into(),
                description,
                "--manual".into(),
                "--".into(),
                path.to_str().context("Invalid executable path")?.into(),
            ];
            loop {
                let arg = ask("Fixed argument, one per line. Return to finish")?;
                if arg.is_empty() {
                    break;
                }
                args.push(arg);
                ensure!(args.len() <= 70, "Too many arguments");
            }
            let (manifest, _) = super::workflows::manifest(&args)?;
            ensure!(
                manifest.share_mode == Some(ShareMode::Manual),
                "Expected manual access"
            );
            let report = control(
                dir,
                Action::Add {
                    manifest: Box::new(manifest.clone()),
                    check: true,
                },
            )
            .await?;
            super::print_json(&serde_json::json!({"action":manifest,"preview":report}));
            println!("This trusted program runs with your account permissions. Future callers control stdin. Do not connect an interpreter or an unrestricted command runner.");
            if ask("Type connect to add privately")? == "connect" {
                let added = control(
                    dir,
                    Action::Add {
                        manifest: Box::new(manifest),
                        check: false,
                    },
                )
                .await?;
                println!("Connected {}. No calls have run.", added["name"]);
                return Ok(0);
            }
        }
        "2" => {
            let source = std::fs::canonicalize(ask("Local extension directory")?)?;
            let info = extensions::inspect(&source)?;
            super::print_json(&info);
            println!("Review the files, effective permissions and automatic personal sharing before installation.");
            if ask("Type install to accept this exact package")? == "install" {
                extensions::run(
                    dir,
                    &[
                        "install".into(),
                        source.to_str().context("Invalid path")?.into(),
                        "--digest".into(),
                        info["digest"]
                            .as_str()
                            .context("Missing package digest")?
                            .into(),
                    ],
                    false,
                )
                .await?;
                return Ok(0);
            }
        }
        "3" => {
            let source = ask("Local path, repository URL, service URL or socket")?;
            let report = super::workflows::discover(dir, &source).await?;
            super::print_json(&report);
            println!("Discovery only. No code was installed or run.");
            return Ok(0);
        }
        "4" => {
            println!("Use the dedicated macOS provider in the Core checkout. Preview with python3 -I -B extensions/model/setup.py --loop target/debug/loop --dir NEW_DIR --model FILE.gguf. Inspect the selected runtime before applying.");
            return Ok(0);
        }
        "5" => {
            println!("Open loop web and choose Devices to create or redeem a private invitation. Verify the full endpoint before sharing.");
            return Ok(0);
        }
        _ => {}
    }
    println!("Cancelled. No changes.");
    Ok(0)
}

async fn isolated(dir: &Path) -> Result<i32> {
    use serde_json::json;
    use std::os::unix::fs::DirBuilderExt;
    let program =
        super::workflows::find_program(&ask("Executable name or path")?)?.canonicalize()?;
    let name = ask("Action name")?;
    let description = ask("What will this action do?")?;
    let mut fixed = Vec::new();
    loop {
        let v = ask("Fixed argument, one per line. Return to finish")?;
        if v.is_empty() {
            break;
        }
        ensure!(
            fixed.len() < 64 && !v.starts_with("./"),
            "Use at most 64 arguments and absolute paths"
        );
        fixed.push(v);
    }
    let mut sources = serde_json::Map::new();
    loop {
        let file = ask("Allow reading a file. Return to finish")?;
        if file.is_empty() {
            break;
        }
        let path = std::fs::canonicalize(file)?;
        ensure!(
            path.is_file() && sources.len() < 32 && !path.starts_with(dir.canonicalize()?),
            "Choose up to 32 regular files outside Loop"
        );
        sources.insert(format!("source{}", sources.len()), json!(path));
    }
    let limit = |msg: &str, default: u32| -> Result<u32> {
        let answer = ask(&format!("{msg} [default {default}]"))?;
        if answer.is_empty() {
            Ok(default)
        } else {
            Ok(answer.parse()?)
        }
    };
    let seconds = limit("Timeout in seconds", 60)?;
    let bytes = limit("Output bytes", 1048576)?;
    let count = limit("Simultaneous calls", 2)?;
    let manifest = json!({"schemaVersion":1,"name":name,"version":"1","requireReview":true,
        "files":["authority.json"],"targets":[{"name":name,"program":program,"kind":"cmd",
        "description":description,"noArgs":true,"fixedArgs":fixed,"timeoutSecs":seconds,"shareMode":"manual"}]});
    let policy = json!({"isolation":"sandbox","standalone":true,"sources":sources,
        "limits":{"maxOutputBytes":bytes,"concurrentCalls":count}});
    let root = dir.join(loop_pipe::operations::new_id()?);
    std::fs::DirBuilder::new().mode(0o700).create(&root)?;
    let result = async {
        std::fs::write(root.join("loop.json"),serde_json::to_vec(&manifest)?)?;
        std::fs::write(root.join("authority.json"),serde_json::to_vec(&policy)?)?;
        let info = extensions::inspect(&root)?;
        super::print_json(&info);
        println!("Private. No network, host writes or Loop administration. Reads include the program, package, system libraries and selected files. The OS must support isolation.");
        if ask("Type install to accept this exact package")? != "install" {
            println!("Cancelled. No changes.");
            return Ok(0);
        }
        extensions::run(dir,&["install".into(),root.to_str().context("Invalid path")?.into(),
            "--digest".into(),info["digest"].as_str().context("Missing package digest")?.into()],false).await?;
        Ok(0)
    }.await;
    std::fs::remove_dir_all(root)?;
    result
}
