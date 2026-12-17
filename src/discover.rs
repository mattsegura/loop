// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
//! Zero-config local capability discovery.
//! Strictly metadata-only: checks PATH executables, local auth marker file existence
//! (never reads file contents or secret values), and loopback port readiness.

use serde::{Deserialize, Serialize};
use std::env;
use std::ffi::OsStr;
use std::net::{Ipv4Addr, TcpStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DiscoveredCapability {
    pub name: String,
    pub label: String,
    /// "cli" | "service" | "socket" | "browser"
    pub kind: String,
    /// Service domain/ecosystem (e.g. "github", "stripe", "cloudflare", "ollama")
    pub service: String,
    /// True when metadata indicates the tool/service is likely already authenticated or listening.
    pub authenticated: bool,
    /// Human-readable hint about why it appears ready (never includes secrets).
    pub signal: String,
    /// Safe `loop add` argument sequence to expose this capability.
    pub add_args: Vec<String>,
    /// True if already registered in the local Loop daemon target list.
    #[serde(default)]
    pub added: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscoveryReport {
    pub os: String,
    pub arch: String,
    pub items: Vec<DiscoveredCapability>,
    pub authenticated_count: usize,
    pub total_count: usize,
}

struct CliSpec {
    name: &'static str,
    label: &'static str,
    service: &'static str,
    /// Relative paths under `$HOME` whose existence indicates existing CLI login/config.
    auth_markers: &'static [&'static str],
    /// Safe default subcommand allowlist (empty = allow args as-is when explicitly selected).
    safe_subcmds: &'static str,
}

const CLI_SPECS: &[CliSpec] = &[
    CliSpec {
        name: "gh",
        label: "GitHub CLI",
        service: "github",
        auth_markers: &[".config/gh/hosts.yml"],
        safe_subcmds: "repo,pr,issue,run,workflow,release,search,status,api",
    },
    CliSpec {
        name: "git",
        label: "Git",
        service: "git",
        auth_markers: &[".gitconfig", ".config/git/config"],
        safe_subcmds: "status,diff,log,branch,show,rev-parse,ls-files",
    },
    CliSpec {
        name: "stripe",
        label: "Stripe CLI",
        service: "stripe",
        auth_markers: &[".config/stripe/config.toml"],
        safe_subcmds: "customers,charges,payment_intents,invoices,subscriptions,products,prices,events,get",
    },
    CliSpec {
        name: "wrangler",
        label: "Cloudflare Wrangler",
        service: "cloudflare",
        auth_markers: &[
            ".wrangler/config/default.toml",
            "Library/Preferences/.wrangler/config/default.toml",
            ".config/.wrangler/config/default.toml",
        ],
        safe_subcmds: "whoami,deployments,d1,kv,r2,pages,queues,tail,secret,deploy",
    },
    CliSpec {
        name: "vercel",
        label: "Vercel CLI",
        service: "vercel",
        auth_markers: &[
            ".local/share/com.vercel.cli/auth.json",
            "Library/Application Support/com.vercel.cli/auth.json",
        ],
        safe_subcmds: "ls,inspect,logs,projects,env,domains,whoami",
    },
    CliSpec {
        name: "fly",
        label: "Fly.io CLI",
        service: "fly",
        auth_markers: &[".fly/config.yml"],
        safe_subcmds: "status,apps,machines,logs,releases,volumes,secrets,deploy",
    },
    CliSpec {
        name: "aws",
        label: "AWS CLI",
        service: "aws",
        auth_markers: &[".aws/credentials", ".aws/config"],
        safe_subcmds: "sts,s3,ec2,lambda,logs,ecs,rds,dynamodb,cloudwatch,iam",
    },
    CliSpec {
        name: "gcloud",
        label: "Google Cloud CLI",
        service: "gcp",
        auth_markers: &[".config/gcloud/credentials.db", ".config/gcloud/active_config"],
        safe_subcmds: "projects,compute,run,storage,logging,auth,config",
    },
    CliSpec {
        name: "supabase",
        label: "Supabase CLI",
        service: "supabase",
        auth_markers: &[".supabase/access-token", ".config/supabase/access-token"],
        safe_subcmds: "projects,status,db,functions,secrets,migration",
    },
    CliSpec {
        name: "railway",
        label: "Railway CLI",
        service: "railway",
        auth_markers: &[".railway/config.json"],
        safe_subcmds: "status,list,logs,variables,whoami",
    },
    CliSpec {
        name: "heroku",
        label: "Heroku CLI",
        service: "heroku",
        auth_markers: &[".netrc", ".config/heroku"],
        safe_subcmds: "apps,ps,logs,config,releases,whoami",
    },
    CliSpec {
        name: "kubectl",
        label: "Kubernetes CLI",
        service: "kubernetes",
        auth_markers: &[".kube/config"],
        safe_subcmds: "get,describe,logs,top,config,cluster-info",
    },
    CliSpec {
        name: "tailscale",
        label: "Tailscale CLI",
        service: "tailscale",
        auth_markers: &[],
        safe_subcmds: "status,ip,ping,netcheck,whois",
    },
    CliSpec {
        name: "psql",
        label: "PostgreSQL CLI",
        service: "postgres",
        auth_markers: &[".pgpass", ".psqlrc"],
        safe_subcmds: "",
    },
    CliSpec {
        name: "sqlite3",
        label: "SQLite CLI",
        service: "sqlite",
        auth_markers: &[],
        safe_subcmds: "",
    },
    CliSpec {
        name: "playwright",
        label: "Playwright Browser",
        service: "browser",
        auth_markers: &[],
        safe_subcmds: "",
    },
    CliSpec {
        name: "az",
        label: "Azure CLI",
        service: "azure",
        auth_markers: &[
            ".azure/accessTokens.json",
            ".azure/msal_token_cache.json",
            ".azure/azureProfile.json",
        ],
        safe_subcmds: "account,group,resource,vm,aks,storage,webapp,functionapp,monitor,acr",
    },
    CliSpec {
        name: "terraform",
        label: "Terraform CLI",
        service: "terraform",
        auth_markers: &[".terraform.d/credentials.tfrc.json"],
        safe_subcmds: "version,validate,plan,output,state,workspace,show,providers",
    },
    CliSpec {
        name: "helm",
        label: "Helm CLI",
        service: "kubernetes",
        auth_markers: &[".config/helm/repositories.yaml"],
        safe_subcmds: "list,status,history,get,show,search,repo,version",
    },
    CliSpec {
        name: "neonctl",
        label: "Neon CLI",
        service: "neon",
        auth_markers: &[".config/neonctl/credentials.json"],
        safe_subcmds: "me,projects,branches,databases,roles,connection-string,operations",
    },
    CliSpec {
        name: "turso",
        label: "Turso CLI",
        service: "turso",
        auth_markers: &[".config/turso/settings.json"],
        safe_subcmds: "auth,db,group,org,plan",
    },
    CliSpec {
        name: "rclone",
        label: "Rclone Cloud Sync",
        service: "rclone",
        auth_markers: &[".config/rclone/rclone.conf"],
        safe_subcmds: "listremotes,ls,lsf,lsd,lsjson,size,about,check,copy,sync",
    },
    CliSpec {
        name: "restic",
        label: "Restic Backup",
        service: "restic",
        auth_markers: &[".config/restic"],
        safe_subcmds: "snapshots,stats,ls,check,diff,version",
    },
    CliSpec {
        name: "redis-cli",
        label: "Redis CLI",
        service: "redis",
        auth_markers: &[],
        safe_subcmds: "ping,info,dbsize,get,mget,hgetall,lrange,smembers,zrange,scan,ttl,type",
    },
    CliSpec {
        name: "ffmpeg",
        label: "FFmpeg Media Tool",
        service: "media",
        auth_markers: &[],
        safe_subcmds: "",
    },
    CliSpec {
        name: "whisper",
        label: "Whisper Audio Transcription",
        service: "audio",
        auth_markers: &[],
        safe_subcmds: "",
    },
    CliSpec {
        name: "ollama",
        label: "Ollama CLI",
        service: "ollama",
        auth_markers: &[".ollama/id_ed25519"],
        safe_subcmds: "list,ps,show,run,pull",
    },
];

fn is_executable(path: &Path) -> bool {
    let Ok(meta) = path.metadata() else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.is_file() && (meta.permissions().mode() & 0o111 != 0)
    }
    #[cfg(not(unix))]
    {
        meta.is_file()
    }
}

fn find_on_path(path_env: &OsStr, bin: &str) -> Option<PathBuf> {
    let file = format!("{bin}{}", env::consts::EXE_SUFFIX);
    for dir in env::split_paths(path_env) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        let candidate = dir.join(&file);
        if is_executable(&candidate) {
            return Some(candidate);
        }
    }
    None
}

fn port_listening(port: u16) -> bool {
    let addr = (Ipv4Addr::LOCALHOST, port).into();
    TcpStream::connect_timeout(&addr, Duration::from_millis(40)).is_ok()
}

fn first_existing_marker(home: Option<&Path>, markers: &[&'static str]) -> Option<&'static str> {
    let home = home?;
    for &rel in markers {
        if home.join(rel).exists() {
            return Some(rel);
        }
    }
    None
}

/// Discovers local CLIs, local sockets, and local services without running any binary or
/// reading any secret file contents.
pub fn discover_with_env(
    path_env: &OsStr,
    home: Option<&Path>,
    check_ports: bool,
    existing_targets: &[String],
) -> DiscoveryReport {
    let existing_lower: std::collections::HashSet<String> = existing_targets
        .iter()
        .map(|s| s.to_ascii_lowercase())
        .collect();
    let mut items = Vec::new();

    for spec in CLI_SPECS {
        if find_on_path(path_env, spec.name).is_none() {
            continue;
        }
        let marker = first_existing_marker(home, spec.auth_markers);
        let authenticated = marker.is_some();
        let signal = match marker {
            Some(rel) => format!("installed & configured (~/{rel})"),
            None => "installed on PATH".to_string(),
        };
        let mut add_args = vec![spec.name.to_string(), spec.name.to_string()];
        if !spec.safe_subcmds.is_empty() {
            add_args.push("--allow-subcmds".to_string());
            add_args.push(spec.safe_subcmds.to_string());
        }
        add_args.push("--desc".to_string());
        add_args.push(format!("{} ({})", spec.label, spec.service));

        items.push(DiscoveredCapability {
            name: spec.name.to_string(),
            label: spec.label.to_string(),
            kind: "cli".to_string(),
            service: spec.service.to_string(),
            authenticated,
            signal,
            add_args,
            added: existing_lower.contains(spec.name),
        });
    }

    // Local Unix sockets (Docker / OrbStack / Colima).
    let mut docker_sock: Option<PathBuf> = None;
    let mut sock_candidates = vec![PathBuf::from("/var/run/docker.sock")];
    if let Some(h) = home {
        sock_candidates.push(h.join(".docker/run/docker.sock"));
        sock_candidates.push(h.join(".orbstack/run/docker.sock"));
    }
    for cand in sock_candidates {
        if cand.exists() {
            docker_sock = Some(cand);
            break;
        }
    }
    if let Some(sock) = docker_sock {
        let sock_str = sock.to_string_lossy().to_string();
        items.push(DiscoveredCapability {
            name: "docker".to_string(),
            label: "Docker Engine".to_string(),
            kind: "socket".to_string(),
            service: "docker".to_string(),
            authenticated: true,
            signal: format!("socket present ({sock_str})"),
            add_args: vec![
                "docker".to_string(),
                sock_str,
                "--desc".to_string(),
                "Local Docker Engine socket".to_string(),
            ],
            added: existing_lower.contains("docker"),
        });
    }

    // Common local AI/dev services (loopback TCP probe only; sends zero bytes).
    if check_ports {
        let local_services: &[(&str, &str, &str, u16)] = &[
            ("ollama", "Ollama Local LLM", "ollama", 11434),
            ("lmstudio", "LM Studio Local LLM", "lmstudio", 1234),
            ("vllm", "vLLM Local Inference", "vllm", 8000),
            ("comfyui", "ComfyUI Local Image/Video", "comfyui", 8188),
            ("chrome-cdp", "Chrome DevTools Protocol", "browser", 9222),
            ("postgres", "Local PostgreSQL", "postgres", 5432),
            ("redis", "Local Redis", "redis", 6379),
        ];
        for &(name, label, service, port) in local_services {
            if port_listening(port) {
                items.push(DiscoveredCapability {
                    name: name.to_string(),
                    label: label.to_string(),
                    kind: "service".to_string(),
                    service: service.to_string(),
                    authenticated: true,
                    signal: format!("listening on 127.0.0.1:{port}"),
                    add_args: vec![
                        name.to_string(),
                        format!(":{port}"),
                        "--desc".to_string(),
                        format!("{label} on :{port}"),
                    ],
                    added: existing_lower.contains(name),
                });
            }
        }
    }

    // Sort authenticated/listening capabilities first, then alphabetically.
    items.sort_by(|a, b| {
        b.authenticated
            .cmp(&a.authenticated)
            .then_with(|| a.name.cmp(&b.name))
    });

    let authenticated_count = items.iter().filter(|i| i.authenticated).count();
    let total_count = items.len();
    DiscoveryReport {
        os: env::consts::OS.to_string(),
        arch: env::consts::ARCH.to_string(),
        items,
        authenticated_count,
        total_count,
    }
}

pub fn discover_local(existing_targets: &[String]) -> DiscoveryReport {
    let path_env = env::var_os("PATH").unwrap_or_default();
    let home = env::var_os("HOME").map(PathBuf::from);
    discover_with_env(&path_env, home.as_deref(), true, existing_targets)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("loop-discover-{tag}-{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn discovers_installed_and_authenticated_clis_without_executing_them() {
        let root = make_temp_dir("clis");
        let bin_dir = root.join("bin");
        let home_dir = root.join("home");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(home_dir.join(".config/gh")).unwrap();
        fs::create_dir_all(home_dir.join(".config/stripe")).unwrap();

        for name in ["gh", "stripe", "git"] {
            let p = bin_dir.join(name);
            fs::write(&p, "#!/bin/sh\nexit 99\n").unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
            }
        }
        fs::write(home_dir.join(".config/gh/hosts.yml"), "github.com: {}\n").unwrap();
        fs::write(home_dir.join(".config/stripe/config.toml"), "").unwrap();

        let report = discover_with_env(
            bin_dir.as_os_str(),
            Some(&home_dir),
            false,
            &["git".to_string()],
        );
        let gh = report.items.iter().find(|i| i.name == "gh").unwrap();
        assert!(gh.authenticated);
        assert!(!gh.added);
        assert!(gh.add_args.contains(&"--allow-subcmds".to_string()));

        let stripe = report.items.iter().find(|i| i.name == "stripe").unwrap();
        assert!(stripe.authenticated);

        let git = report.items.iter().find(|i| i.name == "git").unwrap();
        assert!(!git.authenticated);
        assert!(git.added);

        let _ = fs::remove_dir_all(&root);
    }
}
