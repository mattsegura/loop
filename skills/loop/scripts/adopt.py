"""Find an installed integration, then review selected tools as a local package."""

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile


class Problem(Exception):
    pass


def core(*args):
    result = subprocess.run(
        [os.environ.get("LOOP_WORKFLOW_BIN", "loop"), "--json", *args],
        timeout=20,
        stdin=subprocess.DEVNULL,
        capture_output=True,
    )
    if result.returncode:
        raise Problem(
            "Core rejected the request. Check the daemon, target names and installed extensions."
        )
    return json.loads(result.stdout)


def interpreter(source=None):
    # TOML joined the standard library in 3.11. Keep other sources on the
    # original Python when the owner uses a 3.10 installation.
    if sys.version_info < (3, 11) and (not source or source.startswith("codex:")):
        for minor in range(14, 10, -1):
            path = shutil.which(f"python3.{minor}")
            if path and Path(path).is_absolute():
                return path
    return sys.executable


def bridge(script, *args, request=None):
    result = subprocess.run(
        [
            interpreter(request and request["source"]),
            "-I",
            "-S",
            "-B",
            str(script),
            *args,
        ],
        input=json.dumps(request).encode(),
        capture_output=True,
        timeout=45,
    )
    data = json.loads(result.stdout)
    if result.returncode:
        raise Problem(data["error"])
    return data


def target_name(value):
    phrase = re.fullmatch(r"add (.+?) to (?:my )?loop[.!]?", value.strip(), re.I)
    name = re.sub(r" +", "-", (phrase[1] if phrase else value).strip().lower())
    if not re.fullmatch("[a-z0-9][a-z0-9_.-]{0,63}", name):
        raise Problem(
            "Choose a name made of letters, numbers, dots, underscores or hyphens."
        )
    return name


SKILL_ROOTS = (".agents/skills", ".codex/skills", ".claude/skills", ".pi/agent/skills")
MEMORY_ROOTS = (".loop/memory", ".codex/memories", "Documents/Memory")
HOST = "The adapter runs as the provider's OS user. It can access that user's files, network and saved logins unless a reviewed sandbox restricts it."
ACCOUNT = "Account permissions are unknown. The existing login may read or change the entire account."


def existing_targets():
    # Never contact remote machines, auto-start a daemon or call a target.
    try:
        return core("map", "--peer", "local")["targets"]
    except (Problem, subprocess.TimeoutExpired):
        return None


def discover(name, script, targets):
    data = bridge(script, "discover", name)
    data.update(name=name, installed=False, executable=shutil.which(name))
    home = Path.home()
    data["apps"] = [
        p.name
        for root in (Path("/Applications"), home / "Applications")
        if root.is_dir()
        for p in root.glob("*.app")
        if p.stem.casefold() == name
    ]
    data["skills"] = [
        base for base in SKILL_ROOTS if (home / base / name / "SKILL.md").is_file()
    ]
    data["existing"] = (
        None
        if targets is None
        else [
            row["target"]
            for row in targets
            if row["name"] == name
            or row["name"].startswith(name + ".")
            or row["capability"]["id"] == name
        ]
    )
    roots = {"memory": MEMORY_ROOTS, "skills": SKILL_ROOTS}.get(name, ())
    data["directories"] = [
        str(home / root)
        for root in roots
        if (home / root).is_dir() and not (home / root).is_symlink()
    ]
    if data["existing"]:
        route, step = (
            "existing",
            "Inspect the existing local actions before adding another provider.",
        )
    elif data["servers"]:
        route, step = (
            "mcp",
            "Review the registration. Selecting --from agent:server starts a live probe.",
        )
    elif data["executable"]:
        route, step = (
            "cli",
            "Review fixed read-only arguments and stdin handling with loop extension create. The program has not run.",
        )
    elif roots:
        route, step = (
            "folder",
            f"Select one reviewed folder with --{name}-dir DIR to preview its read-only actions.",
        )
    elif data["cloudSources"]:
        route, step = (
            "optional-router",
            "A configured router may offer this resource. Review its login before selecting --from.",
        )
    else:
        route, step = (
            "unresolved",
            "An app or skill alone is not a callable API. Look for a supported bridge before considering reviewed custom code.",
        )
    data.update(
        recommended=route,
        nextStep=step,
        callerActions=[],
        installed=False,
        sourceAccess=dict(host=HOST, account=ACCOUNT, verified=False),
        readOnlyDefault=True,
        probed=False,
    )
    return data


def folder_files(name, path):
    # A closed, sorted allowlist. Never walk a tree, follow links or open notes.
    path = Path(path).expanduser()
    if path.is_symlink() or not path.is_dir():
        raise Problem(f"Select a real {name} directory without a symlink.")
    root = path.resolve(strict=True)
    sources = {}
    skipped = 0
    for index, entry in enumerate(root.iterdir()):
        if index >= 4096:
            raise Problem("Choose a smaller directory with at most 4096 entries.")
        if entry.is_symlink() or entry.name.startswith("."):
            skipped += 1
            continue
        if name == "skills":
            if not entry.is_dir():
                skipped += 1
                continue
            file = entry / "SKILL.md"
        else:
            if entry.suffix.lower() not in (".md", ".txt"):
                skipped += 1
                continue
            file = entry
        label = entry.name
        if (
            not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9._ -]{0,59}", label)
            or file.is_symlink()
            or not file.is_file()
            or file.resolve(strict=True) != file
            or file.stat().st_size > 8192
        ):
            skipped += 1
            continue
        sources[label] = str(file)
        if len(sources) > 64:
            raise Problem("Choose a smaller folder with at most 64 eligible files.")
    if not sources:
        raise Problem(
            f"No eligible {name} files. Select a folder of small .md/.txt notes or child skill folders containing SKILL.md."
        )
    return str(root), dict(sorted(sources.items())), skipped


def folder(name, path, directory):
    root, sources, skipped = folder_files(name, path)
    output = directory / name
    # Build only the bundled, reviewed adapter. Its AST is read, never imported.
    result = subprocess.run(
        [
            sys.executable,
            "-ISB",
            str(directory / "loop_provider.py"),
            "build",
            str(directory / (name + ".py")),
            "--classes",
            str(directory / "classes.json"),
            "--name",
            name,
            "--output",
            str(output),
            *[f"--source={key}={file}" for key, file in sources.items()],
        ],
        capture_output=True,
        stdin=subprocess.DEVNULL,
        timeout=10,
    )
    if result.returncode:
        raise Problem(
            "Unable to build the reviewed provider. Check the source paths and directory size."
        )
    policy = json.loads(result.stdout)
    if policy != dict(isolation="sandbox", sources=sources, data=None):
        raise Problem("The source list changed. Review the directory again.")
    manifest = json.loads((output / "loop.json").read_bytes())
    if any(t["capability"]["effect"] != "readOnly" for t in manifest["targets"]):
        raise Problem("Folder adapters must only expose read-only actions.")
    manifest["requireReview"] = True
    (output / "loop.json").write_text(json.dumps(manifest, sort_keys=True))
    inspected = core("extension", "inspect", str(output))
    report = dict(
        name=name,
        recommended="folder",
        directory=root,
        skipped=skipped,
        installed=False,
        probed=False,
        grants=[],
        readOnlyDefault=True,
        digest=inspected["digest"],
        callerActions=[t["name"] for t in manifest["targets"]],
        sourceAccess=dict(
            host=HOST,
            isolation="sandbox",
            account="No account login required.",
            readFiles=sources,
            writableData=None,
            content="The approved paths stay live. New file names require a new review.",
        ),
        authority=inspected["authority"],
        nextStep=f"Review this resource separately. Repeat loop add {name} --{name}-dir DIR with --digest SHA256 to install.",
    )
    return report, output


def publish(args, report, output):
    if args.review:
        shutil.copytree(output, args.review)
        report["review"] = args.review
    if args.digest:
        if args.digest != report["digest"]:
            raise Problem(
                "The resource, selection or adapter changed. Review the new digest before installing."
            )
        result = core("extension", "install", str(output), "--digest", args.digest)
        report.update(
            installed=True,
            grants=result["grants"],
            nextStep="Verify locally. Grant only the intended callers access.",
        )
    return report


def connected(args, name, directory, script):
    only = sorted(set(args.only.split(","))) if args.only is not None else []
    if (args.digest or args.review or args.allow_writes) and not (
        only or args.all_tools
    ):
        raise Problem("Select tools with --only before reviewing or installing.")
    plan = bridge(
        script,
        "prepare",
        request=dict(
            name=name,
            source=args.source,
            only=only,
            connection=args.connection,
            allTools=args.all_tools,
        ),
    )
    report = {k: v for k, v in plan.items() if not k.endswith("Digest")}
    only = plan.get("only", [])
    access = dict(
        host=HOST,
        account=ACCOUNT,
        registration=plan["source"],
        transport=plan["transport"],
        destination=plan["destination"],
        connection=plan["connection"],
        verified=False,
    )
    report.update(
        name=name,
        installed=False,
        probed=True,
        readOnlyDefault=True,
        callerActions=only,
        sourceAccess=access,
        grants=[],
    )
    if not only:
        report["nextStep"] = (
            "Choose exact tools with --only TOOL[,TOOL]. Callers can supply any arguments the selected tools accept."
        )
        return report
    tools = plan.pop("toolReview")
    unverified = [
        t["name"]
        for t in tools
        if t["hints"].get("readOnlyHint") is not True
        or t["hints"].get("destructiveHint") is True
    ]
    report.update(
        writeOrUnknown=unverified,
        warning="Tool hints are advisory. A pipe allows many calls with caller-controlled arguments per session.",
    )
    if unverified and not args.allow_writes:
        if args.review or args.digest:
            raise Problem(
                "Some tools can write or lack a read-only hint. Preview without --review or --digest, then explicitly select --allow-writes if intended."
            )
        report.update(
            digest=None,
            nextStep="Remove writeOrUnknown tools or explicitly opt in with --allow-writes for this resource.",
        )
        return report
    (directory / "source.json").write_text(json.dumps(plan, sort_keys=True))
    declaration = dict(
        callerActions=only, sourceAccess=access, writeOrUnknown=unverified
    )
    encoded = json.dumps(declaration, sort_keys=True)
    if len(encoded) > 32768:
        raise Problem("Select fewer tools for a complete authority review.")
    (directory / "authority.json").write_text(encoded)
    target = dict(
        kind="pipe",
        name=name,
        description=f"{name} MCP tools: {', '.join(only)[:400]}",
        program=interpreter(args.source),
        fixedArgs=["-I", "-S", "-B", "./bridge.py", "serve", "./source.json"],
    )
    package = dict(
        schemaVersion=1,
        name=name,
        version="1.0.0",
        targets=[target],
        requireReview=True,
        files=["authority.json"],
    )
    (directory / "loop.json").write_text(json.dumps(package, sort_keys=True))
    preview = core("extension", "inspect", str(directory))
    report.update(
        digest=preview["digest"],
        authority=preview["authority"],
        program=interpreter(args.source),
        nextStep="Review the actions and source access. Install the saved directory with loop extension install DIR --digest SHA256 to avoid another live probe.",
    )
    return publish(args, report, directory)


def adopt(args, directory):
    names = [target_name(n) for n in args.names]
    if len(names) > 32 or len(set(names)) != len(names):
        raise Problem("Choose up to 32 distinct resources.")
    folders = {
        n: p for n, p in (("memory", args.memory_dir), ("skills", args.skills_dir)) if p
    }
    batch = args.plan or len(names) > 1
    live = (
        args.source
        or args.connection
        or args.only is not None
        or args.all_tools
        or args.allow_writes
    )
    if batch and (live or args.digest or args.review):
        raise Problem(
            "A plan cannot probe, save or approve resources. Select one resource separately."
        )
    if set(folders) - set(names) or (folders and live):
        raise Problem(
            "Select each folder for its matching resource, separately from live MCP sources."
        )
    if not args.source and (live or (not folders and (args.digest or args.review))):
        raise Problem(
            "Select a folder or an existing MCP server with --from agent:server."
        )
    code = os.environ.pop("LOOP_MCP_BRIDGE", None)
    if code is None:
        code = Path(__file__).with_name("mcp_bridge.py").read_text()
    script = directory / "bridge.py"
    script.write_text(code)
    assets = os.environ.pop("LOOP_PROVIDER_ASSETS", None)
    if args.source:
        return connected(args, names[0], directory, script)
    if folders:
        if assets is None:
            raise Problem("Use a matching Loop binary with bundled folder providers.")
        files = json.loads(assets)
        for filename in (
            "loop_provider.py",
            "classes.json",
            *(n + ".py" for n in folders),
        ):
            (directory / filename).write_text(files[filename])
    targets = existing_targets() if len(names) != len(folders) else None
    resources = []
    for name in names:
        try:
            if name in folders:
                report, output = folder(name, folders[name], directory)
                if not batch:
                    return publish(args, report, output)
            else:
                report = discover(name, script, targets)
        except (OSError, Problem, subprocess.TimeoutExpired) as exc:
            if not batch:
                raise
            report = dict(
                name=name,
                installed=False,
                probed=False,
                callerActions=[],
                error=str(exc)
                if isinstance(exc, Problem)
                else "Local discovery unavailable.",
            )
        resources.append(report)
    if not batch:
        return resources[0]
    return dict(
        mode="plan",
        installed=False,
        probed=False,
        approval="per-resource",
        resources=resources,
        readOnlyDefault=True,
    )


def main():
    parser = argparse.ArgumentParser(
        prog="loop add", description=__doc__, allow_abbrev=False
    )
    parser.add_argument("names", nargs="+")
    parser.add_argument("--plan", action="store_true", help="passive discovery only")
    parser.add_argument(
        "--memory-dir", help="read-only folder of Markdown or plain text notes"
    )
    parser.add_argument("--skills-dir", help="read-only folder of named skills")
    parser.add_argument(
        "--from", dest="source", help="live MCP probe, may execute server code"
    )
    parser.add_argument("--connection", help="exact Loop Cloud connection ID")
    parser.add_argument(
        "--allow-writes",
        action="store_true",
        help="include mutating or unclassified MCP tools",
    )
    selection = parser.add_mutually_exclusive_group()
    selection.add_argument("--only", help="comma-separated tool names")
    selection.add_argument(
        "--all-tools", action="store_true", help="review the current tool list"
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--review", help="save one adapter to a new directory")
    mode.add_argument("--digest", help="install one reviewed adapter")
    args = parser.parse_args(sys.argv[2:])
    try:
        with tempfile.TemporaryDirectory(prefix="loop-adopt-") as tmp:
            data = adopt(args, Path(tmp))
        print(json.dumps(data, indent=2))
        return 0
    except Exception as error:
        message = (
            str(error)
            if isinstance(error, Problem)
            else "Check the selected source, review directory and Loop installation."
        )
        print(json.dumps(dict(ok=False, error=message)))
        return 1


if __name__ == "__main__":
    sys.exit(main())
