"""Fail-closed release eligibility checks. No publishing or network access here."""
import argparse
import json
import re
import tomllib
from pathlib import Path

SHA = re.compile(r"[0-9a-f]{40}")
VERSION = re.compile(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)")
COMMON = ("Run cargo +stable test --all-targets", "Desktop launcher headless tests",
          "TLS loopback performance benchmark", "Run cargo +stable run --example startup",
          "Run cargo +stable run --example instant_play -- --scripted",
          "Run cargo +stable run --example instant_play -- --scripted --predictive")
REQUIRED = {
    "test (ubuntu-latest)": COMMON + ("Compile and test Linux FUSE adapter",
                                      "Linux FUSE smoke test (required)"),
    "test (windows-latest)": COMMON + ("Install pinned patched WinFsp test SDK on disposable runner",
                                      "Compile and test Windows WinFsp adapter", "Windows mount smoke test"),
    "test (macos-latest)": COMMON,
    "dependency-audit": ("Run cargo +stable audit --file Cargo.lock",
                         "Run cargo +stable tree --locked --all-features"),
}
DESKTOP = ("Audit frontend dependencies", "Typecheck and build local web assets",
           "Test native desktop backend", "Compile native Windows desktop executable",
           "Windows desktop GUI smoke test", "Audit desktop Rust dependency graph")

def require(condition, message):
    if not condition:
        raise ValueError(message)

def release_tag(run, jobs, repository, current_sha, version, desktop):
    require(isinstance(current_sha, str) and SHA.fullmatch(current_sha), "Invalid current main SHA")
    require(run.get("head_sha") == current_sha, "CI is not for current main")
    require(run.get("head_repository", {}).get("full_name") == repository, "Untrusted source repository")
    require(run.get("event") == "push" and run.get("head_branch") == "main", "Not a main push")
    require(run.get("path") == ".github/workflows/ci.yml", "Unexpected CI workflow")
    require(run.get("status") == "completed" and run.get("conclusion") == "success",
            "CI not successful")
    require(isinstance(version, str) and VERSION.fullmatch(version), "Invalid Cargo base version")
    number = run.get("run_number")
    require(type(number) is int and number > 0, "Invalid CI build number")
    require(isinstance(jobs, list) and bool(jobs), "No CI jobs")
    by_name = {}
    for job in jobs:
        require(job.get("status") == "completed" and job.get("conclusion") == "success",
                "Non-successful CI job: " + str(job.get("name")))
        name = job.get("name")
        require(isinstance(name, str) and name not in by_name, "Missing or duplicate job name")
        by_name[name] = job
    required = dict(REQUIRED)
    if desktop:
        required["desktop-windows"] = DESKTOP
    for name, steps in required.items():
        require(name in by_name, "Missing required job: " + name)
        actual = {s.get("name"): s for s in by_name[name].get("steps", [])}
        for step in steps:
            s = actual.get(step, {})
            require(s.get("status") == "completed" and s.get("conclusion") == "success",
                    "Missing or unsuccessful required step: " + name + " / " + step)
    return f"v{version}-alpha.{number}"

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--run", type=Path, required=True)
    parser.add_argument("--jobs", type=Path, required=True)
    parser.add_argument("--repository", required=True)
    parser.add_argument("--current-sha", required=True)
    parser.add_argument("--root", type=Path, default=Path("."))
    args = parser.parse_args()
    run = json.loads(args.run.read_text(encoding="utf-8"))
    jobs = json.loads(args.jobs.read_text(encoding="utf-8"))
    manifest = tomllib.loads((args.root / "Cargo.toml").read_text(encoding="utf-8"))
    desktop = (args.root / "desktop-app" / "src-tauri" / "Cargo.toml").is_file()
    tag = release_tag(run, jobs, args.repository, args.current_sha, manifest["package"]["version"], desktop)
    print(tag)

if __name__ == "__main__":
    main()
