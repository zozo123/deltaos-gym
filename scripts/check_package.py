#!/usr/bin/env python3
"""Static checks on the task packages. No candidate code is executed.

For every task: the manifest has the fields Harbor reads, the files a Harbor trial
needs exist, the vendored harness is the canonical one, the reference solution and
solve.sh agree with the declared artifacts, and the negative and positive controls
that release QA relies on are present.
"""
import hashlib
import math
import pathlib
import re
import stat
import sys
import tomllib

ROOT = pathlib.Path(__file__).resolve().parents[1]
REQUIRED = ["instruction.md", "task.toml", "environment/Dockerfile", "solution/solve.sh",
            "tests/Dockerfile", "tests/test.sh", "tests/grade.py", "tests/deltaos_harness.py"]

# Update these together with the agent and verifier images.
UBUNTU = "ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09"
PYTHON = "python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76"
SNAPSHOT = "https://snapshot.ubuntu.com/ubuntu/20261224T000000Z/"
FILENAME = r"[a-zA-Z0-9_][a-zA-Z0-9_.-]*"


def positive(value: object) -> bool:
    return (type(value) is int and value > 0) or (
        type(value) is float and math.isfinite(value) and value > 0
    )


def check_manifest(task: pathlib.Path, config: dict, problems: list[str]) -> list[str]:
    """Check this repository's single-step Harbor profile and return artifact names."""
    def table(key: str) -> dict:
        section = config
        for part in key.split("."):
            section = section.get(part)
            if not isinstance(section, dict):
                problems.append(f"[{key}] must be a table")
                return {}
        return section

    if config.get("schema_version") != "1.4":
        problems.append("schema_version must be 1.4")
    if "steps" in config:
        problems.append("multi-step overrides are not supported in these packages")
    package = table("task")
    if package.get("name") != f"deltaos/{task.name}":
        problems.append("[task].name must be deltaos/<directory name>")
    if not isinstance(package.get("version"), str) or not package["version"].strip():
        problems.append("[task].version must be a non-empty string")
    for phase, baseline in (("agent", "environment"), ("verifier", "verifier.environment")):
        settings, env = table(phase), table(baseline)
        if phase == "agent" and settings.get("user") != "agent":
            problems.append("[agent].user must be agent")
        if phase == "verifier" and settings.get("environment_mode") != "separate":
            problems.append("[verifier].environment_mode must be separate")
        if not positive(settings.get("timeout_sec")):
            problems.append(f"[{phase}].timeout_sec must be finite and positive")
        if env.get("network_mode") != "no-network" or settings.get("network_mode", "no-network") != "no-network":
            problems.append(f"{phase} network_mode must be no-network, including phase overrides")
        if "allow_internet" in env or "allowed_hosts" in env or "allowed_hosts" in settings:
            problems.append(f"{phase} must not set allow_internet or allowed_hosts")
        if "docker_image" in env or env.get("os", "linux") != "linux":
            problems.append(f"[{baseline}] must use the packaged Linux Dockerfile")
        if env.get("workdir") != "/workspace":
            problems.append(f"[{baseline}].workdir must be /workspace")
        if not positive(env.get("cpus")):
            problems.append(f"[{baseline}].cpus must be finite and positive")
        for key in ("memory_mb", "storage_mb"):
            if type(env.get(key)) is not int or env[key] <= 0:
                problems.append(f"[{baseline}].{key} must be a positive integer")

    artifacts = config.get("artifacts")
    if not isinstance(artifacts, list) or not artifacts:
        problems.append("artifacts must be a non-empty list")
        return []
    names = []
    for artifact in artifacts:
        if not isinstance(artifact, str) or not re.fullmatch(rf"/workspace/{FILENAME}", artifact):
            problems.append("artifacts must be plain file paths directly under /workspace/")
            continue
        name = artifact.removeprefix("/workspace/")
        if name in names:
            problems.append(f"duplicate artifact {artifact}")
        names.append(name)
    return names


def check_script(path: pathlib.Path, commands: list[str], problems: list[str]) -> None:
    script = path.read_bytes().decode()
    if not path.stat().st_mode & stat.S_IXUSR:
        problems.append(f"{path.name} must be executable")
    lines = script.splitlines()
    if "\r" in script or lines[:2] != ["#!/bin/bash", "set -euo pipefail"]:
        problems.append(f"{path.name} must start with #!/bin/bash and set -euo pipefail (LF endings)")
    body = [line.strip() for line in lines[2:] if line.strip() and not line.lstrip().startswith("#")]
    if body != commands:
        problems.append(f"{path.name} must run: {'; '.join(commands)}")


def check_dockerfile(context: pathlib.Path, base: str, sources: list[str], problems: list[str]) -> None:
    """Allow only explicit local copies and the pinned certificate bundle."""
    agent = context.name == "environment"
    label = f"{context.name}/Dockerfile"
    for name in sources:
        if not re.fullmatch(FILENAME, name) or not regular(context / name):
            problems.append(f"{context.name}/{name} must be a regular file, not a link")

    text = (context / "Dockerfile").read_text()
    text = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
    lines = [" ".join(line.split()) for line in text.replace("\\\n", " ").splitlines() if line.strip()]
    instructions = {}
    for line in lines:
        op, _, arg = line.partition(" ")
        instructions.setdefault(op.upper(), []).append(arg)
    if instructions.keys() - {"FROM", "ENV", "RUN", "WORKDIR", "COPY", "USER"}:
        problems.append(f"{label} has an unexpected instruction (ADD and ONBUILD are forbidden)")
    if instructions.get("FROM") != [base] or instructions.get("WORKDIR") != ["/workspace"]:
        problems.append(f"{label} must use the pinned base image and WORKDIR /workspace")

    copies = instructions.get("COPY", [])
    runs = instructions.get("RUN", [])
    if base == UBUNTU:
        certs = f"--from={PYTHON} /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/"
        if copies[:1] != [certs]:
            problems.append(f"{label} must bootstrap HTTPS from the pinned certificate bundle")
        copies = copies[1:]
        check_apt(context, runs[:1], problems)
        runs = runs[1:]
    flags = ["--chown=agent:agent", "--chmod=0644"] if agent else ["--chmod=0600"]
    dest = "/workspace/" if agent else "/tests/"
    args = copies[0].split() if len(copies) == 1 else []
    if args[:len(flags)] != flags or args[-1:] != [dest] or sorted(args[len(flags):-1]) != sorted(sources):
        problems.append(f"{label} must COPY only {', '.join(sorted(sources))} to {dest} with {' '.join(flags)}")

    if agent:
        if instructions.get("USER") != ["agent"] or lines[-1:] != ["USER agent"]:
            problems.append(f"{label} must finish as USER agent")
        if len(runs) != 1 or not runs[0].endswith("&& install -d -o agent -g agent -m 0755 /workspace"):
            problems.append(f"{label} must create a writable, agent-owned workspace")
    else:
        private = "mkdir -p /logs/verifier && chmod 0700 /tests/test.sh && chmod -R go-rwx /tests /logs"
        if "USER" in instructions or runs != [private] or lines[-1:] != ["RUN " + private]:
            problems.append(f"{label} must end by making /tests and /logs private to the verifier")


def check_apt(context: pathlib.Path, runs: list[str], problems: list[str]) -> None:
    parts = runs[0].split(" && ") if runs else []
    install = "DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "
    if (len(parts) != 5 or SNAPSHOT not in parts[0] or parts[1] != "apt-get update --error-on=any"
            or not parts[2].startswith(install) or parts[3:] != ["apt-get clean", "rm -rf /var/lib/apt/lists/*"]):
        problems.append(f"{context.name}/Dockerfile must update, install without recommends and clean "
                        "the pinned Ubuntu snapshot in one RUN")
        return
    packages = set(parts[2].removeprefix(install).split())
    required = {"ca-certificates", "gcc", "libc6-dev", "binutils", "python3"}
    if (context.parent / "tests/prove.c").is_file():
        required.update({"cbmc", "clang", "llvm", "libbpf-dev", "linux-libc-dev"})
    if required - packages:
        problems.append(f"{context.name}/Dockerfile missing packages: {', '.join(sorted(required - packages))}")


def regular(path: pathlib.Path) -> bool:
    return not path.is_symlink() and path.is_file()


def check_task(task: pathlib.Path, harness_digest: str) -> list[str]:
    problems = []
    for directory in (task, task / "environment", task / "tests", task / "solution"):
        if directory.is_symlink():
            return [f"{directory.name} must not be a symlink"]
    for name in REQUIRED:
        if not regular(task / name):
            problems.append(f"missing or linked {name}")
    if problems:
        return problems
    try:
        config = tomllib.loads((task / "task.toml").read_text())
    except tomllib.TOMLDecodeError as exc:
        return [f"invalid task.toml: {exc}"]
    names = check_manifest(task, config, problems)
    env, tests = task / "environment", task / "tests"
    for name in names:
        answer = task / "solution" / name
        if not regular(answer):
            problems.append(f"solution/{name} missing or linked")
        elif regular(env / name) and answer.read_bytes() == (env / name).read_bytes():
            problems.append(f"environment/{name} is identical to the reference solution")
        if name not in (task / "instruction.md").read_text():
            problems.append(f"instruction.md never names {name}")
    check_script(task / "solution/solve.sh", [f'cp -- "/solution/{n}" "/workspace/{n}"' for n in names], problems)
    check_script(tests / "test.sh", ['exec python3 "$(dirname -- "$0")/grade.py"'], problems)
    if hashlib.sha256((tests / "deltaos_harness.py").read_bytes()).hexdigest() != harness_digest:
        problems.append("tests/deltaos_harness.py differs from harness/deltaos_harness.py (run scripts/vendor_harness.py)")
    headers = sorted(p.name for p in env.glob("*.h"))
    for shared in headers:
        twin = tests / shared
        if not regular(twin) or not regular(env / shared) or twin.read_bytes() != (env / shared).read_bytes():
            problems.append(f"{shared} differs between environment/ and tests/")
    base = UBUNTU if any(name.endswith(".c") for name in names) else PYTHON
    check_dockerfile(env, base, names + headers, problems)
    test_files = [p.name for p in tests.iterdir() if p.suffix in {".c", ".h", ".py"} or p.name == "test.sh"]
    check_dockerfile(tests, base, test_files, problems)
    controls = ROOT / "qa" / "controls" / task.name
    kinds = {k: len(list(controls.glob(k + "[0-9]*"))) if controls.is_dir() else 0 for k in "mxp"}
    if kinds["m"] + kinds["x"] < 4:
        problems.append("fewer than 4 negative controls (qa/controls/<task>/m*, x*)")
    if kinds["p"] < 2:
        problems.append("fewer than 2 positive controls (qa/controls/<task>/p*)")
    return problems


def main() -> int:
    harness_digest = hashlib.sha256((ROOT / "harness" / "deltaos_harness.py").read_bytes()).hexdigest()
    tasks = sorted(p for p in (ROOT / "tasks").iterdir() if p.is_dir())
    failed = not tasks
    for task in tasks:
        try:
            problems = check_task(task, harness_digest)
        except (OSError, UnicodeError) as exc:
            problems = [f"cannot read package: {exc}"]
        failed = failed or bool(problems)
        print(f"{task.name:32s} {'OK' if not problems else 'PROBLEMS'}")
        for problem in problems:
            print("    - " + problem)
    print(f"{len(tasks)} tasks checked.")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
