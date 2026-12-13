import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def find_bash():
    if os.name != "nt":
        return shutil.which("bash")
    for candidate in (r"C:\Program Files\Git\bin\bash.exe", r"C:\Program Files (x86)\Git\bin\bash.exe"):
        if Path(candidate).is_file():
            return candidate
    return None


BASH = find_bash()
POWERSHELLS = [exe for exe in (shutil.which("pwsh"), shutil.which("powershell")) if exe] if os.name == "nt" else []


def run_sh(*args, home):
    env = dict(os.environ, HOME=str(home))
    return subprocess.run([BASH, (ROOT / "install.sh").as_posix(), *args], capture_output=True, text=True, env=env)


@pytest.mark.skipif(BASH is None, reason="bash not available")
def test_install_sh_from_checkout(tmp_path):
    target = tmp_path / "skills"
    result = run_sh("--no-plugin", "--no-deps", "--target", target.as_posix(), home=tmp_path / "home")
    assert result.returncode == 0, result.stdout + result.stderr
    assert (target / "molab-compliance" / "SKILL.md").is_file()
    assert (target / "molab-compliance" / "scripts" / "audit_project.py").is_file()
    assert "Dependencies OK" in result.stdout
    assert "Self-check passed" in result.stdout


@pytest.mark.skipif(BASH is None, reason="bash not available")
def test_install_sh_is_idempotent(tmp_path):
    target = tmp_path / "skills"
    for _ in range(2):
        result = run_sh("--no-plugin", "--no-deps", "--target", target.as_posix(), home=tmp_path / "home")
        assert result.returncode == 0, result.stdout + result.stderr
    assert (ROOT / "skills" / "molab-compliance" / "SKILL.md").is_file()


@pytest.mark.skipif(BASH is None, reason="bash not available")
def test_install_sh_rejects_unknown_option(tmp_path):
    result = run_sh("--bogus", home=tmp_path)
    assert result.returncode == 1
    assert "unknown option: --bogus" in result.stderr


@pytest.mark.skipif(BASH is None, reason="bash not available")
def test_install_sh_help(tmp_path):
    result = run_sh("--help", home=tmp_path)
    assert result.returncode == 0
    assert "--no-deps" in result.stdout


@pytest.mark.skipif(not POWERSHELLS, reason="Windows PowerShell installer")
@pytest.mark.parametrize("shell", POWERSHELLS or ["none"], ids=lambda p: Path(p).stem)
def test_install_ps1_from_checkout(tmp_path, shell):
    target = tmp_path / "skills"
    script = f"$ErrorActionPreference = 'Stop'; & '{ROOT / 'install.ps1'}' -NoPlugin -NoDeps -Target '{target}'; exit $LASTEXITCODE"
    result = subprocess.run([shell, "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script], capture_output=True, text=True)
    assert result.returncode == 0, result.stdout + result.stderr
    assert (target / "molab-compliance" / "SKILL.md").is_file()
    assert "Self-check passed" in result.stdout


def test_shell_scripts_are_executable_in_git():
    if not (ROOT / ".git").exists() or shutil.which("git") is None:
        pytest.skip("not a git checkout")
    out = subprocess.run(["git", "ls-files", "-s", "install.sh", "hooks/guard.sh"], cwd=ROOT, capture_output=True, text=True).stdout
    modes = {line.split()[3]: line.split()[0] for line in out.splitlines()}
    assert modes == {"install.sh": "100755", "hooks/guard.sh": "100755"}


def copy_checkout(tmp_path):
    """A minimal checkout named molab-compliance (the installer only needs itself and skills/)."""
    root = tmp_path / "work" / "molab-compliance"
    shutil.copytree(ROOT / "skills", root / "skills")
    for name in ("install.sh", "install.ps1"):
        shutil.copy2(ROOT / name, root / name)
    return root


def run_copy_sh(root, *args, home):
    env = dict(os.environ, HOME=str(home))
    return subprocess.run([BASH, (root / "install.sh").as_posix(), *args], capture_output=True, text=True, env=env)


@pytest.mark.skipif(BASH is None, reason="bash not available")
@pytest.mark.parametrize("target", ["skills", ".."], ids=["own-skills-dir", "parent-of-checkout"])
def test_install_sh_never_deletes_its_source(tmp_path, target):
    root = copy_checkout(tmp_path)
    result = run_copy_sh(root, "--no-plugin", "--no-deps", "--target", (root / target).resolve().as_posix(), home=tmp_path / "h")
    assert result.returncode == 0, result.stdout + result.stderr
    assert (root / "skills" / "molab-compliance" / "SKILL.md").is_file()
    assert (root / "install.sh").is_file()
    assert "already in place" in result.stdout


@pytest.mark.skipif(not POWERSHELLS, reason="Windows PowerShell installer")
@pytest.mark.parametrize("shell", POWERSHELLS or ["none"], ids=lambda p: Path(p).stem)
@pytest.mark.parametrize("target", ["skills", ".."], ids=["own-skills-dir", "parent-of-checkout"])
def test_install_ps1_never_deletes_its_source(tmp_path, shell, target):
    root = copy_checkout(tmp_path)
    dest = (root / target).resolve()
    script = f"$ErrorActionPreference = 'Stop'; & '{root / 'install.ps1'}' -NoPlugin -NoDeps -Target '{dest}'; exit $LASTEXITCODE"
    result = subprocess.run([shell, "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script], capture_output=True, text=True)
    assert result.returncode == 0, result.stdout + result.stderr
    assert (root / "skills" / "molab-compliance" / "SKILL.md").is_file()
    assert (root / "install.ps1").is_file()


def test_install_ps1_preferences_stay_inside_the_function():
    text = (ROOT / "install.ps1").read_text(encoding="utf-8")
    top_level = text.split("function Install-MolabCompliance", 1)[0]
    assert "$ErrorActionPreference" not in top_level and "$ProgressPreference" not in top_level


GIT_STATUS = '{"tool_name":"Bash","tool_input":{"command":"git status"}}'


@pytest.mark.skipif(BASH is None, reason="bash not available")
def test_hook_launcher_fails_open_when_guard_is_missing(tmp_path):
    env = dict(os.environ, CLAUDE_PLUGIN_ROOT=str(tmp_path / "nonexistent"))
    result = subprocess.run([BASH, (ROOT / "hooks" / "guard.sh").as_posix()], input=GIT_STATUS, capture_output=True, text=True, env=env)
    assert result.returncode == 0, result.stderr
    assert "guard script not found" in result.stderr


@pytest.mark.skipif(BASH is None, reason="bash not available")
def test_hook_launcher_with_pathconv_disabled(tmp_path):
    env = {k: v for k, v in os.environ.items() if k != "CLAUDE_PLUGIN_ROOT"}
    env["MSYS_NO_PATHCONV"] = "1"
    result = subprocess.run([BASH, (ROOT / "hooks" / "guard.sh").as_posix()], input=GIT_STATUS, capture_output=True, text=True, env=env)
    assert result.returncode == 0 and result.stderr == "", result.stderr
    blocked = subprocess.run(
        [BASH, (ROOT / "hooks" / "guard.sh").as_posix()],
        input='{"tool_name":"Write","tool_input":{"file_path":"x.sh","content":"a\\r\\nb"}}',
        capture_output=True, text=True, env=env,
    )
    assert blocked.returncode == 2, blocked.stderr
