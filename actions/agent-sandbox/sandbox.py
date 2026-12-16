"""Run a coding agent as the unprivileged user `nobody` on a copy of a checkout and hand back the diff.

Threat model: the job runs as root on a shared runner. The agent must see neither the GitHub token nor any
other credential than its own model credential, must not reach the host (Docker socket, keys) and must not be
able to make root execute anything of its choosing afterwards. Hence:

* the agent binary is pinned (URL and SHA256) and verified before anything is written as executable;
* the agent runs under `setpriv` (uid/gid 65534, no supplementary groups, no_new_privs) with an environment built
  from a whitelist, never from the parent environment;
* root never runs git against a directory the agent could write: the patch is computed with a separate,
  root-owned copy of `.git` (config, hooks and drivers of the agent's copy are irrelevant);
* the agent's own configuration (`.claude/`, `.opencode/`, `opencode.json*`, `.mcp.json`) is neither copied in nor
  taken into the patch.

Optional preparation (`vorbereitung_befehl`): private dependencies, Python and Node need a token and the network,
which the agent and the gate must never have. So root runs the command once, on the unchanged copy, before the agent
exists, with the git URL rewrite of the job (the read token) but without the model credential. It fills the sandbox
home (venv, uv cache, pnpm store) and `$SANDBOX_TOOLS/bin` (node, shims). Afterwards the copy must be unchanged (ignored
files aside), no file below home, copy or tools may contain a token (canary scan, paths only, never values), and
everything below home belongs to `nobody`. Agent and gate then run offline with those paths. The command is repository
code run as root with the read token: the same trust as the CI jobs on these runners, and it runs before any output
of the agent exists. What it does not give: protection of the gate from the agent. The agent can change the venv and the
caches, so a green gate is advice; the full CI on the resulting pull request decides.

Optional formatting (`format_befehl`): the agent has no shell and cannot run a formatter, but the gate (and the CI of
the pull request) usually demands formatted files. A format step in the gate would change only the copy, never the
patch, which is taken first. So the command runs after the agent and before the patch, as `nobody`, offline, with the
environment of the gate (no credential, prepared tools) and a home free of the agent's traces. What it changes becomes
part of the patch, and the publisher checks that patch like any other. A failing command fails the run closed: no patch.
"""

import contextlib
import hashlib
import io
import json
import os
import re
import shutil
import signal
import subprocess  # ruff: ignore[suspicious-subprocess-import] - only fixed argv lists, never a shell
import sys
import tarfile
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

NOBODY = 65534
SETPRIV_PRAEFIX = ("setpriv", "--reuid=65534", "--regid=65534", "--clear-groups", "--no-new-privs", "--")
SYSTEM_PATH = "/usr/local/bin:/usr/bin:/bin"
MAX_DOWNLOAD_BYTES = 1 << 30
ZEITLIMIT_EXIT_CODE = 124

# Agent configuration that a checkout could use to steer the session. Top level only, like the agents read it.
AUSGESCHLOSSEN = (".claude", ".opencode", "opencode.json", "opencode.jsonc", ".mcp.json")

# Pins verified by hashing the downloaded files (13.12.2026). Claude: raw binary, checksum from the
# installer manifest of that version. opencode: GitHub release asset (glibc, linux x64).
CLAUDE_VERSION = "2.1.345"
CLAUDE_SHA256 = "ae700e8ead0ca546017716bb07d708b13647de63e0cb9218eed14f3ec59139d6"
CLAUDE_URL = "https://downloads.claude.ai/claude-code-releases/{version}/linux-x64/claude"
OPENCODE_VERSION = "2.5.1"
OPENCODE_SHA256 = "44fb9fb3de611c98ea42a1f5b5fc016952044f69afafd392b86f867b64291def"
OPENCODE_URL = "https://github.com/anomalyco/opencode/releases/download/v{version}/opencode-linux-x64.tar.gz"

AgentName = Literal["claude", "opencode"]
GateStatus = Literal["passed", "failed"]
CredentialName = Literal["CLAUDE_CODE_OAUTH_TOKEN", "OLLAMA_API_KEY"]

# Each agent gets exactly one credential. ANTHROPIC_API_KEY is not on the list: with it the CLI would bill
# pay-as-you-go instead of the subscription.
CREDENTIAL_FUER: dict[AgentName, str] = {"claude": "CLAUDE_CODE_OAUTH_TOKEN", "opencode": "OLLAMA_API_KEY"}

Laeufer = Callable[[list[str], Path, dict[str, str], int | None], int]

# What the preparation leaves below the sandbox home for the gate (relative to home). Everything else in home is the
# agent's (sessions, configuration, caches) and is removed before the gate runs.
VORBEREITET = (
    Path("venv"),
    Path(".cache/uv"),
    Path(".cache/corepack"),
    Path(".cache/pnpm"),
    Path(".local/share/uv"),
    Path(".local/share/pnpm"),
)
GIT_CONFIG_NAME = re.compile(r"^GIT_CONFIG_(?:COUNT|KEY_\d+|VALUE_\d+)$")
GIT_KEY_NAME = re.compile(r"^GIT_CONFIG_KEY_\d+$")
UMLEITUNG_TOKEN = re.compile(r"x-access-token:([^@/\s]+)@")
# Shorter values are no secrets and would only produce false positives in the canary scan.
MIN_GEHEIMNIS_LAENGE = 8


class SandboxFehler(Exception):  # ruff: ignore[exception-class-without-error-suffix] - domain name, not a generic error suffix
    """A precondition of the sandbox is violated; nothing has been run with the agent's rights."""


class AgentPin(BaseModel):
    """Where the agent binary comes from and what it must hash to."""

    model_config = ConfigDict(frozen=True)

    url: str
    sha256: str
    archiv_datei: str | None = None


class Eingabe(BaseModel):
    """Everything one run needs; mirrors the inputs of action.yml."""

    model_config = ConfigDict(frozen=True)

    agent: AgentName
    prompt_datei: Path
    modell: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,100}$")
    credential_name: CredentialName
    gate_befehl: str = Field(min_length=1)
    vorbereitung_befehl: str | None = None
    format_befehl: str | None = None
    workspace: Path
    arbeitsverzeichnis: Path
    agent_version: str | None = None
    agent_sha256: str | None = None
    agent_url: str | None = None
    standards_pfad: Path | None = None
    max_turns: int = Field(default=60, ge=1, le=500)
    zeitlimit_s: int | None = Field(default=None, ge=1)


class Pfade(BaseModel):
    """Layout of one run below `basis`. `standards` is set only when read-only standards are provided."""

    model_config = ConfigDict(frozen=True)

    basis: Path
    standards: Path | None = None

    @property
    def repo(self) -> Path:
        """The agent's working copy."""
        return self.basis / "repo"

    @property
    def home(self) -> Path:
        """HOME and caches of the unprivileged user, outside the repository."""
        return self.basis / "home"

    @property
    def bin(self) -> Path:
        """Root-owned directory with the verified agent binary."""
        return self.basis / "bin"

    @property
    def tools(self) -> Path:
        """Root-owned directory the preparation fills with tools (`bin/` is put on the PATH of agent and gate)."""
        return self.basis / "tools"

    @property
    def patch(self) -> Path:
        """Where the patch is written."""
        return self.basis / "out" / "patch.diff"


class Ergebnis(BaseModel):
    """Outcome of one run. `patch` is None when the agent failed."""

    patch: Path | None
    gate: GateStatus
    exit_code: int


class Regel(BaseModel):
    """One opencode permission rule; the last matching rule wins."""

    action: str
    resource: str
    effect: Literal["allow", "deny"]


# --- download ---------------------------------------------------------------


def _lade_bytes(url: str) -> bytes:
    """Fetch a URL into memory. `file:` exists as a test seam; the checksum still has to match."""
    teile = urllib.parse.urlparse(url)
    if teile.scheme == "file":
        return Path(urllib.request.url2pathname(teile.path)).read_bytes()
    if teile.scheme != "https":
        msg = f"Schema {teile.scheme!r} nicht erlaubt (nur https)"
        raise SandboxFehler(msg)
    with urllib.request.urlopen(url, timeout=120) as antwort:  # ruff: ignore[suspicious-url-open-usage] - scheme checked above
        daten = antwort.read(MAX_DOWNLOAD_BYTES + 1)
    if len(daten) > MAX_DOWNLOAD_BYTES:
        msg = "Download zu gross"
        raise SandboxFehler(msg)
    return daten


def _archivmitglied(daten: bytes, name: str) -> bytes:
    if "/" in name or name in {"", ".", ".."}:
        msg = f"Archivmitglied {name!r} ungueltig"
        raise SandboxFehler(msg)
    with tarfile.open(fileobj=io.BytesIO(daten), mode="r:*") as tar:
        try:
            info = tar.getmember(name)
        except KeyError:
            msg = f"Archivmitglied {name!r} fehlt im Archiv"
            raise SandboxFehler(msg) from None
        datei = tar.extractfile(info) if info.isfile() else None
        if datei is None:
            msg = f"Archivmitglied {name!r} ist keine Datei"
            raise SandboxFehler(msg)
        return datei.read()


def lade_agent(url: str, sha256: str, ziel: Path, archiv_datei: str | None = None) -> Path:
    """Download the agent, verify SHA256 over the downloaded bytes, and only then write it as `ziel` (0755).

    A mismatch raises before anything is written or extracted, so nothing executable exists afterwards.
    """
    if not re.fullmatch(r"[0-9a-f]{64}", sha256.lower()):
        msg = "SHA256 ist keine gueltige Pruefsumme (64 Hex-Zeichen)"
        raise SandboxFehler(msg)
    daten = _lade_bytes(url)
    ist = hashlib.sha256(daten).hexdigest()
    if ist != sha256.lower():
        msg = f"SHA256 stimmt nicht (erwartet {sha256.lower()}, erhalten {ist}); nichts wurde geschrieben"
        raise SandboxFehler(msg)
    inhalt = _archivmitglied(daten, archiv_datei) if archiv_datei else daten
    ziel.parent.mkdir(parents=True, exist_ok=True)
    teil = ziel.with_name(ziel.name + ".part")
    teil.write_bytes(inhalt)
    teil.chmod(0o755)
    teil.replace(ziel)
    return ziel


def loese_pin(agent: AgentName, version: str | None, sha256: str | None, url: str | None) -> AgentPin:
    """Pick the pinned download, or the caller's override. An override must carry its own checksum."""
    archiv = "opencode" if agent == "opencode" else None
    standard_version, standard_sha, vorlage = (
        (CLAUDE_VERSION, CLAUDE_SHA256, CLAUDE_URL)
        if agent == "claude"
        else (OPENCODE_VERSION, OPENCODE_SHA256, OPENCODE_URL)
    )
    if not (version or sha256 or url):
        return AgentPin(url=vorlage.format(version=standard_version), sha256=standard_sha, archiv_datei=archiv)
    if not sha256:
        msg = "agent-sha256 fehlt: eine abweichende Version oder URL braucht ihre eigene SHA256-Pruefsumme"
        raise SandboxFehler(msg)
    if not url and not version:
        msg = "agent-sha256 allein reicht nicht: agent-version oder agent-url angeben"
        raise SandboxFehler(msg)
    ziel_url = url or vorlage.format(version=version)
    return AgentPin(url=ziel_url, sha256=sha256, archiv_datei=None if url else archiv)


# --- environment ------------------------------------------------------------


def lies_credential(agent: AgentName, name: str, quelle: Mapping[str, str]) -> str:
    """Read the one credential this agent may get. Any other name is refused, whatever it is called."""
    if name != CREDENTIAL_FUER[agent]:
        msg = f"Credential {name!r} ist fuer {agent} nicht erlaubt (nur {CREDENTIAL_FUER[agent]})"
        raise SandboxFehler(msg)
    wert = quelle.get(name, "")
    if not wert or "\n" in wert or "\r" in wert:
        msg = f"Credential {name} fehlt, ist leer oder mehrzeilig"
        raise SandboxFehler(msg)
    return wert


def _grund_env(home: Path, bin_dir: Path) -> dict[str, str]:
    return {
        "PATH": f"{bin_dir}:{SYSTEM_PATH}",
        "HOME": str(home),
        "TMPDIR": str(home / "tmp"),
        "XDG_CONFIG_HOME": str(home / ".config"),
        "XDG_CACHE_HOME": str(home / ".cache"),
        "XDG_DATA_HOME": str(home / ".local" / "share"),
        "XDG_STATE_HOME": str(home / ".local" / "state"),
    }


def _vorbereitet_env(home: Path, tools: Path, env: dict[str, str]) -> None:
    """Add what agent and gate need to use the prepared tools: offline, tools first on the PATH. No credential."""
    env["PATH"] = f"{tools / 'bin'}:{env['PATH']}"
    env.update(
        {
            "UV_OFFLINE": "1",
            "UV_CACHE_DIR": str(home / ".cache" / "uv"),
            "UV_PROJECT_ENVIRONMENT": str(home / "venv"),
            "UV_PYTHON_DOWNLOADS": "never",
            "COREPACK_HOME": str(home / ".cache" / "corepack"),
            "COREPACK_ENABLE_NETWORK": "0",
            "PNPM_HOME": str(home / ".local" / "share" / "pnpm"),
        }
    )


def baue_vorbereitung_env(pfade: Pfade, quelle: Mapping[str, str]) -> dict[str, str]:
    """Environment of the preparation (root): paths, network allowed, the job's git URL rewrite, no model credential.

    The rewrite (GIT_CONFIG_*) is the only thing taken over from the job; it carries the read token for the private
    repositories. Anything else of the job environment stays out, by name and by value.
    """
    uv = shutil.which("uv")
    env = _grund_env(pfade.home, pfade.tools / "bin")
    if uv:
        env["PATH"] = f"{pfade.tools / 'bin'}:{Path(uv).parent}:{SYSTEM_PATH}"
    env.update(
        {
            "UV_CACHE_DIR": str(pfade.home / ".cache" / "uv"),
            "UV_PROJECT_ENVIRONMENT": str(pfade.home / "venv"),
            "UV_PYTHON_DOWNLOADS": "automatic",
            "COREPACK_HOME": str(pfade.home / ".cache" / "corepack"),
            "PNPM_HOME": str(pfade.home / ".local" / "share" / "pnpm"),
            "PIP_CACHE_DIR": str(pfade.home / ".cache" / "pip"),
            "PYTHONDONTWRITEBYTECODE": "1",
            "CI": "true",
            "GIT_TERMINAL_PROMPT": "0",
            "SANDBOX_HOME": str(pfade.home),
            "SANDBOX_TOOLS": str(pfade.tools),
        }
    )
    env.update({name: wert for name, wert in quelle.items() if GIT_CONFIG_NAME.match(name)})
    return env


def git_tokens_aus_env(env: Mapping[str, str]) -> tuple[str, ...]:
    """The read tokens hidden in the job's git URL rewrite (and the BuildKit export), for the canary scan."""
    tokens = [t for name, wert in env.items() if GIT_KEY_NAME.match(name) for t in UMLEITUNG_TOKEN.findall(wert)]
    if env.get("PRIVATE_DEPS_TOKEN"):
        tokens.append(env["PRIVATE_DEPS_TOKEN"])
    return tuple(dict.fromkeys(tokens))


def baue_agent_env(
    agent: AgentName, credential_name: str, credential: str, pfade: Pfade, *, vorbereitet: bool = False
) -> dict[str, str]:
    """Environment of the agent process: paths, its own credential and fixed switches. Nothing inherited."""
    env = _grund_env(pfade.home, pfade.bin)
    if vorbereitet:
        _vorbereitet_env(pfade.home, pfade.tools, env)
    if agent == "claude":
        env["CLAUDE_CONFIG_DIR"] = str(pfade.home / ".claude")
        env["DISABLE_AUTOUPDATER"] = "1"
    else:
        env["OPENCODE_CONFIG_CONTENT"] = opencode_konfiguration(pfade.standards)
        env["OPENCODE_DISABLE_AUTOUPDATE"] = "1"
        env["OPENCODE_DISABLE_PROJECT_CONFIG"] = "1"
    env[credential_name] = credential
    return env


def baue_gate_env(home: Path, werkzeug_dir: Path, tools: Path | None = None) -> dict[str, str]:
    """Environment of the gate: no credential at all, every cache below the sandbox home.

    With `tools` (a preparation ran) the gate also gets the prepared tools and runs offline.
    """
    env = _grund_env(home, werkzeug_dir)
    env.update(
        {
            "UV_CACHE_DIR": str(home / ".cache" / "uv"),
            "UV_PROJECT_ENVIRONMENT": str(home / "venv"),
            "UV_PYTHON_DOWNLOADS": "never",
            "PIP_CACHE_DIR": str(home / ".cache" / "pip"),
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONPYCACHEPREFIX": str(home / ".cache" / "pycache"),
            "CI": "true",
            # The copy's .git belongs to root on purpose; without this, git in the gate refuses it as unsafe.
            "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": "safe.directory",
            "GIT_CONFIG_VALUE_0": "*",
        }
    )
    if tools is not None:
        _vorbereitet_env(home, tools, env)
    return env


# --- agent command lines ----------------------------------------------------


def claude_befehl(binary: Path, modell: str, prompt: str, max_turns: int, standards: Path | None) -> list[str]:
    """`claude -p` with a fixed five-tool set (no Bash) and path-bound rules; never `auto` mode.

    `--tools` is what removes Bash; `--allowedTools` alone would not. `--setting-sources ""` plus the missing
    `.claude/` in the copy keep the checkout's settings out; `--bare` is not an option because it never reads
    the OAuth token. `Edit` rules cover Write as well (the CLI warns about separate Write rules).
    """
    erlaubt = ["Read(./**)", "Glob(./**)", "Grep(./**)", "Edit(./**)"]
    zusatz: list[str] = []
    if standards is not None:
        # `//` marks an absolute path in permission rules.
        erlaubt += [f"Read(/{standards}/**)", f"Glob(/{standards}/**)", f"Grep(/{standards}/**)"]
        zusatz = ["--add-dir", str(standards)]
    return [
        str(binary),
        "-p",
        "--model",
        modell,
        "--tools",
        "Read,Glob,Grep,Edit,Write",
        "--permission-mode",
        "dontAsk",
        "--allowedTools",
        ",".join(erlaubt),
        "--disallowedTools",
        "Edit(./.git/**)",
        "--setting-sources",
        "",
        "--strict-mcp-config",
        "--disable-slash-commands",
        "--no-session-persistence",
        "--max-turns",
        str(max_turns),
        *zusatz,
        "--",
        prompt,
    ]


def opencode_konfiguration(standards: Path | None) -> str:
    """Opencode config as JSON: everything denied except read/glob/grep/edit in the project.

    The last matching rule wins. No rule may be `ask`: a headless run would wait for an answer forever.
    The API key is not part of it; the built-in `ollama-cloud` provider reads it from the environment.
    """
    regeln = [
        Regel(action="*", resource="*", effect="deny"),
        *(Regel(action=a, resource="*", effect="allow") for a in ("read", "glob", "grep", "edit")),
        Regel(action="external_directory", resource="*", effect="deny"),
        Regel(action="edit", resource=".git/*", effect="deny"),
    ]
    if standards is not None:
        regeln += [
            Regel(action="external_directory", resource=f"{standards}/*", effect="allow"),
            Regel(action="read", resource=f"{standards}/*", effect="allow"),
            Regel(action="edit", resource=f"{standards}/*", effect="deny"),
        ]
    konfig = {
        "$schema": "https://opencode.ai/config.json",
        # Ollama Cloud is a built-in provider that reads OLLAMA_API_KEY itself; the local-Ollama probe is useless here.
        "plugins": ["-opencode.provider.ollama"],
        "permissions": [r.model_dump() for r in regeln],
    }
    return json.dumps(konfig, separators=(",", ":"))


def opencode_befehl(binary: Path, modell: str, prompt: str) -> list[str]:
    """`opencode run` on a private server: the background service would outlive the step with the key in it."""
    return [str(binary), "run", "--standalone", "--model", f"ollama-cloud/{modell}", "--", prompt]


# --- process ----------------------------------------------------------------


def _fuehre_aus(argv: list[str], cwd: Path, env: dict[str, str], zeitlimit: int | None) -> int:
    prozess = subprocess.Popen(  # ruff: ignore[subprocess-without-shell-equals-true] - argv is built here, no shell
        argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL, start_new_session=True
    )
    try:
        code = prozess.wait(timeout=zeitlimit)
    except subprocess.TimeoutExpired:
        code = ZEITLIMIT_EXIT_CODE
    # Children that outlive the agent would keep its environment (the credential) readable in /proc.
    with contextlib.suppress(ProcessLookupError):
        os.killpg(prozess.pid, signal.SIGKILL)
    prozess.wait()
    return code


def baue_nobody_befehl(befehl: Sequence[str]) -> list[str]:
    """Prefix a command with the privilege drop."""
    if not befehl:
        msg = "Befehl ist leer"
        raise SandboxFehler(msg)
    return [*SETPRIV_PRAEFIX, *befehl]


def starte_als_nobody(
    befehl: list[str],
    cwd: Path,
    env: dict[str, str],
    zeitlimit: int | None = None,
    laeufer: Laeufer = _fuehre_aus,
) -> int:
    """Run `befehl` as uid/gid 65534 without groups or new privileges, with exactly `env`. Returns the exit code."""
    return laeufer(baue_nobody_befehl(befehl), cwd, env, zeitlimit)


def starte_als_root(
    befehl: list[str], cwd: Path, env: dict[str, str], zeitlimit: int | None = None, laeufer: Laeufer = _fuehre_aus
) -> int:
    """Run the preparation with the rights of this process (root on the runner) and exactly `env`."""
    return laeufer(befehl, cwd, env, zeitlimit)


# --- git (root side) --------------------------------------------------------

# Command-line `-c` beats the repository config; together with the separate trusted git dir this keeps
# everything the agent might have written into its own `.git/config` from running as root.
_GIT_SICHER = (
    "core.hooksPath=/dev/null",
    "core.fsmonitor=false",
    "core.pager=cat",
    "safe.directory=*",
    "core.attributesFile=/dev/null",
)


def _git(args: Sequence[str], gitdir: Path, worktree: Path | None = None, index: Path | None = None) -> bytes:
    git = shutil.which("git")
    if git is None:
        msg = "git fehlt"
        raise SandboxFehler(msg)
    argv = [git, f"--git-dir={gitdir}"]
    if worktree is not None:
        argv.append(f"--work-tree={worktree}")
    for einstellung in _GIT_SICHER:
        argv += ["-c", einstellung]
    argv += list(args)
    env = {
        "PATH": f"{Path(git).parent}:{SYSTEM_PATH}",
        "HOME": str(gitdir),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_OPTIONAL_LOCKS": "0",
        "LC_ALL": "C",
    }
    if index is not None:
        env["GIT_INDEX_FILE"] = str(index)
    lauf = subprocess.run(  # ruff: ignore[subprocess-without-shell-equals-true] - argv is built here, no shell
        argv, cwd=worktree or gitdir, env=env, capture_output=True, check=False
    )
    if lauf.returncode != 0:
        msg = f"git {args[0]} fehlgeschlagen: {lauf.stderr.decode('utf-8', 'replace').strip()[:300]}"
        raise SandboxFehler(msg)
    return lauf.stdout


def vertrauter_gitdir(kopie: Path) -> Path:
    """Root-owned `.git` next to the copy; the patch is computed against this one, never the agent's."""
    return kopie.parent / "gitdir"


def _bereinige_gitdir(gitdir: Path) -> None:
    """Drop remotes and every stored credential-ish setting (extra headers, URL rewrites, helpers)."""
    for remote in _git(["remote"], gitdir).decode().split():
        _git(["remote", "remove", remote], gitdir)
    schluessel = _git(["config", "--local", "--name-only", "--list"], gitdir).decode().split()
    for name in dict.fromkeys(schluessel):
        if re.search(r"extraheader|insteadof|credential", name, re.IGNORECASE):
            _git(["config", "--local", "--unset-all", name], gitdir)


def _setze_besitzer(wurzel: Path, uid: int) -> None:
    os.lchown(wurzel, uid, uid)
    for verzeichnis, namen, dateien in os.walk(wurzel):
        for name in (*namen, *dateien):
            os.lchown(Path(verzeichnis) / name, uid, uid)


def kopiere(quelle: Path, ziel: Path, uid: int | None = None) -> None:
    """Copy a checkout (without agent configuration, without remote) to `ziel`; keep a trusted `.git` aside.

    With `uid` (root only) the working tree belongs to that user; the copy's `.git` stays root-owned.
    """
    if not (quelle / ".git").is_dir():
        msg = f"{quelle} hat kein .git-Verzeichnis"
        raise SandboxFehler(msg)
    if ziel.exists():
        msg = f"Ziel {ziel} existiert bereits"
        raise SandboxFehler(msg)
    gitdir = vertrauter_gitdir(ziel)
    if gitdir.exists():
        msg = f"{gitdir} existiert bereits"
        raise SandboxFehler(msg)
    ziel.parent.mkdir(parents=True, exist_ok=True)

    shutil.copytree(quelle / ".git", gitdir, symlinks=True)
    _bereinige_gitdir(gitdir)

    def ignoriere(verzeichnis: str, namen: list[str]) -> list[str]:
        if Path(verzeichnis) == quelle:
            return [n for n in namen if n == ".git" or n in AUSGESCHLOSSEN]
        return []

    shutil.copytree(quelle, ziel, symlinks=True, ignore=ignoriere)
    shutil.copytree(gitdir, ziel / ".git", symlinks=True)
    if uid is not None:
        _setze_besitzer(ziel, uid)
        os.lchown(ziel / ".git", 0, 0)
        for verzeichnis, namen, dateien in os.walk(ziel / ".git"):
            for name in (*namen, *dateien):
                os.lchown(Path(verzeichnis) / name, 0, 0)


def hole_patch(kopie: Path, ausgabe: Path | None = None) -> Path:
    """Write the agent's changes (new, modified, deleted, binary) as one patch and return its path.

    Staging happens in a throw-away index against the trusted git dir, so an untracked file is included and
    nothing the agent put into `.git/` has any effect. Agent configuration paths are left out on purpose.
    """
    gitdir = vertrauter_gitdir(kopie)
    if not gitdir.is_dir():
        msg = f"vertrauter Git-Ordner {gitdir} fehlt"
        raise SandboxFehler(msg)
    ausgabe = ausgabe or kopie.parent / "out" / "patch.diff"
    ausgabe.parent.mkdir(parents=True, exist_ok=True)
    index = ausgabe.parent / "index.tmp"
    index.unlink(missing_ok=True)
    try:
        _git(["read-tree", "HEAD"], gitdir, kopie, index)
        _git(["add", "-A", "--", ".", *[f":(exclude){n}" for n in AUSGESCHLOSSEN]], gitdir, kopie, index)
        diff = _git(
            ["diff", "--cached", "--binary", "--full-index", "--no-ext-diff", "--no-textconv", "--no-color", "HEAD"],
            gitdir,
            kopie,
            index,
        )
    finally:
        index.unlink(missing_ok=True)
    ausgabe.write_bytes(diff)
    return ausgabe


# --- preparation (root) -----------------------------------------------------


def suche_geheimnisse(wurzeln: Sequence[Path], werte: Sequence[str]) -> list[Path]:
    """Files below `wurzeln` that contain one of `werte` (binary files too). Returns paths, never the values.

    The values go to grep on stdin, not into its argument list. Fails closed: an error of grep without a hit is an
    error of the scan, not "nothing found".
    """
    muster = [wert for wert in werte if len(wert) >= MIN_GEHEIMNIS_LAENGE]
    if not muster:
        return []
    grep = shutil.which("grep")
    if grep is None:
        msg = "grep fehlt"
        raise SandboxFehler(msg)
    lauf = subprocess.run(  # ruff: ignore[subprocess-without-shell-equals-true] - argv is built here, no shell
        [grep, "-r", "-l", "-a", "-F", "-f", "/dev/stdin", "--", *map(str, wurzeln)],
        input="\n".join(muster).encode() + b"\n",
        capture_output=True,
        check=False,
    )
    treffer = [Path(zeile) for zeile in lauf.stdout.decode("utf-8", "surrogateescape").splitlines() if zeile]
    if lauf.returncode not in {0, 1} and not treffer:
        msg = f"Suche nach Geheimnissen fehlgeschlagen (grep Exit-Code {lauf.returncode})"
        raise SandboxFehler(msg)
    return treffer


def pruefe_klon_unveraendert(kopie: Path) -> None:
    """The preparation may only create ignored files: tracked files unchanged, no new untracked ones."""
    ausnahmen = [f":(exclude){name}" for name in AUSGESCHLOSSEN]
    status = _git(
        ["status", "--porcelain", "--untracked-files=all", "--", ".", *ausnahmen], vertrauter_gitdir(kopie), kopie
    )
    zeilen = status.decode("utf-8", "replace").splitlines()
    if zeilen:
        msg = f"Die Vorbereitung hat den Klon veraendert: {', '.join(z[3:] for z in zeilen[:5])}"
        raise SandboxFehler(msg)


def _setze_besitzer_ohne_git(kopie: Path, uid: int) -> None:
    """Give the working tree to `uid` again after the preparation; `.git` stays root-owned."""
    for eintrag in kopie.iterdir():
        if eintrag.name == ".git":
            continue
        os.lchown(eintrag, uid, uid)
        if eintrag.is_dir() and not eintrag.is_symlink():
            _setze_besitzer(eintrag, uid)


def _vorbereite(
    eingabe: Eingabe, pfade: Pfade, quelle_env: Mapping[str, str], credential: str, uid: int | None
) -> None:
    """Run the preparation as root on the unchanged copy and verify what it left behind. Raises on any doubt."""
    befehl = eingabe.vorbereitung_befehl
    if befehl is None:
        return
    (pfade.tools / "bin").mkdir(parents=True, exist_ok=True)
    for name in ("uv", "uvx"):
        pfad = shutil.which(name)
        if pfad and not (pfade.tools / "bin" / name).exists():
            (pfade.tools / "bin" / name).symlink_to(pfad)
    env = baue_vorbereitung_env(pfade, quelle_env)
    code = starte_als_root(["bash", "-c", befehl], pfade.repo, env, eingabe.zeitlimit_s)
    if code != 0:
        msg = f"Vorbereitung endete mit Exit-Code {code}; der Agent wurde nicht gestartet"
        raise SandboxFehler(msg)
    pruefe_klon_unveraendert(pfade.repo)
    treffer = suche_geheimnisse([pfade.home, pfade.repo, pfade.tools], [*git_tokens_aus_env(quelle_env), credential])
    if treffer:
        msg = "Geheimnis nach der Vorbereitung gefunden in: " + ", ".join(str(p) for p in treffer[:10])
        raise SandboxFehler(msg)
    if uid is not None:
        _setze_besitzer(pfade.home, uid)
        _setze_besitzer_ohne_git(pfade.repo, uid)


def _leere_agent_home(home: Path) -> None:
    """Remove everything of the agent from `home` but what the preparation put there (see VORBEREITET)."""

    def bereinige(verzeichnis: Path, rel: Path) -> None:
        for eintrag in verzeichnis.iterdir():
            relativ = rel / eintrag.name
            ist_verzeichnis = eintrag.is_dir() and not eintrag.is_symlink()
            if relativ in VORBEREITET:
                continue
            if ist_verzeichnis and any(v.parts[: len(relativ.parts)] == relativ.parts for v in VORBEREITET):
                bereinige(eintrag, relativ)
            elif ist_verzeichnis:
                shutil.rmtree(eintrag)
            else:
                eintrag.unlink()

    bereinige(home, Path())


# --- run --------------------------------------------------------------------


def _lege_home_an(home: Path, uid: int | None) -> None:
    for unter in ("tmp", ".config", ".cache", ".local/share", ".local/state", ".claude"):
        (home / unter).mkdir(parents=True, exist_ok=True)
    home.chmod(0o700)
    if uid is not None:
        _setze_besitzer(home, uid)


def _lege_standards_daneben(quelle: Path, ziel: Path) -> None:
    """Read-only, root-owned copy of the standards next to the checkout copy."""
    shutil.copytree(quelle, ziel, symlinks=True, ignore=shutil.ignore_patterns(".git"))
    for verzeichnis, namen, dateien in os.walk(ziel):
        for name in namen:
            (Path(verzeichnis) / name).chmod(0o755)
        for name in dateien:
            pfad = Path(verzeichnis) / name
            if not pfad.is_symlink():
                pfad.chmod(0o644)
    ziel.chmod(0o755)


def _beende_prozesse_von(uid: int) -> None:
    """Kill every process of `uid` (daemonised children escape the process group). Root only, else a no-op."""
    if os.geteuid() != 0:
        return
    for eintrag in Path("/proc").iterdir():
        if not eintrag.name.isdigit():
            continue
        try:
            zeilen = (eintrag / "status").read_text().splitlines()
        except OSError:
            continue
        reell = next((z.split()[1] for z in zeilen if z.startswith("Uid:")), "")
        if reell == str(uid):
            with contextlib.suppress(ProcessLookupError):
                os.kill(int(eintrag.name), signal.SIGKILL)


def _agent_befehl(eingabe: Eingabe, binary: Path, prompt: str, standards: Path | None) -> list[str]:
    if eingabe.agent == "claude":
        return claude_befehl(binary, eingabe.modell, prompt, eingabe.max_turns, standards)
    return opencode_befehl(binary, eingabe.modell, prompt)


def fuehre_lauf(eingabe: Eingabe, quelle_env: Mapping[str, str]) -> Ergebnis:
    """Copy, run the agent as nobody, take the patch as root, then run the gate as nobody."""
    credential = lies_credential(eingabe.agent, eingabe.credential_name, quelle_env)
    pin = loese_pin(eingabe.agent, eingabe.agent_version, eingabe.agent_sha256, eingabe.agent_url)
    prompt = eingabe.prompt_datei.read_text(encoding="utf-8")
    if not prompt.strip():
        msg = "Prompt-Datei ist leer"
        raise SandboxFehler(msg)

    uid = NOBODY if os.geteuid() == 0 else None
    basis = eingabe.arbeitsverzeichnis
    if basis.exists():
        msg = f"Arbeitsverzeichnis {basis} existiert bereits"
        raise SandboxFehler(msg)
    pfade = Pfade(basis=basis, standards=basis / "standards" if eingabe.standards_pfad else None)
    basis.mkdir(parents=True, mode=0o755)
    basis.chmod(0o755)

    # Verified binary first: on a checksum mismatch nothing has been copied and nothing has run.
    binary = lade_agent(pin.url, pin.sha256, pfade.bin / eingabe.agent, pin.archiv_datei)
    print(f"agent: {eingabe.agent}, {pin.url} (SHA256 {pin.sha256[:12]}... geprueft)")
    kopiere(eingabe.workspace, pfade.repo, uid)
    _lege_home_an(pfade.home, uid)
    if eingabe.standards_pfad is not None and pfade.standards is not None:
        _lege_standards_daneben(eingabe.standards_pfad, pfade.standards)
    vorbereitet = eingabe.vorbereitung_befehl is not None
    _vorbereite(eingabe, pfade, quelle_env, credential, uid)

    env = baue_agent_env(eingabe.agent, eingabe.credential_name, credential, pfade, vorbereitet=vorbereitet)
    befehl = _agent_befehl(eingabe, binary, prompt, pfade.standards)
    exit_code = starte_als_nobody(befehl, pfade.repo, env, zeitlimit=eingabe.zeitlimit_s)
    if uid is not None:
        _beende_prozesse_von(uid)
    if exit_code != 0:
        return Ergebnis(patch=None, gate="failed", exit_code=exit_code)

    _formatiere(eingabe, pfade, uid, vorbereitet)
    patch = hole_patch(pfade.repo, pfade.patch)
    return Ergebnis(patch=patch, gate=_fuehre_gate_aus(eingabe, pfade, uid, vorbereitet), exit_code=0)


def _starte_ohne_credential(befehl: str, eingabe: Eingabe, pfade: Pfade, uid: int | None, vorbereitet: bool) -> int:
    """Run a shell command as nobody in the copy with the gate's environment; the agent's home is cleared first."""
    # With a preparation only what it left behind stays (venv, caches); the rest of the home is the agent's.
    if vorbereitet:
        _leere_agent_home(pfade.home)
    else:
        shutil.rmtree(pfade.home)
    _lege_home_an(pfade.home, uid)
    uv = shutil.which("uv")
    env = baue_gate_env(pfade.home, Path(uv).parent if uv else pfade.bin, tools=pfade.tools if vorbereitet else None)
    code = starte_als_nobody(["bash", "-c", befehl], pfade.repo, env, zeitlimit=eingabe.zeitlimit_s)
    if uid is not None:
        _beende_prozesse_von(uid)
    return code


def _formatiere(eingabe: Eingabe, pfade: Pfade, uid: int | None, vorbereitet: bool) -> None:
    """Run the optional format command before the patch is taken. Fails closed: any other exit code than 0 raises."""
    if eingabe.format_befehl is None:
        return
    code = _starte_ohne_credential(eingabe.format_befehl, eingabe, pfade, uid, vorbereitet)
    if code != 0:
        msg = f"Formatierung endete mit Exit-Code {code}; es entsteht kein Patch"
        raise SandboxFehler(msg)


def _fuehre_gate_aus(eingabe: Eingabe, pfade: Pfade, uid: int | None, vorbereitet: bool) -> GateStatus:
    """Run the gate as nobody on the result. It must not find the agent's home (sessions, caches) again."""
    code = _starte_ohne_credential(eingabe.gate_befehl, eingabe, pfade, uid, vorbereitet)
    return "passed" if code == 0 else "failed"


# --- action entry point -----------------------------------------------------


def _optional(env: Mapping[str, str], name: str) -> str | None:
    wert = env.get(name, "").strip()
    return wert or None


def eingabe_aus_env(env: Mapping[str, str]) -> Eingabe:
    """Build the input from the SANDBOX_* variables the composite action sets."""
    standards = _optional(env, "SANDBOX_STANDARDS")
    minuten = _optional(env, "SANDBOX_TIMEOUT_MINUTES")
    zeitlimit = int(minuten) * 60 if minuten else None
    return Eingabe.model_validate(
        {
            "agent": env.get("SANDBOX_AGENT", ""),
            "agent_version": _optional(env, "SANDBOX_AGENT_VERSION"),
            "agent_sha256": _optional(env, "SANDBOX_AGENT_SHA256"),
            "agent_url": _optional(env, "SANDBOX_AGENT_URL"),
            "prompt_datei": env.get("SANDBOX_PROMPT_FILE", ""),
            "modell": env.get("SANDBOX_MODEL", ""),
            "credential_name": env.get("SANDBOX_CREDENTIAL_NAME", ""),
            "gate_befehl": env.get("SANDBOX_GATE_COMMAND", ""),
            "vorbereitung_befehl": _optional(env, "SANDBOX_PREPARE_COMMAND"),
            "format_befehl": _optional(env, "SANDBOX_FORMAT_COMMAND"),
            "workspace": env.get("SANDBOX_WORKSPACE") or env.get("GITHUB_WORKSPACE", ""),
            "arbeitsverzeichnis": env.get("SANDBOX_WORK_DIR") or f"{env.get('RUNNER_TEMP', '')}/agent-sandbox",
            "standards_pfad": standards,
            "max_turns": _optional(env, "SANDBOX_MAX_TURNS") or 60,
            "zeitlimit_s": zeitlimit,
        }
    )


def _schreibe_outputs(ziel: Path | None, ergebnis: Ergebnis) -> None:
    if ziel is None:
        return
    with ziel.open("a", encoding="utf-8") as datei:
        datei.write(f"patch={ergebnis.patch or ''}\ngate={ergebnis.gate}\nexit-code={ergebnis.exit_code}\n")


def main(env: Mapping[str, str] | None = None) -> int:
    """Entry point of the composite action. Fails the step when the agent fails; a red gate is only reported."""
    env = os.environ if env is None else env
    ausgabe = Path(env["GITHUB_OUTPUT"]) if env.get("GITHUB_OUTPUT") else None
    try:
        ergebnis = fuehre_lauf(eingabe_aus_env(env), env)
    except (SandboxFehler, ValueError) as fehler:
        print(f"::error::agent-sandbox: {fehler}")
        _schreibe_outputs(ausgabe, Ergebnis(patch=None, gate="failed", exit_code=2))
        return 2
    _schreibe_outputs(ausgabe, ergebnis)
    print(f"agent-sandbox: exit-code={ergebnis.exit_code} gate={ergebnis.gate} patch={ergebnis.patch or '-'}")
    if ergebnis.exit_code != 0:
        print(f"::error::agent-sandbox: der Agent endete mit Exit-Code {ergebnis.exit_code}")
        return ergebnis.exit_code
    return 0


if __name__ == "__main__":
    sys.exit(main())
