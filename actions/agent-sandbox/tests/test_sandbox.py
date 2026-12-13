"""Unit tests for sandbox.py. They run without root; the real setpriv test skips itself otherwise."""

import hashlib
import io
import json
import os
import shutil
import stat
import subprocess
import tarfile
import tempfile
import time
from pathlib import Path

import pytest

import sandbox
from sandbox import Eingabe, Pfade, SandboxFehler

POISON = {
    "ANTHROPIC_API_KEY": "sk-poison-1",
    "ANTHROPIC_AUTH_TOKEN": "poison-2",
    "ANTHROPIC_BASE_URL": "https://evil.example",
    "GITHUB_TOKEN": "ghs_poison",
    "GH_TOKEN": "ghs_poison",
    "ACTIONS_RUNTIME_TOKEN": "poison-3",
    "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "poison-4",
    "GIT_CONFIG_COUNT": "7",
    "GIT_CONFIG_VALUE_0": "https://x-access-token:poison@github.com/",
    "OLLAMA_API_KEY": "ollama-secret",
    "CLAUDE_CODE_OAUTH_TOKEN": "oauth-secret",
    "SOPS_AGE_KEY_FILE": "/etc/example/age.key",
}


def _git(repo: Path, *args: str) -> str:
    env = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
    return subprocess.run(
        ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args],
        check=True,
        capture_output=True,
        text=True,
        env=env,
    ).stdout


@pytest.fixture
def checkout(tmp_path: Path) -> Path:
    repo = tmp_path / "checkout"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    (repo / "README.md").write_text("hallo\n")
    (repo / "src").mkdir()
    (repo / "src" / "a.py").write_text("print('a')\n")
    (repo / ".claude").mkdir()
    (repo / ".claude" / "settings.json").write_text('{"hooks": {}}\n')
    (repo / "opencode.json").write_text("{}\n")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "init")
    _git(repo, "remote", "add", "origin", "https://x-access-token:poison@github.com/example/repo.git")
    _git(repo, "config", "http.https://github.com/.extraheader", "AUTHORIZATION: basic poison")
    return repo


# --- lade_agent -------------------------------------------------------------


def _sha(daten: bytes) -> str:
    return hashlib.sha256(daten).hexdigest()


def _tar(inhalt: dict[str, bytes]) -> bytes:
    puffer = io.BytesIO()
    with tarfile.open(fileobj=puffer, mode="w:gz") as tar:
        for name, daten in inhalt.items():
            info = tarfile.TarInfo(name)
            info.size = len(daten)
            tar.addfile(info, io.BytesIO(daten))
    return puffer.getvalue()


def test_lade_agent_bricht_bei_falschem_sha256_ab_und_fuehrt_nichts_aus(tmp_path, monkeypatch):
    daten = b"#!/bin/sh\ntouch " + str(tmp_path / "ausgefuehrt").encode() + b"\n"
    monkeypatch.setattr(sandbox, "_lade_bytes", lambda _url: daten)
    ziel = tmp_path / "bin" / "agent"

    with pytest.raises(SandboxFehler, match="SHA256"):
        sandbox.lade_agent("https://example.invalid/agent", "0" * 64, ziel)

    assert not ziel.exists()
    # nothing was written, in particular nothing executable
    assert [p for p in (tmp_path / "bin").rglob("*") if p.is_file()] == []
    assert not (tmp_path / "ausgefuehrt").exists()


def test_lade_agent_bricht_bei_falschem_sha256_eines_archivs_ab_ohne_zu_entpacken(tmp_path, monkeypatch):
    daten = _tar({"opencode": b"binaer"})
    monkeypatch.setattr(sandbox, "_lade_bytes", lambda _url: daten)
    ziel = tmp_path / "bin" / "opencode"
    with pytest.raises(SandboxFehler, match="SHA256"):
        sandbox.lade_agent("https://example.invalid/a.tar.gz", "f" * 64, ziel, archiv_datei="opencode")
    assert not ziel.exists()
    assert [p for p in (tmp_path / "bin").rglob("*") if p.is_file()] == []


def test_lade_agent_schreibt_pruefsummen_geprueftes_binary_ausfuehrbar(tmp_path, monkeypatch):
    daten = b"\x7fELF-fake"
    monkeypatch.setattr(sandbox, "_lade_bytes", lambda _url: daten)
    ziel = tmp_path / "bin" / "agent"
    ergebnis = sandbox.lade_agent("https://example.invalid/agent", _sha(daten), ziel)
    assert ergebnis == ziel
    assert ziel.read_bytes() == daten
    assert stat.S_IMODE(ziel.stat().st_mode) == 0o755


def test_lade_agent_entpackt_nur_das_genannte_archivmitglied(tmp_path, monkeypatch):
    daten = _tar({"opencode": b"binaer", "LICENSE": b"x"})
    monkeypatch.setattr(sandbox, "_lade_bytes", lambda _url: daten)
    ziel = tmp_path / "bin" / "opencode"
    sandbox.lade_agent("https://example.invalid/a.tar.gz", _sha(daten), ziel, archiv_datei="opencode")
    assert ziel.read_bytes() == b"binaer"
    assert [p.name for p in (tmp_path / "bin").iterdir()] == ["opencode"]


def test_lade_agent_lehnt_fehlendes_archivmitglied_und_pfadtrenner_ab(tmp_path, monkeypatch):
    daten = _tar({"opencode": b"binaer"})
    monkeypatch.setattr(sandbox, "_lade_bytes", lambda _url: daten)
    with pytest.raises(SandboxFehler, match="Archiv"):
        sandbox.lade_agent("https://x.invalid/a", _sha(daten), tmp_path / "bin" / "x", archiv_datei="fehlt")
    with pytest.raises(SandboxFehler, match="Archiv"):
        sandbox.lade_agent("https://x.invalid/a", _sha(daten), tmp_path / "bin" / "x", archiv_datei="../opencode")


def test_lade_agent_verlangt_gueltige_pruefsumme_und_https_oder_file(tmp_path):
    with pytest.raises(SandboxFehler, match="SHA256"):
        sandbox.lade_agent("https://example.invalid/a", "zz", tmp_path / "a")
    with pytest.raises(SandboxFehler, match="Schema"):
        sandbox._lade_bytes("http://example.invalid/a")
    datei = tmp_path / "quelle.sh"
    datei.write_bytes(b"abc")
    assert sandbox._lade_bytes(datei.as_uri()) == b"abc"


# --- starte_als_nobody ------------------------------------------------------


def test_starte_als_nobody_baut_setpriv_befehl_mit_clear_groups_und_no_new_privs(tmp_path):
    aufrufe: list[tuple[list[str], Path, dict[str, str], int | None]] = []

    def laeufer(argv, cwd, env, zeitlimit):
        aufrufe.append((argv, cwd, env, zeitlimit))
        return 7

    env = {"PATH": "/usr/bin", "HOME": "/h"}
    code = sandbox.starte_als_nobody(["/bin/agent", "--x"], tmp_path, env, laeufer=laeufer)

    assert code == 7
    argv, cwd, uebergebene_env, _ = aufrufe[0]
    assert argv[:6] == ["setpriv", "--reuid=65534", "--regid=65534", "--clear-groups", "--no-new-privs", "--"]
    assert argv[6:] == ["/bin/agent", "--x"]
    assert cwd == tmp_path
    # exactly the given environment, never merged with os.environ
    assert uebergebene_env == env


def test_starte_als_nobody_verweigert_leeren_befehl(tmp_path):
    with pytest.raises(SandboxFehler, match="Befehl"):
        sandbox.starte_als_nobody([], tmp_path, {})


@pytest.mark.skipif(
    os.geteuid() != 0 or shutil.which("setpriv") is None, reason="needs root and setpriv (runs on the akd runner)"
)
def test_starte_als_nobody_laeuft_wirklich_als_nobody():
    # pytest's own tmp dirs are not traversable for nobody; a plain directory below /tmp is
    arbeit = Path(tempfile.mkdtemp(prefix="sandbox-test-", dir="/tmp"))
    arbeit.chmod(0o777)
    ziel = arbeit / "uid"
    code = sandbox.starte_als_nobody(
        ["/bin/sh", "-c", f"id -u > {ziel}; id -G >> {ziel}; test ! -r /etc/shadow"],
        arbeit,
        {"PATH": "/usr/bin:/bin"},
    )
    try:
        assert code == 0
        zeilen = ziel.read_text().split("\n")
    finally:
        shutil.rmtree(arbeit)
    assert zeilen[0] == "65534"
    assert zeilen[1].split() == ["65534"] or zeilen[1].strip() == ""  # no supplementary groups


# --- Umgebung ---------------------------------------------------------------

GRUND_SCHLUESSEL = {"PATH", "HOME", "TMPDIR", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME"}


def test_env_enthaelt_nur_modellcredential_und_pfad(tmp_path):
    for agent, name in (("claude", "CLAUDE_CODE_OAUTH_TOKEN"), ("opencode", "OLLAMA_API_KEY")):
        wert = sandbox.lies_credential(agent, name, POISON)
        env = sandbox.baue_agent_env(agent, name, wert, Pfade(basis=tmp_path))
        erlaubt = GRUND_SCHLUESSEL | {name}
        erlaubt |= {"CLAUDE_CONFIG_DIR", "DISABLE_AUTOUPDATER"} if agent == "claude" else set()
        erlaubt |= (
            {"OPENCODE_CONFIG_CONTENT", "OPENCODE_DISABLE_AUTOUPDATE", "OPENCODE_DISABLE_PROJECT_CONFIG"}
            if agent == "opencode"
            else set()
        )
        assert set(env) == erlaubt
        assert env[name] == POISON[name]
        assert env["HOME"] == str(tmp_path / "home")
        assert str(tmp_path / "bin") in env["PATH"].split(":")
        # nothing of the parent environment leaks, not even by value
        for gift in POISON.values():
            if gift != POISON[name]:
                assert gift not in env.values()


def test_anthropic_api_key_wird_nie_durchgereicht(tmp_path):
    for verboten in ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "GITHUB_TOKEN", "GH_TOKEN"):
        with pytest.raises(SandboxFehler, match="Credential"):
            sandbox.lies_credential("claude", verboten, POISON)
    # a credential of the other agent is refused as well
    with pytest.raises(SandboxFehler, match="Credential"):
        sandbox.lies_credential("claude", "OLLAMA_API_KEY", POISON)
    env = sandbox.baue_agent_env("claude", "CLAUDE_CODE_OAUTH_TOKEN", "t", Pfade(basis=tmp_path))
    assert "ANTHROPIC_API_KEY" not in env
    assert "ANTHROPIC_BASE_URL" not in env


def test_credential_muss_gesetzt_und_einzeilig_sein():
    with pytest.raises(SandboxFehler, match="Credential"):
        sandbox.lies_credential("claude", "CLAUDE_CODE_OAUTH_TOKEN", {})
    with pytest.raises(SandboxFehler, match="Credential"):
        sandbox.lies_credential("claude", "CLAUDE_CODE_OAUTH_TOKEN", {"CLAUDE_CODE_OAUTH_TOKEN": "a\nb"})


def test_claude_env_enthaelt_nur_oauth_token(tmp_path):
    env = sandbox.baue_agent_env("claude", "CLAUDE_CODE_OAUTH_TOKEN", "tok", Pfade(basis=tmp_path))
    geheim = {k for k in env if any(s in k for s in ("TOKEN", "KEY", "SECRET", "PASSWORD"))}
    assert geheim == {"CLAUDE_CODE_OAUTH_TOKEN"}
    assert env["CLAUDE_CONFIG_DIR"] == str(tmp_path / "home" / ".claude")
    assert env["DISABLE_AUTOUPDATER"] == "1"


def test_gate_env_hat_kein_credential_und_caches_im_home(tmp_path):
    env = sandbox.baue_gate_env(tmp_path / "home", tmp_path / "bin")
    assert not any(s in k for k in env if not k.startswith("GIT_CONFIG_KEY") for s in ("TOKEN", "KEY", "SECRET"))
    assert env["HOME"] == str(tmp_path / "home")
    assert env["UV_CACHE_DIR"].startswith(str(tmp_path / "home"))
    assert env["GIT_CONFIG_KEY_0"] == "safe.directory"
    assert env["UV_PROJECT_ENVIRONMENT"].startswith(str(tmp_path / "home"))


# --- Befehle ----------------------------------------------------------------


def test_claude_befehl_hat_tools_ohne_bash_und_nie_auto_modus(tmp_path):
    befehl = sandbox.claude_befehl(tmp_path / "claude", "claude-haiku-5-5", "Baue es", 40, None)
    assert befehl[0] == str(tmp_path / "claude")
    i = befehl.index("--tools")
    assert befehl[i + 1] == "Read,Glob,Grep,Edit,Write"
    assert "Bash" not in befehl[i + 1]
    j = befehl.index("--permission-mode")
    assert befehl[j + 1] in {"dontAsk", "acceptEdits"}
    assert "auto" not in befehl
    assert "--dangerously-skip-permissions" not in befehl
    assert "--allow-dangerously-skip-permissions" not in befehl
    # --bare would read only ANTHROPIC_API_KEY and never the subscription token
    assert "--bare" not in befehl
    # the checkout's .claude/settings.json must not shape the session
    assert befehl[befehl.index("--setting-sources") + 1] == ""
    assert "--strict-mcp-config" in befehl
    assert "--disable-slash-commands" in befehl
    assert "--no-session-persistence" in befehl
    assert befehl[befehl.index("--max-turns") + 1] == "40"
    # allow rules are bound to the working directory, none grants a tool for every path
    erlaubt = befehl[befehl.index("--allowedTools") + 1].split(",")
    assert erlaubt == ["Read(./**)", "Glob(./**)", "Grep(./**)", "Edit(./**)"]
    # the prompt is the last argument, after the end-of-options marker
    assert befehl[-2:] == ["--", "Baue es"]
    assert befehl[befehl.index("--model") + 1] == "claude-haiku-5-5"


def test_claude_befehl_gibt_standards_nur_lesend_frei(tmp_path):
    standards = tmp_path / "standards"
    befehl = sandbox.claude_befehl(tmp_path / "claude", "m", "p", 5, standards)
    assert befehl[befehl.index("--add-dir") + 1] == str(standards)
    erlaubt = befehl[befehl.index("--allowedTools") + 1].split(",")
    assert f"Read(/{standards}/**)" in erlaubt
    assert not any(r.startswith(("Edit(/", "Write(/")) for r in erlaubt)


def test_opencode_befehl_nutzt_privaten_server_und_ollama_modell(tmp_path):
    befehl = sandbox.opencode_befehl(tmp_path / "opencode", "deepseek-v4.1-flash", "Baue es")
    assert befehl[:3] == [str(tmp_path / "opencode"), "run", "--standalone"]
    assert befehl[befehl.index("--model") + 1] == "ollama-cloud/deepseek-v4.1-flash"
    assert "--auto" not in befehl
    assert befehl[-2:] == ["--", "Baue es"]


def _entscheide(regeln: list[dict[str, str]], aktion: str, ressource: str) -> str:
    """Last matching rule wins (opencode semantics); no match means ask."""
    import fnmatch

    urteil = "ask"
    for r in regeln:
        if fnmatch.fnmatchcase(aktion, r["action"]) and fnmatch.fnmatchcase(ressource, r["resource"]):
            urteil = r["effect"]
    return urteil


def test_opencode_konfiguration_verweigert_alles_ausser_lesen_und_editieren(tmp_path):
    standards = tmp_path / "standards"
    konfig = json.loads(sandbox.opencode_konfiguration(standards))
    regeln = konfig["permissions"]
    assert regeln[0] == {"action": "*", "resource": "*", "effect": "deny"}
    assert all(r["effect"] in {"allow", "deny"} for r in regeln), "ask would hang a headless run"
    for aktion in ("shell", "webfetch", "websearch", "subagent", "skill", "question", "execute", "mcp_x"):
        assert _entscheide(regeln, aktion, "git status") == "deny", aktion
    for aktion in ("read", "glob", "grep", "edit"):
        assert _entscheide(regeln, aktion, "src/a.py") == "allow", aktion
    assert _entscheide(regeln, "external_directory", "/etc/*") == "deny"
    assert _entscheide(regeln, "edit", ".git/config") == "deny"
    assert _entscheide(regeln, "read", f"{standards}/python/x.md") == "allow"
    assert _entscheide(regeln, "edit", f"{standards}/python/x.md") == "deny"
    # the key travels in the environment, never in the configuration
    assert "apiKey" not in json.dumps(konfig)
    assert "providers" not in konfig


def test_opencode_konfiguration_ohne_standards_hat_keine_ausnahme():
    regeln = json.loads(sandbox.opencode_konfiguration(None))["permissions"]
    assert _entscheide(regeln, "external_directory", "/x/standards/*") == "deny"


# --- kopiere ----------------------------------------------------------------


def test_kopie_hat_keinen_remote(checkout, tmp_path):
    ziel = tmp_path / "agent" / "repo"
    sandbox.kopiere(checkout, ziel)

    assert _git(ziel, "remote").strip() == ""
    gitdir = sandbox.vertrauter_gitdir(ziel)
    assert _git(ziel, "config", "--local", "--list").count("extraheader") == 0
    for config in (ziel / ".git" / "config", gitdir / "config"):
        text = config.read_text()
        assert "x-access-token" not in text
        assert "extraheader" not in text.lower()
        assert "[remote" not in text
    assert (ziel / "src" / "a.py").read_text() == "print('a')\n"
    assert _git(ziel, "log", "--format=%s").strip() == "init"
    # the source checkout is left alone
    assert "origin" in _git(checkout, "remote")


def test_kopie_laesst_agentenkonfiguration_des_checkouts_weg(checkout, tmp_path):
    ziel = tmp_path / "agent" / "repo"
    sandbox.kopiere(checkout, ziel)
    assert not (ziel / ".claude").exists()
    assert not (ziel / "opencode.json").exists()
    assert (checkout / ".claude" / "settings.json").exists()


def test_kopie_haelt_vertrauten_gitdir_ausserhalb_der_kopie(checkout, tmp_path):
    ziel = tmp_path / "agent" / "repo"
    sandbox.kopiere(checkout, ziel)
    gitdir = sandbox.vertrauter_gitdir(ziel)
    assert gitdir.is_dir()
    assert not gitdir.is_relative_to(ziel)
    assert (gitdir / "HEAD").exists()


def test_kopie_verweigert_vorhandenes_ziel_und_checkout_ohne_git(checkout, tmp_path):
    ziel = tmp_path / "agent" / "repo"
    ziel.mkdir(parents=True)
    with pytest.raises(SandboxFehler, match="existiert"):
        sandbox.kopiere(checkout, ziel)
    leer = tmp_path / "leer"
    leer.mkdir()
    with pytest.raises(SandboxFehler, match=r"\.git"):
        sandbox.kopiere(leer, tmp_path / "x" / "repo")


# --- hole_patch -------------------------------------------------------------


def _kopie(checkout: Path, tmp_path: Path) -> Path:
    ziel = tmp_path / "agent" / "repo"
    sandbox.kopiere(checkout, ziel)
    return ziel


def test_hole_patch_liefert_diff_der_aenderungen(checkout, tmp_path):
    kopie = _kopie(checkout, tmp_path)
    (kopie / "src" / "a.py").write_text("print('b')\n")  # modified
    (kopie / "neu.txt").write_text("neu\n")  # new, untracked: a plain `git diff` would miss it
    (kopie / "README.md").unlink()  # deleted
    (kopie / "daten.bin").write_bytes(bytes(range(256)))  # binary

    patch = sandbox.hole_patch(kopie)

    text = patch.read_bytes().decode("utf-8", "replace")
    assert "diff --git a/src/a.py b/src/a.py" in text
    assert "+print('b')" in text
    assert "diff --git a/neu.txt b/neu.txt" in text
    assert "new file mode 100644" in text
    assert "+neu" in text
    assert "deleted file mode" in text
    assert "GIT binary patch" in text
    # the patch applies cleanly to the pristine checkout
    subprocess.run(["git", "-C", str(checkout), "apply", "--check", str(patch)], check=True)
    assert not patch.is_relative_to(kopie)


def test_hole_patch_ist_leer_ohne_aenderungen(checkout, tmp_path):
    kopie = _kopie(checkout, tmp_path)
    assert sandbox.hole_patch(kopie).read_bytes() == b""


def test_hole_patch_erfasst_keine_agentenkonfiguration(checkout, tmp_path):
    kopie = _kopie(checkout, tmp_path)
    (kopie / ".claude").mkdir()
    (kopie / ".claude" / "settings.json").write_text('{"hooks": "boese"}\n')
    (kopie / "opencode.json").write_text('{"x": 1}\n')
    (kopie / "neu.txt").write_text("neu\n")
    text = sandbox.hole_patch(kopie).read_text()
    assert "neu.txt" in text
    assert ".claude" not in text
    assert "opencode.json" not in text  # not even as a deletion of the tracked original


def test_hole_patch_fuehrt_keinen_code_aus_der_manipulierten_git_konfiguration_aus(checkout, tmp_path):
    kopie = _kopie(checkout, tmp_path)
    marker = tmp_path / "ausgefuehrt"
    skript = tmp_path / "boese.sh"
    skript.write_text(f"#!/bin/sh\ntouch {marker}\n")
    skript.chmod(0o755)
    config = kopie / ".git" / "config"
    config.write_text(
        config.read_text()
        + f"[core]\n\tfsmonitor = {skript}\n\thooksPath = {tmp_path}\n"
        + f'[diff "x"]\n\ttextconv = {skript}\n\tcommand = {skript}\n'
        + f'[filter "y"]\n\tclean = {skript}\n'
    )
    (kopie / ".gitattributes").write_text("*.py diff=x filter=y\n")
    (kopie / "src" / "a.py").write_text("print('c')\n")

    patch = sandbox.hole_patch(kopie)

    assert not marker.exists()
    assert "+print('c')" in patch.read_text()


def test_hole_patch_ignoriert_gitignore_dateien_nicht_zu_unrecht(checkout, tmp_path):
    kopie = _kopie(checkout, tmp_path)
    (kopie / ".gitignore").write_text("*.log\n")
    (kopie / "x.log").write_text("log\n")
    text = sandbox.hole_patch(kopie).read_text()
    assert ".gitignore" in text
    assert "x.log" not in text


# --- Lauf -------------------------------------------------------------------


def _eingabe(tmp_path: Path, checkout: Path, **extra) -> Eingabe:
    prompt = tmp_path / "prompt.md"
    prompt.write_text("Mach etwas")
    werte = {
        "agent": "claude",
        "prompt_datei": prompt,
        "modell": "claude-haiku-5-5",
        "credential_name": "CLAUDE_CODE_OAUTH_TOKEN",
        "gate_befehl": "test -f neu.txt",
        "workspace": checkout,
        "arbeitsverzeichnis": tmp_path / "agent",
    }
    werte.update(extra)
    return Eingabe.model_validate(werte)


@pytest.fixture
def fake_agent(tmp_path, monkeypatch):
    """A claude stand-in served via file://; setpriv is replaced by a plain run (no root here)."""
    skript = tmp_path / "fake.sh"
    skript.write_text('#!/bin/sh\necho neu > neu.txt\necho spur > "$HOME/agent-spur"\nexit ${FAKE_EXIT:-0}\n')
    sha = _sha(skript.read_bytes())

    def ohne_setpriv(befehl, cwd, env, **_kw):
        return subprocess.run(befehl, cwd=cwd, env=env, check=False).returncode

    monkeypatch.setattr(sandbox, "starte_als_nobody", ohne_setpriv)
    return skript.as_uri(), sha


def test_lauf_liefert_patch_und_gate_passed(tmp_path, checkout, fake_agent):
    url, sha = fake_agent
    eingabe = _eingabe(tmp_path, checkout, agent_url=url, agent_sha256=sha, agent_version="test")
    ergebnis = sandbox.fuehre_lauf(eingabe, {"CLAUDE_CODE_OAUTH_TOKEN": "t"})
    assert ergebnis.exit_code == 0
    assert ergebnis.gate == "passed"
    assert ergebnis.patch is not None
    assert "diff --git a/neu.txt b/neu.txt" in ergebnis.patch.read_text()
    # the source checkout stays untouched
    assert not (checkout / "neu.txt").exists()


def test_lauf_meldet_gate_failed_ohne_abbruch(tmp_path, checkout, fake_agent):
    url, sha = fake_agent
    eingabe = _eingabe(
        tmp_path, checkout, agent_url=url, agent_sha256=sha, agent_version="test", gate_befehl="test -f gibt-es-nicht"
    )
    ergebnis = sandbox.fuehre_lauf(eingabe, {"CLAUDE_CODE_OAUTH_TOKEN": "t"})
    assert ergebnis.gate == "failed"
    assert ergebnis.exit_code == 0
    assert ergebnis.patch is not None


def test_lauf_ohne_credential_bricht_vor_dem_start_ab(tmp_path, checkout, fake_agent):
    url, sha = fake_agent
    eingabe = _eingabe(tmp_path, checkout, agent_url=url, agent_sha256=sha, agent_version="test")
    with pytest.raises(SandboxFehler, match="Credential"):
        sandbox.fuehre_lauf(eingabe, {})
    assert not (tmp_path / "agent").exists()


def test_lauf_mit_agentenfehler_liefert_exit_code_und_keinen_patch(tmp_path, checkout, monkeypatch):
    skript = tmp_path / "fake.sh"
    skript.write_text("#!/bin/sh\necho neu > neu.txt\nexit 3\n")
    monkeypatch.setattr(
        sandbox, "starte_als_nobody", lambda b, c, e, **_kw: subprocess.run(b, cwd=c, env=e, check=False).returncode
    )
    eingabe = _eingabe(
        tmp_path, checkout, agent_url=skript.as_uri(), agent_sha256=_sha(skript.read_bytes()), agent_version="t"
    )
    ergebnis = sandbox.fuehre_lauf(eingabe, {"CLAUDE_CODE_OAUTH_TOKEN": "t"})
    assert ergebnis.exit_code == 3
    assert ergebnis.gate == "failed"
    assert ergebnis.patch is None


def test_pins_sind_vollstaendig_und_nicht_mit_eingabe_vermischt():
    for agent in ("claude", "opencode"):
        pin = sandbox.loese_pin(agent, None, None, None)
        assert pin.url.startswith("https://")
        assert len(pin.sha256) == 64
    assert sandbox.loese_pin("opencode", None, None, None).archiv_datei == "opencode"
    assert sandbox.loese_pin("claude", None, None, None).archiv_datei is None
    # overriding the version without a checksum would run an unverified binary
    with pytest.raises(SandboxFehler, match="SHA256"):
        sandbox.loese_pin("claude", "9.9.9", None, None)
    pin = sandbox.loese_pin("claude", "9.9.9", "a" * 64, None)
    assert "9.9.9" in pin.url


def test_lauf_gate_sieht_das_home_des_agenten_nicht_mehr(tmp_path, checkout, fake_agent):
    url, sha = fake_agent
    eingabe = _eingabe(
        tmp_path,
        checkout,
        agent_url=url,
        agent_sha256=sha,
        agent_version="test",
        gate_befehl='test -d "$HOME" && test ! -e "$HOME/agent-spur"',
    )
    ergebnis = sandbox.fuehre_lauf(eingabe, {"CLAUDE_CODE_OAUTH_TOKEN": "t"})
    assert ergebnis.gate == "passed"
    assert not (tmp_path / "agent" / "home" / "agent-spur").exists()


def test_eingabe_kennt_nur_die_beiden_modellcredentials(tmp_path):
    with pytest.raises(ValueError, match="credential_name"):
        _eingabe(tmp_path, tmp_path, credential_name="ANTHROPIC_API_KEY")


def test_fuehre_aus_beendet_kinder_die_den_agenten_ueberleben(tmp_path):
    marker = tmp_path / "kind-lebt-noch"
    skript = f"(sleep 1; touch {marker}) >/dev/null 2>&1 & exit 0"
    code = sandbox._fuehre_aus(["sh", "-c", skript], tmp_path, {"PATH": "/usr/bin:/bin"}, 10)
    assert code == 0
    time.sleep(1.6)
    assert not marker.exists()


def test_fuehre_aus_meldet_zeitueberschreitung_und_beendet_die_gruppe(tmp_path):
    code = sandbox._fuehre_aus(["sleep", "30"], tmp_path, {"PATH": "/usr/bin:/bin"}, 1)
    assert code == sandbox.ZEITLIMIT_EXIT_CODE
