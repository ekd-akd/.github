"""Fuehrt die run-Schritte aus action.yml gegen ein lokales Wegwerf-Remote aus (mit gefaelschtem `gh`).

Geprueft wird der Klebstoff, den Unit-Tests der Module nicht sehen: Reihenfolge, Abbruch ohne halben Branch,
Aufraeumen nach einem fehlgeschlagenen PR. Nicht erfasst (laeuft nur auf dem Runner): sops-Download, die
Token-Aktion selbst und echte GitHub-API-Aufrufe.
"""

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

AKTION = Path(__file__).resolve().parent.parent
SCHRITTE: list[dict[str, object]] = yaml.safe_load((AKTION / "action.yml").read_text(encoding="utf-8"))["runs"]["steps"]
SPEC = "docs/superpowers/specs/2026-01-01-beispiel.md"
PLAN_NEU = "docs/superpowers/plans/2026-01-01-beispiel.md"
URL = "https://github.com/o/r/pull/7"

FAKE_GH = """#!/usr/bin/env bash
set -eu
case "$1 $2" in
  "api /users/akd-stand%5Bbot%5D") echo 4242 ;;
  "pr list") cat "$FAKE_GH_DIR/offen" 2>/dev/null || echo 0 ;;
  "pr create")
    if [ -e "$FAKE_GH_DIR/pr_fehler" ]; then echo "boom" >&2; exit 1; fi
    echo "https://github.com/o/r/pull/7" ;;
  *) echo "unerwarteter gh-Aufruf: $*" >&2; exit 64 ;;
esac
"""


def _git(cwd: Path, *args: str) -> str:
    env = {**os.environ, "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_SYSTEM": "/dev/null"}
    env.update(GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.org", GIT_COMMITTER_NAME="t")
    env["GIT_COMMITTER_EMAIL"] = "t@example.org"
    lauf = subprocess.run(["git", "-C", str(cwd), *args], check=True, capture_output=True, text=True, env=env)
    return lauf.stdout


class Umgebung:
    """Ein Checkout mit lokalem Remote und ein Mini-Runner fuer die Schritte der Aktion."""

    def __init__(self, wurzel: Path) -> None:
        self.wurzel = wurzel
        self.remote = wurzel / "remote.git"
        self.arbeit = wurzel / "arbeit"
        self.gh_dir = wurzel / "gh"
        self.temp = wurzel / "temp"
        self.ausgaben: dict[str, dict[str, str]] = {}
        self.letzte_ausgabe = ""
        for ordner in (self.gh_dir, self.temp):
            ordner.mkdir()
        gh = self.gh_dir / "gh"
        gh.write_text(FAKE_GH, encoding="utf-8")
        gh.chmod(0o755)
        _git(wurzel, "init", "-q", "--bare", "-b", "main", str(self.remote))
        _git(wurzel, "clone", "-q", str(self.remote), str(self.arbeit))
        (self.arbeit / "docs/superpowers/specs").mkdir(parents=True)
        (self.arbeit / SPEC).write_text("---\nstatus: freigegeben\n---\n# Spec\n", encoding="utf-8")
        _git(self.arbeit, "add", "--", SPEC)
        _git(self.arbeit, "commit", "-q", "-m", "basis")
        _git(self.arbeit, "push", "-q", "origin", "HEAD:main")

    def patch(self, pfad: str, inhalt: str, name: str = "stand.patch") -> Path:
        """Erzeugt einen Patch fuer eine neue Datei, ohne den Checkout zu veraendern."""
        ziel = self.arbeit / pfad
        ziel.parent.mkdir(parents=True, exist_ok=True)
        ziel.write_text(inhalt, encoding="utf-8")
        _git(self.arbeit, "add", "--intent-to-add", "--", pfad)
        text = _git(self.arbeit, "diff", "--binary")
        _git(self.arbeit, "rm", "-q", "--cached", "--", pfad)
        ziel.unlink()
        datei = self.wurzel / name
        datei.write_text(text, encoding="utf-8")
        return datei

    def _aufloesen(self, text: str, eingaben: dict[str, str]) -> str:
        kontext = {
            "github.action_path": str(AKTION),
            "github.repository": "o/r",
            "github.repository_owner": "o",
            "github.event.repository.default_branch": "main",
            "steps.app.outputs.token": "test-token-nicht-geheim",
            "steps.app.outputs.app-slug": "akd-stand",
        }
        kontext.update({f"inputs.{k}": v for k, v in eingaben.items()})
        kontext.update({f"steps.{k}.outputs.{n}": w for k, o in self.ausgaben.items() for n, w in o.items()})

        def wert(treffer: re.Match[str]) -> str:
            return kontext.get(treffer.group(1).strip(), "")

        return re.sub(r"\$\{\{(.+?)\}\}", wert, text)

    def schritt(self, kennung: str, eingaben: dict[str, str]) -> subprocess.CompletedProcess[str]:
        s = next(s for s in SCHRITTE if s.get("id") == kennung)
        env = {
            **os.environ,
            "PATH": f"{self.gh_dir}:{os.environ['PATH']}",
            "FAKE_GH_DIR": str(self.gh_dir),
            "RUNNER_TEMP": str(self.temp),
            "GITHUB_OUTPUT": str(self.temp / f"out-{kennung}"),
            "GITHUB_ENV": str(self.temp / "env"),
            "GITHUB_STEP_SUMMARY": str(self.temp / "summary"),
            "GITHUB_SERVER_URL": "https://github.com",
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_CONFIG_SYSTEM": "/dev/null",
            "UV_CACHE_DIR": subprocess.run(
                ["uv", "cache", "dir"], check=True, capture_output=True, text=True
            ).stdout.strip(),
            "UV_OFFLINE": "1",
        }
        env.pop("VIRTUAL_ENV", None)
        schritt_env = s.get("env", {})
        assert isinstance(schritt_env, dict)
        env.update({k: self._aufloesen(str(v), eingaben) for k, v in schritt_env.items()})
        lauf = subprocess.run(
            ["bash", "-c", self._aufloesen(str(s["run"]), eingaben)],
            check=False,
            capture_output=True,
            text=True,
            cwd=self.arbeit,
            env=env,
        )
        ausgabe = Path(env["GITHUB_OUTPUT"])
        if ausgabe.exists():
            self.ausgaben[kennung] = dict(z.split("=", 1) for z in ausgabe.read_text(encoding="utf-8").splitlines())
        return lauf

    def remote_branches(self) -> list[str]:
        return [z.split("/", 2)[-1] for z in _git(self.remote, "branch", "--format=%(refname)").splitlines()]

    def basis_laeuft_weiter(self, pfad: str, inhalt: str) -> str:
        """Ein anderer Beteiligter pusht waehrend des Laufs auf `main` (der Checkout bleibt unberuehrt); neuer Stand."""
        zweit = self.wurzel / "zweit"
        if not zweit.exists():
            _git(self.wurzel, "clone", "-q", str(self.remote), str(zweit))
        _git(zweit, "pull", "-q", "origin", "main")
        ziel = zweit / pfad
        ziel.parent.mkdir(parents=True, exist_ok=True)
        ziel.write_text(inhalt, encoding="utf-8")
        _git(zweit, "add", "--", pfad)
        _git(zweit, "commit", "-q", "-m", f"weiter: {pfad}")
        _git(zweit, "push", "-q", "origin", "HEAD:main")
        return _git(zweit, "rev-parse", "HEAD").strip()


@pytest.fixture
def umgebung(tmp_path: Path) -> Umgebung:
    if not shutil.which("uv"):
        pytest.skip("uv nicht installiert")
    return Umgebung(tmp_path)


def _lauf(
    u: Umgebung,
    patch: Path,
    schritte: tuple[str, ...] = ("eingaben", "belegt", "anwenden", "pr"),
    *,
    art: str = "plan",
    dokument: str = SPEC,
) -> dict[str, int]:
    eingaben = {
        "patch": str(patch),
        "art": art,
        "dokument": dokument,
        "base": "main",
        "sops-datei": "secrets/stand.enc.env",
    }
    codes: dict[str, int] = {}
    for kennung in schritte:
        lauf = u.schritt(kennung, eingaben)
        codes[kennung] = lauf.returncode
        if lauf.returncode != 0:
            u.letzte_ausgabe = lauf.stdout + lauf.stderr
            break
    return codes


def test_gluecke_plan_wird_zu_branch_commit_und_pr(umgebung: Umgebung) -> None:
    patch = umgebung.patch(PLAN_NEU, "---\nstatus: freigegeben\nspec: x\n---\n# Plan\n")
    codes = _lauf(umgebung, patch)
    assert codes == {"eingaben": 0, "belegt": 0, "anwenden": 0, "pr": 0}, codes
    assert "stand/plan-2026-01-01-beispiel" in umgebung.remote_branches()
    branch = "stand/plan-2026-01-01-beispiel"
    assert _git(umgebung.remote, "log", "--format=%an <%ae>|%s", "-1", branch).strip() == (
        "akd-stand[bot] <4242+akd-stand[bot]@users.noreply.github.com>|docs: Plan zu 2026-01-01-beispiel"
    )
    assert _git(umgebung.remote, "show", "--name-only", "--format=", branch).strip() == PLAN_NEU
    assert umgebung.ausgaben["pr"] == {"pr-url": URL, "aktion": "veroeffentlicht"}
    assert "test-token-nicht-geheim" not in (umgebung.arbeit / ".git/config").read_text(encoding="utf-8")


def test_gluecke_bestehender_branch_ist_belegt_und_aendert_nichts(umgebung: Umgebung) -> None:
    _git(umgebung.arbeit, "push", "-q", "origin", "HEAD:refs/heads/stand/plan-2026-01-01-beispiel")
    patch = umgebung.patch(PLAN_NEU, "---\nstatus: freigegeben\n---\n")
    vorher = umgebung.remote_branches()
    codes = _lauf(umgebung, patch, ("eingaben", "belegt"))
    assert codes == {"eingaben": 0, "belegt": 0}
    assert umgebung.ausgaben["belegt"] == {"belegt": "true", "aktion": "belegt"}
    assert umgebung.remote_branches() == vorher
    assert _git(umgebung.arbeit, "branch", "--show-current").strip() == "main"


def test_gluecke_offener_pr_ist_belegt(umgebung: Umgebung) -> None:
    (umgebung.gh_dir / "offen").write_text("1\n", encoding="utf-8")
    patch = umgebung.patch(PLAN_NEU, "---\nstatus: freigegeben\n---\n")
    _lauf(umgebung, patch, ("eingaben", "belegt"))
    assert umgebung.ausgaben["belegt"] == {"belegt": "true", "aktion": "belegt"}
    assert umgebung.remote_branches() == ["main"]


def test_gluecke_verbotener_patch_wird_vor_allem_anderen_abgelehnt(umgebung: Umgebung) -> None:
    patch = umgebung.patch(".github/workflows/x.yml", "on: push\n")
    codes = _lauf(umgebung, patch, ("eingaben", "pruefen"))
    assert codes["eingaben"] == 0
    assert codes["pruefen"] == 1
    assert "verbotener_pfad" in (umgebung.temp / "summary").read_text(encoding="utf-8")
    assert umgebung.remote_branches() == ["main"]


def test_gluecke_nicht_anwendbarer_patch_laesst_keinen_branch_auf_dem_remote(umgebung: Umgebung) -> None:
    patch = umgebung.patch(PLAN_NEU, "a\n")
    # Der Patch legt den Plan neu an; existiert er schon, scheitert `git apply --check`.
    (umgebung.arbeit / "docs/superpowers/plans").mkdir(parents=True, exist_ok=True)
    (umgebung.arbeit / PLAN_NEU).write_text("da\n", encoding="utf-8")
    _git(umgebung.arbeit, "add", "--", PLAN_NEU)
    _git(umgebung.arbeit, "commit", "-q", "-m", "plan")
    # Der Branch entsteht auf dem Stand des Remotes, nicht des Checkouts: der Plan muss dort schon liegen.
    _git(umgebung.arbeit, "push", "-q", "origin", "HEAD:main")
    codes = _lauf(umgebung, patch)
    assert codes["anwenden"] != 0
    assert "already exists" in umgebung.letzte_ausgabe
    assert "pr" not in codes
    assert umgebung.remote_branches() == ["main"]


def test_gluecke_fehlgeschlagener_pr_entfernt_den_gepushten_branch(umgebung: Umgebung) -> None:
    (umgebung.gh_dir / "pr_fehler").write_text("", encoding="utf-8")
    patch = umgebung.patch(PLAN_NEU, "a\n")
    codes = _lauf(umgebung, patch)
    assert codes["eingaben"] == codes["belegt"] == codes["anwenden"] == 0
    assert codes["pr"] != 0
    assert "wird wieder entfernt" in umgebung.letzte_ausgabe
    assert umgebung.remote_branches() == ["main"]


def test_gluecke_veraenderter_checkout_wird_abgelehnt(umgebung: Umgebung) -> None:
    patch = umgebung.patch(PLAN_NEU, "a\n")
    (umgebung.arbeit / SPEC).write_text("veraendert\n", encoding="utf-8")
    codes = _lauf(umgebung, patch)
    assert codes["anwenden"] != 0
    assert "Aenderungen an verfolgten Dateien" in umgebung.letzte_ausgabe
    assert umgebung.remote_branches() == ["main"]


BAU_PLAN = "docs/superpowers/plans/2026-01-01-beispiel.md"


def test_gluecke_bau_lauf_mit_code_wird_zum_bau_pr(umgebung: Umgebung) -> None:
    patch = umgebung.patch("src/neu.py", "x = 1\n")
    codes = _lauf(umgebung, patch, art="bau", dokument=BAU_PLAN)
    assert codes == {"eingaben": 0, "belegt": 0, "anwenden": 0, "pr": 0}, umgebung.letzte_ausgabe
    assert "stand/bau-2026-01-01-beispiel" in umgebung.remote_branches()


def test_gluecke_bau_lauf_mit_neuem_freigegebenen_plan_wird_abgelehnt(umgebung: Umgebung) -> None:
    patch = umgebung.patch(PLAN_NEU, "---\nstatus: freigegeben\n---\n")
    codes = _lauf(umgebung, patch, ("eingaben", "pruefen"), art="bau", dokument=BAU_PLAN)
    assert codes["pruefen"] == 1
    assert PLAN_NEU in (umgebung.temp / "summary").read_text(encoding="utf-8")
    assert umgebung.remote_branches() == ["main"]


def test_gluecke_plan_lauf_mit_zusaetzlicher_datei_wird_abgelehnt(umgebung: Umgebung) -> None:
    patch = umgebung.patch("src/neu.py", "x = 1\n")
    codes = _lauf(umgebung, patch, ("eingaben", "pruefen"))
    assert codes["pruefen"] == 1
    assert umgebung.remote_branches() == ["main"]


WORKFLOW = ".github/workflows/stand-next.yml"


def test_gluecke_branch_setzt_auf_dem_aktuellen_stand_der_basis_auf(umgebung: Umgebung) -> None:
    """Lief `main` waehrend des Laufs weiter (hier mit einer Workflow-Datei), traegt der Branch den neuen Stand."""
    patch = umgebung.patch("src/neu.py", "x = 1\n")
    neu = umgebung.basis_laeuft_weiter(WORKFLOW, "on: push\n")
    codes = _lauf(umgebung, patch, art="bau", dokument=BAU_PLAN)
    assert codes == {"eingaben": 0, "belegt": 0, "anwenden": 0, "pr": 0}, umgebung.letzte_ausgabe
    branch = "stand/bau-2026-01-01-beispiel"
    assert _git(umgebung.remote, "rev-parse", f"{branch}^").strip() == neu
    # Gegenueber der Basis aendert der Branch nur die Dateien des Patches, nie die Workflow-Datei.
    assert _git(umgebung.remote, "diff", "--name-only", "main", branch).split() == ["src/neu.py"]


def test_gluecke_patch_der_nicht_mehr_auf_die_basis_passt_wird_nicht_gepusht(umgebung: Umgebung) -> None:
    patch = umgebung.patch(PLAN_NEU, "a\n")
    umgebung.basis_laeuft_weiter(PLAN_NEU, "anderer Plan\n")
    codes = _lauf(umgebung, patch)
    assert codes["anwenden"] != 0
    assert "passt nicht auf den aktuellen Stand von main" in umgebung.letzte_ausgabe
    assert "pr" not in codes
    assert umgebung.remote_branches() == ["main"]


def test_gluecke_basis_zwischen_anlegen_und_push_verhindert_den_push(umgebung: Umgebung) -> None:
    patch = umgebung.patch("src/neu.py", "x = 1\n")
    vorbereitet = _lauf(umgebung, patch, ("eingaben", "belegt", "anwenden"), art="bau", dokument=BAU_PLAN)
    assert vorbereitet == {"eingaben": 0, "belegt": 0, "anwenden": 0}, umgebung.letzte_ausgabe
    umgebung.basis_laeuft_weiter(WORKFLOW, "on: push\n")
    codes = _lauf(umgebung, patch, ("pr",), art="bau", dokument=BAU_PLAN)
    assert codes["pr"] != 0
    assert "hat sich seit dem Anlegen des Branches veraendert" in umgebung.letzte_ausgabe
    assert umgebung.remote_branches() == ["main"]
