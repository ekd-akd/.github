import os
import subprocess
from pathlib import Path

import pytest

from patch_pruefen import MAX_PATCH_BYTES, Verstoss, pruefe

SPEC = "docs/superpowers/specs/2026-01-01-beispiel.md"
PLAN = "docs/superpowers/plans/2026-01-01-beispiel.md"

KOPF = "---\nstatus: entwurf\n---\n# Titel\n"
ZEILEN = "".join(f"Zeile {n}\n" for n in range(5, 40))


def _git_env() -> dict[str, str]:
    env = dict(os.environ)
    env.update(
        GIT_CONFIG_GLOBAL="/dev/null",
        GIT_CONFIG_SYSTEM="/dev/null",
        GIT_AUTHOR_NAME="t",
        GIT_AUTHOR_EMAIL="t@example.org",
        GIT_COMMITTER_NAME="t",
        GIT_COMMITTER_EMAIL="t@example.org",
    )
    return env


class Repo:
    """Wegwerf-Repo, aus dem die Tests echte `git diff`-Ausgaben holen (kein handgeschriebenes Format)."""

    def __init__(self, wurzel: Path) -> None:
        self.wurzel = wurzel

    def git(self, *args: str) -> str:
        lauf = subprocess.run(["git", "-C", str(self.wurzel), *args], check=True, capture_output=True, env=_git_env())
        return lauf.stdout.decode("utf-8", "surrogateescape")

    def schreibe(self, pfad: str, inhalt: str | bytes) -> None:
        ziel = self.wurzel / pfad
        ziel.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(inhalt, bytes):
            ziel.write_bytes(inhalt)
        else:
            ziel.write_text(inhalt, encoding="utf-8")

    def diff(self, *pfade: str) -> str:
        """Stellt genau diese Pfade bereit und gibt den Patch gegen HEAD zurueck, wie ihn der Bau-Job erzeugt."""
        for pfad in pfade:
            try:
                self.git("add", "--all", "--", pfad)
            except subprocess.CalledProcessError:
                # Nach `git mv` kennt git den alten Pfad nur noch im Index; dort ist schon alles bereit.
                continue
        return self.git("diff", "--cached", "--binary", "-M", "HEAD")


@pytest.fixture
def repo(tmp_path: Path) -> Repo:
    r = Repo(tmp_path)
    r.git("init", "-q", "-b", "main")
    r.schreibe("README.md", "hallo\n")
    r.schreibe("src/app.py", "print('a')\nprint('b')\nprint('c')\nprint('d')\n")
    r.schreibe(".github/workflows/ci.yml", "name: ci\non: push\n")
    r.schreibe(SPEC, KOPF + ZEILEN)
    r.schreibe(PLAN, "---\nstatus: freigegeben\nspec: " + SPEC + "\n---\n# Plan\n" + ZEILEN)
    r.schreibe("docs/ohne-kopf.md", "# Titel ohne Kopf\n" + ZEILEN)
    r.schreibe("dir mit leerzeichen/datei name.txt", "a\nb\nc\n")
    r.schreibe("tab\tname.txt", "x\n")
    r.schreibe("ümlaut.txt", "u\n")
    r.schreibe("notiz.txt", "-- kommentar\nrest\n")
    r.schreibe("a b.txt", "inhalt\n" * 10)
    r.git("add", "--all", "--", ".")
    r.git("commit", "-q", "-m", "basis")
    return r


def _neue_datei(pfad: str, modus: str = "100644", inhalt: str = "x") -> str:
    return (
        f"diff --git a/{pfad} b/{pfad}\nnew file mode {modus}\nindex 0000000..1111111\n"
        f"--- /dev/null\n+++ b/{pfad}\n@@ -0,0 +1 @@\n+{inhalt}\n"
    )


def _gruende(patch: str, groesse: int | None = None) -> set[tuple[str, str]]:
    return {(v.pfad, v.grund) for v in pruefe(patch, len(patch) if groesse is None else groesse)}


def test_workflow_pfad_ist_verstoss(repo: Repo) -> None:
    repo.schreibe(".github/workflows/ci.yml", "name: ci\non: push\njobs: {}\n")
    patch = repo.diff(".github/workflows/ci.yml")
    assert pruefe(patch, len(patch)) == [Verstoss(pfad=".github/workflows/ci.yml", grund="verbotener_pfad")]


def test_umbenennung_nach_github_ist_verstoss(repo: Repo) -> None:
    repo.git("mv", "src/app.py", ".github/app.py")
    patch = repo.diff("src/app.py", ".github/app.py")
    assert "rename to .github/app.py" in patch
    assert (".github/app.py", "verbotener_pfad") in _gruende(patch)


def test_loeschen_eines_workflows_ist_verstoss(repo: Repo) -> None:
    (repo.wurzel / ".github/workflows/ci.yml").unlink()
    patch = repo.diff(".github/workflows/ci.yml")
    assert "deleted file mode" in patch
    assert _gruende(patch) == {(".github/workflows/ci.yml", "verbotener_pfad")}


def test_umbenennung_aus_github_heraus_ist_verstoss(repo: Repo) -> None:
    repo.git("mv", ".github/workflows/ci.yml", "ci.yml")
    patch = repo.diff(".github/workflows/ci.yml", "ci.yml")
    assert "rename from .github/workflows/ci.yml" in patch
    assert (".github/workflows/ci.yml", "verbotener_pfad") in _gruende(patch)


def test_umbenennung_mit_leerzeichen_nach_github_ist_verstoss(repo: Repo) -> None:
    repo.git("mv", "a b.txt", ".github/x y.md")
    patch = repo.diff("a b.txt", ".github/x y.md")
    assert (".github/x y.md", "verbotener_pfad") in _gruende(patch)


def test_symlink_modus_120000_ist_verstoss(repo: Repo) -> None:
    (repo.wurzel / "neu-link").symlink_to("README.md")
    patch = repo.diff("neu-link")
    assert "new file mode 120000" in patch
    assert _gruende(patch) == {("neu-link", "symlink")}


def test_aenderung_eines_bestehenden_symlinks_ist_verstoss(repo: Repo) -> None:
    (repo.wurzel / "link").symlink_to("README.md")
    repo.git("add", "--", "link")
    repo.git("commit", "-q", "-m", "link")
    (repo.wurzel / "link").unlink()
    (repo.wurzel / "link").symlink_to("src/app.py")
    patch = repo.diff("link")
    # Nur die index-Zeile nennt hier den Modus 120000.
    assert "new file mode" not in patch
    assert "120000" in patch
    assert _gruende(patch) == {("link", "symlink")}


def test_modus_wechsel_nach_symlink_ist_verstoss() -> None:
    patch = "diff --git a/README.md b/README.md\nold mode 100644\nnew mode 120000\n"
    assert _gruende(patch) == {("README.md", "symlink")}


def test_modus_wechsel_von_symlink_ist_verstoss() -> None:
    patch = "diff --git a/link b/link\nold mode 120000\nnew mode 100644\n"
    assert _gruende(patch) == {("link", "symlink")}


def test_geloeschter_symlink_ist_verstoss() -> None:
    patch = "diff --git a/link b/link\ndeleted file mode 120000\nindex abc1234..0000000\n"
    assert _gruende(patch) == {("link", "symlink")}


def test_submodul_modus_160000_ist_verstoss() -> None:
    assert _gruende(_neue_datei("vendor/lib", "160000")) == {("vendor/lib", "verbotener_pfad")}


def test_ausfuehrbar_bit_ist_erlaubt(repo: Repo) -> None:
    (repo.wurzel / "src/app.py").chmod(0o755)
    patch = repo.diff("src/app.py")
    assert "new mode 100755" in patch
    assert pruefe(patch, len(patch)) == []


def test_git_binary_patch_ist_verstoss(repo: Repo) -> None:
    repo.schreibe("bild.bin", b"\x00\x01\x02binaer")
    patch = repo.diff("bild.bin")
    assert "GIT binary patch" in patch
    assert _gruende(patch) == {("bild.bin", "binaer")}


def test_binary_files_differ_ohne_binary_flag_ist_verstoss(repo: Repo) -> None:
    repo.schreibe("bild.bin", b"\x00\x01\x02binaer")
    repo.git("add", "--", "bild.bin")
    patch = repo.git("diff", "--cached", "HEAD")
    assert "Binary files" in patch
    assert _gruende(patch) == {("bild.bin", "binaer")}


def test_binaerer_abschnitt_versteckt_keinen_zweiten_verstoss(repo: Repo) -> None:
    repo.schreibe("bild.bin", b"\x00\x01\x02binaer")
    repo.schreibe(".github/workflows/ci.yml", "name: neu\n")
    patch = repo.diff("bild.bin", ".github/workflows/ci.yml")
    assert _gruende(patch) == {("bild.bin", "binaer"), (".github/workflows/ci.yml", "verbotener_pfad")}


def test_kopf_einer_spec_geaendert_ist_verstoss(repo: Repo) -> None:
    repo.schreibe(SPEC, KOPF.replace("entwurf", "freigegeben") + ZEILEN)
    patch = repo.diff(SPEC)
    assert _gruende(patch) == {(SPEC, "kopf_geaendert")}


def test_kopf_eines_plans_geaendert_ist_verstoss(repo: Repo) -> None:
    alt = (repo.wurzel / PLAN).read_text(encoding="utf-8")
    repo.schreibe(PLAN, alt.replace("status: freigegeben", "status: fertig"))
    assert _gruende(repo.diff(PLAN)) == {(PLAN, "kopf_geaendert")}


def test_kopf_zeile_2_nur_mit_nachlaufendem_kontext_ist_verstoss() -> None:
    # Der Hunk beginnt bei Zeile 2, Zeile 1 (`---`) ist nicht sichtbar; git apply nimmt so einen Hunk an.
    patch = (
        f"diff --git a/{SPEC} b/{SPEC}\nindex 1111111..2222222 100644\n--- a/{SPEC}\n+++ b/{SPEC}\n"
        "@@ -2,4 +2,4 @@\n-status: entwurf\n+status: freigegeben\n ---\n # Titel\n Zeile 5\n"
    )
    assert _gruende(patch) == {(SPEC, "kopf_geaendert")}


def test_aenderung_im_kopffenster_ohne_sichtbare_zeile_1_gilt_als_kopf(repo: Repo) -> None:
    # Zeile 6 liegt hinter dem Kopf, der Hunk (Zeile 3 bis 9) zeigt Zeile 1 aber nicht: fail closed.
    repo.schreibe(SPEC, (KOPF + ZEILEN).replace("Zeile 6", "Zeile sechs"))
    assert _gruende(repo.diff(SPEC)) == {(SPEC, "kopf_geaendert")}


def test_aenderung_direkt_hinter_dem_kopf_ist_erlaubt(repo: Repo) -> None:
    repo.schreibe(SPEC, (KOPF + ZEILEN).replace("# Titel", "# Neuer Titel"))
    patch = repo.diff(SPEC)
    assert patch.count("@@ -1,") == 1
    assert pruefe(patch, len(patch)) == []


def test_aenderung_weit_hinter_dem_kopf_ist_erlaubt(repo: Repo) -> None:
    repo.schreibe(SPEC, (KOPF + ZEILEN).replace("Zeile 30", "Zeile dreissig"))
    patch = repo.diff(SPEC)
    assert pruefe(patch, len(patch)) == []


def test_kopf_hinzufuegen_zu_dokument_ohne_kopf_ist_verstoss(repo: Repo) -> None:
    repo.schreibe(PLAN.replace("2026-01-01-beispiel", "ohne-kopf"), "# Plan\n")
    repo.git("add", "--", "docs/superpowers/plans/ohne-kopf.md")
    repo.git("commit", "-q", "-m", "plan ohne kopf")
    repo.schreibe("docs/superpowers/plans/ohne-kopf.md", "---\nstatus: freigegeben\n---\n# Plan\n")
    patch = repo.diff("docs/superpowers/plans/ohne-kopf.md")
    assert _gruende(patch) == {("docs/superpowers/plans/ohne-kopf.md", "kopf_geaendert")}


def test_voranstellen_vor_zeile_1_ohne_kontext_ist_verstoss() -> None:
    patch = (
        f"diff --git a/{PLAN} b/{PLAN}\nindex 1111111..2222222 100644\n--- a/{PLAN}\n+++ b/{PLAN}\n"
        "@@ -0,0 +1,3 @@\n+---\n+status: freigegeben\n+---\n"
    )
    assert _gruende(patch) == {(PLAN, "kopf_geaendert")}


def test_loeschen_einer_spec_ist_verstoss(repo: Repo) -> None:
    (repo.wurzel / SPEC).unlink()
    assert _gruende(repo.diff(SPEC)) == {(SPEC, "kopf_geaendert")}


def test_umbenennung_einer_spec_mit_geaendertem_kopf_ist_verstoss(repo: Repo) -> None:
    repo.git("mv", SPEC, SPEC.replace("beispiel", "anders"))
    neu = SPEC.replace("beispiel", "anders")
    repo.schreibe(neu, KOPF.replace("entwurf", "freigegeben") + ZEILEN)
    patch = repo.diff(SPEC, neu)
    assert "rename to" in patch
    assert (neu, "kopf_geaendert") in _gruende(patch)


def test_neue_plandatei_mit_kopf_ist_erlaubt(repo: Repo) -> None:
    pfad = "docs/superpowers/plans/2026-02-02-neu.md"
    repo.schreibe(pfad, f"---\nstatus: freigegeben\nspec: {SPEC}\n---\n# Plan\n")
    patch = repo.diff(pfad)
    assert "new file mode" in patch
    assert pruefe(patch, len(patch)) == []


def test_dotdot_und_absoluter_pfad_sind_verstoss() -> None:
    dotdot = _neue_datei("docs/../.github/workflows/x.yml")
    tief = _neue_datei("a/b/../../../etc/x")
    absolut = _neue_datei("/etc/passwd")
    punkt = _neue_datei("docs/./x.md")
    doppelt = _neue_datei("docs//x.md")
    for patch in (dotdot, tief, absolut, punkt, doppelt):
        gruende = {g for _, g in _gruende(patch)}
        assert "pfad_ungueltig" in gruende, patch


def test_absoluter_pfad_ohne_praefix_ist_verstoss() -> None:
    patch = "diff --git /etc/passwd /etc/passwd\nindex 1111111..2222222 100644\n--- /etc/passwd\n+++ /etc/passwd\n"
    assert {g for _, g in _gruende(patch)} == {"pfad_ungueltig"}


def test_leerer_patch_ist_verstoss() -> None:
    assert pruefe("", 0) == [Verstoss(pfad="(gesamter Patch)", grund="leer")]
    assert [v.grund for v in pruefe("  \n\n", 3)] == ["leer"]


def test_text_ohne_diff_ist_verstoss() -> None:
    assert [v.grund for v in pruefe("das ist kein patch\n", 19)] == ["leer"]


def test_ueber_2mb_ist_verstoss() -> None:
    assert MAX_PATCH_BYTES == 2 * 1024 * 1024
    patch = _neue_datei("docs/x.md")
    assert pruefe(patch, MAX_PATCH_BYTES) == []
    assert [v.grund for v in pruefe(patch, MAX_PATCH_BYTES + 1)] == ["zu_gross"]
    gross = _neue_datei("docs/x.md", inhalt="y" * MAX_PATCH_BYTES)
    assert [v.grund for v in pruefe(gross, 10)] == ["zu_gross"]


def test_harmloser_patch_hat_keinen_verstoss(repo: Repo) -> None:
    repo.schreibe("src/app.py", "print('a')\nprint('neu')\nprint('c')\nprint('d')\n")
    repo.schreibe("src/neu.py", "x = 1\n")
    repo.schreibe("docs/hinweis.md", "# Hinweis\n")
    patch = repo.diff("src/app.py", "src/neu.py", "docs/hinweis.md")
    assert pruefe(patch, len(patch)) == []


def test_pfade_mit_leerzeichen_und_umlauten_sind_harmlos(repo: Repo) -> None:
    repo.schreibe("dir mit leerzeichen/datei name.txt", "a\nb\nc\nd\n")
    repo.schreibe("tab\tname.txt", "y\n")
    repo.schreibe("ümlaut.txt", "ü\n")
    patch = repo.diff("dir mit leerzeichen/datei name.txt", "tab\tname.txt", "ümlaut.txt")
    assert '"a/tab\\tname.txt"' in patch
    assert "\\303\\274" in patch
    # Das Tab im Namen ist ein Steuerzeichen und deshalb ungueltig, die anderen beiden sind harmlos.
    assert _gruende(patch) == {("tab\tname.txt", "pfad_ungueltig")}


def test_verbotener_pfad_mit_leerzeichen_wird_gefunden(repo: Repo) -> None:
    repo.schreibe(".github/mein workflow.yml", "name: x\n")
    patch = repo.diff(".github/mein workflow.yml")
    assert _gruende(patch) == {(".github/mein workflow.yml", "verbotener_pfad")}


def test_inhaltszeilen_die_wie_dateikoepfe_aussehen_sind_kein_pfad(repo: Repo) -> None:
    repo.schreibe("notiz.txt", "++ b/.github/x\nrest\n")
    patch = repo.diff("notiz.txt")
    # Entfernt wird `-- kommentar` (im Patch `--- kommentar`), hinzu kommt `++ b/.github/x` (`+++ b/.github/x`).
    assert "\n--- kommentar\n" in patch
    assert "\n+++ b/.github/x\n" in patch
    assert pruefe(patch, len(patch)) == []


def test_zeilentrenner_in_inhalten_zerlegen_den_patch_nicht(repo: Repo) -> None:
    repo.schreibe("notiz.txt", "a\x0bdiff --git a/.github/x b/.github/x\u2028b\nrest\n")
    patch = repo.diff("notiz.txt")
    assert pruefe(patch, len(patch)) == []


@pytest.mark.parametrize(
    "pfad",
    [
        ".github/workflows/x.yml",
        ".GitHub/workflows/x.yml",
        ".gitmodules",
        "sub/.gitmodules",
        ".git/config",
        ".git/hooks/pre-commit",
        ".githooks/pre-commit",
        ".husky/pre-push",
        ".claude/settings.json",
        ".pre-commit-config.yaml",
        "CODEOWNERS",
        "docs/CODEOWNERS",
    ],
)
def test_verbotene_pfade_sind_verstoss(pfad: str) -> None:
    assert _gruende(_neue_datei(pfad)) == {(pfad, "verbotener_pfad")}


def test_ordner_namens_hooks_ist_erlaubt() -> None:
    assert pruefe(_neue_datei("src/hooks/useThing.ts"), 100) == []


def test_widerspruch_zwischen_kopf_und_dateinamen_ist_verstoss() -> None:
    patch = (
        "diff --git a/docs/ok.md b/docs/ok.md\nindex 1111111..2222222 100644\n--- a/docs/ok.md\n"
        "+++ b/.github/workflows/x.yml\n@@ -1 +1 @@\n-a\n+b\n"
    )
    assert _gruende(patch) == {
        (".github/workflows/x.yml", "verbotener_pfad"),
        ("docs/ok.md", "pfad_ungueltig"),
    }


def test_namen_aus_den_namenszeilen_zaehlen_auch_ohne_passenden_kopf() -> None:
    patch = "diff --git a/a b/b\nindex 1111111..2222222 100644\n--- a/.github/x\n+++ b/.github/x\n@@ -1 +1 @@\n-a\n+b\n"
    assert ((".github/x", "verbotener_pfad")) in _gruende(patch)


def test_praefix_fehlt_ist_verstoss() -> None:
    patch = "diff --git README.md README.md\nindex 1111111..2222222 100644\n--- README.md\n+++ README.md\n"
    assert {g for _, g in _gruende(patch)} == {"pfad_ungueltig"}


def test_unbekannte_zeile_im_kopf_ist_verstoss() -> None:
    patch = "diff --git a/x b/x\nbeliebiger text\n--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b\n"
    assert [v.grund for v in pruefe(patch, len(patch))] == ["pfad_ungueltig"]


def test_text_nach_dem_letzten_hunk_ist_verstoss() -> None:
    patch = "diff --git a/x b/x\nindex 1111111..2222222 100644\n--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b\nzusatz\n"
    assert [v.grund for v in pruefe(patch, len(patch))] == ["pfad_ungueltig"]


def test_abgeschnittener_hunk_ist_verstoss() -> None:
    patch = "diff --git a/x b/x\nindex 1111111..2222222 100644\n--- a/x\n+++ b/x\n@@ -1,5 +1,5 @@\n-a\n+b\n"
    assert [v.grund for v in pruefe(patch, len(patch))] == ["pfad_ungueltig"]


def test_text_vor_dem_ersten_abschnitt_ist_verstoss() -> None:
    patch = "From: x\n\n" + _neue_datei("x.txt")
    # Kein Abschnitt vor dem Fehler gelesen: der Patch gilt als leer.
    assert [v.grund for v in pruefe(patch, len(patch))] == ["leer"]


def test_fehler_nach_verbotenem_abschnitt_behaelt_den_verstoss() -> None:
    patch = _neue_datei(".github/x.yml") + "muell\n"
    gruende = {g for _, g in _gruende(patch)}
    assert gruende == {"verbotener_pfad", "pfad_ungueltig"}


def test_kombinierter_diff_ist_verstoss() -> None:
    patch = "diff --cc x\nindex 1,2..3\n--- a/x\n+++ b/x\n@@@ -1,1 -1,1 +1,1 @@@\n"
    assert [v.grund for v in pruefe(patch, len(patch))] == ["leer"]


def test_pfad_mit_backslash_ist_verstoss() -> None:
    assert {g for _, g in _gruende(_neue_datei("a\\b"))} == {"pfad_ungueltig"}


def test_ungueltiger_utf8_pfad_ist_verstoss() -> None:
    patch = _neue_datei('"x\\377"').replace('a/"x\\377"', '"a/x\\377"').replace('b/"x\\377"', '"b/x\\377"')
    assert {g for _, g in _gruende(patch)} == {"pfad_ungueltig"}


def test_crlf_im_dateikopf_ist_verstoss() -> None:
    patch = _neue_datei("x.txt").replace("new file mode 100644\n", "new file mode 100644\r\n")
    assert {g for _, g in _gruende(patch)} == {"pfad_ungueltig"}


def test_reine_umbenennung_eines_plans_nach_specs_ist_verstoss(repo: Repo) -> None:
    neu = "docs/superpowers/specs/2026-01-01-aus-plan.md"
    repo.git("mv", PLAN, neu)
    patch = repo.diff(PLAN, neu)
    assert "similarity index 100%" in patch
    assert "@@" not in patch
    assert (neu, "kopf_geaendert") in _gruende(patch)


def test_reine_umbenennung_aus_plans_heraus_ist_verstoss(repo: Repo) -> None:
    repo.git("mv", PLAN, "docs/versteckt.md")
    patch = repo.diff(PLAN, "docs/versteckt.md")
    assert ("docs/versteckt.md", "kopf_geaendert") in _gruende(patch)


def test_reine_umbenennung_innerhalb_der_plaene_ist_verstoss(repo: Repo) -> None:
    neu = PLAN.replace("beispiel", "umbenannt")
    repo.git("mv", PLAN, neu)
    assert (neu, "kopf_geaendert") in _gruende(repo.diff(PLAN, neu))


def test_umbenennung_eines_dokumentfremden_pfads_nach_plans_ist_verstoss(repo: Repo) -> None:
    neu = "docs/superpowers/plans/aus-readme.md"
    repo.git("mv", "docs/ohne-kopf.md", neu)
    assert (neu, "kopf_geaendert") in _gruende(repo.diff("docs/ohne-kopf.md", neu))


def test_kopie_eines_plans_ist_verstoss() -> None:
    kopie = "docs/superpowers/specs/kopie.md"
    patch = f"diff --git a/{PLAN} b/{kopie}\nsimilarity index 100%\ncopy from {PLAN}\ncopy to {kopie}\n"
    assert _gruende(patch) == {(kopie, "kopf_geaendert")}


def test_umbenennung_ausserhalb_der_dokumente_bleibt_erlaubt(repo: Repo) -> None:
    repo.git("mv", "src/app.py", "src/main.py")
    patch = repo.diff("src/app.py", "src/main.py")
    assert pruefe(patch, len(patch)) == []
