import base64
import hashlib
import shutil
import subprocess
from pathlib import Path

import pytest

import veroeffentlichen as v
from patch_pruefen import MAX_PATCH_BYTES, Verstoss

SPEC = "docs/superpowers/specs/2026-01-01-beispiel-design.md"
PLAN = "docs/superpowers/plans/2026-01-01-beispiel.md"

# Kein ausgeschriebener Schluesselkopf im Quelltext: das Repo ist oeffentlich und Secret-Scanner schlagen sonst an.
KOPF = "-----BEGIN " + "RSA PRIVATE KEY-----"
FUSS = "-----END " + "RSA PRIVATE KEY-----"
KOERPER = [
    "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMTIzNDU2Nzg5",
    "YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXo=",
    "c2VjcmV0Ym9keQ==",
]
PEM = "\n".join([KOPF, *KOERPER, FUSS])
PEM_EINZEILIG = "\\n".join([KOPF, *KOERPER, FUSS])


# --- Branch-Namen und Eingaben ---


def test_branch_fuer_plan_nutzt_den_spec_namen_ohne_md() -> None:
    assert v.branch_name("plan", SPEC) == "stand/plan-2026-01-01-beispiel-design"


def test_branch_fuer_bau_nutzt_den_plan_namen_ohne_md() -> None:
    assert v.branch_name("bau", PLAN) == "stand/bau-2026-01-01-beispiel"


@pytest.mark.parametrize(
    ("art", "dokument"),
    [
        ("plan", PLAN),  # Plan statt Spec
        ("bau", SPEC),  # Spec statt Plan
        ("plan", "docs/superpowers/specs/../plans/x.md"),
        ("plan", "/docs/superpowers/specs/x.md"),
        ("plan", "docs/superpowers/specs/x.txt"),
        ("plan", "docs/superpowers/specs/unter/x.md"),
        ("plan", "docs/superpowers/specs/a b.md"),
        ("plan", "docs/superpowers/specs/a$(x).md"),
        ("plan", "docs/superpowers/specs/.versteckt.md"),
        ("plan", "docs/superpowers/specs/a..b.md"),
        ("plan", "docs/superpowers/specs/x.lock.md"),
        ("plan", "docs/superpowers/specs/x\n.md"),
        ("plan", ""),
    ],
)
def test_branch_name_lehnt_ungueltige_dokumente_ab(art: v.Art, dokument: str) -> None:
    with pytest.raises(v.EingabeError, match="Dokument"):
        v.branch_name(art, dokument)


def test_pr_titel_ist_ein_conventional_commit() -> None:
    assert v.pr_titel("plan", SPEC) == "docs: Plan zu 2026-01-01-beispiel-design"
    assert v.pr_titel("bau", PLAN) == "feat: 2026-01-01-beispiel umsetzen"


def test_pr_text_nennt_dokument_und_art() -> None:
    text = v.pr_text("bau", PLAN)
    assert PLAN in text
    assert "Stand-Aktion" in text


@pytest.mark.parametrize("pfad", ["secrets/stand.enc.env", "a/b.env"])
def test_sops_datei_relativ_ist_gueltig(pfad: str) -> None:
    assert v.pruefe_sops_datei(pfad) == pfad


@pytest.mark.parametrize("pfad", ["", "/etc/age.key", "../x.env", "a/../../x.env", "a\\b.env", "a\nb.env", "./x.env"])
def test_sops_datei_ungueltig(pfad: str) -> None:
    with pytest.raises(v.EingabeError, match="sops-datei"):
        v.pruefe_sops_datei(pfad)


# --- belegt ---


@pytest.mark.parametrize(
    ("branch", "prs", "erwartet"),
    [(False, 0, False), (True, 0, True), (False, 1, True), (True, 2, True)],
)
def test_belegt_wenn_branch_existiert_oder_pr_offen(*, branch: bool, prs: int, erwartet: bool) -> None:
    assert v.ist_belegt(branch_vorhanden=branch, offene_prs=prs) is erwartet


def test_negative_pr_zahl_ist_ein_fehler() -> None:
    with pytest.raises(ValueError, match="offene_prs"):
        v.ist_belegt(branch_vorhanden=False, offene_prs=-1)


# --- App-Zugang: Normalisierung und Maskierung ---


def test_app_key_pem_mit_echten_zeilenumbruechen_wird_einzeilig() -> None:
    assert v.normalisiere_app_key(PEM) == PEM_EINZEILIG


def test_app_key_pem_mit_maskierten_zeilenumbruechen_bleibt() -> None:
    assert v.normalisiere_app_key(PEM_EINZEILIG) == PEM_EINZEILIG


def test_app_key_mit_umgebenden_anfuehrungszeichen_wie_sops_sie_liefert() -> None:
    assert v.normalisiere_app_key(f'"{PEM_EINZEILIG}"') == PEM_EINZEILIG
    assert v.normalisiere_app_key(f"'{PEM}'\n") == PEM_EINZEILIG


def test_app_key_pem_ohne_jeden_zeilenumbruch_wird_neu_umbrochen() -> None:
    # So lag der Schluessel in secrets/stand.enc.env: Kopf, Koerper und Fuss ohne Trennzeichen in einer Zeile.
    koerper = "QUJD" * 40
    zusammen = f"-----BEGIN RSA PRIVATE KEY-----{koerper}-----END RSA PRIVATE KEY-----"
    ergebnis = v.normalisiere_app_key(zusammen).split("\\n")
    assert ergebnis[0] == "-----BEGIN RSA PRIVATE KEY-----"
    assert ergebnis[-1] == "-----END RSA PRIVATE KEY-----"
    assert all(len(zeile) <= 64 for zeile in ergebnis[1:-1])
    assert "".join(ergebnis[1:-1]) == koerper


def test_app_key_base64_rueckfall() -> None:
    kodiert = base64.b64encode((PEM + "\n").encode()).decode()
    assert v.normalisiere_app_key(kodiert) == PEM_EINZEILIG
    umbrochen = "\n".join(kodiert[i : i + 20] for i in range(0, len(kodiert), 20))
    assert v.normalisiere_app_key(umbrochen) == PEM_EINZEILIG


@pytest.mark.parametrize("roh", ["", "kein schluessel", base64.b64encode(b"nur text").decode(), KOPF + "\nohne ende"])
def test_app_key_unbrauchbar_nennt_nur_den_namen_nie_den_wert(roh: str) -> None:
    with pytest.raises(v.ZugangError) as fehler:
        v.normalisiere_app_key(roh)
    assert "STAND_APP_KEY" in str(fehler.value)
    assert roh.strip() == "" or roh.strip() not in str(fehler.value)


def test_app_id_muss_eine_zahl_sein() -> None:
    assert v.normalisiere_app_id('"123456"\n') == "123456"
    for roh in ("", "abc", "12 34", "12\n34", "-5"):
        with pytest.raises(v.ZugangError, match="STAND_APP_ID") as fehler:
            v.normalisiere_app_id(roh)
        assert roh.strip() == "" or roh.strip() not in str(fehler.value)


def test_maskier_werte_enthaelt_jede_zeile_roh_und_einzeilig() -> None:
    werte = v.maskier_werte(f'"{PEM_EINZEILIG}"', PEM_EINZEILIG)
    for zeile in [KOPF, *KOERPER, FUSS, PEM_EINZEILIG, f'"{PEM_EINZEILIG}"']:
        assert zeile in werte
    assert all("\n" not in w and w for w in werte)


def test_maskier_werte_laesst_zu_kurzes_aus() -> None:
    assert v.maskier_werte("ab\\ncd\\nlanger-wert") == ["ab\\ncd\\nlanger-wert", "langer-wert"]


# --- sops laden ---


def test_sops_url_ist_gepinnt_auf_version_und_linux_amd64() -> None:
    assert v.sops_url("v3.13.3") == "https://github.com/getsops/sops/releases/download/v3.13.3/sops-v3.13.3.linux.amd64"


def test_lade_sops_prueft_sha256_und_setzt_dann_ausfuehrbar(tmp_path: Path) -> None:
    quelle = tmp_path / "quelle"
    quelle.write_bytes(b"#!/bin/sh\necho sops\n")
    ziel = tmp_path / "bin" / "sops"
    ergebnis = v.lade_sops(quelle.as_uri(), hashlib.sha256(quelle.read_bytes()).hexdigest(), ziel)
    assert ergebnis == ziel
    assert ziel.read_bytes() == quelle.read_bytes()
    assert ziel.stat().st_mode & 0o777 == 0o700


def test_lade_sops_bricht_bei_falschem_sha256_ab_und_legt_nichts_an(tmp_path: Path) -> None:
    quelle = tmp_path / "quelle"
    quelle.write_bytes(b"#!/bin/sh\necho boese\n")
    ziel = tmp_path / "bin" / "sops"
    with pytest.raises(v.ZugangError, match="SHA256"):
        v.lade_sops(quelle.as_uri(), "0" * 64, ziel)
    assert not ziel.exists()
    assert not ziel.parent.exists() or list(ziel.parent.iterdir()) == []


# --- Entschluesselung (echtes sops, wenn vorhanden) ---


@pytest.fixture
def sops_datei(tmp_path: Path) -> tuple[Path, Path, Path]:
    """Gibt (sops-Binary, verschluesselte Datei, age-Schluessel) zurueck; ueberspringt ohne sops und age."""
    sops, age = shutil.which("sops"), shutil.which("age-keygen")
    if not sops or not age:
        pytest.skip("sops oder age-keygen nicht installiert")
    schluessel = tmp_path / "age.key"
    subprocess.run([age, "-o", str(schluessel)], check=True, capture_output=True)
    oeffentlich = next(
        zeile.split()[-1] for zeile in schluessel.read_text().splitlines() if zeile.startswith("# public key")
    )
    klar = tmp_path / "klar.env"
    klar.write_text(
        f'STAND_APP_ID=123456\nSTAND_APP_KEY="{PEM_EINZEILIG}"\nANDERES_GEHEIMNIS=nicht-anfassen\n', encoding="utf-8"
    )
    verschluesselt = tmp_path / "secrets" / "stand.enc.env"
    verschluesselt.parent.mkdir()
    lauf = subprocess.run(
        [sops, "encrypt", "--age", oeffentlich, "--input-type", "dotenv", "--output-type", "dotenv", str(klar)],
        check=True,
        capture_output=True,
    )
    verschluesselt.write_bytes(lauf.stdout)
    klar.unlink()
    return Path(sops), verschluesselt, schluessel


def test_entschluessele_liefert_nur_den_angefragten_wert(sops_datei: tuple[Path, Path, Path]) -> None:
    sops, datei, schluessel = sops_datei
    assert v.entschluessele(sops, datei, "STAND_APP_ID", schluessel) == "123456"
    assert v.normalisiere_app_key(v.entschluessele(sops, datei, "STAND_APP_KEY", schluessel)) == PEM_EINZEILIG


def test_entschluessele_fehlt_der_schluessel_nennt_den_namen(
    sops_datei: tuple[Path, Path, Path], tmp_path: Path
) -> None:
    sops, datei, schluessel = sops_datei
    leer = tmp_path / "leer.key"
    leer.write_text("", encoding="utf-8")
    with pytest.raises(v.ZugangError, match="STAND_APP_ID"):
        v.entschluessele(sops, datei, "STAND_APP_ID", leer)
    assert schluessel.exists()


def test_zugang_maskiert_vor_dem_schreiben_und_gibt_nichts_aus(
    sops_datei: tuple[Path, Path, Path],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    sops, _, schluessel = sops_datei
    github_env = tmp_path / "github_env"
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("SOPS_BIN", str(sops))
    monkeypatch.setenv("STAND_SOPS_DATEI", "secrets/stand.enc.env")
    monkeypatch.setenv("STAND_AGE_KEY_DATEI", str(schluessel))
    monkeypatch.setenv("GITHUB_ENV", str(github_env))
    assert v.main(["zugang"]) == 0
    ausgabe = capsys.readouterr().out
    zeilen = ausgabe.splitlines()
    masken = {z.removeprefix("::add-mask::") for z in zeilen if z.startswith("::add-mask::")}
    assert {"123456", PEM_EINZEILIG, *KOERPER} <= masken
    # Ausser den Maskierungen steht nichts von den Werten im Log, und nichts vom anderen Geheimnis.
    uebrig = "\n".join(z for z in zeilen if not z.startswith("::add-mask::"))
    assert "123456" not in uebrig
    assert not any(teil in uebrig for teil in KOERPER)
    assert "nicht-anfassen" not in ausgabe
    assert github_env.read_text(encoding="utf-8") == f"STAND_APP_ID=123456\nSTAND_APP_KEY={PEM_EINZEILIG}\n"


# --- Patch pruefen (CLI) ---


def _patch_datei(tmp_path: Path, inhalt: str) -> Path:
    datei = tmp_path / "stand.patch"
    datei.write_text(inhalt, encoding="utf-8")
    return datei


HARMLOS = (
    "diff --git a/x.txt b/x.txt\nnew file mode 100644\nindex 0000000..1111111\n"
    "--- /dev/null\n+++ b/x.txt\n@@ -0,0 +1 @@\n+x\n"
)
VERBOTEN = HARMLOS.replace("x.txt", ".github/workflows/x.yml")


def test_pruefen_harmloser_patch_ist_exit_0(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    zusammenfassung = tmp_path / "summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(zusammenfassung))
    assert v.main(["pruefen", "--patch", str(_patch_datei(tmp_path, HARMLOS))]) == 0
    assert "bestanden" in zusammenfassung.read_text(encoding="utf-8")


def test_pruefen_verstoss_ist_exit_1_mit_grund_im_summary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    zusammenfassung = tmp_path / "summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(zusammenfassung))
    assert v.main(["pruefen", "--patch", str(_patch_datei(tmp_path, VERBOTEN)), "--quelle", "eingereicht"]) == 1
    text = zusammenfassung.read_text(encoding="utf-8")
    assert "abgelehnt" in text
    assert "`.github/workflows/x.yml`" in text
    assert "verbotener_pfad" in text
    ausgabe = capsys.readouterr().out
    assert ausgabe.startswith("::error")
    assert ".github/workflows" not in ausgabe  # Pfade sind unvertrauter Text und gehoeren nicht in Befehle


def test_pruefen_ueberspringt_das_lesen_zu_grosser_dateien(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    datei = tmp_path / "gross.patch"
    with datei.open("wb") as f:
        f.truncate(MAX_PATCH_BYTES + 1)
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)

    def verboten(*_: object, **__: object) -> bytes:
        msg = "Datei darf nicht gelesen werden"
        raise AssertionError(msg)

    monkeypatch.setattr(Path, "read_bytes", verboten)
    assert [x.grund for x in v.pruefe_datei(datei)] == ["zu_gross"]


def test_pruefen_fehlende_datei_ist_exit_1(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert v.main(["pruefen", "--patch", str(tmp_path / "gibt-es-nicht")]) == 1
    assert "nicht lesbar" in capsys.readouterr().out


def test_zusammenfassung_setzt_pfade_in_code_spans_und_entschaerft_steuerzeichen() -> None:
    text = v.zusammenfassung(
        [
            Verstoss(pfad="a`b\nc", grund="pfad_ungueltig"),
            Verstoss(pfad="``x", grund="verbotener_pfad"),
        ],
        quelle="eingereicht",
    )
    assert "\nc" not in text
    assert "- ``a`b\\x0ac``: `pfad_ungueltig`" in text
    assert "- ``` ``x ```: `verbotener_pfad`" in text


# --- Eingaben (CLI) ---


def test_eingaben_schreibt_branch_und_titel_in_die_outputs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ausgabe = tmp_path / "output"
    monkeypatch.setenv("GITHUB_OUTPUT", str(ausgabe))
    monkeypatch.setenv("STAND_ART", "bau")
    monkeypatch.setenv("STAND_DOKUMENT", PLAN)
    monkeypatch.setenv("STAND_SOPS_DATEI", "secrets/stand.enc.env")
    assert v.main(["eingaben"]) == 0
    assert ausgabe.read_text(encoding="utf-8").splitlines() == [
        "branch=stand/bau-2026-01-01-beispiel",
        "titel=feat: 2026-01-01-beispiel umsetzen",
    ]


def test_eingaben_ungueltig_ist_exit_1(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setenv("STAND_ART", "plan")
    monkeypatch.setenv("STAND_DOKUMENT", "../../etc/passwd")
    monkeypatch.setenv("STAND_SOPS_DATEI", "secrets/stand.enc.env")
    assert v.main(["eingaben"]) == 1
    assert capsys.readouterr().out.startswith("::error")


def test_belegt_schreibt_aktion_belegt(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ausgabe = tmp_path / "output"
    monkeypatch.setenv("GITHUB_OUTPUT", str(ausgabe))
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)
    assert v.main(["belegt", "--branch-vorhanden", "false", "--offene-prs", "1"]) == 0
    assert ausgabe.read_text(encoding="utf-8").splitlines() == ["belegt=true", "aktion=belegt"]


def test_frei_schreibt_nur_belegt_false(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ausgabe = tmp_path / "output"
    monkeypatch.setenv("GITHUB_OUTPUT", str(ausgabe))
    assert v.main(["belegt", "--branch-vorhanden", "false", "--offene-prs", "0"]) == 0
    assert ausgabe.read_text(encoding="utf-8").splitlines() == ["belegt=false"]


def test_eingaben_unbekannte_art_ist_exit_1(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("STAND_ART", "bauen")
    monkeypatch.setenv("STAND_DOKUMENT", PLAN)
    monkeypatch.setenv("STAND_SOPS_DATEI", "secrets/stand.enc.env")
    assert v.main(["eingaben"]) == 1
    assert "art muss plan oder bau sein" in capsys.readouterr().out


def test_lade_sops_nur_fuer_linux_amd64(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr(v.sys, "platform", "darwin")
    assert v.main(["lade-sops"]) == 1
    assert "linux/amd64" in capsys.readouterr().out


def test_pr_text_befehl_schreibt_die_beschreibung_in_eine_datei(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ziel = tmp_path / "pr.md"
    monkeypatch.setenv("STAND_ART", "plan")
    monkeypatch.setenv("STAND_DOKUMENT", SPEC)
    assert v.main(["pr-text", "--datei", str(ziel)]) == 0
    assert SPEC in ziel.read_text(encoding="utf-8")


def test_pr_text_befehl_lehnt_ungueltiges_ab(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("STAND_ART", "plan")
    monkeypatch.setenv("STAND_DOKUMENT", PLAN)
    assert v.main(["pr-text", "--datei", str(tmp_path / "pr.md")]) == 1
    assert not (tmp_path / "pr.md").exists()


# --- Regeln je Art ---


def _neue_datei(pfad: str, inhalt: str = "x") -> str:
    return (
        f"diff --git a/{pfad} b/{pfad}\nnew file mode 100644\nindex 0000000..1111111\n"
        f"--- /dev/null\n+++ b/{pfad}\n@@ -0,0 +1 @@\n+{inhalt}\n"
    )


NEUER_PLAN = "docs/superpowers/plans/2026-02-02-neu.md"
NEUE_SPEC = "docs/superpowers/specs/2026-02-02-neu.md"


def _grund_paare(verstoesse: list[Verstoss]) -> set[tuple[str, str]]:
    return {(x.pfad, x.grund) for x in verstoesse}


def test_plan_lauf_mit_genau_einer_neuen_plan_datei_ist_in_ordnung() -> None:
    assert v.pruefe_art(_neue_datei(NEUER_PLAN, "status: freigegeben"), "plan") == []


def test_plan_lauf_mit_zusaetzlicher_datei_ist_verstoss() -> None:
    patch = _neue_datei(NEUER_PLAN) + _neue_datei("src/neu.py")
    assert _grund_paare(v.pruefe_art(patch, "plan")) == {("src/neu.py", "verbotener_pfad")}


def test_plan_lauf_mit_zwei_plan_dateien_ist_verstoss() -> None:
    zweiter = "docs/superpowers/plans/2026-02-03-zweiter.md"
    patch = _neue_datei(NEUER_PLAN) + _neue_datei(zweiter)
    assert _grund_paare(v.pruefe_art(patch, "plan")) == {(zweiter, "verbotener_pfad")}


def test_plan_lauf_der_eine_spec_anlegt_ist_verstoss() -> None:
    assert _grund_paare(v.pruefe_art(_neue_datei(NEUE_SPEC, "status: freigegeben"), "plan")) == {
        (NEUE_SPEC, "verbotener_pfad")
    }


def test_plan_lauf_der_einen_bestehenden_plan_aendert_ist_verstoss() -> None:
    patch = "diff --git a/{p} b/{p}\nindex 1111111..2222222 100644\n--- a/{p}\n+++ b/{p}\n@@ -20 +20 @@\n-a\n+b\n"
    assert _grund_paare(v.pruefe_art(patch.format(p=NEUER_PLAN), "plan")) == {(NEUER_PLAN, "verbotener_pfad")}


def test_bau_lauf_der_einen_freigegebenen_plan_anlegt_ist_verstoss() -> None:
    patch = _neue_datei(NEUER_PLAN, "status: freigegeben")
    assert _grund_paare(v.pruefe_art(patch, "bau")) == {(NEUER_PLAN, "verbotener_pfad")}


def test_bau_lauf_der_eine_spec_anlegt_ist_verstoss() -> None:
    assert _grund_paare(v.pruefe_art(_neue_datei(NEUE_SPEC), "bau")) == {(NEUE_SPEC, "verbotener_pfad")}


def test_bau_lauf_der_einen_plan_nach_specs_verschiebt_ist_verstoss() -> None:
    patch = f"diff --git a/{PLAN} b/{NEUE_SPEC}\nsimilarity index 100%\nrename from {PLAN}\nrename to {NEUE_SPEC}\n"
    gefunden = v.pruefe_art(patch, "bau")
    assert {g for _, g in _grund_paare(gefunden)} == {"verbotener_pfad"}
    assert {p for p, _ in _grund_paare(gefunden)} <= {PLAN, NEUE_SPEC}


def test_bau_lauf_der_einen_plan_loescht_ist_verstoss() -> None:
    patch = f"diff --git a/{PLAN} b/{PLAN}\ndeleted file mode 100644\nindex 1111111..0000000\n"
    assert _grund_paare(v.pruefe_art(patch, "bau")) == {(PLAN, "verbotener_pfad")}


def test_bau_lauf_darf_code_anlegen_und_plaene_im_text_aendern() -> None:
    aenderung = (
        f"diff --git a/{PLAN} b/{PLAN}\nindex 1111111..2222222 100644\n--- a/{PLAN}\n+++ b/{PLAN}\n"
        "@@ -20 +20 @@\n-a\n+b\n"
    )
    assert v.pruefe_art(_neue_datei("src/neu.py") + aenderung, "bau") == []


def test_pruefen_mit_art_lehnt_im_cli_ab(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    zusammenfassung = tmp_path / "summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(zusammenfassung))
    datei = _patch_datei(tmp_path, _neue_datei(NEUER_PLAN, "status: freigegeben"))
    assert v.main(["pruefen", "--patch", str(datei), "--art", "plan"]) == 0
    assert v.main(["pruefen", "--patch", str(datei), "--art", "bau"]) == 1
    assert f"`{NEUER_PLAN}`" in zusammenfassung.read_text(encoding="utf-8")
