"""Vertragstests fuer action.yml: Dinge, die kein Unit-Test der Python-Module sehen kann."""

import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

AKTION = Path(__file__).resolve().parent.parent
TEXT = (AKTION / "action.yml").read_text(encoding="utf-8")
DOKUMENT = yaml.safe_load(TEXT)
SCHRITTE: list[dict[str, object]] = DOKUMENT["runs"]["steps"]
TOKEN_SCHRITT = next(i for i, s in enumerate(SCHRITTE) if s.get("id") == "app")


def _schritt(kennung: str) -> dict[str, object]:
    return next(s for s in SCHRITTE if s.get("id") == kennung)


def test_kein_ubuntu_latest() -> None:
    assert "ubuntu-latest" not in TEXT.lower()


def test_composite_und_jeder_run_schritt_nutzt_bash() -> None:
    assert DOKUMENT["runs"]["using"] == "composite"
    assert all(s["shell"] == "bash" for s in SCHRITTE if "run" in s)


def test_fremde_aktionen_sind_auf_volle_sha_gepinnt_mit_versionskommentar() -> None:
    uses = [str(s["uses"]) for s in SCHRITTE if "uses" in s]
    assert uses, "die Token-Aktion fehlt"
    assert all(re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", u) for u in uses)
    assert re.search(r"uses: actions/create-github-app-token@[0-9a-f]{40} # v\d+\.\d+\.\d+\n", TEXT)


def test_eingaben_stehen_nie_in_run_skripten() -> None:
    for s in SCHRITTE:
        assert "${{" not in str(s.get("run", "")), s["name"]


def test_token_rechte_sind_auf_inhalte_und_prs_beschraenkt() -> None:
    mit = SCHRITTE[TOKEN_SCHRITT]["with"]
    assert isinstance(mit, dict)
    rechte = {k: v for k, v in mit.items() if k.startswith("permission-")}
    assert rechte == {"permission-contents": "write", "permission-pull-requests": "write"}
    assert mit["repositories"] == "${{ github.event.repository.name }}"
    assert mit["app-id"] == "${{ env.STAND_APP_ID }}"
    assert mit["private-key"] == "${{ env.STAND_APP_KEY }}"


def test_schluessel_wird_direkt_nach_der_token_aktion_auch_bei_fehlern_geleert() -> None:
    danach = SCHRITTE[TOKEN_SCHRITT + 1]
    assert danach["if"] == "always()"
    assert "STAND_APP_KEY=" in str(danach["run"])
    assert "STAND_APP_ID=" in str(danach["run"])


def test_geheimnisse_werden_vor_der_token_aktion_entschluesselt_und_der_token_erst_danach_gebraucht() -> None:
    namen = [str(s["name"]) for s in SCHRITTE]
    assert namen.index("Patch pruefen") < namen.index("App-Zugang entschluesseln und maskieren") < TOKEN_SCHRITT
    for i, s in enumerate(SCHRITTE):
        if "steps.app.outputs" in str(s.get("env", "")):
            assert i > TOKEN_SCHRITT, s["name"]


def test_kein_github_token_im_push_oder_pr() -> None:
    schritte = yaml.safe_dump(SCHRITTE)
    assert "github.token" not in schritte
    assert "GITHUB_TOKEN" not in schritte


def test_anwenden_und_pr_nur_wenn_nicht_belegt() -> None:
    bedingung = "steps.belegt.outputs.belegt != 'true'"
    assert _schritt("anwenden")["if"] == bedingung
    assert _schritt("pr")["if"] == bedingung


def test_git_apply_check_kommt_vor_apply_und_vor_jedem_push() -> None:
    anwenden, pr = str(_schritt("anwenden")["run"]), str(_schritt("pr")["run"])
    assert anwenden.index("git apply --check --index") < anwenden.index("git apply --index")
    assert "git push" not in anwenden
    assert "pruefen --patch" in anwenden  # zweite Pruefung am Ergebnis, vor dem Commit
    assert anwenden.index("pruefen --patch") < anwenden.index("commit")
    assert pr.index('git_auth push origin "refs') < pr.index("gh pr create")


def test_fehlgeschlagener_pr_entfernt_den_branch_wieder() -> None:
    assert "push origin --delete" in str(_schritt("pr")["run"])


def test_sops_pin_ist_version_und_sha256() -> None:
    env = _schritt("sops")["env"]
    assert isinstance(env, dict)
    assert env["SOPS_VERSION"] == "v3.13.3"
    assert env["SOPS_SHA256"] == "e5bec3346a873ae91d871550f3e698c1aad962aff462a080e40f25fde17fef6b"


def test_eingaben_und_ausgaben() -> None:
    eingaben, ausgaben = DOKUMENT["inputs"], DOKUMENT["outputs"]
    assert {n for n, e in eingaben.items() if e.get("required")} == {"patch", "art", "dokument"}
    assert eingaben["sops-datei"]["default"] == "secrets/stand.enc.env"
    assert eingaben["age-key-datei"]["default"] == "/etc/nuklaut/age.key"
    assert {"aktion", "pr-url", "branch"} <= set(ausgaben)
    # Beschreibungen werden als Vorlagen ausgewertet: kein Ausdruck darin.
    assert all("${{" not in str(e.get("description", "")) for e in [*eingaben.values(), *ausgaben.values()])


def _shellcheck() -> str:
    pfad = shutil.which("shellcheck")
    if not pfad:
        pytest.skip("shellcheck nicht installiert")
    return pfad


def test_shellcheck_findet_nichts_in_den_run_schritten(tmp_path: Path) -> None:
    shellcheck = _shellcheck()
    for i, s in enumerate(SCHRITTE):
        if "run" not in s:
            continue
        datei = tmp_path / f"schritt{i}.sh"
        datei.write_text("#!/usr/bin/env bash\n" + str(s["run"]), encoding="utf-8")
        lauf = subprocess.run(
            [shellcheck, "--shell=bash", "--external-sources", f"--source-path={AKTION}", str(datei)],
            check=False,
            capture_output=True,
            text=True,
        )
        assert lauf.returncode == 0, f"{s['name']}:\n{lauf.stdout}"


def test_shellcheck_findet_nichts_in_den_hilfsskripten() -> None:
    shellcheck = _shellcheck()
    for name in ("py.sh", "git-auth.sh"):
        lauf = subprocess.run(
            [shellcheck, "--shell=bash", str(AKTION / name)], check=False, capture_output=True, text=True
        )
        assert lauf.returncode == 0, lauf.stdout


def test_beide_patch_pruefungen_kennen_die_art_des_laufs() -> None:
    pruefen = [str(s["run"]) for s in SCHRITTE if "pruefen --patch" in str(s.get("run", ""))]
    assert len(pruefen) == 2
    assert all('--art "$STAND_ART"' in p for p in pruefen)
    for kennung in ("pruefen", "anwenden"):
        env = _schritt(kennung)["env"]
        assert isinstance(env, dict)
        assert env["STAND_ART"] == "${{ inputs.art }}"
