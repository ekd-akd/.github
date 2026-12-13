"""Entscheidungen und Glue der Aktion `stand-publish`.

`action.yml` ruft diese Datei Schritt fuer Schritt auf und fuehrt selbst nur git, gh und die Token-Aktion aus.
Alles, was falsch sein kann (Branch-Namen, "belegt", Schluessel-Aufbereitung, Maskierung, Patch-Pruefung),
steht hier als Funktion mit Test. Geheimnisse werden maskiert, bevor sie irgendwohin geschrieben werden, und
erscheinen nie in einer Ausgabe oder Fehlermeldung.
"""

import argparse
import base64
import binascii
import hashlib
import hmac
import os
import platform
import re
import subprocess
import sys
import urllib.request
from pathlib import Path
from typing import Final, Literal, get_args

from pydantic import BaseModel, ValidationError

from patch_pruefen import (
    GESAMT,
    MAX_PATCH_BYTES,
    Dateiaenderung,
    Grund,
    Verstoss,
    dateiaenderungen,
    ist_dokument,
    pruefe,
)

Art = Literal["plan", "bau"]
AppName = Literal["STAND_APP_ID", "STAND_APP_KEY"]

# plan: aus einer Spec; bau: aus einem Plan.
_QUELLE: Final = {"plan": "specs", "bau": "plans"}
_DOKUMENT: Final = re.compile(r"^docs/superpowers/(specs|plans)/([A-Za-z0-9][A-Za-z0-9._-]*)\.md$")
_PEM_ENDE: Final = re.compile(r"-----END [A-Z ]*PRIVATE KEY-----")
_PEM_ANFANG: Final = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
_ZEILENUMBRUCH: Final = re.compile(r"\\n|\r\n|\n|\r")
_PEM_ZEILENLAENGE: Final = 64
# Kuerzere Teile maskiert GitHub zwar auch, sie wuerden aber beliebige Stellen im Log schwaerzen.
_MASKE_MINDESTLAENGE: Final = 4
_SOPS_MAX_BYTES: Final = 200 * 1024 * 1024
_CODE_MAX: Final = 200

_GRUND_TEXT: Final[dict[Grund, str]] = {
    "verbotener_pfad": "Pfad darf nicht geaendert werden (Workflows, Git-Interna, Hooks, Submodule)",
    "symlink": "Symlinks sind nicht erlaubt",
    "binaer": "Binaerdateien sind nicht erlaubt",
    "kopf_geaendert": "Kopf einer Spec oder eines Plans darf nicht geaendert werden",
    "zu_gross": "Patch ist groesser als 2 MB",
    "pfad_ungueltig": "Pfad oder Aufbau des Patches ist ungueltig",
    "leer": "Patch enthaelt keine Aenderung",
}


class Eingabe(BaseModel):
    """Die Eingaben der Aktion, die in Branch, Titel und Dateipfade eingehen."""

    art: Art
    dokument: str
    sops_datei: str


class EingabeError(ValueError):
    """Eine Eingabe der Aktion ist ungueltig."""


class ZugangError(RuntimeError):
    """Die App-Zugangsdaten sind nicht verfuegbar oder unbrauchbar (nie mit dem Wert in der Meldung)."""


# --- Eingaben ---


def _dokument_name(art: Art, dokument: str) -> str:
    """Name des Dokuments ohne Ordner und `.md`; streng geprueft, denn er stammt aus Modellausgabe."""
    treffer = _DOKUMENT.fullmatch(dokument)
    name = treffer.group(2) if treffer else ""
    if not treffer or treffer.group(1) != _QUELLE[art] or ".." in name or name.endswith((".", ".lock")):
        msg = f"Dokument {dokument!r} passt nicht zu art={art} (erwartet docs/superpowers/{_QUELLE[art]}/<name>.md)"
        raise EingabeError(msg)
    return name


def branch_name(art: Art, dokument: str) -> str:
    """Branch fuer das Vorhaben: `stand/plan-<spec ohne .md>` oder `stand/bau-<plan ohne .md>`."""
    return f"stand/{art}-{_dokument_name(art, dokument)}"


def pr_titel(art: Art, dokument: str) -> str:
    """Titel des PR und der Commit-Nachricht als Conventional Commit."""
    name = _dokument_name(art, dokument)
    return f"docs: Plan zu {name}" if art == "plan" else f"feat: {name} umsetzen"


def pr_text(art: Art, dokument: str) -> str:
    """Beschreibung des PR."""
    _dokument_name(art, dokument)  # wirft bei einem Dokument, das nicht zur Art passt
    was = "Plan zur freigegebenen Spec" if art == "plan" else "Umsetzung des freigegebenen Plans"
    return (
        f"Automatisch erzeugt von der Stand-Aktion ({was}).\n\n"
        f"Quelle: `{dokument}`\n\n"
        "Die Patch-Pruefung (Pfade, Symlinks, Binaerdateien, Koepfe) ist vor dem Anwenden und am Ergebnis "
        "bestanden. Bitte wie jeden PR pruefen; der Status von Spec und Plan steht in deren Kopf und wird "
        "nicht automatisch geaendert.\n"
    )


def pruefe_sops_datei(pfad: str) -> str:
    """Stellt sicher, dass die sops-Datei ein sauberer relativer Pfad im Checkout ist."""
    teile = pfad.split("/")
    if (
        not pfad
        or pfad.startswith("/")
        or "\\" in pfad
        or not pfad.isprintable()
        or any(t in {"", ".", ".."} for t in teile)
    ):
        msg = "sops-datei muss ein relativer Pfad ohne .. im Checkout sein"
        raise EingabeError(msg)
    return pfad


def ist_belegt(*, branch_vorhanden: bool, offene_prs: int) -> bool:
    """Ein Vorhaben ist belegt, wenn sein Branch existiert oder ein PR dafuer offen ist.

    Gemergte oder geschlossene PRs zaehlen nicht; deren Stand steht im Kopf des Dokuments.
    """
    if offene_prs < 0:
        msg = f"offene_prs darf nicht negativ sein: {offene_prs}"
        raise ValueError(msg)
    return branch_vorhanden or offene_prs > 0


# --- App-Zugang ---


def _ohne_anfuehrungszeichen(roh: str) -> str:
    wert = roh.strip()
    if len(wert) > 1 and wert[0] == wert[-1] and wert[0] in "\"'":
        wert = wert[1:-1].strip()
    return wert


def normalisiere_app_id(roh: str) -> str:
    """Die App-ID ist eine Zahl; alles andere ist ein Fehler (ohne den Wert zu nennen)."""
    wert = _ohne_anfuehrungszeichen(roh)
    if not (wert.isascii() and wert.isdigit()):
        msg = "STAND_APP_ID ist keine Zahl"
        raise ZugangError(msg)
    return wert


def normalisiere_app_key(roh: str) -> str:
    r"""Bringt den Schluessel in die Form, die `create-github-app-token` erwartet: PEM in einer Zeile mit `\n`.

    Akzeptiert rohes PEM (mit echten oder maskierten Zeilenumbruechen, auch in Anfuehrungszeichen, wie sops sie
    liefert) und als Rueckfall base64 eines PEM. Fehlermeldungen nennen nur den Namen.
    """
    wert = _ohne_anfuehrungszeichen(roh)
    if not _PEM_ANFANG.search(wert):
        try:
            wert = base64.b64decode("".join(wert.split()), validate=True).decode("utf-8").strip()
        except (binascii.Error, ValueError):
            wert = ""
    if not (_PEM_ANFANG.search(wert) and _PEM_ENDE.search(wert)):
        msg = "STAND_APP_KEY ist weder ein PEM-Schluessel noch base64 davon"
        raise ZugangError(msg)
    teile = _ZEILENUMBRUCH.split(wert)
    if not _PEM_ANFANG.fullmatch(teile[0].strip()):
        teile = _zeilen_wiederherstellen(wert)
    return "\\n".join(teile)


def _zeilen_wiederherstellen(wert: str) -> list[str]:
    """PEM, dem beim Ablegen alle Zeilenumbrueche fehlen (Kopf, Koerper und Fuss in einer Zeile): neu umbrechen.

    Ohne die Umbrueche liest Node den Schluessel nicht (DECODER routines::unsupported).
    """
    treffer = re.fullmatch(
        r"\s*(-----BEGIN [A-Z ]*PRIVATE KEY-----)(.*?)(-----END [A-Z ]*PRIVATE KEY-----)\s*", wert, flags=re.DOTALL
    )
    koerper = re.sub(r"\s+|\\n", "", treffer.group(2)) if treffer else ""
    if not (treffer and re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", koerper)):
        msg = "STAND_APP_KEY ist weder ein PEM-Schluessel noch base64 davon"
        raise ZugangError(msg)
    zeilen = [koerper[i : i + _PEM_ZEILENLAENGE] for i in range(0, len(koerper), _PEM_ZEILENLAENGE)]
    return [treffer.group(1), *zeilen, treffer.group(3)]


def maskier_werte(*rohwerte: str) -> list[str]:
    """Alles, was `::add-mask::` bekommen muss: jeder Wert ganz und jede Zeile davon (GitHub maskiert je Zeile)."""
    gefunden: dict[str, None] = {}
    for roh in rohwerte:
        kandidaten = [roh, roh.strip(), _ohne_anfuehrungszeichen(roh)]
        kandidaten += [teil.strip().strip("\"'") for teil in _ZEILENUMBRUCH.split(roh)]
        for kandidat in kandidaten:
            if len(kandidat) >= _MASKE_MINDESTLAENGE and "\n" not in kandidat and "\r" not in kandidat:
                gefunden[kandidat] = None
    return list(gefunden)


def sops_url(version: str) -> str:
    """Download-URL der Linux-amd64-Binary einer sops-Version."""
    if not re.fullmatch(r"v\d+\.\d+\.\d+", version):
        msg = f"sops-Version {version!r} ist ungueltig"
        raise EingabeError(msg)
    return f"https://github.com/getsops/sops/releases/download/{version}/sops-{version}.linux.amd64"


def lade_sops(url: str, sha256: str, ziel: Path) -> Path:
    """Laedt sops in den Speicher, prueft SHA256 und legt die Datei erst danach (ausfuehrbar) an."""
    with urllib.request.urlopen(url, timeout=60) as antwort:
        daten = antwort.read(_SOPS_MAX_BYTES + 1)
    if len(daten) > _SOPS_MAX_BYTES or not hmac.compare_digest(hashlib.sha256(daten).hexdigest(), sha256.lower()):
        msg = "SHA256 der sops-Binary stimmt nicht mit dem Pin ueberein; nichts wurde angelegt"
        raise ZugangError(msg)
    ziel.parent.mkdir(parents=True, exist_ok=True)
    zwischen = ziel.with_name(ziel.name + ".neu")
    zwischen.unlink(missing_ok=True)
    kennung = os.open(zwischen, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(kennung, "wb") as datei:
        datei.write(daten)
    zwischen.chmod(0o700)
    zwischen.replace(ziel)
    return ziel


def entschluessele(sops: Path, datei: Path, name: AppName, age_key: Path) -> str:
    """Entschluesselt die Datei fuer genau einen Schluessel; nur dessen Wert wird ausgegeben.

    sops entschluesselt dabei intern die ganze Datei, um das MAC zu pruefen; die uebrigen Werte verlassen den
    sops-Prozess aber nie.
    """
    if not age_key.is_file() or not os.access(age_key, os.R_OK):
        msg = f"age-Schluesseldatei fuer {name} nicht lesbar"
        raise ZugangError(msg)
    umgebung = {"PATH": os.environ.get("PATH", ""), "SOPS_AGE_KEY_FILE": str(age_key)}
    lauf = subprocess.run(
        [str(sops), "decrypt", "--extract", f'["{name}"]', "--input-type", "dotenv", str(datei)],
        check=False,
        capture_output=True,
        env=umgebung,
        timeout=60,
    )
    if lauf.returncode != 0 or not lauf.stdout.strip():
        msg = f"sops konnte {name} nicht entschluesseln (Exit {lauf.returncode})"
        raise ZugangError(msg)
    return lauf.stdout.decode("utf-8")


# --- Patch pruefen ---


def _ist_plan_datei(pfad: str) -> bool:
    treffer = _DOKUMENT.fullmatch(pfad)
    return bool(treffer) and treffer is not None and treffer.group(1) == "plans"


def _pruefe_plan(aenderungen: list[Dateiaenderung]) -> list[Verstoss]:
    """Ein Plan-Lauf legt genau eine neue Plan-Datei an und sonst nichts."""
    gefunden: list[Verstoss] = []
    angelegt = False
    for a in aenderungen:
        ok = a.art == "neu" and len(a.pfade) == 1 and _ist_plan_datei(a.pfade[0]) and not angelegt
        angelegt = angelegt or ok
        if not ok:
            gefunden.append(Verstoss(pfad=a.pfade[0] if a.pfade else GESAMT, grund="verbotener_pfad"))
    return gefunden


def _pruefe_bau(aenderungen: list[Dateiaenderung]) -> list[Verstoss]:
    """Ein Bau-Lauf darf keine Spec und keinen Plan anlegen, loeschen, umbenennen oder kopieren."""
    return [
        Verstoss(pfad=next(p for p in a.pfade if ist_dokument(p)), grund="verbotener_pfad")
        for a in aenderungen
        if a.art != "geaendert" and any(ist_dokument(p) for p in a.pfade)
    ]


def pruefe_art(patch: str, art: Art) -> list[Verstoss]:
    """Regeln, die von der Art des Laufs abhaengen.

    Nur Menschen setzen den Status einer Spec oder eines Plans: `plan` darf genau eine neue Plan-Datei liefern,
    `bau` keine Spec und keinen Plan neu anlegen, loeschen, umbenennen oder kopieren (Inhalte bestehender Plaene
    ausserhalb des Kopfes darf er aendern; den Kopf schuetzt `patch_pruefen.pruefe`).
    """
    aenderungen = dateiaenderungen(patch)
    return _pruefe_plan(aenderungen) if art == "plan" else _pruefe_bau(aenderungen)


def pruefe_datei(patch: Path, art: Art | None = None) -> list[Verstoss]:
    """Prueft eine Patch-Datei (mit den Regeln der Art, falls angegeben); zu grosse werden nicht gelesen."""
    groesse = patch.stat().st_size
    if groesse > MAX_PATCH_BYTES:
        return pruefe("", groesse)
    text = patch.read_bytes().decode("utf-8", "surrogateescape")
    verstoesse = pruefe(text, groesse)
    if art is not None:
        verstoesse += pruefe_art(text, art)
    return list(dict.fromkeys(verstoesse))


def _code(text: str) -> str:
    """Setzt unvertrauten Text in einen Markdown-Codeabschnitt, den er nicht verlassen kann."""
    sauber = "".join(c if c.isprintable() else f"\\x{ord(c):02x}" for c in text)[:_CODE_MAX]
    laengste = max((len(m) for m in re.findall(r"`+", sauber)), default=0)
    zaun = "`" * (laengste + 1)
    rand = " " if sauber.startswith("`") or sauber.endswith("`") else ""
    return f"{zaun}{rand}{sauber}{rand}{zaun}"


def zusammenfassung(verstoesse: list[Verstoss], quelle: str) -> str:
    """Markdown fuer das Step-Summary."""
    if not verstoesse:
        return f"## Patch-Pruefung bestanden ({quelle})\n"
    zeilen = [f"## Patch-Pruefung: abgelehnt ({quelle})", ""]
    zeilen += [f"- {_code(v.pfad)}: `{v.grund}`, {_GRUND_TEXT[v.grund]}" for v in verstoesse]
    return "\n".join(zeilen) + "\n"


# --- Ausgabe an den Runner ---


def _anhaengen(umgebungsvariable: str, text: str) -> bool:
    ziel = os.environ.get(umgebungsvariable)
    if not ziel:
        return False
    with Path(ziel).open("a", encoding="utf-8") as datei:
        datei.write(text)
    return True


def _output(name: str, wert: str) -> None:
    if "\n" in wert or "\r" in wert:
        msg = f"Output {name} darf keinen Zeilenumbruch enthalten"
        raise ValueError(msg)
    _anhaengen("GITHUB_OUTPUT", f"{name}={wert}\n")


def _summary(text: str) -> None:
    if not _anhaengen("GITHUB_STEP_SUMMARY", text):
        print(text)


def _fehler(text: str) -> int:
    print(f"::error title=Stand-Veroeffentlichung::{re.sub(r'[\r\n]', ' ', text)}")
    return 1


# --- Unterbefehle ---


def _befehl_eingaben() -> int:
    try:
        eingabe = Eingabe.model_validate(
            {
                "art": os.environ["STAND_ART"],
                "dokument": os.environ["STAND_DOKUMENT"],
                "sops_datei": os.environ["STAND_SOPS_DATEI"],
            }
        )
        pruefe_sops_datei(eingabe.sops_datei)
        branch = branch_name(eingabe.art, eingabe.dokument)
        titel = pr_titel(eingabe.art, eingabe.dokument)
    except ValidationError:
        return _fehler("art muss plan oder bau sein")
    except EingabeError as fehler:
        return _fehler(str(fehler))
    _output("branch", branch)
    _output("titel", titel)
    return 0


def _befehl_pr_text(ziel: Path) -> int:
    try:
        eingabe = Eingabe.model_validate(
            {"art": os.environ["STAND_ART"], "dokument": os.environ["STAND_DOKUMENT"], "sops_datei": "-"}
        )
        text = pr_text(eingabe.art, eingabe.dokument)
    except (ValidationError, EingabeError):
        return _fehler("art oder dokument ungueltig")
    ziel.write_text(text, encoding="utf-8")
    return 0


def _befehl_lade_sops() -> int:
    if sys.platform != "linux" or platform.machine().lower() not in {"x86_64", "amd64"}:
        return _fehler("der sops-Pin gilt nur fuer linux/amd64")
    ziel = Path(os.environ["RUNNER_TEMP"]) / "stand-publish" / "bin" / "sops"
    try:
        lade_sops(sops_url(os.environ["SOPS_VERSION"]), os.environ["SOPS_SHA256"], ziel)
    except (ZugangError, EingabeError, OSError) as fehler:
        return _fehler(str(fehler))
    _output("sops", str(ziel))
    print(f"sops {os.environ['SOPS_VERSION']} geladen, SHA256 geprueft")
    return 0


def _zugang_laden(sops: Path, datei: Path, age_key: Path) -> tuple[str, str]:
    """Entschluesselt App-ID und Schluessel, maskiert sie und gibt sie aufbereitet zurueck."""
    id_roh = entschluessele(sops, datei, "STAND_APP_ID", age_key)
    key_roh = entschluessele(sops, datei, "STAND_APP_KEY", age_key)
    # Maskieren, bevor der Wert weiterverarbeitet oder irgendwohin geschrieben wird.
    for wert in maskier_werte(id_roh, key_roh):
        print(f"::add-mask::{wert}", flush=True)
    app_id, app_key = normalisiere_app_id(id_roh), normalisiere_app_key(key_roh)
    for wert in maskier_werte(app_id, app_key):
        print(f"::add-mask::{wert}", flush=True)
    return app_id, app_key


def _befehl_zugang() -> int:
    sops, age_key = Path(os.environ["SOPS_BIN"]), Path(os.environ["STAND_AGE_KEY_DATEI"])
    try:
        datei = Path(pruefe_sops_datei(os.environ["STAND_SOPS_DATEI"])).resolve()
        if not datei.is_relative_to(Path.cwd().resolve()) or not datei.is_file():
            return _fehler("sops-datei liegt nicht im Checkout oder fehlt")
        app_id, app_key = _zugang_laden(sops, datei, age_key)
    except (ZugangError, EingabeError) as fehler:
        return _fehler(str(fehler))
    if not _anhaengen("GITHUB_ENV", f"STAND_APP_ID={app_id}\nSTAND_APP_KEY={app_key}\n"):
        return _fehler("GITHUB_ENV fehlt")
    print(f"STAND_APP_ID und STAND_APP_KEY ({len(app_key)} Zeichen) maskiert in die Job-Umgebung gelegt")
    return 0


def _befehl_pruefen(patch: Path, quelle: str, art: Art | None) -> int:
    try:
        verstoesse = pruefe_datei(patch, art)
    except OSError:
        return _fehler("Patch-Datei nicht lesbar")
    _summary(zusammenfassung(verstoesse, quelle))
    if verstoesse:
        gruende = ", ".join(dict.fromkeys(v.grund for v in verstoesse))
        return _fehler(f"Patch abgelehnt ({quelle}): {gruende}")
    print(f"Patch-Pruefung bestanden ({quelle})")
    return 0


def _befehl_belegt(*, branch_vorhanden: bool, offene_prs: int) -> int:
    belegt = ist_belegt(branch_vorhanden=branch_vorhanden, offene_prs=offene_prs)
    _output("belegt", "true" if belegt else "false")
    if belegt:
        _output("aktion", "belegt")
        _summary("## Stand-Veroeffentlichung\n\nBranch oder offener PR besteht schon: `aktion: belegt`.\n")
    return 0


def main(argv: list[str] | None = None) -> int:
    """Einstieg fuer `action.yml`: ein Unterbefehl je Schritt, Exit 1 bei jedem Fehler."""
    parser = argparse.ArgumentParser(prog="veroeffentlichen")
    unter = parser.add_subparsers(dest="befehl", required=True)
    unter.add_parser("eingaben")
    unter.add_parser("lade-sops")
    unter.add_parser("zugang")
    pruefen = unter.add_parser("pruefen")
    pruefen.add_argument("--patch", type=Path, required=True)
    pruefen.add_argument("--quelle", default="eingereicht")
    pruefen.add_argument("--art", choices=get_args(Art))
    text = unter.add_parser("pr-text")
    text.add_argument("--datei", type=Path, required=True)
    belegt = unter.add_parser("belegt")
    belegt.add_argument("--branch-vorhanden", choices=("true", "false"), required=True)
    belegt.add_argument("--offene-prs", type=int, required=True)
    args = parser.parse_args(argv)
    if args.befehl == "eingaben":
        return _befehl_eingaben()
    if args.befehl == "lade-sops":
        return _befehl_lade_sops()
    if args.befehl == "zugang":
        return _befehl_zugang()
    if args.befehl == "pruefen":
        return _befehl_pruefen(args.patch, args.quelle, args.art)
    if args.befehl == "pr-text":
        return _befehl_pr_text(args.datei)
    return _befehl_belegt(branch_vorhanden=args.branch_vorhanden == "true", offene_prs=args.offene_prs)


if __name__ == "__main__":
    sys.exit(main())
