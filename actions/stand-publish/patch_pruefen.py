"""Prueft einen Patch, bevor die Veroeffentlichen-Stufe ihn anwendet.

Der Patch stammt von einem Agenten und ist nicht vertrauenswuerdig. Die Pruefung liest ihn so, wie
`git apply` ihn liest: Hunks nach den Zeilenzaehlern aus `@@`, Dateinamen aus `---`/`+++`, `rename`/`copy` und
dem `diff --git`-Kopf. Alles, was sie nicht eindeutig versteht, ist ein Verstoss (fail closed). Die Aktion
prueft deshalb zusaetzlich den Patch, den git nach dem Anwenden selbst neu erzeugt.
"""

import re
import sys
from typing import Final, Literal

from pydantic import BaseModel, ConfigDict, Field

MAX_PATCH_BYTES: Final = 2 * 1024 * 1024

Grund = Literal["verbotener_pfad", "symlink", "binaer", "kopf_geaendert", "zu_gross", "pfad_ungueltig", "leer"]

GESAMT: Final = "(gesamter Patch)"

# Komponenten, in denen nie etwas geaendert werden darf (ohne Beachtung der Gross-/Kleinschreibung, in jeder
# Tiefe): Workflows, Git-Interna, Submodul-Liste, Git-Hooks und die Hook-Konfiguration von Agenten (.claude).
# "Hooks" meint hier Git-Hooks, Hook-Runner und Agenten-Hooks (nicht jeden Ordner namens hooks, den es in
# Frontend-Code gibt).
VERBOTENE_KOMPONENTEN: Final = frozenset({".github", ".git", ".gitmodules", ".githooks", ".husky", ".claude"})
# Dateien, die Hooks einhaengen oder die Pflicht zur Review aendern.
VERBOTENE_DATEINAMEN: Final = frozenset(
    {".pre-commit-config.yaml", ".pre-commit-hooks.yaml", "lefthook.yml", "lefthook.yaml", "codeowners"}
)
# Dokumente mit Kopf (Front Matter), dessen Status nur Menschen setzen.
DOKUMENT_PRAEFIXE: Final = ("docs/superpowers/specs/", "docs/superpowers/plans/")
# Sieht ein Hunk Zeile 1 nicht, ist die Laenge des Kopfes unbekannt. Aenderungen in diesem Fenster gelten dann
# als Aenderung des Kopfes. Echte Koepfe sind vier bis sechs Zeilen lang.
KOPF_FENSTER: Final = 12

MODUS_SYMLINK: Final = "120000"
MODI_ERLAUBT: Final = frozenset({"100644", "100755"})

_HUNK_KOPF: Final = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
_INDEX_ZEILE: Final = re.compile(r"^index [0-9a-f]+\.\.[0-9a-f]+(?: (\d+))?$")
_AEHNLICHKEIT: Final = re.compile(r"^(?:dis)?similarity index \d+%$")
_MODUS_ZEILE: Final = re.compile(r"^(old mode|new mode|new file mode|deleted file mode) (\d{6})$")
_BINAER_ZEILE: Final = re.compile(r"^Binary files .* and .* differ$")
_ESCAPES: Final = {"a": 7, "b": 8, "t": 9, "n": 10, "v": 11, "f": 12, "r": 13, '"': 34, "\\": 92}
_OKTAL: Final = re.compile(r"[0-7]{3}")
_ALLE: Final = sys.maxsize
_BYTE_MAX: Final = 255


class Verstoss(BaseModel):
    """Ein Grund, den Patch abzulehnen, mit dem betroffenen Pfad."""

    model_config = ConfigDict(frozen=True)

    pfad: str
    grund: Grund


class _Zeile(BaseModel):
    art: Literal[" ", "-", "+"]
    text: str
    # Bei "+" ist alt_nr die Nummer der Altzeile, vor der eingefuegt wird.
    alt_nr: int
    neu_nr: int


class _Hunk(BaseModel):
    alt_start: int
    neu_start: int
    zeilen: list[_Zeile] = Field(default_factory=list)


class _Abschnitt(BaseModel):
    """Eine Datei im Patch (ein `diff --git`-Block)."""

    alt_pfade: list[str] = Field(default_factory=list)
    neu_pfade: list[str] = Field(default_factory=list)
    umbenannt: bool = False
    kopiert: bool = False
    alt_null: bool = False
    neu_null: bool = False
    modi: list[str] = Field(default_factory=list)
    neue_datei: bool = False
    geloescht: bool = False
    binaer: bool = False
    hunks: list[_Hunk] = Field(default_factory=list)


class _Gelesen(BaseModel):
    abschnitte: list[_Abschnitt] = Field(default_factory=list)
    fehler: str | None = None


class _PatchError(Exception):
    """Der Patch ist nicht eindeutig lesbar."""


def _entquoten(token: str) -> str | None:
    r"""Loest die C-Quotierung von git auf (`"a/t\303\274"`); None, wenn sie nicht stimmt."""
    if not (len(token) > 1 and token.startswith('"') and token.endswith('"')):
        return None
    inner = token[1:-1]
    roh = bytearray()
    i = 0
    while i < len(inner):
        zeichen = inner[i]
        if zeichen == '"':
            return None
        if zeichen != "\\":
            roh += zeichen.encode("utf-8", "surrogateescape")
            i += 1
        elif i + 1 < len(inner) and inner[i + 1] in _ESCAPES:
            roh.append(_ESCAPES[inner[i + 1]])
            i += 2
        elif _OKTAL.fullmatch(inner[i + 1 : i + 4]):
            wert = int(inner[i + 1 : i + 4], 8)
            if wert > _BYTE_MAX:
                return None
            roh.append(wert)
            i += 4
        else:
            return None
    try:
        return roh.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _name(token: str, praefix: str | None) -> str | None:
    """Pfad aus einem Namen im Patch; ohne `praefix` roh, sonst muss er mit `a/` bzw. `b/` beginnen."""
    wert = _entquoten(token) if token.startswith('"') else (None if '"' in token else token)
    if wert is None:
        return None
    if praefix is None:
        return wert
    return wert[len(praefix) :] if wert.startswith(praefix) else None


def _header_namen(rest: str) -> tuple[str, str] | None:
    """Alt- und Neuname aus `diff --git a/X b/Y`, nur wenn eindeutig.

    git quotiert Leerzeichen dort nicht, der Kopf ist bei Namen mit Leerzeichen also mehrdeutig. Bei
    Umbenennungen entscheiden dann die `rename`-Zeilen.
    """
    kandidaten: list[tuple[str, str]] = []
    for i, zeichen in enumerate(rest):
        if zeichen != " ":
            continue
        alt, neu = _name(rest[:i], "a/"), _name(rest[i + 1 :], "b/")
        if alt is not None and neu is not None:
            kandidaten.append((alt, neu))
    gleiche = [k for k in kandidaten if k[0] == k[1]]
    if len(gleiche) == 1:
        return gleiche[0]
    if not gleiche and len(kandidaten) == 1:
        return kandidaten[0]
    return None


def _datei_name(zeile: str, praefix: str) -> str | None:
    """Name aus einer `---`/`+++`-Zeile; None bei /dev/null."""
    rest = zeile[4:]
    if rest.removesuffix("\t") == "/dev/null":
        return None
    # git haengt bei Namen mit Leerzeichen ein Tab an; quotierte Namen haben keins.
    name = _name(rest if rest.startswith('"') else rest.removesuffix("\t"), praefix)
    if name is None:
        msg = "Dateiname in ---/+++ nicht lesbar"
        raise _PatchError(msg)
    return name


def _modus_merken(a: _Abschnitt, art: str, modus: str) -> None:
    a.modi.append(modus)
    if art == "new file mode":
        a.neue_datei = True
    elif art == "deleted file mode":
        a.geloescht = True


def _kopfzeile(a: _Abschnitt, zeile: str) -> None:
    """Wertet eine Zeile zwischen `diff --git` und dem ersten Hunk aus."""
    treffer = _MODUS_ZEILE.match(zeile)
    index = _INDEX_ZEILE.match(zeile)
    if treffer:
        _modus_merken(a, treffer.group(1), treffer.group(2))
    elif index:
        if index.group(1):
            a.modi.append(index.group(1))
    elif zeile.startswith(("rename from ", "copy from ")):
        name = _name(zeile.split(" from ", 1)[1], None)
        _hinzu(a.alt_pfade, name)
        a.umbenannt = True
        a.kopiert = a.kopiert or zeile.startswith("copy ")
    elif zeile.startswith(("rename to ", "copy to ")):
        name = _name(zeile.split(" to ", 1)[1], None)
        _hinzu(a.neu_pfade, name)
        a.umbenannt = True
        a.kopiert = a.kopiert or zeile.startswith("copy ")
    elif _AEHNLICHKEIT.match(zeile):
        return
    elif _BINAER_ZEILE.match(zeile) or zeile == "GIT binary patch":
        a.binaer = True
    else:
        msg = "unbekannte Zeile im Dateikopf"
        raise _PatchError(msg)


def _hinzu(liste: list[str], name: str | None) -> None:
    if name is None:
        msg = "Dateiname in rename/copy nicht lesbar"
        raise _PatchError(msg)
    liste.append(name)


def _lies_hunk(zeilen: list[str], start: int) -> tuple[_Hunk, int]:
    """Liest einen Hunk ab `zeilen[start]` (die `@@`-Zeile); gibt ihn und den Index danach zurueck."""
    treffer = _HUNK_KOPF.match(zeilen[start])
    if not treffer:
        msg = "Hunk-Kopf nicht lesbar"
        raise _PatchError(msg)
    alt_start, alt_n, neu_start, neu_n = (
        int(treffer.group(1)),
        int(treffer.group(2) if treffer.group(2) is not None else 1),
        int(treffer.group(3)),
        int(treffer.group(4) if treffer.group(4) is not None else 1),
    )
    hunk = _Hunk(alt_start=alt_start, neu_start=neu_start)
    alt_nr, neu_nr = alt_start, neu_start
    i = start + 1
    while alt_n > 0 or neu_n > 0:
        if i >= len(zeilen):
            msg = "Hunk endet vor der angegebenen Zeilenzahl"
            raise _PatchError(msg)
        zeile = zeilen[i]
        art = zeile[:1] or " "
        if art == "\\":
            i += 1
            continue
        if art == " " and alt_n > 0 and neu_n > 0:
            hunk.zeilen.append(_Zeile(art=" ", text=zeile[1:], alt_nr=alt_nr, neu_nr=neu_nr))
            alt_n, neu_n, alt_nr, neu_nr = alt_n - 1, neu_n - 1, alt_nr + 1, neu_nr + 1
        elif art == "-" and alt_n > 0:
            hunk.zeilen.append(_Zeile(art="-", text=zeile[1:], alt_nr=alt_nr, neu_nr=neu_nr))
            alt_n, alt_nr = alt_n - 1, alt_nr + 1
        elif art == "+" and neu_n > 0:
            hunk.zeilen.append(_Zeile(art="+", text=zeile[1:], alt_nr=alt_nr, neu_nr=neu_nr))
            neu_n, neu_nr = neu_n - 1, neu_nr + 1
        else:
            msg = "Hunk-Zeile passt nicht zu den Zeilenzaehlern"
            raise _PatchError(msg)
        i += 1
    while i < len(zeilen) and zeilen[i].startswith("\\"):
        i += 1
    return hunk, i


def _neuer_abschnitt(zeile: str) -> _Abschnitt:
    a = _Abschnitt()
    namen = _header_namen(zeile.removeprefix("diff --git "))
    if namen is not None:
        a.alt_pfade.append(namen[0])
        a.neu_pfade.append(namen[1])
    return a


def _lies_namenszeilen(a: _Abschnitt, zeilen: list[str], i: int) -> int:
    """Wertet ein `---`/`+++`-Paar bei `zeilen[i]` aus; gibt den naechsten Index zurueck."""
    if i + 1 >= len(zeilen) or not zeilen[i + 1].startswith("+++ "):
        msg = "--- ohne folgende +++-Zeile"
        raise _PatchError(msg)
    alt, neu = _datei_name(zeilen[i], "a/"), _datei_name(zeilen[i + 1], "b/")
    a.alt_null, a.neu_null = alt is None, neu is None
    if alt is not None:
        a.alt_pfade.append(alt)
    if neu is not None:
        a.neu_pfade.append(neu)
    return i + 2


def _schritt(ergebnis: _Gelesen, zeilen: list[str], i: int) -> int:
    """Wertet die Zeile bei `zeilen[i]` aus und gibt den Index der naechsten zurueck."""
    zeile = zeilen[i]
    if zeile.startswith("diff --git "):
        ergebnis.abschnitte.append(_neuer_abschnitt(zeile))
        return i + 1
    if not ergebnis.abschnitte:
        msg = "Text vor dem ersten diff --git"
        raise _PatchError(msg)
    aktuell = ergebnis.abschnitte[-1]
    if aktuell.binaer and not zeile.startswith("@@ "):
        return i + 1  # Nutzdaten eines Binaerpatches; der Abschnitt wird ohnehin abgelehnt
    if zeile.startswith("@@ "):
        hunk, danach = _lies_hunk(zeilen, i)
        aktuell.hunks.append(hunk)
        return danach
    if aktuell.hunks:
        msg = "Text nach dem letzten Hunk"
        raise _PatchError(msg)
    if zeile.startswith("--- "):
        return _lies_namenszeilen(aktuell, zeilen, i)
    _kopfzeile(aktuell, zeile)
    return i + 1


def _lies(patch: str) -> _Gelesen:
    """Zerlegt den Patch in Abschnitte; bei Unlesbarem bricht sie mit `fehler` ab (Teilergebnis bleibt)."""
    # Nur "\n" trennt Zeilen (wie bei git); splitlines() wuerde auch bei \x0b, \x0c oder U+2028 trennen.
    zeilen = patch.split("\n")
    if not zeilen[-1]:
        zeilen.pop()
    ergebnis = _Gelesen()
    i = 0
    while i < len(zeilen):
        try:
            i = _schritt(ergebnis, zeilen, i)
        except _PatchError as e:
            ergebnis.fehler = f"{e} (Zeile {i + 1})"
            break
    return ergebnis


def _pfad_problem(pfad: str) -> Literal["verbotener_pfad", "pfad_ungueltig"] | None:
    try:
        pfad.encode("utf-8")
    except UnicodeEncodeError:
        return "pfad_ungueltig"
    if not pfad or pfad.startswith("/") or "\\" in pfad or not pfad.isprintable():
        return "pfad_ungueltig"
    teile = pfad.split("/")
    if any(t in {"", ".", ".."} for t in teile):
        return "pfad_ungueltig"
    klein = [t.casefold() for t in teile]
    if any(t in VERBOTENE_KOMPONENTEN for t in klein) or klein[-1] in VERBOTENE_DATEINAMEN:
        return "verbotener_pfad"
    return None


def ist_dokument(pfad: str) -> bool:
    """Ist der Pfad eine Spec oder ein Plan (Markdown unter docs/superpowers/specs oder plans)?"""
    klein = pfad.casefold()
    return klein.endswith(".md") and klein.startswith(DOKUMENT_PRAEFIXE)


def _ist_neu(a: _Abschnitt) -> bool:
    return a.neue_datei or a.alt_null


def _ist_geloescht(a: _Abschnitt) -> bool:
    return a.geloescht or a.neu_null


def _kopf_grenze(seite: list[_Zeile], *, alt: bool) -> int | None:
    """Letzte Zeilennummer des Kopfes auf einer Seite des Hunks; None, wenn dort kein Kopf beginnt."""
    if not seite or seite[0].text.removeprefix("﻿").rstrip() != "---":
        return None
    for z in seite[1:]:
        if z.text.rstrip() == "---":
            return z.alt_nr if alt else z.neu_nr
    return _ALLE


def _hunk_beruehrt_kopf(h: _Hunk, *, alt_doc: bool, neu_doc: bool) -> bool:
    if alt_doc:
        if h.alt_start == 0:
            return True  # vor Zeile 1 eingefuegt
        grenze = _kopf_grenze([z for z in h.zeilen if z.art != "+"], alt=True) if h.alt_start == 1 else KOPF_FENSTER
        if grenze is not None and any(z.art != " " and z.alt_nr <= grenze for z in h.zeilen):
            return True
    if neu_doc and h.neu_start == 1:
        grenze = _kopf_grenze([z for z in h.zeilen if z.art != "-"], alt=False)
        return grenze is not None and any(z.art == "+" and z.neu_nr <= grenze for z in h.zeilen)
    return False


def _kopf_geaendert(a: _Abschnitt) -> bool:
    """Aendert, loescht oder ergaenzt der Abschnitt den Kopf einer bestehenden Spec oder eines Plans?

    Eine neue Datei darf ihren Kopf haben (so entsteht ein Plan; ob eine Art von Lauf sie ueberhaupt anlegen darf,
    entscheidet `veroeffentlichen.pruefe_art`). Jede Umbenennung und Kopie eines Dokuments gilt als Aenderung des
    Kopfes, auch ohne Hunk: Sie legt ein freigegebenes Dokument an oder laesst eines aus dem Report verschwinden.
    """
    if _ist_neu(a) and not a.umbenannt:
        return False
    alt_doc = any(ist_dokument(p) for p in a.alt_pfade)
    neu_doc = any(ist_dokument(p) for p in a.neu_pfade)
    if a.umbenannt and (alt_doc or neu_doc):
        return True
    if _ist_geloescht(a) and alt_doc:
        return True
    return any(_hunk_beruehrt_kopf(h, alt_doc=alt_doc, neu_doc=neu_doc) for h in a.hunks)


def _modus_verstoss(modus: str) -> Literal["symlink", "verbotener_pfad"] | None:
    if modus == MODUS_SYMLINK:
        return "symlink"
    return None if modus in MODI_ERLAUBT else "verbotener_pfad"  # u. a. 160000 (Submodul)


def _pfade_pruefen(a: _Abschnitt, anzeige: str) -> list[Verstoss]:
    pfade = list(dict.fromkeys([*a.alt_pfade, *a.neu_pfade]))
    if not pfade:
        return [Verstoss(pfad=anzeige, grund="pfad_ungueltig")]
    gefunden = [Verstoss(pfad=p, grund=g) for p in pfade if (g := _pfad_problem(p))]
    # Ohne Umbenennung heisst die Datei vor und nach dem Patch gleich; alles andere ist ein Widerspruch zwischen
    # den Quellen (Kopf, ---/+++), den nur ein gebauter Patch hat.
    if len(set(a.alt_pfade)) > 1 or len(set(a.neu_pfade)) > 1 or (not a.umbenannt and len(set(pfade)) > 1):
        gefunden.append(Verstoss(pfad=anzeige, grund="pfad_ungueltig"))
    return gefunden


def _pruefe_abschnitt(a: _Abschnitt) -> list[Verstoss]:
    anzeige = next(iter([*a.neu_pfade, *a.alt_pfade]), GESAMT)
    gefunden = _pfade_pruefen(a, anzeige)
    gefunden += [Verstoss(pfad=anzeige, grund=g) for m in a.modi if (g := _modus_verstoss(m))]
    if a.binaer:
        gefunden.append(Verstoss(pfad=anzeige, grund="binaer"))
    if _kopf_geaendert(a):
        gefunden.append(Verstoss(pfad=anzeige, grund="kopf_geaendert"))
    return gefunden


class Dateiaenderung(BaseModel):
    """Was der Patch mit einer Datei tut, fuer Regeln, die von der Art des Laufs abhaengen."""

    model_config = ConfigDict(frozen=True)

    pfade: tuple[str, ...]
    art: Literal["neu", "geloescht", "umbenannt", "kopiert", "geaendert"]


def _art(a: _Abschnitt) -> Literal["neu", "geloescht", "umbenannt", "kopiert", "geaendert"]:
    if a.kopiert:
        return "kopiert"
    if a.umbenannt:
        return "umbenannt"
    if _ist_neu(a):
        return "neu"
    return "geloescht" if _ist_geloescht(a) else "geaendert"


def dateiaenderungen(patch: str) -> list[Dateiaenderung]:
    """Die Dateien des Patches mit allen Pfaden, unter denen sie vorkommen (nur lesbare Abschnitte)."""
    return [
        Dateiaenderung(pfade=tuple(dict.fromkeys([*a.alt_pfade, *a.neu_pfade])), art=_art(a))
        for a in _lies(patch).abschnitte
    ]


def pruefe(patch: str, groesse: int) -> list[Verstoss]:
    """Gibt alle Gruende zurueck, den Patch abzulehnen; eine leere Liste heisst: unbedenklich.

    `groesse` ist die Groesse der Patch-Datei in Bytes. Ein Patch ohne Dateiabschnitt gilt als `leer`.
    """
    if max(groesse, len(patch.encode("utf-8", "surrogateescape"))) > MAX_PATCH_BYTES:
        return [Verstoss(pfad=GESAMT, grund="zu_gross")]
    gelesen = _lies(patch) if patch.strip() else _Gelesen()
    if not gelesen.abschnitte:
        return [Verstoss(pfad=GESAMT, grund="leer")]
    gefunden = [v for a in gelesen.abschnitte for v in _pruefe_abschnitt(a)]
    if gelesen.fehler:
        gefunden.append(Verstoss(pfad=f"{GESAMT}: {gelesen.fehler}", grund="pfad_ungueltig"))
    return list(dict.fromkeys(gefunden))
