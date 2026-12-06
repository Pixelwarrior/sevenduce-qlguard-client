"""Exercise the menu-asset fallback without starting the game.

Run from a VS developer shell (cl) or a system with cc:
    python tests/ui_asset_fallback_regression.py [--pak00 path/to/pak00.pk3]
"""

from pathlib import Path
import argparse
import os
import re
import shutil
import subprocess
import tempfile
import zipfile


root = Path(__file__).resolve().parents[1]
ui_main = (root / "code" / "ui" / "ui_main.c").read_text()
ui_home = (root / "code" / "ui" / "ui_home.c").read_text()
qlguard_main = (root / "ui" / "qlguard" / "main.menu").read_text()
qlguard_demo = (root / "ui" / "qlguard" / "demo.menu").read_text()
make_bin_pk3 = (root / "code" / "tools" / "Make-BinPk3.ps1").read_text()
makefile = (root / "Makefile").read_text()


def extract_function(signature):
    begin = ui_main.index(signature)
    end = ui_main.index("\n}", begin) + 2
    return ui_main[begin:end]


file_exists = extract_function("static qboolean UI_FileExists(")
menu_file = extract_function("static const char* UI_MenuFile(")

assert '#define HM_OWN_BACKGROUND "ui/assets/backscreen_smoke.jpg"' in ui_home
assert re.search(
    r'if\s*\(UI_FileExists\("ui/ioql/ingame_admin\.menu"\)\)\s*\{\s*'
    r'Menus_Extend\("ui/ioql/ingame_admin\.menu"\);',
    ui_main,
)
assert re.search(
    r'!Menus_FindByName\("settings_ingame"\)\s*&&\s*'
    r'UI_FileExists\("ui/ioql/settings_ingame\.menu"\)',
    ui_main,
)
assert 'Menus_ActivateByName(inMatch ? "ingame_options" : "main_options")' in ui_main


def menu_inventory(source):
    starts = list(re.finditer(r"\bmenuDef\s*\{", source))
    inventory = {}
    for index, match in enumerate(starts):
        chunk = source[match.start() : starts[index + 1].start() if index + 1 < len(starts) else len(source)]
        name = re.search(r'\bname\s+"([a-z_]+)"', chunk)
        ownerdraw = re.search(r"\bownerdraw\s+(\d+)", chunk)
        on_open = re.search(r"\bonOpen\s*\{([^}]*)\}", chunk)
        assert name and ownerdraw and on_open, chunk
        assert re.search(r"\bpopup\b", chunk), name.group(1)
        assert re.search(r"\brect\s+-2000\s+-1000\s+4640\s+2480\b", chunk), name.group(1)
        scripts = tuple(re.findall(r"\buiScript\s+([A-Za-z]+)", on_open.group(1)))
        inventory[name.group(1)] = (int(ownerdraw.group(1)), scripts)
    return inventory


assert menu_inventory(qlguard_main) == {
    "main": (602, ("stopRefresh", "loadGameInfo", "homeOpen")),
    "startmatch": (600, ("startMatchOpen",)),
    "settings": (601, ("settingsOpen",)),
    "settings_ingame": (601, ("settingsOpen",)),
    "training": (604, ("trainingOpen",)),
    "browser": (605, ("browserOpen",)),
    "stats": (606, ("statsOpen",)),
    "matches": (607, ("matchesOpen",)),
    "legal": (608, ("legalOpen",)),
    "hudeditor": (609, ("hudEditorOpen",)),
}
assert menu_inventory(qlguard_demo) == {"demo": (603, ("replaysOpen",))}
for required_asset_setting in (
    'font "fonts/font" 16',
    'smallFont "fonts/smallfont" 12',
    'bigFont "fonts/bigfont" 20',
    'cursor "ui/assets/3_cursor3"',
    'gradientBar "ui/assets/gradientbar2.tga"',
    'itemFocusSound "sound/misc/menu2.wav"',
    "fadeClamp 1.0",
    "fadeCycle 1",
    "fadeAmount 0.1",
    "shadowColor 0.1 0.1 0.1 0.25",
):
    assert required_asset_setting in qlguard_main
for shell in (qlguard_main, qlguard_demo):
    assert not re.search(r"(?m)^\s*(?:background|text)\b", shell)
    assert "webui/" not in shell
assert all(path.suffix == ".menu" for path in (root / "ui" / "qlguard").rglob("*") if path.is_file())

assert '"ui\\qlguard"' in make_bin_pk3
assert '"ui/qlguard/$relative"' in make_bin_pk3
assert re.search(r"IOBIN_MENU_FILES\s*=.*?ui/qlguard/main\.menu.*?ui/qlguard/demo\.menu", makefile, re.S)

program = r'''
#include <ctype.h>
#include <stdio.h>
#include <string.h>

typedef int qboolean;
typedef int fileHandle_t;

#define FS_READ 0
#define ARRAY_LEN(x) (sizeof(x) / sizeof((x)[0]))

static int available;
static int zero_length;
static int opened;
static int closed;

static int Q_stricmp(const char* a, const char* b) {
    while (*a && *b) {
        int ca = tolower((unsigned char)*a++);
        int cb = tolower((unsigned char)*b++);
        if (ca != cb) {
            return ca - cb;
        }
    }
    return (unsigned char)*a - (unsigned char)*b;
}

static int trap_FS_FOpenFile(const char* file, fileHandle_t* handle, int mode) {
    int bit = !strcmp(file, "ui/qlguard/main.menu") ? 1 :
              !strcmp(file, "ui/qlguard/demo.menu") ? 2 :
              !strcmp(file, "ui/ioql/main.menu") ? 4 :
              !strcmp(file, "ui/ioql/demo.menu") ? 8 : 0;
    (void)mode;
    if (bit && (available & bit)) {
        *handle = bit;
        opened++;
        return (zero_length & bit) ? 0 : 100;
    }
    *handle = 0;
    return -1;
}

static void trap_FS_FCloseFile(fileHandle_t handle) {
    if (handle) {
        closed++;
    }
}
''' + file_exists + "\n\n" + menu_file + r'''

static int expect(const char* file, const char* wanted) {
    const char* got = UI_MenuFile(file);
    if (strcmp(got, wanted)) {
        fprintf(stderr, "%s resolved to %s, expected %s\n", file, got, wanted);
        return 0;
    }
    return 1;
}

int main(void) {
    available = 0;
    if (!expect("ui/main.menu", "ui/main.menu")) return 1;
    if (!expect("UI/DEMO.MENU", "UI/DEMO.MENU")) return 2;

    available = 12;
    if (!expect("ui/main.menu", "ui/ioql/main.menu")) return 3;
    if (!expect("ui/demo.menu", "ui/ioql/demo.menu")) return 4;

    available = 15;
    if (!expect("ui/main.menu", "ui/qlguard/main.menu")) return 5;
    if (!expect("ui/demo.menu", "ui/qlguard/demo.menu")) return 6;

    available = 5;
    zero_length = 1;
    if (!expect("ui/main.menu", "ui/ioql/main.menu")) return 7;
    zero_length = 0;

    available = 2;
    if (!expect("ui/main.menu", "ui/main.menu")) return 8;
    if (!expect("ui/demo.menu", "ui/qlguard/demo.menu")) return 9;
    if (!opened || closed != opened) return 10;

    opened = closed = 0;
    if (!expect("ui/ingame.menu", "ui/ingame.menu")) return 11;
    if (opened || closed) return 12;
    return 0;
}
'''

compiler = shutil.which("cl") or shutil.which("cc")
if not compiler:
    raise SystemExit("Run from a VS developer shell, or install a C compiler.")

with tempfile.TemporaryDirectory(prefix="ioql-ui-fallback-") as directory:
    directory = Path(directory)
    source = directory / "ui_asset_fallback.c"
    executable = directory / ("ui_asset_fallback.exe" if os.name == "nt" else "ui_asset_fallback")
    source.write_text(program)
    if Path(compiler).stem.lower() == "cl":
        command = [
            compiler,
            "/nologo",
            "/W4",
            "/WX",
            str(source),
            "/Fe:" + str(executable),
            "/Fo:" + str(directory / "ui_asset_fallback.obj"),
        ]
    else:
        command = [compiler, "-std=c99", "-Wall", "-Wextra", "-Werror", str(source), "-o", str(executable)]
    subprocess.run(command, cwd=directory, check=True)
    subprocess.run([str(executable)], check=True)


parser = argparse.ArgumentParser(add_help=False)
parser.add_argument("--pak00", type=Path)
arguments, _ = parser.parse_known_args()
pak00 = arguments.pak00
if pak00 is None and os.environ.get("QL_PAK00"):
    pak00 = Path(os.environ["QL_PAK00"])
if pak00 is None and os.name == "nt":
    candidate = Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")) / (
        r"Steam\steamapps\common\Quake Live\baseq3\pak00.pk3"
    )
    if candidate.is_file():
        pak00 = candidate

if pak00 is not None:
    with zipfile.ZipFile(pak00) as archive:
        names = {name.replace("\\", "/").lower() for name in archive.namelist()}
    for required in ("ui/main.menu", "ui/demo.menu", "ui/assets/backscreen_smoke.jpg"):
        assert required in names, f"{required} is missing from {pak00}"
    print(f"PASS: stock menu and background assets verified in {pak00}")

print("PASS: QLGuard shells win, legacy ioql shells fall back, and stock menus remain the final fallback")
print("PASS: menu-only ownerdraw shell inventory and iobin packaging inputs verified")
