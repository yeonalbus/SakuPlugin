#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
SakuGame 引擎静态指纹存档探测插件（save_detectors）
支持 stdin 1 行 JSON -> stdout 末行 JSON，或命令行 --dir <path> 本地调试。
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import sys
from typing import Any


IGNORE_DIRS = {
    "sakualter",
    "sakumeta",
    "$recycle.bin",
    "#recycle",
    "@eadir",
}
ARCHIVE_EXTS = {".zip", ".rar", ".7z", ".001", ".z01", ".part1"}
WIN_ILLEGAL_CHARS = set('<>:"/\\|?*')


def default_known_folders() -> dict[str, str]:
    user = os.environ.get("USERPROFILE", "")
    public = os.environ.get("PUBLIC", r"C:\Users\Public")
    return {
        "Roaming": os.environ.get("APPDATA") or (str(Path(user) / "AppData" / "Roaming") if user else ""),
        "Local": os.environ.get("LOCALAPPDATA") or (str(Path(user) / "AppData" / "Local") if user else ""),
        "LocalLow": str(Path(user) / "AppData" / "LocalLow") if user else "",
        "Documents": str(Path(user) / "Documents") if user else "",
        "SavedGames": str(Path(user) / "Saved Games") if user else "",
        "PublicDocuments": str(Path(public) / "Documents") if public else "",
    }


def sanitize_unity_segment(name: str) -> str:
    # Unity 在 Windows 创建 LocalLow 目录时会将非法字符及末尾空格/点号替换为下划线或裁剪
    cleaned = "".join("_" if ch in WIN_ILLEGAL_CHARS or ord(ch) < 32 else ch for ch in name)
    cleaned = cleaned.strip()
    if cleaned.endswith("."):
        cleaned = cleaned[:-1] + "_"
    return cleaned


def list_entries(p: Path) -> list[os.DirEntry[str]]:
    try:
        return list(os.scandir(p))
    except OSError:
        return []


def unwrap_single_subdir(vdir: Path) -> Path:
    entries = list_entries(vdir)
    if not entries:
        return vdir
    files_lc = [e.name.lower() for e in entries if e.is_file()]
    dirs = [e for e in entries if e.is_dir() and e.name.lower() not in IGNORE_DIRS]
    has_exe = any(f.endswith(".exe") for f in files_lc)
    has_arch = any(Path(f).suffix.lower() in ARCHIVE_EXTS for f in files_lc)
    if not has_exe and not has_arch and len(dirs) == 1:
        sub = Path(dirs[0].path)
        if list_entries(sub):
            return sub
    return vdir


def make_candidate(
    root_label: str,
    root_base: Path,
    rel_parts: list[str],
    reason: str,
) -> dict[str, Any]:
    rel_path = "\\".join(rel_parts)
    full_path = root_base.joinpath(*rel_parts)
    return {
        "root_label": root_label,
        "top_dir": rel_parts[0] if rel_parts else "",
        "rel_path": rel_path,
        "full_path": str(full_path),
        "exists": full_path.is_dir(),
        "reason": reason,
    }


def read_json_file(path: Path) -> dict[str, Any] | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
        return data if isinstance(data, dict) else None
    except (OSError, json.JSONDecodeError):
        return None


def dedupe_candidates(cands: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: set[str] = set()
    out: list[dict[str, Any]] = []
    for c in cands:
        key = c["full_path"].lower()
        if key in seen:
            continue
        seen.add(key)
        out.append(c)
    return out


def detect(req: dict[str, Any]) -> dict[str, Any]:
    raw_dir = str(req.get("version_dir") or "").strip()
    if not raw_dir:
        return {"engine": None, "save_in_game_dir": False, "candidates": []}

    vdir = unwrap_single_subdir(Path(raw_dir))
    if not vdir.is_dir():
        return {"engine": None, "save_in_game_dir": False, "candidates": []}

    kf = default_known_folders()
    for k, v in (req.get("known_folders") or {}).items():
        if v:
            kf[str(k)] = str(v)

    entries = list_entries(vdir)
    names_lc = {e.name.lower(): e for e in entries}
    files_lc = [e.name.lower() for e in entries if e.is_file()]
    dirs_lc = {e.name.lower(): Path(e.path) for e in entries if e.is_dir() and e.name.lower() not in IGNORE_DIRS}

    candidates: list[dict[str, Any]] = []
    engine: str | None = None
    save_in_game_dir = False

    # 1. Unity: *_Data/app.info
    data_dirs = [Path(e.path) for e in entries if e.is_dir() and e.name.lower().endswith("_data")]
    is_unity = "unityplayer.dll" in names_lc or any(
        (d / "app.info").is_file() or (d / "globalgamemanagers").is_file() or (d / "data.unity3d").is_file()
        for d in data_dirs
    )
    if is_unity:
        engine = "Unity"
        locallow = kf.get("LocalLow")
        if locallow:
            ll_base = Path(locallow)
            for d in data_dirs:
                ai = d / "app.info"
                if not ai.is_file():
                    continue
                try:
                    lines = [ln.strip() for ln in ai.read_text(encoding="utf-8", errors="ignore").splitlines() if ln.strip()]
                except OSError:
                    lines = []
                if len(lines) >= 2:
                    c_raw, p_raw = lines[0], lines[1]
                    c_san, p_san = sanitize_unity_segment(c_raw), sanitize_unity_segment(p_raw)
                    for comp, prod in [(c_raw, p_raw), (c_san, p_san), (c_raw, p_san), (c_san, p_raw)]:
                        if comp and prod:
                            candidates.append(
                                make_candidate("LocalLow", ll_base, [comp, prod], "Unity app.info")
                            )
                break
        if "save" in dirs_lc or "savedata" in dirs_lc:
            save_in_game_dir = True
        return {
            "engine": engine,
            "save_in_game_dir": save_in_game_dir,
            "candidates": dedupe_candidates(candidates),
        }

    # 2. Unreal Engine: Engine/Binaries
    if "engine" in dirs_lc and (vdir / "Engine" / "Binaries").is_dir():
        engine = "Unreal Engine"
        local = kf.get("Local")
        proj_dirs = [name for name in dirs_lc if name != "engine"]
        for p_lc in proj_dirs:
            p_name = dirs_lc[p_lc].name
            if (dirs_lc[p_lc] / "Saved" / "SaveGames").is_dir():
                save_in_game_dir = True
            if local:
                candidates.append(
                    make_candidate("Local", Path(local), [p_name, "Saved", "SaveGames"], "Unreal Engine")
                )
        return {
            "engine": engine,
            "save_in_game_dir": save_in_game_dir,
            "candidates": dedupe_candidates(candidates),
        }

    # 3. RPG Maker MV / MZ / TyranoBuilder / Electron / NW.js
    is_rm_mv = (vdir / "www" / "js" / "rpg_core.js").is_file() or (vdir / "js" / "rpg_core.js").is_file()
    is_rm_mz = (vdir / "js" / "rmmz_core.js").is_file() or (vdir / "www" / "js" / "rmmz_core.js").is_file()
    is_tyrano = "tyrano" in dirs_lc or (vdir / "resources" / "app" / "tyrano").is_dir()
    is_electron = (vdir / "resources" / "app.asar").is_file() or (vdir / "resources" / "app").is_dir() or "electron.exe" in names_lc
    is_nw = "nw.dll" in names_lc or "nw.exe" in names_lc

    if is_rm_mv or is_rm_mz or is_tyrano or is_electron or is_nw:
        if is_rm_mv:
            engine = "RPG Maker MV"
        elif is_rm_mz:
            engine = "RPG Maker MZ"
        elif is_tyrano:
            engine = "TyranoBuilder"
        elif is_electron:
            engine = "Electron"
        else:
            engine = "NW.js"

        pkg_paths = [
            vdir / "package.json",
            vdir / "www" / "package.json",
            vdir / "resources" / "app" / "package.json",
        ]
        app_names: list[str] = []
        for pp in pkg_paths:
            if pp.is_file():
                pkg = read_json_file(pp)
                if pkg:
                    for key in ("productName", "name"):
                        val = str(pkg.get(key) or "").strip()
                        if val and val not in app_names:
                            app_names.append(val)

        for aname in app_names:
            if kf.get("Roaming"):
                candidates.append(make_candidate("Roaming", Path(kf["Roaming"]), [aname], f"{engine} package.json"))
            if kf.get("Local"):
                candidates.append(make_candidate("Local", Path(kf["Local"]), [aname], f"{engine} package.json"))

        if is_rm_mv or is_rm_mz or is_tyrano:
            if (vdir / "www" / "save").is_dir() or "save" in dirs_lc or is_rm_mv or is_rm_mz:
                save_in_game_dir = True

        return {
            "engine": engine,
            "save_in_game_dir": save_in_game_dir,
            "candidates": dedupe_candidates(candidates),
        }

    # 4. RPG Maker XP / VX / VXAce / 2000 / 2003
    if any(f.startswith("rgss") and f.endswith(".dll") for f in files_lc) or any(".rgss" in f for f in files_lc):
        return {"engine": "RPG Maker (XP/VX/VXAce)", "save_in_game_dir": True, "candidates": []}
    if "rpg_rt.exe" in names_lc or "rpg_rt.ldb" in names_lc:
        return {"engine": "RPG Maker (2000/2003)", "save_in_game_dir": True, "candidates": []}

    # 5. Ren'Py
    if "renpy" in dirs_lc and "game" in dirs_lc:
        engine = "Ren'Py"
        roaming = kf.get("Roaming")
        save_dir_name = None
        for rpy in dirs_lc["game"].glob("*.rpy"):
            try:
                text = rpy.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            m = re.search(r'config\.save_directory\s*=\s*["\']([^"\']+)["\']', text)
            if m:
                save_dir_name = m.group(1).strip()
                break
        if roaming and save_dir_name:
            candidates.append(make_candidate("Roaming", Path(roaming), ["RenPy", save_dir_name], "Ren'Py save_directory"))
        return {"engine": engine, "save_in_game_dir": False, "candidates": dedupe_candidates(candidates)}

    # 6. Godot
    if any(f.endswith(".pck") for f in files_lc) or "project.godot" in names_lc:
        engine = "Godot"
        roaming = kf.get("Roaming")
        proj_godot = vdir / "project.godot"
        gname = str(req.get("game_name") or "").strip()
        if proj_godot.is_file():
            try:
                text = proj_godot.read_text(encoding="utf-8", errors="ignore")
                m = re.search(r'config/name\s*=\s*"([^"]+)"', text)
                if m:
                    gname = m.group(1).strip()
            except OSError:
                pass
        if roaming and gname:
            candidates.append(make_candidate("Roaming", Path(roaming), ["Godot", "app_userdata", gname], "Godot"))
        return {"engine": engine, "save_in_game_dir": False, "candidates": dedupe_candidates(candidates)}

    # 7. AliceSoft
    if any(f.endswith((".ain", ".afa", ".ald")) for f in files_lc) or "system40.ini" in names_lc or "alicestart.ini" in names_lc:
        engine = "AliceSoft"
        docs = kf.get("Documents")
        gname = str(req.get("game_name") or "").strip()
        if docs and gname:
            candidates.append(make_candidate("Documents", Path(docs), ["AliceSoft", gname], "AliceSoft"))
        if "savedata" in dirs_lc or "save" in dirs_lc:
            save_in_game_dir = True
        return {"engine": engine, "save_in_game_dir": save_in_game_dir, "candidates": dedupe_candidates(candidates)}

    # 8. KiriKiri / Wolf RPG / 兜底本体 save 目录
    if any(f.endswith(".xp3") for f in files_lc):
        engine = "KiriKiri"
    elif any(f.endswith(".wolf") for f in files_lc) or (vdir / "Data" / "BasicData").is_dir():
        engine = "Wolf RPG Editor"

    if "save" in dirs_lc or "savedata" in dirs_lc or "存档" in dirs_lc:
        save_in_game_dir = True

    return {
        "engine": engine,
        "save_in_game_dir": save_in_game_dir,
        "candidates": dedupe_candidates(candidates),
    }


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(description="SakuGame 通用引擎存档探测插件")
    parser.add_argument("--dir", help="本地调试：直接指定版本目录路径")
    args = parser.parse_args()

    if args.dir:
        res = detect({"action": "detect", "version_dir": args.dir})
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0

    line = sys.stdin.readline().strip()
    if not line:
        print(json.dumps({"engine": None, "save_in_game_dir": False, "candidates": []}))
        return 0
    req = json.loads(line)
    res = detect(req)
    print(json.dumps(res, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
