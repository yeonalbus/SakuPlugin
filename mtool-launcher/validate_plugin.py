#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""SakuGame 启动器插件离线校验脚本（仅使用 Python 标准库）。

用途：发布 / 改动插件包之前自检，确认 `plugin.json` 符合
      《SakuGame 启动器插件协议 schema_version: 1》。

校验内容：
  1. 目录与文件：plugin.json、README.md 存在；plugin.json 为 UTF-8 无 BOM；
     目录内不得混入任何第三方可执行文件 / 压缩包（发布硬红线）。
  2. 顶层字段：schema_version / id / name / version / capabilities / settings_schema。
  3. settings_schema：key 唯一性、类型枚举、默认值类型、file / select 附加字段。
  4. capabilities.launchers：必填字段、cwd / monitor 枚举、ConditionalArg、
     required_config 与 settings_schema 的引用一致性。
  5. 模板占位符：仅允许 {{exe}} / {{exe_dir}} / {{version_dir}} / {{config.<key>}}，
     {{config.<key>}} 必须指向已声明的设置项；未知占位符直接报错。

用法：
  python validate_plugin.py                # 校验脚本所在目录
  python validate_plugin.py --dir <路径>   # 校验指定插件目录
  python validate_plugin.py --quiet        # 只输出问题项（隐藏 PASS）

退出码：0 = 全部通过；1 = 存在错误。
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

# --------------------------------------------------------------------------- #
# 协议常量（对应 LAUNCHER_PLUGIN_PROTOCOL.md §2 / §3 / §4）
# --------------------------------------------------------------------------- #

SUPPORTED_SCHEMA_VERSIONS = {1}

PLUGIN_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]*$")
SETTING_KEY_RE = re.compile(r"^[a-z][a-z0-9_]*$")
LAUNCHER_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]*$")
VERSION_RE = re.compile(r"^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.\-]+)?$")
PLACEHOLDER_RE = re.compile(r"\{\{([^{}]*)\}\}")
CONFIG_REF_RE = re.compile(r"^config\.[a-z][a-z0-9_]*$")

TOP_LEVEL_KEYS = {
    "schema_version", "id", "name", "version", "description",
    "capabilities", "settings_schema",
}
SETTING_TYPES = {"text", "password", "boolean", "file", "select"}
SETTING_KEYS = {
    "text": {"key", "label", "type", "default", "placeholder"},
    "password": {"key", "label", "type", "default", "placeholder"},
    "boolean": {"key", "label", "type", "default"},
    "file": {"key", "label", "type", "default", "placeholder", "file_filters"},
    "select": {"key", "label", "type", "default", "options"},
}
LAUNCHER_KEYS = {
    "id", "label", "description", "layer", "executable", "args", "cwd",
    "supported_exts", "require_game_exe", "required_config", "monitor",
}
CWD_VALUES = {"exe_dir", "tool_dir", "version_dir"}
MONITOR_MODES = {"version_dir", "none"}
MONITOR_KEYS = {"mode", "start_timeout_secs"}
SIMPLE_PLACEHOLDERS = {"exe", "target_exe", "target_args", "exe_dir", "version_dir"}
ARG_CONDITION_KEYS = {"when_set", "values"}

# 发布硬红线：禁止携带第三方工具本体 / 安装包。
FORBIDDEN_EXTS = {
    ".exe", ".dll", ".sys", ".ocx", ".cpl", ".scr", ".com", ".msi", ".drv",
    ".zip", ".7z", ".rar", ".tar", ".gz", ".cab", ".iso", ".bin",
    ".so", ".dylib",
}
BINARY_MAGICS = (b"MZ", b"\x7fELF", b"\xca\xfe\xba\xbe")
SKIP_DIRS = {"__pycache__", ".git", ".idea", ".vscode", "node_modules"}


# --------------------------------------------------------------------------- #
# 结果收集
# --------------------------------------------------------------------------- #

class Report:
    """收集 PASS / FAIL / WARN 三类检查结果。"""

    def __init__(self) -> None:
        self.rows: list[tuple[str, str, str]] = []

    def ok(self, name: str, detail: str = "") -> None:
        self.rows.append(("PASS", name, detail))

    def err(self, name: str, detail: str = "") -> None:
        self.rows.append(("FAIL", name, detail))

    def warn(self, name: str, detail: str = "") -> None:
        self.rows.append(("WARN", name, detail))

    @property
    def errors(self) -> list[tuple[str, str, str]]:
        return [row for row in self.rows if row[0] == "FAIL"]

    @property
    def warnings(self) -> list[tuple[str, str, str]]:
        return [row for row in self.rows if row[0] == "WARN"]

    def dump(self, quiet: bool) -> None:
        for level, name, detail in self.rows:
            if quiet and level == "PASS":
                continue
            line = f"[{level}] {name}"
            print(f"{line}: {detail}" if detail else line)


def _is_nonempty_str(value) -> bool:
    return isinstance(value, str) and value.strip() != ""


def _check_str_list(value, where: str, rep: Report, *, lower: bool = False) -> bool:
    """校验字符串数组；lower=True 时要求元素为小写且不含点前缀。"""
    if not isinstance(value, list):
        rep.err(where, f"应为字符串数组，实际为 {type(value).__name__}")
        return False
    ok = True
    for index, item in enumerate(value):
        slot = f"{where}[{index}]"
        if not _is_nonempty_str(item):
            rep.err(slot, f"应为非空字符串，实际为 {item!r}")
            ok = False
            continue
        if lower:
            if item != item.lower():
                rep.err(slot, f"扩展名必须小写：{item!r}")
                ok = False
            if item.startswith("."):
                rep.err(slot, f"扩展名不得带前导点：{item!r}")
                ok = False
    return ok


# --------------------------------------------------------------------------- #
# 目录与文件
# --------------------------------------------------------------------------- #

def check_files(plugin_dir: Path, rep: Report) -> Path | None:
    """检查必填文件、UTF-8 无 BOM 与目录洁净度；返回 plugin.json 路径。"""
    manifest_path = plugin_dir / "plugin.json"
    readme_path = plugin_dir / "README.md"

    if not manifest_path.is_file():
        rep.err("文件 plugin.json", f"缺失：{manifest_path}")
        return None
    rep.ok("文件 plugin.json", "存在")

    if readme_path.is_file():
        rep.ok("文件 README.md", "存在")
    else:
        rep.err("文件 README.md", "缺失（协议 §6 要求必填：安装配置说明与故障排查）")

    if (plugin_dir / "validate_plugin.py").is_file():
        rep.ok("文件 validate_plugin.py", "存在")
    else:
        rep.warn("文件 validate_plugin.py", "缺失（协议 §6 标注为可选，但建议随包提供）")

    raw = manifest_path.read_bytes()
    if raw.startswith(b"\xef\xbb\xbf"):
        rep.err("plugin.json 编码", "检测到 UTF-8 BOM；协议要求 UTF-8 无 BOM，请另存为无 BOM")
    else:
        rep.ok("plugin.json 编码", "UTF-8 无 BOM")
    try:
        raw.decode("utf-8")
        rep.ok("plugin.json 解码", "UTF-8 解码成功")
    except UnicodeDecodeError as exc:
        rep.err("plugin.json 解码", f"不是合法 UTF-8：{exc}")

    check_clean_dir(plugin_dir, rep)
    return manifest_path


def check_clean_dir(plugin_dir: Path, rep: Report) -> None:
    """发布硬红线：目录内不得含第三方二进制 / 安装包。"""
    offenders: list[str] = []
    for path in sorted(plugin_dir.rglob("*")):
        if not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.relative_to(plugin_dir).parts):
            continue
        rel = path.relative_to(plugin_dir).as_posix()
        if path.suffix.lower() in FORBIDDEN_EXTS:
            offenders.append(rel)
            continue
        try:
            head = path.open("rb").read(4)
        except OSError:
            continue
        if any(head.startswith(magic) for magic in BINARY_MAGICS):
            offenders.append(f"{rel}（二进制魔数）")

    if offenders:
        rep.err("目录洁净度", "发现第三方二进制/安装包，协议禁止携带：" + "；".join(offenders))
    else:
        rep.ok("目录洁净度", "无第三方可执行文件或压缩包")


# --------------------------------------------------------------------------- #
# 顶层字段
# --------------------------------------------------------------------------- #

def check_top_level(manifest, rep: Report) -> dict | None:
    if not isinstance(manifest, dict):
        rep.err("顶层结构", f"应为 JSON 对象，实际为 {type(manifest).__name__}")
        return None
    rep.ok("顶层结构", "JSON 对象")

    unknown = sorted(set(manifest) - TOP_LEVEL_KEYS)
    if unknown:
        rep.warn("顶层字段", f"存在协议未定义的字段：{unknown}")

    schema_version = manifest.get("schema_version")
    if schema_version is None:
        rep.err("schema_version", "缺失；启动器插件协议要求显式声明为 1")
    elif not isinstance(schema_version, int) or isinstance(schema_version, bool):
        rep.err("schema_version", f"应为整数，实际为 {type(schema_version).__name__}")
    elif schema_version not in SUPPORTED_SCHEMA_VERSIONS:
        rep.err("schema_version", f"不支持的协议版本：{schema_version}（支持：{sorted(SUPPORTED_SCHEMA_VERSIONS)}）")
    else:
        rep.ok("schema_version", str(schema_version))

    plugin_id = manifest.get("id")
    if not _is_nonempty_str(plugin_id):
        rep.err("id", f"应为非空字符串，实际为 {plugin_id!r}")
    elif not PLUGIN_ID_RE.match(plugin_id):
        rep.err("id", f"须为小写字母/数字/下划线/短横线且不以符号开头：{plugin_id!r}")
    else:
        rep.ok("id", plugin_id)

    name = manifest.get("name")
    if _is_nonempty_str(name):
        rep.ok("name", name)
    else:
        rep.err("name", f"应为非空字符串，实际为 {name!r}")

    version = manifest.get("version")
    if not isinstance(version, str) or not VERSION_RE.match(version):
        rep.err("version", f"应形如 0.1.0（可带 -suffix / +build），实际为 {version!r}")
    else:
        rep.ok("version", version)

    if "description" in manifest and not isinstance(manifest["description"], str):
        rep.err("description", f"应为字符串，实际为 {type(manifest['description']).__name__}")

    capabilities = manifest.get("capabilities")
    if not isinstance(capabilities, dict):
        rep.err("capabilities", f"应为对象，实际为 {type(capabilities).__name__}")
        return None
    rep.ok("capabilities", "对象")

    settings_schema = manifest.get("settings_schema")
    if not isinstance(settings_schema, list):
        rep.err("settings_schema", f"应为数组，实际为 {type(settings_schema).__name__}")
    return manifest


# --------------------------------------------------------------------------- #
# settings_schema
# --------------------------------------------------------------------------- #

def check_settings_schema(schema, rep: Report) -> set[str]:
    """校验设置项声明，返回已声明的 key 集合。"""
    keys: set[str] = set()
    if not isinstance(schema, list):
        return keys
    if not schema:
        rep.warn("settings_schema", "为空数组；启动器协议通常至少需要一个工具路径设置项")
        return keys
    rep.ok("settings_schema", f"{len(schema)} 项")

    for index, entry in enumerate(schema):
        where = f"settings_schema[{index}]"
        if not isinstance(entry, dict):
            rep.err(where, f"应为对象，实际为 {type(entry).__name__}")
            continue

        key = entry.get("key")
        if not _is_nonempty_str(key):
            rep.err(f"{where}.key", f"应为非空字符串，实际为 {key!r}")
            key = None
        elif not SETTING_KEY_RE.match(key):
            rep.err(f"{where}.key", f"须为小写字母开头的 snake_case：{key!r}")
        elif key in keys:
            rep.err(f"{where}.key", f"key 重复：{key!r}")
        else:
            keys.add(key)

        label = entry.get("label")
        if not _is_nonempty_str(label):
            rep.err(f"{where}.label", f"应为非空字符串，实际为 {label!r}")

        kind = entry.get("type")
        if kind not in SETTING_TYPES:
            rep.err(f"{where}.type", f"取值须属于 {sorted(SETTING_TYPES)}，实际为 {kind!r}")
            continue
        rep.ok(f"{where}", f"{key!r} 类型 {kind}")

        unknown = sorted(set(entry) - SETTING_KEYS[kind])
        if unknown:
            rep.warn(f"{where}", f"类型 {kind} 不允许的附加字段（会被主程序忽略）：{unknown}")

        if "default" in entry:
            default = entry["default"]
            if kind == "boolean":
                if not isinstance(default, bool):
                    rep.err(f"{where}.default", f"boolean 项默认值应为布尔，实际为 {default!r}")
            elif not isinstance(default, str):
                rep.err(f"{where}.default", f"{kind} 项默认值应为字符串，实际为 {default!r}")

        if kind in {"text", "password", "file"} and "placeholder" in entry:
            if not isinstance(entry["placeholder"], str):
                rep.err(f"{where}.placeholder", f"应为字符串，实际为 {type(entry['placeholder']).__name__}")

        if kind == "file":
            filters = entry.get("file_filters")
            if filters is not None:
                _check_str_list(filters, f"{where}.file_filters", rep, lower=True)
        elif kind == "select":
            check_select_options(entry, where, rep)

    return keys


def check_select_options(entry: dict, where: str, rep: Report) -> None:
    options = entry.get("options")
    if not isinstance(options, list) or not options:
        rep.err(f"{where}.options", "select 类型必须提供非空 options 数组")
        return
    values: list[str] = []
    for index, option in enumerate(options):
        slot = f"{where}.options[{index}]"
        if not isinstance(option, dict):
            rep.err(slot, f"应为对象，实际为 {type(option).__name__}")
            continue
        if not _is_nonempty_str(option.get("value")):
            rep.err(f"{slot}.value", f"应为非空字符串，实际为 {option.get('value')!r}")
        else:
            values.append(option["value"])
        if not _is_nonempty_str(option.get("label")):
            rep.err(f"{slot}.label", f"应为非空字符串，实际为 {option.get('label')!r}")
    default = entry.get("default")
    if isinstance(default, str) and default != "" and default not in values:
        rep.err(f"{where}.default", f"默认值 {default!r} 不在 options 中")


# --------------------------------------------------------------------------- #
# 模板占位符
# --------------------------------------------------------------------------- #

def check_template(value: str, where: str, rep: Report, setting_keys: set[str]) -> tuple[set[str], set[str]]:
    """校验单个模板字符串，返回 (用到的内置占位符, 用到的配置项 key)。"""
    used_simple: set[str] = set()
    used_config: set[str] = set()

    for match in PLACEHOLDER_RE.finditer(value):
        name = match.group(1).strip()
        if name in SIMPLE_PLACEHOLDERS:
            used_simple.add(name)
            continue
        if name.startswith("config."):
            cfg_key = name[len("config."):]
            if not CONFIG_REF_RE.match(name):
                rep.err(where, f"占位符格式非法：{{{{{name}}}}}")
            elif cfg_key not in setting_keys:
                rep.err(where, f"占位符 {{{{{name}}}}} 引用了未声明的设置项")
            else:
                used_config.add(cfg_key)
            continue
        rep.err(where, f"未知占位符：{{{{{name}}}}}（仅允许 exe / exe_dir / version_dir / config.<key>）")

    residue = PLACEHOLDER_RE.sub("", value)
    if "{{" in residue or "}}" in residue:
        rep.err(where, f"占位符括号不配对：{value!r}")
    return used_simple, used_config


# --------------------------------------------------------------------------- #
# capabilities.launchers
# --------------------------------------------------------------------------- #

def check_launchers(launchers, setting_keys: set[str], rep: Report) -> None:
    if not isinstance(launchers, list):
        rep.err("capabilities.launchers", f"应为数组，实际为 {type(launchers).__name__}")
        return
    if not launchers:
        rep.err("capabilities.launchers", "数组为空；启动器插件至少需要一个 launcher")
        return
    rep.ok("capabilities.launchers", f"{len(launchers)} 个启动器")

    seen_ids: set[str] = set()
    for index, launcher in enumerate(launchers):
        where = f"launchers[{index}]"
        if not isinstance(launcher, dict):
            rep.err(where, f"应为对象，实际为 {type(launcher).__name__}")
            continue

        launcher_id = launcher.get("id")
        id_ok = False
        if not _is_nonempty_str(launcher_id):
            rep.err(f"{where}.id", f"应为非空字符串，实际为 {launcher_id!r}")
        elif not LAUNCHER_ID_RE.match(launcher_id):
            rep.err(f"{where}.id", f"须为小写字母/数字/下划线/短横线且不以符号开头：{launcher_id!r}")
        elif launcher_id in seen_ids:
            rep.err(f"{where}.id", f"launcher id 重复：{launcher_id!r}")
        else:
            seen_ids.add(launcher_id)
            id_ok = True

        unknown = sorted(set(launcher) - LAUNCHER_KEYS)
        if unknown:
            rep.warn(where, f"存在协议未定义的字段：{unknown}")

        if not _is_nonempty_str(launcher.get("label")):
            rep.err(f"{where}.label", f"应为非空字符串，实际为 {launcher.get('label')!r}")
        if "description" in launcher and not isinstance(launcher["description"], str):
            rep.err(f"{where}.description", f"应为字符串，实际为 {type(launcher['description']).__name__}")

        executable = launcher.get("executable")
        if not _is_nonempty_str(executable):
            rep.err(f"{where}.executable", f"应为非空字符串，实际为 {executable!r}")
            executable = ""

        require_game_exe = launcher.get("require_game_exe", True)
        if not isinstance(require_game_exe, bool):
            rep.err(f"{where}.require_game_exe", f"应为布尔，实际为 {require_game_exe!r}")
            require_game_exe = True

        cwd = launcher.get("cwd", "exe_dir")
        if cwd not in CWD_VALUES:
            rep.err(f"{where}.cwd", f"取值须属于 {sorted(CWD_VALUES)}，实际为 {cwd!r}")

        ext_ok = True
        if "supported_exts" in launcher:
            ext_ok = _check_str_list(launcher["supported_exts"], f"{where}.supported_exts", rep, lower=True)

        args = launcher.get("args", [])
        used_simple: set[str] = set()
        used_config: set[str] = set()
        if not isinstance(args, list):
            rep.err(f"{where}.args", f"应为数组，实际为 {type(args).__name__}")
        else:
            for arg_index, arg in enumerate(args):
                simple, config = check_args_item(
                    arg, f"{where}.args[{arg_index}]", rep, setting_keys
                )
                used_simple |= simple
                used_config |= config

        simple, config = check_template(executable, f"{where}.executable", rep, setting_keys)
        used_simple |= simple
        used_config |= config

        required_config = launcher.get("required_config", [])
        if not isinstance(required_config, list):
            rep.err(f"{where}.required_config", f"应为字符串数组，实际为 {type(required_config).__name__}")
            required_config = []
        else:
            for cfg_index, cfg_key in enumerate(required_config):
                slot = f"{where}.required_config[{cfg_index}]"
                if not _is_nonempty_str(cfg_key):
                    rep.err(slot, f"应为非空字符串，实际为 {cfg_key!r}")
                elif cfg_key not in setting_keys:
                    rep.err(slot, f"引用了 settings_schema 中不存在的 key：{cfg_key!r}")

        check_monitor(launcher.get("monitor"), where, require_game_exe, rep)

        missing = sorted(used_config - set(required_config))
        if missing:
            rep.err(
                f"{where}.required_config",
                f"模板引用了配置项 {missing} 但未声明为必填；留空时将被拦在启动前，需补进 required_config",
            )
        unused = sorted(set(required_config) - used_config)
        if unused:
            rep.warn(f"{where}.required_config", f"声明为必填但模板未使用：{unused}")

        if not require_game_exe and used_simple & {"exe", "exe_dir"}:
            rep.warn(
                f"{where}",
                f"require_game_exe=false 却使用了 {sorted(used_simple & {'exe', 'exe_dir'})}；"
                "协议仅保证 require_game_exe=true 时该占位符可用",
            )
        if require_game_exe and ext_ok:
            supported = launcher.get("supported_exts", [])
            if not supported:
                rep.warn(f"{where}.supported_exts", "空数组表示不限制扩展名；require_game_exe=true 时建议显式限定")

        if id_ok:
            rep.ok(where, launcher_id)


def check_args_item(arg, where: str, rep: Report, setting_keys: set[str]) -> tuple[set[str], set[str]]:
    """校验单个 args 元素（字符串模板或 ConditionalArg）。"""
    if isinstance(arg, str):
        return check_template(arg, where, rep, setting_keys)
    if isinstance(arg, dict):
        when_set = arg.get("when_set")
        if not _is_nonempty_str(when_set):
            rep.err(f"{where}.when_set", f"应为非空字符串，实际为 {when_set!r}")
        elif not CONFIG_REF_RE.match(when_set):
            rep.err(f"{where}.when_set", f"须形如 config.<key>，实际为 {when_set!r}")
        elif when_set[len("config."):] not in setting_keys:
            rep.err(f"{where}.when_set", f"引用了未声明的设置项：{when_set!r}")

        unknown = sorted(set(arg) - ARG_CONDITION_KEYS)
        if unknown:
            rep.warn(where, f"ConditionalArg 存在协议未定义的字段：{unknown}")

        values = arg.get("values")
        used_simple: set[str] = set()
        used_config: set[str] = set()
        if not isinstance(values, list):
            rep.err(f"{where}.values", f"应为字符串数组，实际为 {type(values).__name__}")
            return used_simple, used_config
        for value_index, value in enumerate(values):
            if not isinstance(value, str):
                rep.err(f"{where}.values[{value_index}]", f"应为字符串，实际为 {value!r}")
                continue
            simple, config = check_template(value, f"{where}.values[{value_index}]", rep, setting_keys)
            used_simple |= simple
            used_config |= config
        return used_simple, used_config
    rep.err(where, f"应为字符串或 ConditionalArg 对象，实际为 {type(arg).__name__}")
    return set(), set()


def check_monitor(monitor, where: str, require_game_exe: bool, rep: Report) -> None:
    slot = f"{where}.monitor"
    if monitor is None:
        rep.warn(slot, "未声明 monitor，主程序将按默认 {mode: version_dir} 处理并计时")
        return
    if not isinstance(monitor, dict):
        rep.err(slot, f"应为对象，实际为 {type(monitor).__name__}")
        return

    unknown = sorted(set(monitor) - MONITOR_KEYS)
    if unknown:
        rep.warn(slot, f"存在协议未定义的字段：{unknown}")

    mode = monitor.get("mode", "version_dir")
    if mode not in MONITOR_MODES:
        rep.err(f"{slot}.mode", f"取值须属于 {sorted(MONITOR_MODES)}，实际为 {mode!r}")

    timeout = monitor.get("start_timeout_secs")
    if timeout is not None:
        if not isinstance(timeout, int) or isinstance(timeout, bool) or timeout <= 0:
            rep.err(f"{slot}.start_timeout_secs", f"应为正整数，实际为 {timeout!r}")
        elif mode == "none":
            rep.warn(f"{slot}.start_timeout_secs", "mode=none 时不启动监控，该字段不生效")


# --------------------------------------------------------------------------- #
# 入口
# --------------------------------------------------------------------------- #

def validate(plugin_dir: Path, quiet: bool) -> int:
    rep = Report()
    print(f"校验插件目录：{plugin_dir}")

    manifest_path = check_files(plugin_dir, rep)
    if manifest_path is None:
        rep.dump(quiet)
        return summarize(rep)

    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        rep.err("plugin.json 解析", f"JSON 语法错误：{exc}")
        rep.dump(quiet)
        return summarize(rep)
    rep.ok("plugin.json 解析", "JSON 语法正确")

    manifest = check_top_level(manifest, rep)
    if manifest is None:
        rep.dump(quiet)
        return summarize(rep)

    if isinstance(manifest.get("id"), str) and manifest["id"] != plugin_dir.name:
        rep.warn("目录命名", f"目录名 {plugin_dir.name!r} 与插件 id {manifest['id']!r} 不一致（协议 §6 建议一致）")

    setting_keys = check_settings_schema(manifest.get("settings_schema"), rep)

    capabilities = manifest.get("capabilities")
    if isinstance(capabilities, dict):
        if "launchers" not in capabilities:
            rep.err("capabilities.launchers", "缺失；本插件协议要求提供 launchers 能力")
        else:
            check_launchers(capabilities["launchers"], setting_keys, rep)

    rep.dump(quiet)
    return summarize(rep)


def summarize(rep: Report) -> int:
    passed = len([row for row in rep.rows if row[0] == "PASS"])
    errors = rep.errors
    warnings = rep.warnings
    print("")
    print(f"结果：{passed} 项通过，{len(errors)} 项错误，{len(warnings)} 项警告")
    if errors:
        print("存在错误，校验未通过。")
        return 1
    print("全部通过。")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="SakuGame 启动器插件离线校验")
    parser.add_argument("--dir", default=None, help="插件目录（默认：本脚本所在目录）")
    parser.add_argument("--quiet", action="store_true", help="只输出 FAIL / WARN")
    args = parser.parse_args(argv)

    plugin_dir = Path(args.dir).resolve() if args.dir else Path(__file__).resolve().parent
    if not plugin_dir.is_dir():
        print(f"[FAIL] 目录不存在：{plugin_dir}")
        return 1
    return validate(plugin_dir, args.quiet)


if __name__ == "__main__":
    sys.exit(main())
