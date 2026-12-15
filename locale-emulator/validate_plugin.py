#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""SakuGame 启动器插件离线校验脚本（仅使用 Python 标准库）。

用途：打包 / 发布前自检插件清单是否符合
      《SakuGame 启动器插件协议 schema_version: 1》。

校验内容：
  1. 目录与文件：plugin.json / README.md 存在、UTF-8 无 BOM；
     目录内不得含任何第三方二进制（LEProc.exe、LoaderDll.dll 等）。
  2. 顶层字段：schema_version / id / name / version / capabilities / settings_schema。
  3. settings_schema：key 唯一性与命名、类型枚举、默认值类型、file / select 附加字段。
  4. capabilities.launchers：必填字段、枚举取值、ConditionalArg、required_config 引用。
  5. 模板占位符：{{exe}} / {{exe_dir}} / {{version_dir}} / {{config.<key>}}，
     未知或引用不存在的配置项均报错。

用法：
  python validate_plugin.py                # 校验脚本所在目录
  python validate_plugin.py --dir <路径>   # 校验指定插件目录
  python validate_plugin.py --quiet        # 只输出问题项

退出码：0 = 全部通过；1 = 存在错误。
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

# --------------------------------------------------------------------------- #
# 常量与规则
# --------------------------------------------------------------------------- #

SUPPORTED_SCHEMA_VERSIONS = {1}

ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]*$")
KEY_RE = re.compile(r"^[a-z][a-z0-9_]*$")
VERSION_RE = re.compile(r"^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.\-]+)?$")
PLACEHOLDER_RE = re.compile(r"\{\{([^{}]*)\}\}")
CONFIG_REF_RE = re.compile(r"^config\.([a-z][a-z0-9_]*)$")

ALLOWED_SETTING_TYPES = {"text", "password", "boolean", "file", "select"}
ALLOWED_CWD = {"exe_dir", "tool_dir", "version_dir"}
ALLOWED_MONITOR_MODES = {"version_dir", "none"}
SIMPLE_PLACEHOLDERS = {"exe", "target_exe", "target_args", "exe_dir", "version_dir"}

# 协议 §1.3 / §6「发布硬红线」：严禁携带第三方工具本体。
FORBIDDEN_NAMES = {
    "leproc.exe",
    "legui.exe",
    "loaderdll.dll",
    "leconfig.xml",
    "mtool.exe",
    "sandboxie.exe",
}
FORBIDDEN_EXTS = {
    ".exe", ".dll", ".sys", ".ocx", ".cpl", ".scr", ".com", ".msi", ".drv",
    ".zip", ".7z", ".rar", ".tar", ".gz", ".cab", ".iso",
    ".so", ".dylib", ".bin", ".dmp",
}
ALLOWED_EXTS = {".json", ".md", ".py", ".txt", ".yml", ".yaml", ".toml", ".ini"}

BINARY_MAGICS = (b"MZ", b"\x7fELF", b"\xca\xfe\xba\xbe")

SKIP_DIR_PARTS = {"__pycache__", ".git", ".idea", ".vscode", "node_modules"}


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
        return [r for r in self.rows if r[0] == "FAIL"]

    @property
    def warnings(self) -> list[tuple[str, str, str]]:
        return [r for r in self.rows if r[0] == "WARN"]


def expect_str(value, where: str, rep: Report, *, allow_empty: bool = True) -> bool:
    if not isinstance(value, str):
        rep.err(where, f"应为字符串，实际为 {type(value).__name__}")
        return False
    if not allow_empty and value.strip() == "":
        rep.err(where, "应为非空字符串")
        return False
    return True


def expect_str_list(value, where: str, rep: Report, *, allow_empty: bool = True) -> bool:
    if not isinstance(value, list):
        rep.err(where, f"应为字符串数组，实际为 {type(value).__name__}")
        return False
    if not allow_empty and not value:
        rep.err(where, "数组不能为空")
        return False
    bad = [v for v in value if not isinstance(v, str)]
    if bad:
        rep.err(where, f"数组元素必须全部为字符串，违规元素：{bad}")
        return False
    return True


# --------------------------------------------------------------------------- #
# 文件与编码
# --------------------------------------------------------------------------- #

def read_text_utf8(path: Path, rep: Report, label: str) -> str | None:
    """读取 UTF-8 文本；BOM、NUL 字节、解码失败均视为错误。"""
    try:
        raw = path.read_bytes()
    except OSError as exc:  # pragma: no cover - 权限/占用等系统异常
        rep.err(f"{label} 可读", f"读取失败：{exc}")
        return None

    if raw.startswith(b"\xef\xbb\xbf"):
        rep.err(f"{label} 编码", "包含 UTF-8 BOM，协议要求 UTF-8 无 BOM")
        return None
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        rep.err(f"{label} 编码", "疑似 UTF-16（含 BOM），请另存为 UTF-8 无 BOM")
        return None
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        rep.err(f"{label} 编码", f"不是合法 UTF-8：{exc}")
        return None


def check_no_binary_binaries(plugin_dir: Path, rep: Report) -> None:
    """扫描插件目录：禁止携带第三方可执行文件 / 动态库。"""
    offenders: list[str] = []
    suspicious: list[str] = []
    unknown_exts: list[str] = []

    for path in sorted(plugin_dir.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(plugin_dir)
        if any(part in SKIP_DIR_PARTS for part in rel.parts):
            continue
        name = path.name.lower()
        ext = path.suffix.lower()

        if name in FORBIDDEN_NAMES or ext in FORBIDDEN_EXTS:
            offenders.append(rel.as_posix())
            continue

        try:
            head = path.read_bytes()[:4]
        except OSError:
            head = b""
        if head.startswith(BINARY_MAGICS):
            suspicious.append(rel.as_posix())

        if ext and ext not in ALLOWED_EXTS and ext not in FORBIDDEN_EXTS:
            unknown_exts.append(rel.as_posix())

    if offenders:
        rep.err(
            "目录红线：无第三方二进制",
            "插件目录不得包含可执行文件 / 动态库 / 配置本体，违规文件："
            + ", ".join(offenders),
        )
    else:
        rep.ok("目录红线：无第三方二进制", "未发现 LEProc.exe / LoaderDll.dll 等本体文件")

    if suspicious:
        rep.err(
            "目录红线：无二进制魔数",
            "以下文件带可执行/库文件魔数（即使扩展名被改过）：" + ", ".join(suspicious),
        )
    else:
        rep.ok("目录红线：无二进制魔数", "未发现 MZ / ELF 等二进制头")

    if unknown_exts:
        rep.warn("目录文件类型", "出现约定外的扩展名（请确认非二进制）：" + ", ".join(unknown_exts))
    else:
        rep.ok("目录文件类型", "仅包含清单 / 文档 / 脚本类文件")


# --------------------------------------------------------------------------- #
# settings_schema
# --------------------------------------------------------------------------- #

def validate_settings_schema(schema, rep: Report) -> set[str]:
    """校验 settings_schema，返回合法配置项 key 集合。"""
    keys: set[str] = set()

    if not isinstance(schema, list):
        rep.err("settings_schema 结构", f"应为数组，实际为 {type(schema).__name__}")
        return keys
    if not schema:
        rep.warn("settings_schema 内容", "为空数组；若启动器无需配置项可忽略此提示")
        return keys

    for idx, item in enumerate(schema):
        where = f"settings_schema[{idx}]"
        if not isinstance(item, dict):
            rep.err(where, f"应为对象，实际为 {type(item).__name__}")
            continue

        key = item.get("key")
        if not expect_str(key, f"{where}.key", rep, allow_empty=False):
            continue
        where = f"settings_schema[{idx}]({key})"

        if not KEY_RE.match(key):
            rep.err(
                f"{where}.key",
                f"'{key}' 不符合命名规范（小写字母开头，仅含小写字母/数字/下划线）",
            )
            continue
        if key in keys:
            rep.err(f"{where}.key", f"配置项 key '{key}' 重复")
            continue
        keys.add(key)

        expect_str(item.get("label"), f"{where}.label", rep, allow_empty=False)

        stype = item.get("type")
        if stype not in ALLOWED_SETTING_TYPES:
            rep.err(
                f"{where}.type",
                f"'{stype}' 不在允许范围 {sorted(ALLOWED_SETTING_TYPES)} 内",
            )
            continue

        # default 类型一致性
        if "default" in item and item["default"] is not None:
            default = item["default"]
            if stype == "boolean":
                if not isinstance(default, bool):
                    rep.err(f"{where}.default", f"boolean 类型默认值应为 true/false，实际为 {default!r}")
            elif not isinstance(default, str):
                rep.err(f"{where}.default", f"{stype} 类型默认值应为字符串，实际为 {default!r}")

        if "placeholder" in item and not isinstance(item["placeholder"], str):
            rep.err(f"{where}.placeholder", "应为字符串")

        if stype == "file":
            if "file_filters" in item:
                filters = item["file_filters"]
                if expect_str_list(filters, f"{where}.file_filters", rep):
                    bad = [
                        f for f in filters
                        if f != f.lower() or f.startswith(".") or not f.strip()
                    ]
                    if bad:
                        rep.err(
                            f"{where}.file_filters",
                            f"扩展名应为小写、不含点（如 \"exe\"），违规项：{bad}",
                        )
                    else:
                        rep.ok(f"{where}.file_filters", f"取值合法：{filters}")
        else:
            if "file_filters" in item:
                rep.warn(f"{where}.file_filters", "file_filters 仅对 type=file 有效，将被忽略")

        if stype == "select":
            options = item.get("options")
            where_opt = f"{where}.options"
            if not isinstance(options, list) or not options:
                rep.err(where_opt, "select 类型必须提供非空 options 数组")
            else:
                values: list[str] = []
                for oi, opt in enumerate(options):
                    if not isinstance(opt, dict):
                        rep.err(f"{where_opt}[{oi}]", "应为 {value, label} 对象")
                        continue
                    if not expect_str(opt.get("value"), f"{where_opt}[{oi}].value", rep, allow_empty=False):
                        continue
                    if not expect_str(opt.get("label"), f"{where_opt}[{oi}].label", rep, allow_empty=False):
                        continue
                    if opt["value"] in values:
                        rep.err(f"{where_opt}[{oi}].value", f"选项值 '{opt['value']}' 重复")
                    values.append(opt["value"])
                default = item.get("default")
                if isinstance(default, str) and default != "" and values and default not in values:
                    rep.err(f"{where}.default", f"默认值 '{default}' 不在 options 取值 {values} 内")
        elif "options" in item:
            rep.warn(f"{where}.options", "options 仅对 type=select 有效，将被忽略")

    if keys:
        rep.ok("settings_schema 校验", f"共 {len(keys)} 个配置项：{sorted(keys)}")
    return keys


# --------------------------------------------------------------------------- #
# 模板占位符
# --------------------------------------------------------------------------- #

def validate_template(text: str, where: str, schema_keys: set[str], rep: Report) -> None:
    """校验单个字符串中的模板占位符（协议 §3）。"""
    residue = PLACEHOLDER_RE.sub("", text)
    if "{{" in residue or "}}" in residue:
        rep.err(f"{where} 占位符", "存在未闭合的花括号，模板无法正确求值")
        return

    for match in PLACEHOLDER_RE.finditer(text):
        name = match.group(1).strip()
        printable = "{{%s}}" % name
        if name in SIMPLE_PLACEHOLDERS:
            continue
        cfg = CONFIG_REF_RE.match(name)
        if cfg:
            if cfg.group(1) in schema_keys:
                continue
            rep.err(
                f"{where} 占位符",
                f"{printable} 引用的配置项 '{cfg.group(1)}' 未在 settings_schema 中定义",
            )
        else:
            rep.err(
                f"{where} 占位符",
                f"{printable} 不是协议定义占位符（仅支持 "
                "{{exe}} / {{exe_dir}} / {{version_dir}} / {{config.<key>}}）",
            )


# --------------------------------------------------------------------------- #
# launchers
# --------------------------------------------------------------------------- #

def validate_conditional_arg(arg, where: str, schema_keys: set[str], rep: Report) -> None:
    """校验 ConditionalArg 对象（协议 §2.2）。"""
    if "when_set" not in arg:
        rep.err(f"{where}.when_set", "条件参数对象必须包含 when_set")
    else:
        cond = arg["when_set"]
        if expect_str(cond, f"{where}.when_set", rep, allow_empty=False):
            cfg = CONFIG_REF_RE.match(cond)
            if not cfg:
                rep.err(
                    f"{where}.when_set",
                    f"'{cond}' 格式不合法，当前仅支持 \"config.<key>\"",
                )
            elif cfg.group(1) not in schema_keys:
                rep.err(
                    f"{where}.when_set",
                    f"引用的配置项 '{cfg.group(1)}' 未在 settings_schema 中定义",
                )

    values = arg.get("values")
    if "values" not in arg:
        rep.err(f"{where}.values", "条件参数对象必须包含 values")
    elif expect_str_list(values, f"{where}.values", rep, allow_empty=False):
        for vi, val in enumerate(values):
            validate_template(val, f"{where}.values[{vi}]", schema_keys, rep)


def validate_launcher(launcher, idx: int, schema_keys: set[str],
                      seen_ids: set[str], rep: Report) -> None:
    where = f"capabilities.launchers[{idx}]"
    if not isinstance(launcher, dict):
        rep.err(where, f"应为对象，实际为 {type(launcher).__name__}")
        return

    lid = launcher.get("id")
    if not expect_str(lid, f"{where}.id", rep, allow_empty=False):
        lid = None
    else:
        where = f"capabilities.launchers[{idx}]({lid})"
        if not ID_RE.match(lid):
            rep.err(
                f"{where}.id",
                f"'{lid}' 不符合命名规范（建议小写字母/数字/下划线/短横线）",
            )
        elif lid in seen_ids:
            rep.err(f"{where}.id", f"启动器 id '{lid}' 在本插件内重复")
        else:
            seen_ids.add(lid)

    expect_str(launcher.get("label"), f"{where}.label", rep, allow_empty=False)
    if "description" in launcher:
        expect_str(launcher["description"], f"{where}.description", rep)

    # executable
    executable = launcher.get("executable")
    if not expect_str(executable, f"{where}.executable", rep, allow_empty=False):
        executable = None
    else:
        validate_template(executable, f"{where}.executable", schema_keys, rep)

    # args
    args = launcher.get("args")
    config_refs_in_exec: set[str] = set()
    if executable:
        for match in PLACEHOLDER_RE.finditer(executable):
            cfg = CONFIG_REF_RE.match(match.group(1).strip())
            if cfg:
                config_refs_in_exec.add(cfg.group(1))

    if "args" not in launcher:
        rep.err(f"{where}.args", "缺少 args（协议 §2.1 标记为必填，无参时请写空数组 []）")
        args = None
    elif not isinstance(args, list):
        rep.err(f"{where}.args", f"应为数组，实际为 {type(args).__name__}")
        args = None
    else:
        for ai, arg in enumerate(args):
            aw = f"{where}.args[{ai}]"
            if isinstance(arg, str):
                validate_template(arg, aw, schema_keys, rep)
            elif isinstance(arg, dict):
                validate_conditional_arg(arg, aw, schema_keys, rep)
            else:
                rep.err(aw, f"元素应为字符串或 ConditionalArg 对象，实际为 {type(arg).__name__}")

    # cwd
    if "cwd" in launcher:
        cwd = launcher["cwd"]
        if cwd not in ALLOWED_CWD:
            rep.err(f"{where}.cwd", f"'{cwd}' 不在允许枚举 {sorted(ALLOWED_CWD)} 内")

    # supported_exts
    if "supported_exts" in launcher:
        exts = launcher["supported_exts"]
        if expect_str_list(exts, f"{where}.supported_exts", rep):
            bad = [e for e in exts if e != e.lower() or e.startswith(".") or e.strip() == ""]
            if bad:
                rep.err(
                    f"{where}.supported_exts",
                    f"扩展名应为小写、不含点（如 \"exe\"），违规项：{bad}",
                )

    # require_game_exe
    if "require_game_exe" in launcher and not isinstance(launcher["require_game_exe"], bool):
        rep.err(f"{where}.require_game_exe", "应为布尔值 true / false")

    # required_config
    required = launcher.get("required_config", [])
    if not isinstance(required, list):
        rep.err(f"{where}.required_config", "应为字符串数组")
        required = []
    elif expect_str_list(required, f"{where}.required_config", rep):
        for key in required:
            if key not in schema_keys:
                rep.err(
                    f"{where}.required_config",
                    f"'{key}' 未在 settings_schema 中定义，主程序无法校验该必填项",
                )

    # executable 中引用的配置项应纳入 required_config（否则启动前不校验是否已填）
    if executable is not None:
        for key in sorted(config_refs_in_exec - set(required)):
            rep.warn(
                f"{where}.required_config",
                f"executable 引用了 {{config.{key}}} 但未列入 required_config，"
                "空配置时不会在启动前被拦截",
            )

    # monitor
    monitor = launcher.get("monitor")
    if "monitor" in launcher:
        if not isinstance(monitor, dict):
            rep.err(f"{where}.monitor", f"应为对象，实际为 {type(monitor).__name__}")
        else:
            mode = monitor.get("mode", "version_dir")
            if mode not in ALLOWED_MONITOR_MODES:
                rep.err(
                    f"{where}.monitor.mode",
                    f"'{mode}' 不在允许枚举 {sorted(ALLOWED_MONITOR_MODES)} 内",
                )
            if "start_timeout_secs" in monitor:
                secs = monitor["start_timeout_secs"]
                if isinstance(secs, bool) or not isinstance(secs, int) or secs <= 0:
                    rep.err(
                        f"{where}.monitor.start_timeout_secs",
                        f"应为正整数秒，实际为 {secs!r}",
                    )

    # 使用 {{exe}} 但声明 require_game_exe=false 的语义冲突提醒
    if launcher.get("require_game_exe") is False:
        used = []
        for value in [executable or ""] + [a for a in (args or []) if isinstance(a, str)]:
            used.extend(m.group(1).strip() for m in PLACEHOLDER_RE.finditer(value))
        if any(name in {"exe", "exe_dir"} for name in used):
            rep.warn(
                f"{where}.require_game_exe",
                "require_game_exe=false 时 {{exe}} / {{exe_dir}} 不保证可用，请确认目标工具可接受空路径",
            )


def validate_launchers(caps: dict, schema_keys: set[str], rep: Report) -> None:
    launchers = caps.get("launchers")
    if launchers is None:
        rep.err("capabilities.launchers", "缺少 launchers 数组，插件不会提供任何启动器")
        return
    if not isinstance(launchers, list):
        rep.err("capabilities.launchers", f"应为数组，实际为 {type(launchers).__name__}")
        return
    if not launchers:
        rep.err("capabilities.launchers", "数组为空，插件不会提供任何启动器")
        return

    seen: set[str] = set()
    for idx, launcher in enumerate(launchers):
        validate_launcher(launcher, idx, schema_keys, seen, rep)

    if seen:
        rep.ok("capabilities.launchers 校验", f"共 {len(seen)} 个启动器：{sorted(seen)}")


# --------------------------------------------------------------------------- #
# 顶层清单
# --------------------------------------------------------------------------- #

def validate_manifest(data: dict, plugin_dir: Path, rep: Report) -> None:
    if "schema_version" not in data:
        rep.err("schema_version", "缺少必填字段")
    else:
        sv = data["schema_version"]
        if isinstance(sv, bool) or not isinstance(sv, int) or sv not in SUPPORTED_SCHEMA_VERSIONS:
            rep.err(
                "schema_version",
                f"应为整数 {sorted(SUPPORTED_SCHEMA_VERSIONS)}，实际为 {sv!r}",
            )

    pid = data.get("id")
    if expect_str(pid, "id", rep, allow_empty=False):
        if not ID_RE.match(pid):
            rep.err("id", f"'{pid}' 不符合命名规范（小写字母开头，仅含小写字母/数字/短横线/下划线）")
        elif pid != plugin_dir.name:
            rep.warn(
                "id 与目录名一致性",
                f"id '{pid}' 与目录名 '{plugin_dir.name}' 不同，建议保持一致（协议 §6）",
            )
        else:
            rep.ok("id 与目录名一致性", f"'{pid}'")

    expect_str(data.get("name"), "name", rep, allow_empty=False)

    version = data.get("version")
    if expect_str(version, "version", rep, allow_empty=False):
        if not VERSION_RE.match(version):
            rep.err("version", f"'{version}' 不符合语义化版本（如 0.1.0）")

    if "description" in data:
        expect_str(data["description"], "description", rep)

    caps = data.get("capabilities")
    if not isinstance(caps, dict):
        rep.err("capabilities", f"应为对象，实际为 {type(caps).__name__}")
        return
    known_caps = {"launchers", "catalog", "providers"}
    unknown = set(caps) - known_caps
    if unknown:
        rep.warn("capabilities 未知能力", f"协议未定义：{sorted(unknown)}")
    if not caps:
        rep.err("capabilities", "不能为空对象")

    if "settings_schema" not in data:
        rep.err("settings_schema", "缺少必填字段")
        schema_keys: set[str] = set()
    else:
        schema_keys = validate_settings_schema(data["settings_schema"], rep)

    if "launchers" in caps:
        validate_launchers(caps, schema_keys, rep)


# --------------------------------------------------------------------------- #
# 入口
# --------------------------------------------------------------------------- #

def run(plugin_dir: Path) -> Report:
    rep = Report()

    if not plugin_dir.is_dir():
        rep.err("插件目录", f"不存在或不是目录：{plugin_dir}")
        return rep
    rep.ok("插件目录存在", str(plugin_dir))

    check_no_binary_binaries(plugin_dir, rep)

    # --- plugin.json --------------------------------------------------------
    manifest_path = plugin_dir / "plugin.json"
    data: dict | None = None
    if not manifest_path.is_file():
        rep.err("plugin.json 存在", "缺少 plugin.json 清单文件")
    else:
        rep.ok("plugin.json 存在")
        text = read_text_utf8(manifest_path, rep, "plugin.json")
        if text is not None:
            rep.ok("plugin.json 编码", "UTF-8 无 BOM")
            try:
                parsed = json.loads(text)
            except json.JSONDecodeError as exc:
                rep.err("plugin.json 语法", f"JSON 解析失败：{exc}")
                parsed = None
            if isinstance(parsed, dict):
                data = parsed
            elif parsed is not None:
                rep.err("plugin.json 顶层结构", f"应为 JSON 对象，实际为 {type(parsed).__name__}")

    # --- README.md ----------------------------------------------------------
    readme = plugin_dir / "README.md"
    if not readme.is_file():
        rep.err("README.md 存在", "缺少面向用户的说明文档")
    else:
        rep.ok("README.md 存在")
        if read_text_utf8(readme, rep, "README.md") is not None:
            rep.ok("README.md 编码", "UTF-8 无 BOM")

    # --- validate_plugin.py 自身 -------------------------------------------
    if (plugin_dir / "validate_plugin.py").is_file():
        rep.ok("validate_plugin.py 存在")
    else:
        rep.warn("validate_plugin.py 存在", "未找到校验脚本（协议中该项为可选）")

    # --- 清单逐项校验 -------------------------------------------------------
    if data is not None:
        validate_manifest(data, plugin_dir, rep)

    return rep


def main(argv: list[str] | None = None) -> int:
    try:  # Windows 控制台默认编码可能非 UTF-8，尽量保证中文输出正常
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
    except (AttributeError, OSError):
        pass

    parser = argparse.ArgumentParser(
        description="校验 SakuGame 启动器插件（schema_version: 1）清单与目录结构",
    )
    parser.add_argument(
        "--dir",
        default=None,
        help="插件目录（默认：本脚本所在目录）",
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="只输出 FAIL / WARN 项",
    )
    opts = parser.parse_args(argv)

    plugin_dir = Path(opts.dir).resolve() if opts.dir else Path(__file__).resolve().parent
    rep = run(plugin_dir)

    print("SakuGame 启动器插件校验")
    print(f"插件目录: {plugin_dir}")
    print("-" * 60)
    for status, name, detail in rep.rows:
        if opts.quiet and status == "PASS":
            continue
        line = f"[{status}] {name}"
        if detail:
            line += f" — {detail}"
        print(line)
    print("-" * 60)

    n_err, n_warn = len(rep.errors), len(rep.warnings)
    n_pass = len(rep.rows) - n_err - n_warn
    if n_err:
        print(f"结果: 未通过（{n_pass} 通过 / {n_err} 错误 / {n_warn} 警告）")
        return 1
    print(f"结果: 通过（{n_pass} 通过 / 0 错误 / {n_warn} 警告）")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
