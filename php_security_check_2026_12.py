#!/usr/bin/env python3
"""
PHP 2026-12 security-release exposure checker.

This is a defensive, non-exploitative checker for the PHP security releases
published on 17 Dec 2026 (8.2.37 / 8.3.38 / 8.4.29 / 8.5.14 / 8.6.1).

It does NOT send exploit payloads. It checks:
  1. Local PHP version against the fixed version for its branch.
  2. Local PHP runtime/config facts that decide exposure (SAPI, ZTS, JIT,
     extensions, locale, session and mail settings).
  3. Optional source/config scan for code patterns named in the advisories.
  4. Optional URL check limited to a normal GET and response headers
     (version disclosure only; it cannot prove a remote host is patched).

Important: Linux distributions and vendors often backport security fixes
without changing the upstream PHP version number. A version below the fixed
upstream release therefore means "verify the vendor package changelog", not
automatically "exploitable".

Examples:
  python3 php_security_check_2026_12.py
  python3 php_security_check_2026_12.py --php /usr/bin/php8.3
  python3 php_security_check_2026_12.py --code /var/www/html --config /etc/php /etc/apache2
  python3 php_security_check_2026_12.py --url https://example.com/
  python3 php_security_check_2026_12.py --code . --json report.json
  python3 php_security_check_2026_12.py --php-version 8.3.37   # parser test / inventory data
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Iterable

FIXED_VERSIONS: dict[tuple[int, int], tuple[int, int, int]] = {
    (8, 2): (8, 2, 37),
    (8, 3): (8, 3, 38),
    (8, 4): (8, 4, 29),
    (8, 5): (8, 5, 14),
    (8, 6): (8, 6, 1),
}

# CVE, severity label used in public summaries, component, exposure condition.
ADVISORIES: list[dict[str, str]] = [
    {"cve": "CVE-2026-151070", "severity": "critical", "component": "MySQLnd",
     "title": "gb18030 字串跳脫繞過可能導致 SQL injection",
     "condition": "MySQL 連線字元集為 gb18030，且程式自行跳脫字串或 PDO 使用模擬預備語句。"},
    {"cve": "CVE-2026-128988", "severity": "critical", "component": "Standard",
     "title": "舊式字元集下 shell 跳脫繞過可能導致 command injection",
     "condition": "在 GBK/GB18030/Big5/Shift_JIS/EUC-TW 或 Windows 雙位元組字碼頁下，不可信資料進入 escapeshellcmd() 或 mail() 額外參數。"},
    {"cve": "CVE-2026-151113", "severity": "critical", "component": "Apache",
     "title": "mod_php 內部重新導向期間 use-after-free",
     "condition": "PHP 以 Apache 模組（mod_php）執行，特別是使用 PHP ErrorDocument 或內部重新導向時。"},
    {"cve": "CVE-2026-150630", "severity": "critical", "component": "Apache",
     "title": "mod_php 包含的指令碼中止後造成記憶體損壞",
     "condition": "使用 mod_php，且透過 virtual() 或 SSI 包含 PHP。"},
    {"cve": "CVE-2026-150691", "severity": "critical", "component": "OPcache JIT",
     "title": "編譯期間程序被終止後造成 JIT 記憶體損壞",
     "condition": "在 PHP-FPM 或 mod_php 等常駐 SAPI 中啟用 OPcache JIT。"},
    {"cve": "CVE-2024-8928", "severity": "high", "component": "Core",
     "title": "中止的請求留下暫存檔，可能塞滿磁碟",
     "condition": "Web SAPI 接受上傳或請求主體，且中止的請求可能留下暫存檔。"},
    {"cve": "CVE-2026-150185", "severity": "high", "component": "Standard",
     "title": "shell 跳脫殘留多位元組狀態可能讓 ZTS worker 卡住",
     "condition": "Thread-safe（ZTS）版本、透過 setlocale() 使用舊式字元集，並呼叫 escapeshellarg()/escapeshellcmd()。"},
    {"cve": "CVE-2026-150739", "severity": "high", "component": "Date",
     "title": "DateTimeZone::getTransitions() 無界迴圈可能造成 DoS",
     "condition": "攻擊者可控的時間戳記進入 DateTimeZone::getTransitions()。"},
    {"cve": "CVE-2026-151112", "severity": "medium", "component": "PDO_Firebird",
     "title": "PDO Firebird 讀取 BLOB 可能回傳未初始化記憶體",
     "condition": "使用 PDO Firebird 讀取 BLOB 值。"},
    {"cve": "CVE-2026-151083", "severity": "medium", "component": "MySQLnd",
     "title": "MySQLnd 在 greeting 與欄位定義封包過度讀取",
     "condition": "PHP 連線到攻擊者控制或已遭入侵的 MySQL 伺服器。"},
    {"cve": "CVE-2026-150690", "severity": "medium", "component": "OPcache",
     "title": "OPcache 共用快取型別混淆可能讓 PHP worker 崩潰",
     "condition": "啟用 OPcache，且多個 worker 同時編譯或載入指令碼。"},
    {"cve": "CVE-2026-151055", "severity": "medium", "component": "SOAP",
     "title": "自我參照的 WSDL schema 屬性可能讓 PHP 崩潰",
     "condition": "PHP 載入攻擊者可控的 WSDL。"},
    {"cve": "CVE-2026-151056", "severity": "medium", "component": "SOAP",
     "title": "WSDL schema group 參照無深度限制可能讓 PHP 崩潰",
     "condition": "PHP 載入攻擊者可控的 WSDL。"},
    {"cve": "CVE-2026-150728", "severity": "medium", "component": "Session",
     "title": "Session files handler 在 strict mode 洩漏路徑是否存在",
     "condition": "使用 files session handler 與 strict mode，且 session ID 可受攻擊者影響。"},
    {"cve": "CVE-2026-150387", "severity": "medium", "component": "PHP-FPM",
     "title": "PHP-FPM 範例 status 頁面 XSS",
     "condition": "範例 status.html 已複製到 Web 伺服器；只更新 PHP 可能不會取代該副本。"},
]

LEGACY_CHARSETS = ("gbk", "gb18030", "big5", "shift_jis", "shift-jis", "sjis", "euc-tw", "euctw")

CODE_RULES: list[dict[str, Any]] = [
    {
        "id": "shell-escaping",
        "cves": ["CVE-2026-128988", "CVE-2026-150185"],
        "severity": "review",
        "pattern": re.compile(r"\b(escapeshellcmd|escapeshellarg)\s*\("),
        "message": "發現 shell 跳脫呼叫。請確認舊式多位元組 locale 下沒有不可信資料進入；建議改用 proc_open() 參數陣列且不經 shell。",
    },
    {
        "id": "mail-additional-parameters",
        "cves": ["CVE-2026-128988"],
        "severity": "review",
        "pattern": re.compile(r"\bmail\s*\("),
        "message": "發現 mail() 呼叫。請人工確認第五個參數 additional_parameters 永遠不含不可信資料，或設定 mail.force_extra_parameters。",
    },
    {
        "id": "legacy-locale",
        "cves": ["CVE-2026-128988", "CVE-2026-150185"],
        "severity": "review",
        "pattern": re.compile(r"setlocale\s*\([^;]*(gbk|gb18030|big5|shift[_-]?jis|sjis|euc[-_]?tw)", re.I),
        "message": "程式碼設定了舊式多位元組 locale，這是 shell 跳脫漏洞的暴露條件。",
    },
    {
        "id": "mysql-gb18030",
        "cves": ["CVE-2026-151070"],
        "severity": "high",
        "pattern": re.compile(r"(charset\s*=\s*['\"]?gb18030|['\"]charset['\"]\s*=>\s*['\"]gb18030|set_charset\s*\(\s*['\"]gb18030|SET\s+NAMES\s+['\"]?gb18030)", re.I),
        "message": "發現 MySQL gb18030 字元集。修補前請改用 utf8mb4 連線字元集，或改用伺服器端預備語句。",
    },
    {
        "id": "pdo-emulated-prepares",
        "cves": ["CVE-2026-151070"],
        "severity": "review",
        "pattern": re.compile(r"ATTR_EMULATE_PREPARES\s*=>\s*true|setAttribute\s*\([^;]*ATTR_EMULATE_PREPARES\s*,\s*true", re.I),
        "message": "PDO 模擬預備語句已明確啟用。只有 MySQL 字元集為 gb18030 時，才與 CVE-2026-151070 直接相關。",
    },
    {
        "id": "apache-virtual",
        "cves": ["CVE-2026-150630"],
        "severity": "high",
        "pattern": re.compile(r"\bvirtual\s*\("),
        "message": "發現 Apache virtual() 包含方式；PHP 以 mod_php 執行時相關。",
    },
    {
        "id": "datetimezone-transitions",
        "cves": ["CVE-2026-150739"],
        "severity": "review",
        "pattern": re.compile(r"getTransitions\s*\("),
        "message": "發現 DateTimeZone::getTransitions()。請確認呼叫前時間戳記已限制範圍並驗證。",
    },
    {
        "id": "soap-wsdl",
        "cves": ["CVE-2026-151055", "CVE-2026-151056"],
        "severity": "review",
        "pattern": re.compile(r"\bnew\s+Soap(Client|Server)\s*\(", re.I),
        "message": "發現 SOAP client/server。請確認 WSDL 來源可信且不受攻擊者控制。",
    },
    {
        "id": "firebird",
        "cves": ["CVE-2026-151112"],
        "severity": "review",
        "pattern": re.compile(r"firebird:|PDO::ATTR_.*FIREBIRD|ibase_|fbird_", re.I),
        "message": "發現 Firebird 使用情形，與 PDO Firebird BLOB 公告相關。",
    },
]

CONFIG_RULES: list[dict[str, Any]] = [
    {
        "id": "apache-error-document-php",
        "cves": ["CVE-2026-151113"],
        "severity": "high",
        "pattern": re.compile(r"^\s*ErrorDocument\s+\d+\s+\S+\.php\b", re.I),
        "message": "Apache ErrorDocument 指向 PHP 指令碼；PHP 以 mod_php 執行時相關。",
    },
    {
        "id": "apache-ssi",
        "cves": ["CVE-2026-150630"],
        "severity": "review",
        "pattern": re.compile(r"^\s*Options\b.*\bIncludes\b|^\s*Add(OutputFilter|Handler)\b.*\bINCLUDES\b", re.I),
        "message": "Apache SSI 似乎已啟用；若 SSI 在 mod_php 下包含 PHP 則相關。",
    },
    {
        "id": "opcache-jit-enabled",
        "cves": ["CVE-2026-150691"],
        "severity": "high",
        "pattern": re.compile(r"^\s*opcache\.jit\s*=\s*(?!disable\b|off\b|0\b|false\b|no\b)\S+", re.I),
        "message": "設定中 OPcache JIT 似乎已啟用。若主機低於修補版，修補前請停用 JIT。",
    },
    {
        "id": "opcache-jit-buffer",
        "cves": ["CVE-2026-150691"],
        "severity": "review",
        "pattern": re.compile(r"^\s*opcache\.jit_buffer_size\s*=\s*(?!0\b)\S+", re.I),
        "message": "已設定非零 OPcache JIT buffer；請確認 JIT 是否實際啟用。",
    },
    {
        "id": "session-strict-mode",
        "cves": ["CVE-2026-150728"],
        "severity": "review",
        "pattern": re.compile(r"^\s*session\.use_strict_mode\s*=\s*(1|on|true|yes)\b", re.I),
        "message": "Session strict mode 已啟用。請保持啟用；此項僅標記 files handler 公告的檢查條件。",
    },
    {
        "id": "mail-force-extra-parameters",
        "cves": ["CVE-2026-128988"],
        "severity": "info",
        "pattern": re.compile(r"^\s*mail\.force_extra_parameters\s*=", re.I),
        "message": "已設定 mail.force_extra_parameters，可降低 mail() 第五參數濫用風險。",
    },
]

SKIP_DIRS = {".git", "vendor", "node_modules", "cache", "tmp", "temp", "__pycache__"}
CODE_EXTENSIONS = {".php", ".inc", ".phtml", ".php3", ".php4", ".php5", ".phps"}
CONFIG_EXTENSIONS = {".ini", ".conf", ".cnf", ".htaccess", ".txt", ".html", ".htm"}
MAX_FILE_BYTES = 2_000_000


@dataclass
class Finding:
    severity: str
    title: str
    detail: str
    cves: list[str] = field(default_factory=list)
    location: str | None = None
    evidence: str | None = None


def parse_version(raw: str) -> tuple[int, int, int] | None:
    match = re.search(r"(\d+)\.(\d+)\.(\d+)", raw or "")
    if not match:
        return None
    return tuple(int(x) for x in match.groups())  # type: ignore[return-value]


def version_text(version: tuple[int, int, int]) -> str:
    return ".".join(str(x) for x in version)


def assess_version(version: tuple[int, int, int] | None, raw: str) -> tuple[str, list[Finding]]:
    findings: list[Finding] = []
    if version is None:
        findings.append(Finding(
            "unknown",
            "無法判定 PHP 版本",
            f"原始版本值：{raw!r}。請另外確認 Web SAPI 版本；CLI 與 FPM/mod_php 可能不同。",
        ))
        return "unknown", findings

    branch = version[:2]
    fixed = FIXED_VERSIONS.get(branch)
    if fixed is None:
        if version < (8, 2, 0):
            findings.append(Finding(
                "critical",
                f"PHP {version_text(version)} 不在本次修補的支援分支內",
                "2026 年 12 月修補未提供此分支的上游修補版。請升級到支援分支，或逐一確認廠商/社群 backport 是否涵蓋所有列出的 CVE。",
                [a["cve"] for a in ADVISORIES],
            ))
            return "unsupported", findings
        findings.append(Finding(
            "unknown",
            f"PHP {version_text(version)} 新於本檢查器涵蓋的分支",
            "請對照最新 PHP 資安公告確認；本檢查器只知道 2026 年 12 月修補版。",
        ))
        return "unknown", findings

    if version >= fixed:
        findings.append(Finding(
            "ok",
            f"PHP {version_text(version)} 已達或高於修補版 {version_text(fixed)}",
            "上游版本檢查通過。仍請取代任何複製到網站的 PHP-FPM 範例 status.html。",
        ))
        return "patched-by-version", findings

    findings.append(Finding(
        "critical",
        f"PHP {version_text(version)} 低於修補版 {version_text(fixed)}",
        "請升級到修補版，或證明廠商套件已 backport 全部 15 個修補。發行版套件不能只看版本號。",
        [a["cve"] for a in ADVISORIES],
    ))
    return "below-fixed-version", findings


def run_php_probe(php_binary: str) -> tuple[dict[str, Any] | None, str | None]:
    php_code = r'''
$data = [
    "php_version" => PHP_VERSION,
    "sapi" => PHP_SAPI,
    "zts" => defined("PHP_ZTS") ? (bool) PHP_ZTS : null,
    "os" => PHP_OS_FAMILY,
    "extensions" => get_loaded_extensions(),
    "ini" => [
        "opcache.enable" => ini_get("opcache.enable"),
        "opcache.enable_cli" => ini_get("opcache.enable_cli"),
        "opcache.jit" => ini_get("opcache.jit"),
        "opcache.jit_buffer_size" => ini_get("opcache.jit_buffer_size"),
        "session.save_handler" => ini_get("session.save_handler"),
        "session.use_strict_mode" => ini_get("session.use_strict_mode"),
        "session.upload_progress.enabled" => ini_get("session.upload_progress.enabled"),
        "mail.force_extra_parameters" => ini_get("mail.force_extra_parameters"),
        "expose_php" => ini_get("expose_php"),
        "file_uploads" => ini_get("file_uploads"),
        "upload_tmp_dir" => ini_get("upload_tmp_dir"),
    ],
    "locale" => function_exists("setlocale") ? setlocale(LC_ALL, "0") : null,
];
echo json_encode($data, JSON_UNESCAPED_SLASHES);
'''
    try:
        proc = subprocess.run(
            [php_binary, "-r", php_code],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=15,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return None, str(exc)
    if proc.returncode != 0:
        return None, (proc.stderr or proc.stdout).strip()[:1000]
    try:
        return json.loads(proc.stdout), None
    except json.JSONDecodeError as exc:
        return None, f"無法解析 PHP 探測 JSON：{exc}；輸出={proc.stdout[:500]!r}"


def truthy_ini(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in {"1", "on", "true", "yes"}


def runtime_findings(probe: dict[str, Any], below_fixed: bool) -> list[Finding]:
    findings: list[Finding] = []
    sapi = str(probe.get("sapi") or "")
    extensions = {str(x).lower() for x in probe.get("extensions") or []}
    ini = probe.get("ini") or {}
    locale = str(probe.get("locale") or "")

    if sapi == "cli":
        findings.append(Finding(
            "info",
            "探測是在 CLI SAPI 下執行",
            "CLI 版本與設定可能和 PHP-FPM/mod_php 不同。請用 Web 服務實際使用的 PHP binary/config 再跑一次，並另外確認 Web SAPI。",
        ))
    if sapi in {"apache2handler", "apache"}:
        findings.append(Finding(
            "high" if below_fixed else "info",
            "PHP 似乎以 Apache 模組（mod_php）執行",
            "這是兩個 Critical Apache 公告的暴露條件。",
            ["CVE-2026-151113", "CVE-2026-150630"],
        ))
    if probe.get("zts"):
        findings.append(Finding(
            "review" if below_fixed else "info",
            "偵測到 Thread-safe（ZTS）PHP 版本",
            "ZTS 是 shell 跳脫卡住公告的條件之一；還需要舊式 locale 與 shell 跳脫呼叫。",
            ["CVE-2026-150185"],
        ))

    jit = str(ini.get("opcache.jit") or "").strip().lower()
    jit_buffer = str(ini.get("opcache.jit_buffer_size") or "").strip().lower()
    if jit not in {"", "disable", "off", "0", "false", "no"}:
        findings.append(Finding(
            "high" if below_fixed else "info",
            f"OPcache JIT 設定為 {ini.get('opcache.jit')!r}",
            "常駐 SAPI 啟用 JIT 是 CVE-2026-150691 的暴露條件。修補前緩解方式：opcache.jit=disable。",
            ["CVE-2026-150691"],
        ))
    elif jit_buffer not in {"", "0", "0m", "false", "off", "no"}:
        findings.append(Finding(
            "review",
            f"已設定 OPcache JIT buffer（{ini.get('opcache.jit_buffer_size')!r}）",
            "請確認 Web SAPI 實際生效的 opcache.jit；CLI 可能看不到正式環境設定。",
            ["CVE-2026-150691"],
        ))

    if "soap" in extensions:
        findings.append(Finding("review", "SOAP 擴充套件已載入",
                                "只有 PHP 載入攻擊者可控 WSDL 時才相關。",
                                ["CVE-2026-151055", "CVE-2026-151056"]))
    if "pdo_firebird" in extensions:
        findings.append(Finding("review", "PDO Firebird 擴充套件已載入",
                                "應用程式讀取 Firebird BLOB 值時相關。",
                                ["CVE-2026-151112"]))
    if "mysqlnd" in extensions:
        findings.append(Finding("info", "MySQLnd 擴充套件已載入",
                                "針對 CVE-2026-151070，請確認每個 MySQL 連線字元集；gb18030 是危險條件，utf8mb4 是緩解方式。",
                                ["CVE-2026-151070", "CVE-2026-151083"]))

    lowered_locale = locale.lower().replace("_", "-")
    if any(charset in lowered_locale for charset in LEGACY_CHARSETS):
        findings.append(Finding(
            "high" if below_fixed else "info",
            f"偵測到舊式多位元組 locale：{locale}",
            "這是 shell 跳脫 command injection／卡住公告的暴露條件。",
            ["CVE-2026-128988", "CVE-2026-150185"],
        ))

    if truthy_ini(ini.get("session.use_strict_mode")) and str(ini.get("session.save_handler")).lower() == "files":
        findings.append(Finding(
            "review",
            "Session files handler 已啟用 strict mode",
            "請保持 strict mode 啟用，並修補 PHP 以處理路徑存在性洩漏。",
            ["CVE-2026-150728"],
        ))
    if not str(ini.get("mail.force_extra_parameters") or "").strip():
        findings.append(Finding(
            "review",
            "尚未設定 mail.force_extra_parameters",
            "若程式在舊式字元集下把不可信資料放入 mail() 額外參數，請先設定固定的 mail.force_extra_parameters 作為緩解。",
            ["CVE-2026-128988"],
        ))
    return findings


def iter_files(paths: Iterable[Path], extensions: set[str]) -> Iterable[Path]:
    for base in paths:
        if base.is_file():
            yield base
            continue
        if not base.exists():
            continue
        for root, dirs, files in os.walk(base):
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
            for name in files:
                path = Path(root) / name
                if path.suffix.lower() in extensions or name == ".htaccess":
                    yield path


def scan_paths(paths: list[Path], rules: list[dict[str, Any]], extensions: set[str], kind: str) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[tuple[str, str, int]] = set()
    for path in iter_files(paths, extensions):
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        if kind == "config" and path.name.lower() == "status.html":
            findings.append(Finding(
                "review",
                "發現疑似複製的 PHP-FPM 範例 status.html",
                "請用修補版 PHP 套件中的範例取代此檔；只升級 PHP 可能不會覆寫已複製的頁面。",
                ["CVE-2026-150387"],
                str(path),
            ))

        for lineno, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith(("//", "#", "*", "/*")):
                continue
            for rule in rules:
                if rule["pattern"].search(line):
                    key = (rule["id"], str(path), lineno)
                    if key in seen:
                        continue
                    seen.add(key)
                    rule_labels = {
                        "shell-escaping": "shell 跳脫呼叫",
                        "mail-additional-parameters": "mail() 額外參數需人工確認",
                        "legacy-locale": "舊式多位元組 locale",
                        "mysql-gb18030": "MySQL gb18030 字元集",
                        "pdo-emulated-prepares": "PDO 模擬預備語句",
                        "apache-virtual": "Apache virtual() 包含",
                        "datetimezone-transitions": "DateTimeZone::getTransitions()",
                        "soap-wsdl": "SOAP WSDL",
                        "firebird": "Firebird 使用情形",
                        "apache-error-document-php": "Apache ErrorDocument 指向 PHP",
                        "apache-ssi": "Apache SSI",
                        "opcache-jit-enabled": "OPcache JIT 已啟用",
                        "opcache-jit-buffer": "OPcache JIT buffer",
                        "session-strict-mode": "Session strict mode",
                        "mail-force-extra-parameters": "mail.force_extra_parameters",
                    }
                    findings.append(Finding(
                        rule["severity"],
                        f"{kind}檢查：{rule_labels.get(rule['id'], rule['id'])}",
                        rule["message"],
                        list(rule["cves"]),
                        f"{path}:{lineno}",
                        stripped[:240],
                    ))
    return findings


def fetch_url(url: str, timeout: float) -> tuple[int | None, dict[str, str], bytes, str, str | None]:
    request = urllib.request.Request(url, headers={"User-Agent": "php-security-check-2026-12/1.1"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            headers = {k.lower(): v for k, v in response.headers.items()}
            return response.status, headers, response.read(65536), response.geturl(), None
    except urllib.error.HTTPError as exc:
        headers = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
        try:
            body = exc.read(65536)
        except Exception:
            body = b""
        return exc.code, headers, body, exc.geturl(), None
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return None, {}, b"", url, str(exc)


def tls_findings(url: str, timeout: float) -> list[Finding]:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        return [Finding("review", "遠端 URL 不是 HTTPS", f"{url} 未使用 HTTPS。")]
    if urllib.request.getproxies().get("https"):
        return [Finding("info", "已略過直接 TLS 檢查", "已設定 HTTPS proxy，直接 socket 無法量測 origin 的 TLS 端點；HTTPS GET 仍會透過 proxy 路徑驗證憑證。")]
    port = parsed.port or 443
    context = ssl.create_default_context()
    try:
        with socket.create_connection((parsed.hostname, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=parsed.hostname) as tls:
                cert = tls.getpeercert()
                version = tls.version()
    except (OSError, ssl.SSLError) as exc:
        return [Finding("unknown", "TLS 檢查失敗", f"{parsed.hostname}:{port}: {exc}")]
    findings = [Finding("info", "TLS 連線成功", f"{parsed.hostname}:{port} 協商版本為 {version}；憑證到期時間：{cert.get('notAfter', 'unknown')}。")]
    if version in {"SSLv3", "TLSv1", "TLSv1.1"}:
        findings.append(Finding("high", "協商到過舊的 TLS 版本", f"協商版本為 {version}；請停用低於 TLS 1.2 的版本。"))
    return findings


def check_url(url: str, timeout: float, check_fpm_status: bool = False) -> tuple[list[Finding], str]:
    """Normal HTTPS GET only. Returns findings and a remote-only assessment.

    This can identify disclosed PHP versions and a few exposure hints. It
    cannot see php.ini, SAPI, JIT, locale, database charset, source code, or
    vendor backports, so a silent server remains 'remote-unknown', not safe.
    """
    findings: list[Finding] = []
    findings.extend(tls_findings(url, timeout))
    status, headers, body, final_url, error = fetch_url(url, timeout)
    if error or status is None:
        findings.append(Finding("unknown", "URL 檢查失敗", f"{url}: {error}"))
        return findings, "remote-unknown"

    findings.append(Finding("info", "URL 已回應一般 GET", f"{url} 回傳 HTTP {status}；最終 URL：{final_url}"))
    if final_url != url:
        findings.append(Finding("info", "觀察到重新導向", f"{url} -> {final_url}"))

    powered_by = headers.get("x-powered-by", "")
    server = headers.get("server", "")
    set_cookie = headers.get("set-cookie", "")
    body_text = body.decode("utf-8", errors="ignore")
    version_sources = [powered_by, server]
    generator = re.search(r"<meta[^>]+name=[\"']generator[\"'][^>]+content=[\"']([^\"']+)", body_text, re.I)
    if generator:
        version_sources.append(generator.group(1))
    version = None
    for source in version_sources:
        version = parse_version(source)
        if version and "php" in source.lower():
            break
        version = None

    if powered_by:
        findings.append(Finding(
            "review",
            "X-Powered-By header 揭露執行環境資訊",
            f"X-Powered-By：{powered_by}。建議設定 expose_php=Off。廠商可能 backport 修補，因此 header 版本不能單獨證明修補狀態。",
        ))
    if server:
        findings.append(Finding("info", "觀察到 Server header", f"Server：{server}"))
    if "phpsessid" in set_cookie.lower():
        findings.append(Finding("info", "觀察到 PHP session cookie", "PHPSESSID 顯示可能使用 PHP，但不揭露 PHP 版本或修補狀態。"))
    elif ".php" in urllib.parse.urlparse(final_url).path.lower():
        findings.append(Finding("info", "觀察到 PHP URL 路徑", "最終 URL 以 .php 結尾，但不揭露版本或修補狀態。"))

    for header, label in [
        ("strict-transport-security", "HSTS"),
        ("content-security-policy", "CSP"),
        ("x-content-type-options", "X-Content-Type-Options"),
        ("x-frame-options", "X-Frame-Options"),
    ]:
        if header not in headers:
            findings.append(Finding("review", f"缺少 {label} header", f"回應未包含 {header}。"))

    assessment = "remote-unknown"
    if version:
        branch = version[:2]
        fixed = FIXED_VERSIONS.get(branch)
        if fixed and version < fixed:
            assessment = "remote-version-below-fixed"
            findings.append(Finding(
                "high",
                f"遠端 header 顯示 PHP {version_text(version)}，低於修補版 {version_text(fixed)}",
                "在主機方證明已 backport 或升級前，請視為可能暴露；header 本身不是可被利用的證明。",
                [a["cve"] for a in ADVISORIES],
            ))
        elif fixed:
            assessment = "remote-version-at-or-above-fixed"
            findings.append(Finding(
                "info",
                f"遠端 header 顯示 PHP {version_text(version)}",
                "假設 header 正確且請求確實到達 PHP origin，該版本已達或高於同分支修補版。",
            ))
        elif version < (8, 2, 0):
            assessment = "remote-version-unsupported"
            findings.append(Finding(
                "high",
                f"遠端 header 顯示不受支援的 PHP {version_text(version)}",
                "此分支不在 2026 年 12 月上游資安修補範圍。請確認廠商/社群 backport，或升級。",
                [a["cve"] for a in ADVISORIES],
            ))
    else:
        findings.append(Finding(
            "unknown",
            "遠端未揭露 PHP 版本",
            "版本 header 被隱藏時，單靠 HTTPS 無法判定修補狀態。請主機方提供 php -v／套件 changelog，或在主機上跑本機檢查器。",
        ))

    if check_fpm_status:
        status_url = urllib.parse.urljoin(final_url, "/status.html")
        fpm_status, _, fpm_body, _, fpm_error = fetch_url(status_url, timeout)
        if not fpm_error and fpm_status == 200 and b"php-fpm" in fpm_body.lower():
            findings.append(Finding(
                "review",
                "疑似 PHP-FPM 範例 status 頁面可公開存取",
                f"{status_url} 回傳 HTTP 200 且含 PHP-FPM status 內容。請換成修補版範例並限制存取。",
                ["CVE-2026-150387"],
                status_url,
            ))
        else:
            findings.append(Finding(
                "info",
                "未在 /status.html 確認到 PHP-FPM 範例 status 頁面",
                f"只檢查了 {status_url}；未探測其他路徑。",
                ["CVE-2026-150387"],
                status_url,
            ))
    return findings, assessment


def print_report(report: dict[str, Any]) -> None:
    print("PHP 2026 年 12 月資安修補檢查器")
    print("=" * 42)
    assessment_labels = {
        "patched-by-version": "已達修補版（依版本號）",
        "below-fixed-version": "低於修補版",
        "unsupported": "不受支援分支",
        "unknown": "無法判定",
        "remote-unknown": "遠端無法判定",
        "remote-version-below-fixed": "遠端版本低於修補版",
        "remote-version-at-or-above-fixed": "遠端版本已達修補版（依 header）",
        "remote-version-unsupported": "遠端版本不受支援",
    }
    print(f"評估結果：{assessment_labels.get(report['assessment'], report['assessment'])}（{report['assessment']}）")
    if report.get("php_version"):
        print(f"PHP 版本：{report['php_version']}")
    if report.get("fixed_version"):
        print(f"同分支修補版：{report['fixed_version']}")
    print()
    print("檢查發現：")
    for finding in report["findings"]:
        cves = f" [{', '.join(finding['cves'])}]" if finding.get("cves") else ""
        location = f" ({finding['location']})" if finding.get("location") else ""
        severity_labels = {"critical": "嚴重", "high": "高", "review": "需檢查", "info": "資訊", "ok": "正常", "unknown": "未知"}
        print(f"- [{severity_labels.get(finding['severity'], finding['severity'])}] {finding['title']}{cves}{location}")
        print(f"  {finding['detail']}")
        if finding.get("evidence"):
            print(f"  證據：{finding['evidence']}")
    print()
    print("涵蓋的資安公告：")
    for advisory in ADVISORIES:
        severity_labels = {"critical": "嚴重", "high": "高", "medium": "中"}
        print(f"- {advisory['cve']}（{severity_labels.get(advisory['severity'], advisory['severity'])}，{advisory['component']}）：{advisory['title']}")
        print(f"  暴露條件：{advisory['condition']}")
    print()
    print("建議處理方式：")
    print("1. 升級到 8.2.37 / 8.3.38 / 8.4.29 / 8.5.14 / 8.6.1，或留下廠商 backport 證明。")
    print("2. 修補前請停用 OPcache JIT，避免 mod_php ErrorDocument／virtual()／SSI 模式，")
    print("   強制 MySQL 使用 utf8mb4、shell/mail 路徑避免舊式 locale，並取代複製的 FPM status.html。")
    print("3. 部署後，用 Web SAPI 設定與程式碼重新跑一次檢查器。")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="PHP 2026 年 12 月資安修補暴露檢查器（防禦型）。")
    parser.add_argument("--php", default=None, help="php 執行檔路徑。預設使用 PATH 中的 php。")
    parser.add_argument("--php-version", default=None,
                        help="使用指定版本字串，不探測本機 PHP（資產清單／解析器測試）。")
    parser.add_argument("--code", nargs="*", default=[], help="要掃描公告相關模式的 PHP 原始碼檔案或目錄。")
    parser.add_argument("--config", nargs="*", default=[], help="要掃描的設定檔或目錄（php.ini、Apache、FPM status.html 等）。")
    parser.add_argument("--url", action="append", default=[], help="遠端 URL，一般 HTTPS GET 檢查；可重複指定多個。不送攻擊 payload。")
    parser.add_argument("--urls-file", default=None, help="遠端 URL 清單檔，一行一個；忽略空行與 # 註解。")
    parser.add_argument("--check-fpm-status", action="store_true", help="另外對每個遠端 URL GET /status.html。只可用於自己或已取得授權測試的系統。")
    parser.add_argument("--timeout", type=float, default=10.0, help="URL 逾時秒數，預設 10。")
    parser.add_argument("--json", dest="json_path", default=None, help="將 JSON 報告寫到指定路徑。")
    parser.add_argument("--fail-on-review", action="store_true", help="有 review 發現時也回傳 exit code 2。")
    args = parser.parse_args(argv)

    findings: list[Finding] = []
    probe: dict[str, Any] | None = None
    raw_version = args.php_version or ""
    remote_urls = list(args.url)
    if args.urls_file:
        for line in Path(args.urls_file).read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                remote_urls.append(line)
    remote_only = bool(remote_urls) and not args.php_version and not args.code and not args.config

    if remote_only:
        version = None
    elif args.php_version:
        version = parse_version(args.php_version)
    else:
        php_binary = args.php or shutil.which("php")
        if not php_binary:
            findings.append(Finding(
                "unknown",
                "找不到 PHP 執行檔",
                "請安裝 PHP CLI，或傳入 --php /path/to/php。仍可掃描程式碼／設定與檢查 URL。",
            ))
            version = None
        else:
            probe, error = run_php_probe(php_binary)
            if error:
                findings.append(Finding("unknown", "PHP 探測失敗", error))
                version = None
            else:
                assert probe is not None
                raw_version = str(probe.get("php_version") or "")
                version = parse_version(raw_version)

    if remote_only:
        assessment = "remote-unknown"
    else:
        assessment, version_findings = assess_version(version, raw_version)
        findings.extend(version_findings)
    below_fixed = assessment in {"below-fixed-version", "unsupported"}

    if probe:
        findings.extend(runtime_findings(probe, below_fixed))

    if args.code:
        findings.extend(scan_paths([Path(p) for p in args.code], CODE_RULES, CODE_EXTENSIONS, "程式碼"))
    if args.config:
        findings.extend(scan_paths([Path(p) for p in args.config], CONFIG_RULES, CONFIG_EXTENSIONS, "設定檔"))
    remote_assessments: list[str] = []
    for remote_url in remote_urls:
        remote_findings, remote_assessment = check_url(remote_url, args.timeout, args.check_fpm_status)
        findings.extend(remote_findings)
        remote_assessments.append(remote_assessment)
    if remote_only and remote_assessments:
        priority = ["remote-version-unsupported", "remote-version-below-fixed", "remote-unknown", "remote-version-at-or-above-fixed"]
        assessment = next((item for item in priority if item in remote_assessments), remote_assessments[0])

    fixed = FIXED_VERSIONS.get(version[:2]) if version else None
    report = {
        "assessment": assessment,
        "php_version": version_text(version) if version else (raw_version or None),
        "fixed_version": version_text(fixed) if fixed else None,
        "probe": probe,
        "remote_urls": remote_urls,
        "findings": [asdict(f) for f in findings],
        "advisories": ADVISORIES,
        "notes": [
            "防禦型檢查器：不送攻擊 payload。",
            "廠商 backport 可能修補較低的上游版本號；請查套件 changelog。",
            "CLI PHP 設定可能和 PHP-FPM/mod_php 正式環境不同。",
        ],
    }

    print_report(report)
    if args.json_path:
        Path(args.json_path).write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"\nJSON 報告已寫入 {args.json_path}")

    severities = {f.severity for f in findings}
    if "critical" in severities or "high" in severities:
        return 2
    if args.fail_on_review and "review" in severities:
        return 2
    if assessment in {"unknown", "remote-unknown"}:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
