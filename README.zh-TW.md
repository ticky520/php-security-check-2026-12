# PHP 2026 年 12 月資安修補檢查器

[English](README.md) | [繁體中文](README.zh-TW.md)

這是一支針對 PHP 2026 年 12 月安全性更新的防禦型 Python 檢查器。它可協助管理員判斷 PHP 版本是否低於上游修補版，以及本機執行環境、設定或程式碼模式是否符合資安公告描述的暴露條件。

> **重要：** 本工具不送攻擊 payload，也不嘗試 RCE、SQL injection、command injection、驗證繞過或其他漏洞利用。

## PHP 修補版本

本檢查器涵蓋以下上游安全性更新：

| PHP 分支 | 修補版本 |
| --- | --- |
| PHP 8.2 | 8.2.37 |
| PHP 8.3 | 8.3.38 |
| PHP 8.4 | 8.4.29 |
| PHP 8.5 | 8.5.14 |
| PHP 8.6 | 8.6.1 |

檢查範圍包含以下 15 個 CVE：

- `CVE-2026-151070`
- `CVE-2026-128988`
- `CVE-2026-151113`
- `CVE-2026-150630`
- `CVE-2026-150691`
- `CVE-2024-8928`
- `CVE-2026-150185`
- `CVE-2026-150739`
- `CVE-2026-151112`
- `CVE-2026-151083`
- `CVE-2026-150690`
- `CVE-2026-151055`
- `CVE-2026-151056`
- `CVE-2026-150728`
- `CVE-2026-150387`

## 檢查內容

### 本機 PHP 環境

- PHP 版本是否低於同分支修補版
- SAPI，以及 PHP 是否以 `mod_php` 執行
- Thread-safe（ZTS）版本
- OPcache JIT 設定
- SOAP、PDO Firebird、MySQLnd 等擴充套件
- 與舊式多位元組字元集相關的 locale
- Session handler 與 strict mode
- `mail.force_extra_parameters`

### 程式碼

可選擇掃描 PHP 原始碼，尋找與公告相關的模式，包括：

- `escapeshellcmd()` 與 `escapeshellarg()`
- 需要人工檢查額外參數的 `mail()` 呼叫
- Big5、GBK、GB18030、Shift_JIS、EUC-TW 等舊式 locale
- 使用 `gb18030` 字元集的 MySQL 連線
- PDO 模擬預備語句
- Apache `virtual()` 包含方式
- `DateTimeZone::getTransitions()`
- 可能載入不可信 WSDL 的 SOAP client/server
- Firebird 使用情形

### 設定檔

可選擇掃描設定檔，檢查以下模式：

- Apache `ErrorDocument` 指向 PHP 指令碼
- Apache SSI 設定
- OPcache JIT 設定
- Session strict mode
- `mail.force_extra_parameters`
- 複製到網站的 PHP-FPM 範例 `status.html`

### 遠端 HTTPS 檢查

遠端模式只送出一般 HTTPS `GET` 請求，可檢查：

- 可直接連線時的 TLS 版本與憑證到期時間
- HTTP 狀態與重新導向
- `X-Powered-By` 與 `Server` header
- Header 或頁面 metadata 揭露的 PHP 版本
- `PHPSESSID` cookie 與 `.php` URL 路徑等 PHP 使用線索
- 是否缺少 HSTS、CSP、`X-Content-Type-Options`、`X-Frame-Options`
- 可選擇檢查 `/status.html` 是否公開 PHP-FPM 範例 status 內容

遠端模式看不到 `php.ini`、SAPI、OPcache JIT、locale、MySQL charset、原始碼或廠商 backport。如果網站未揭露 PHP 版本，結果會是 `remote-unknown`；這不代表網站已修補，也不代表網站一定有漏洞。

## 系統需求

- Python 3.10 或更新版本
- 不需要安裝第三方 Python 套件
- 只有檢查本機 PHP 執行環境時才需要 PHP binary

目前報告訊息使用繁體中文。CVE 編號、PHP 版本、函式名稱與設定名稱保留原文，方便對照官方公告。

## 使用方式

### 檢查本機 PHP

```bash
python3 php_security_check_2026_12.py
```

指定 PHP binary：

```bash
python3 php_security_check_2026_12.py --php /usr/bin/php8.3
```

### 掃描程式碼與設定

```bash
python3 php_security_check_2026_12.py \
  --code /var/www/html \
  --config /etc/php /etc/apache2 \
  --json report.json
```

### 以 HTTPS 檢查遠端網站

```bash
python3 php_security_check_2026_12.py --url https://example.com/
```

檢查多個 URL：

```bash
python3 php_security_check_2026_12.py \
  --url https://example.com/ \
  --url https://example.net/login.php \
  --json remote-report.json
```

或使用 URL 清單檔，一行一個 URL；空行與以 `#` 開頭的註解會被忽略：

```bash
python3 php_security_check_2026_12.py --urls-file urls.txt
```

### 檢查公開的 PHP-FPM 範例 status 頁面

只可用於自己或已取得授權測試的系統：

```bash
python3 php_security_check_2026_12.py \
  --url https://example.com/ \
  --check-fpm-status
```

### 檢查資產清單中的 PHP 版本

```bash
python3 php_security_check_2026_12.py --php-version 8.3.37
python3 php_security_check_2026_12.py --php-version 8.3.38
```

## 命令列參數

| 參數 | 說明 |
| --- | --- |
| `--php PATH` | PHP 執行檔路徑；預設使用 `PATH` 中的 `php`。 |
| `--php-version VERSION` | 使用指定版本判定，不探測本機 PHP。 |
| `--code PATH ...` | 要掃描的 PHP 原始碼檔案或目錄。 |
| `--config PATH ...` | 要掃描的設定檔或目錄。 |
| `--url URL` | 遠端 URL，一般 HTTPS `GET` 檢查；可重複指定。 |
| `--urls-file PATH` | 遠端 URL 清單檔，一行一個 URL。 |
| `--check-fpm-status` | 另外檢查每個遠端 URL 的 `/status.html`；只限授權系統。 |
| `--timeout SECONDS` | 遠端請求逾時秒數，預設 10 秒。 |
| `--json PATH` | 將 JSON 報告寫到指定路徑。 |
| `--fail-on-review` | 有 review 發現時也回傳 exit code `2`。 |
| `-h`, `--help` | 顯示命令列說明。 |

## 結果判讀

| 評估結果 | 意義 |
| --- | --- |
| `patched-by-version` | 上游版本號已達或高於修補版。 |
| `below-fixed-version` | 版本號低於上游修補版；請升級或確認廠商 backport。 |
| `unsupported` | PHP 低於 8.2，不在本次上游支援分支修補範圍。 |
| `unknown` | 找不到 PHP，或無法判定版本。 |
| `remote-version-below-fixed` | 遠端 header 揭露的 PHP 版本低於修補版。 |
| `remote-version-at-or-above-fixed` | 遠端 header 揭露的版本已達修補版，但仍假設 header 正確且請求有到 PHP origin。 |
| `remote-version-unsupported` | 遠端 header 揭露不受支援的 PHP 分支。 |
| `remote-unknown` | 遠端未揭露足夠資訊，無法判定 PHP 版本或修補狀態。 |

### 廠商 backport

Linux 發行版與商業廠商經常 backport 資安修補，但不改變上游 PHP 版本號。因此，版本低於上游修補版代表**需要查廠商套件 changelog**，不自動等於**可被利用**。

同樣地，如果 header 不正確、請求由 CDN 或反向代理回應，或網站仍留有複製的 PHP-FPM `status.html`，揭露版本達修補版也不是絕對安全的證明。

### CLI 與 Web SAPI

PHP CLI 的版本與設定可能和 PHP-FPM、`mod_php` 不同。正式環境請使用 Web 服務實際採用的 PHP binary 與設定執行檢查，並另外確認 Web SAPI 的有效設定。

## Exit code

| Exit code | 意義 |
| --- | --- |
| `0` | 未發現 critical/high，且評估結果不是 unknown。 |
| `1` | 無法判定。 |
| `2` | 發現 critical/high；加上 `--fail-on-review` 時，review 發現也回傳 `2`。 |

## 安全與授權使用

本專案用於防禦型管理、資產盤點與已授權的資安評估。

- 不送攻擊 payload。
- 遠端檢查只使用一般 HTTPS `GET` 請求。
- 不要對未持有或未取得授權的系統使用 `--check-fpm-status`。
- 檢查結果不能取代廠商公告、套件 changelog、設定審查或完整漏洞評估。

## 官方來源

- [PHP News Archive 2026](https://www.php.net/archive/2026.php#2026-12-16-1)
- [PHP 8 ChangeLog](https://www.php.net/ChangeLog-8.php)

## 授權

本專案採用 [MIT License](LICENSE) 授權。
