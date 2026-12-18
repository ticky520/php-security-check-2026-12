# PHP December 2026 Security Release Checker

[English](README.md) | [繁體中文](README.zh-TW.md)

A defensive, non-exploitative Python checker for the PHP security releases published in December 2026. It helps administrators determine whether a PHP installation is below the fixed upstream version and whether local runtime, configuration, or source-code patterns match the exposure conditions described in the advisories.

> **Important:** This tool does not send exploit payloads and does not attempt RCE, SQL injection, command injection, authentication bypass, or vulnerability exploitation.

## Fixed PHP versions

The checker covers the following upstream security releases:

| PHP branch | Fixed version |
| --- | --- |
| PHP 8.2 | 8.2.37 |
| PHP 8.3 | 8.3.38 |
| PHP 8.4 | 8.4.29 |
| PHP 8.5 | 8.5.14 |
| PHP 8.6 | 8.6.1 |

It includes checks related to 15 CVEs:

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

## What it checks

### Local PHP installation

- PHP version compared with the fixed version for its branch
- SAPI, including whether PHP appears to run as `mod_php`
- Thread-safe (ZTS) builds
- OPcache JIT settings
- Loaded extensions such as SOAP, PDO Firebird, and MySQLnd
- Locale settings associated with legacy multibyte charsets
- Session handler and strict-mode settings
- `mail.force_extra_parameters`

### Source code

The optional source scanner looks for advisory-related patterns, including:

- `escapeshellcmd()` and `escapeshellarg()`
- `mail()` calls that may require manual review of additional parameters
- Legacy locales such as Big5, GBK, GB18030, Shift_JIS, and EUC-TW
- MySQL connections using the `gb18030` charset
- PDO emulated prepares
- Apache `virtual()` includes
- `DateTimeZone::getTransitions()`
- SOAP clients or servers that may load untrusted WSDL
- Firebird usage

### Configuration files

The optional configuration scanner checks for patterns such as:

- Apache `ErrorDocument` directives pointing to PHP scripts
- Apache SSI configuration
- OPcache JIT configuration
- Session strict mode
- `mail.force_extra_parameters`
- Copied PHP-FPM sample `status.html` files

### Remote HTTPS checks

Remote mode performs normal HTTPS `GET` requests only. It can report:

- TLS version and certificate expiry when a direct connection is possible
- HTTP status and redirects
- `X-Powered-By` and `Server` headers
- PHP version disclosure in headers or page metadata
- `PHPSESSID` cookies and `.php` URL paths as PHP-use indicators
- Missing HSTS, CSP, `X-Content-Type-Options`, and `X-Frame-Options` headers
- Optionally, whether `/status.html` exposes PHP-FPM sample status content

Remote mode cannot inspect `php.ini`, SAPI, OPcache JIT, locale, MySQL charset, source code, or vendor backports. If a site does not disclose its PHP version, the result is `remote-unknown`; that does **not** prove the site is either patched or vulnerable.

## Requirements

- Python 3.10 or later
- No third-party Python packages are required
- A local PHP binary is required only for local runtime probing

The current report messages are written in Traditional Chinese. CVE identifiers, PHP versions, function names, and configuration names remain in their original form for easier comparison with official advisories.

## Usage

### Check the local PHP installation

```bash
python3 php_security_check_2026_12.py
```

Specify a PHP binary:

```bash
python3 php_security_check_2026_12.py --php /usr/bin/php8.3
```

### Scan source code and configuration

```bash
python3 php_security_check_2026_12.py \
  --code /var/www/html \
  --config /etc/php /etc/apache2 \
  --json report.json
```

### Check a remote website over HTTPS

```bash
python3 php_security_check_2026_12.py --url https://example.com/
```

Check multiple URLs:

```bash
python3 php_security_check_2026_12.py \
  --url https://example.com/ \
  --url https://example.net/login.php \
  --json remote-report.json
```

Or provide a URL list file with one URL per line. Blank lines and lines beginning with `#` are ignored:

```bash
python3 php_security_check_2026_12.py --urls-file urls.txt
```

### Check for a public PHP-FPM sample status page

Only use this option on systems you own or are authorized to test:

```bash
python3 php_security_check_2026_12.py \
  --url https://example.com/ \
  --check-fpm-status
```

### Check a version from an asset inventory

```bash
python3 php_security_check_2026_12.py --php-version 8.3.37
python3 php_security_check_2026_12.py --php-version 8.3.38
```

## Command-line options

| Option | Description |
| --- | --- |
| `--php PATH` | Path to the PHP binary. Defaults to `php` from `PATH`. |
| `--php-version VERSION` | Assess a supplied version instead of probing local PHP. |
| `--code PATH ...` | PHP source files or directories to scan. |
| `--config PATH ...` | Configuration files or directories to scan. |
| `--url URL` | Remote URL for a normal HTTPS `GET` check. Can be repeated. |
| `--urls-file PATH` | Text file containing one remote URL per line. |
| `--check-fpm-status` | Also request `/status.html` for each remote URL. Authorized systems only. |
| `--timeout SECONDS` | Remote request timeout. Default: 10 seconds. |
| `--json PATH` | Write a JSON report to the specified path. |
| `--fail-on-review` | Return exit code `2` when review findings exist. |
| `-h`, `--help` | Show command-line help. |

## Interpreting results

| Assessment | Meaning |
| --- | --- |
| `patched-by-version` | The upstream version number is at or above the fixed version. |
| `below-fixed-version` | The version number is below the fixed upstream release. Upgrade or verify vendor backports. |
| `unsupported` | The PHP branch is below 8.2 and was not covered by this upstream security release. |
| `unknown` | PHP could not be found or its version could not be determined. |
| `remote-version-below-fixed` | A remote header discloses a PHP version below the fixed release. |
| `remote-version-at-or-above-fixed` | A remote header discloses a version at or above the fixed release, assuming the header is accurate and the request reached the PHP origin. |
| `remote-version-unsupported` | A remote header discloses an unsupported PHP branch. |
| `remote-unknown` | The remote site does not disclose enough information to determine its PHP version or patch status. |

### Vendor backports

Linux distributions and commercial vendors often backport security fixes without changing the upstream PHP version number. Therefore, a version below the fixed upstream release means **“verify the vendor package changelog”**, not automatically **“exploitable.”**

Likewise, a disclosed version at or above the fixed release is not absolute proof of safety if headers are inaccurate, requests are served by a CDN or reverse proxy, or a copied PHP-FPM `status.html` file remains on the server.

### CLI versus web SAPI

The PHP CLI version and configuration may differ from PHP-FPM or `mod_php`. For production systems, run the checker with the PHP binary and configuration used by the web service, and verify the effective web SAPI settings separately.

## Exit codes

| Exit code | Meaning |
| --- | --- |
| `0` | No critical or high findings, and the assessment is not unknown. |
| `1` | The result could not be determined. |
| `2` | A critical or high finding was detected. With `--fail-on-review`, review findings also return `2`. |

## Safety and authorized use

This project is intended for defensive administration, asset inventory, and authorized security assessment.

- It does not send exploit payloads.
- Remote checks use normal HTTPS `GET` requests.
- Do not use `--check-fpm-status` against systems you do not own or are not authorized to test.
- A clean result is not a substitute for vendor advisories, package changelogs, configuration review, or a full vulnerability assessment.

## References

- [PHP News Archive 2026](https://www.php.net/archive/2026.php#2026-12-16-1)
- [PHP 8 ChangeLog](https://www.php.net/ChangeLog-8.php)

## License

This project is licensed under the [MIT License](LICENSE).
