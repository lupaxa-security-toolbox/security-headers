<p align="center">
  <a href="https://github.com/lupaxa-security-toolbox">
    <img src="https://raw.githubusercontent.com/the-lupaxa-project/brand-assets/master/logos/organisations/security-toolbox/readme-logo.png" alt="Security Toolbox" />
  </a>
</p>

<h1 align="center">Security Headers</h1>

Security Headers inspects a website and reports its HTTP security headers, cookies, and transport setup. It describes what it finds and does not score or grade it.
The library import is `lupaxa.security_headers`. The command is `security-headers`.

## Install

Python 3.11 or newer. The runtime dependency is Rich, which draws the progress spinner and the result tables.

```bash
pip install lupaxa-security-headers
```

## Library

```python
from lupaxa.security_headers import inspect, inspect_headers, inspect_many

report = inspect("https://example.com/")
hsts = report.header("Strict-Transport-Security")
print(hsts.present, hsts.values)

reports = inspect_many(["https://example.com/", "https://example.org/"])
print(reports[0].to_dict())

offline = inspect_headers({"X-Content-Type-Options": "nosniff"}, url="https://example.com/")
print(offline.security_headers)
```

`inspect` fetches one URL and returns a `Report`. `inspect_many` validates every URL first, then inspects them in order.
A fetch failure becomes a report with `error` set. `inspect_headers` describes headers without a network request and omits the transport details.

## Command Line

```bash
security-headers example.com
security-headers example.com example.org --format json
security-headers example.com --max-redirects 0
```

`--timeout` defaults to 10 seconds. `--max-redirects` defaults to 5, and `0` reports the redirect response itself. `--insecure` skips certificate verification for the fetch.
`--user-agent` sets the request's User-Agent. A terminal shows a spinner on stderr while the inspection runs. `--no-color` or `NO_COLOR` turns colour off.

The command exits 0 when every inspection finished, 1 when an inspection failed, 2 for invalid arguments or a bad URL, and 130 when interrupted.

## Report Contents

- The final URL, status code, and each redirect with its response headers.
- Whether HTTPS is available, whether the certificate is trusted, and what the HTTP port does.
- The core security headers, marked `Not set` when absent, plus any CORS, report-only, reporting, legacy, and server headers that were sent.
- Every cookie, including its value and all attributes.
- All remaining response headers.

Values are shown in full. Notes explain what a value does in the browser. Control characters appear as escapes such as `\x1b` in table output.
Cookie values can contain session tokens, so take care when sharing a report.

## Development

```bash
make init
make python-check
```

<a href="https://github.com/the-lupaxa-project">
    <img src="https://raw.githubusercontent.com/the-lupaxa-project/brand-assets/master/logos/components/footer-for-child-orgs.svg" alt="The Lupaxa Project Footer" width="100%" />
</a>
