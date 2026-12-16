from __future__ import annotations
from urllib.parse import urlsplit
from .httpclient import HttpResult, Resolver, request
from .model import Check, Status
from .profiles import ApiProbe, expand_env
from .util import ERROR_TEXT, fmt_ms


class ApiChecks:
    # --- API ------------------------------------------------------------------
    def _api_layer(self):
        o, p = self.o, self.profile
        if p:
            for url in p.probe_urls:
                if self.cancelled:
                    return
                r = request(url, route=self.primary, resolver=Resolver(overrides=self.overrides), timeout=o.timeout,
                            total_timeout=o.timeout * 2, read_limit=64 * 1024, ca_file=o.ca_file, cancel=self.cancel,
                            follow_redirects=False)
                self._api_result(f"GET {urlsplit(url).path or '/'}", url, r, "non5xx", {})
            for ap in p.api_probes:
                if self.cancelled:
                    return
                self._api_probe(ap)

    def _api_probe(self, ap: ApiProbe):
        import os
        if ap.require_env and not all(os.environ.get(v) for v in ap.require_env):
            self._check(Check("api", ap.name, ap.url, Status.SKIP,
                              f"нужна переменная окружения {', '.join(ap.require_env)}"))
            return
        if ap.skip_if_env and any(os.environ.get(v) for v in ap.skip_if_env):
            return
        url = expand_env(ap.url)
        headers = {k: expand_env(v) for k, v in ap.headers.items()}
        body = expand_env(ap.body).encode() if ap.body is not None else None
        r = request(url, method=ap.method, route=self.primary, resolver=Resolver(overrides=self.overrides),
                    headers=headers, body=body, timeout=self.o.timeout, total_timeout=self.o.timeout * 3,
                    read_limit=64 * 1024, ca_file=self.o.ca_file, cancel=self.cancel, follow_redirects=False)
        masked = {k: ("***" if any(s in k.lower() for s in ("key", "auth", "token", "secret", "cookie")) else v)
                  for k, v in headers.items()}
        self._api_result(f"{ap.method} · {ap.name}", url, r, ap.expect, masked)

    def _api_result(self, title, url, r: HttpResult, expect, headers):
        d = {"URL": url, "Ожидание": expect, "Фазы": " · ".join(f"{k} {fmt_ms(v)}" for k, v in r.phases.items())}
        if headers:
            d["Заголовки"] = headers
        if r.error_code:
            d["Ошибка"] = f"{r.error_phase}: {r.error_text}"
            self._check(Check("api", title, url, Status.FAIL, f"нет ответа: {r.error_phase} — "
                              f"{ERROR_TEXT.get(r.error_code, r.error_text)}", d, r.phases.get("total"),
                              tags=["api_net_fail"]))
            return
        code = r.status
        body_preview = r.body[:400].decode("utf-8", "replace").replace("\n", " ")
        if body_preview:
            d["Ответ (начало)"] = body_preview
        if expect == "2xx":
            ok = 200 <= code < 300
        elif expect == "non5xx":
            ok = code < 500
        elif expect == "any":
            ok = True
        else:
            ok = str(code) == expect
        st = Status.OK if ok else Status.FAIL
        tags = ["api_ok"] if ok else (["api_5xx"] if code >= 500 else ["api_unexpected"])
        note = "маршрут до бэкенда жив" if ok and expect == "non5xx" and code >= 400 else ""
        self._check(Check("api", title, url, st, f"HTTP {code} {r.reason}" + (f" — {note}" if note else ""), d,
                          r.phases.get("total"), tags=tags))
