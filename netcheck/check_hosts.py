from __future__ import annotations
import json
import re
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from .discovery import discover, hosts_of, json_strings
from .httpclient import HttpResult, Resolver, decode_body, request
from .model import Check, HostRow, Status
from .util import ERROR_TEXT


class HostChecks:
    # --- зависимости ----------------------------------------------------------
    def _discover(self):
        page = self.main_page
        html = decode_body(page)
        self.resources, preconnect = discover(html, page.final_url or self.base_url)
        self.preconnect_hosts = preconnect
        self._log(f"Найдено ресурсов: {len(self.resources)}, хостов: {len(hosts_of(u for u, _ in self.resources))}")

    def _hosts_layer(self):
        o, p = self.o, self.profile
        main = self.t.host.lower()
        src: dict[str, str] = {main: "основной"}
        for h in (p.static_hosts if p else []):
            src.setdefault(h.lower(), "профиль")
        if (p is None or p.discover_html) and self.resources:
            for h in hosts_of(u for u, _ in self.resources):
                src.setdefault(h, "страница")
            for h in getattr(self, "preconnect_hosts", []):
                src.setdefault(h.lower(), "preconnect")
        if p and p.metadata_url:
            r = request(p.metadata_url, route=self.primary, timeout=o.timeout, total_timeout=o.timeout * 2,
                        ca_file=o.ca_file, resolver=Resolver(overrides=self.overrides))
            meta_hosts = []
            if r.ok and r.status == 200:
                try:
                    vals = json_strings(json.loads(decode_body(r)), p.metadata_path)
                    meta_hosts = sorted({v.lstrip(".").lower() for v in vals
                                         if "*" not in v and re.fullmatch(r"[A-Za-z0-9._-]+", v.lstrip("."))})
                    self._check(Check("hosts", "Метаданные сервиса", p.metadata_url, Status.OK,
                                      f"получено {len(meta_hosts)} хостов", {"Хосты": meta_hosts[:60]}))
                except ValueError as e:
                    self._check(Check("hosts", "Метаданные сервиса", p.metadata_url, Status.WARN, f"не JSON: {e}"))
            else:
                self._check(Check("hosts", "Метаданные сервиса", p.metadata_url, Status.WARN,
                                  f"не получены: {r.error_text or r.status}", tags=["meta_fail"]))
            for h in meta_hosts:
                src.setdefault(h, "метаданные")
        if len(src) == 1 and not (p and p.static_hosts):
            pass  # только основной хост — всё равно проверим строкой таблицы
        hosts = list(src.items())[: o.max_hosts]
        if len(src) > o.max_hosts:
            self._log(f"Хостов {len(src)}, проверяю первые {o.max_hosts}")
        fam_af = {"v4": socket.AF_INET, "v6": socket.AF_INET6}.get(o.family, 0)
        resolver = Resolver(fam_af, self.overrides)

        def one(host, source):
            url = f"https://{host}/"
            if host == main:
                url = f"{self.t.scheme}://{self.t.hostport}/"
            return host, source, request(url, route=self.primary, resolver=resolver, timeout=o.timeout,
                                         total_timeout=o.timeout * 2, read_limit=16 * 1024, keep_body=False,
                                         follow_redirects=False, ca_file=o.ca_file, cancel=self.cancel)

        fails = []
        with ThreadPoolExecutor(max_workers=10) as ex:
            futs = [ex.submit(one, h, s) for h, s in hosts]
            for f in as_completed(futs):
                host, source, r = f.result()
                row = self._host_row(host, source, r)
                self.report.hosts.append(row)
                self.emit("host", row)
                if row.status == Status.FAIL:
                    fails.append(host)
        total = len(hosts)
        bad = [h for h in self.report.hosts if h.status == Status.FAIL]
        warn = [h for h in self.report.hosts if h.status == Status.WARN]
        d = {"Проверено": total, "Сбоев": len(bad), "Предупреждений": len(warn)}
        if bad:
            d["Недоступны"] = [f"{h.host} — {h.note}" for h in bad]
        if warn:
            d["С замечаниями"] = [f"{h.host} — {h.note}" for h in warn]
        st = Status.FAIL if any(h.source in ("профиль", "основной") for h in bad) else \
            (Status.WARN if bad or warn else Status.OK)
        tags = ["hosts_ok"] if not bad else ["hosts_fail"]
        if bad and not any(h.source == "основной" for h in bad):
            tags.append("deps_fail_main_ok")
        okn = total - len(bad) - len(warn)
        summ = f"в норме {okn} из {total}"
        if bad:
            summ += f"; сбой: {', '.join(h.host for h in bad[:4])}" + (" …" if len(bad) > 4 else "")
        if warn:
            summ += f"; с замечаниями: {', '.join(h.host for h in warn[:4])}" + (" …" if len(warn) > 4 else "")
        self._check(Check("hosts", "Хосты сервиса", self.t.host, st, summ, d, tags=tags))

    def _host_row(self, host, source, r: HttpResult) -> HostRow:
        ph = r.phases
        row = HostRow(host=host, source=source, ip=r.ip or "-", dns_ms=ph.get("dns"), tcp_ms=ph.get("tcp"),
                      tls_ms=ph.get("tls"), total_ms=ph.get("total"))
        row.family = "IPv6" if ":" in (r.ip or "") and not r.ip.startswith("proxy") else (
            "IPv4" if r.ip and not r.ip.startswith("proxy") else "-")
        if r.tls:
            row.tls = r.tls.version.replace("TLSv", "")
        mandatory = source in ("основной", "профиль")
        if r.error_code and r.status is None:
            row.status = Status.FAIL if mandatory else Status.WARN
            row.note = f"{r.error_phase}: {ERROR_TEXT.get(r.error_code, r.error_text)}"
            if r.error_code == "proxy":
                row.note = "proxy: " + r.error_text[:120]
            if r.error_code == "tls_verify":
                row.note = "TLS: " + r.error_text[:120]
            if not mandatory and r.error_phase == "dns":
                row.note += " (сторонний хост — часто режется блокировщиком/DNS-фильтром)"
        elif r.error_code:
            # заголовки пришли, оборвалось тело — для корня хоста достаточно факта ответа
            row.http = str(r.status)
            row.status = Status.OK
            row.note = f"ответ есть, тело оборвано: {r.error_text[:80]}"
        else:
            row.http = str(r.status)
            if r.status >= 500:
                row.status = Status.FAIL if mandatory else Status.WARN
                row.note = f"HTTP {r.status} — ошибка сервиса"
            else:
                row.status = Status.OK
                row.note = "" if r.status < 400 else "отвечает (корень хоста не обязан отдавать 200)"
        return row
