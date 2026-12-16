from __future__ import annotations
import socket
from .httpclient import HttpResult, Resolver, request
from .model import Check, Status
from .transport import Route
from .util import ERROR_TEXT, fmt_ms, human_bytes


class HttpChecks:
    # --- HTTP ---------------------------------------------------------------
    def _http_layer(self):
        o = self.o
        variants: list[tuple[str | None, Route, str | None]] = []
        for r in self.routes:
            if r.is_proxy:
                variants.append((None, r, None))
            else:
                for fam, ips in self._families():
                    variants.append((fam, r, ips[0]))
        if not variants:
            self._check(Check("http", "HTTP", self.base_url, Status.FAIL, "нет адресов для подключения",
                              tags=["http_no_addr"]))
            return
        for fam, route, ip in variants:
            if self.cancelled:
                return
            fam_af = socket.AF_INET6 if fam == "IPv6" else (socket.AF_INET if fam == "IPv4" else 0)
            r = request(self.base_url, route=route, ip=ip, resolver=Resolver(fam_af, self.overrides),
                        timeout=o.timeout, total_timeout=o.timeout * 3, stall_timeout=o.stall_timeout,
                        ca_file=o.ca_file, cancel=self.cancel)
            self._http_check(r, fam, route)
            if self.main_page is None and r.ok and r.body:
                self.main_page = r

    def _http_check(self, r: HttpResult, fam, route):
        label = f"GET {fam or ''} {'· ' + route.label if route.is_proxy else ''}".replace("  ", " ").strip()
        tags = ["via_proxy"] if route.is_proxy else ["direct"]
        ph = r.phases
        d = {"URL": r.url, "Итоговый URL": r.final_url, "IP": r.ip or "-", "Маршрут": r.route,
             "Фазы": " · ".join(f"{k} {fmt_ms(v)}" for k, v in ph.items() if k != "total"),
             "Всего": fmt_ms(ph.get("total"))}
        if r.redirects:
            d["Редиректы"] = [f"{c} → {u}" for c, u in r.redirects]
        if r.status is not None:
            d["Ответ"] = f"{r.http_version} {r.status} {r.reason}"
            d["Тело"] = f"{human_bytes(r.body_len)}" + (f" из {human_bytes(r.content_length)}" if r.content_length else "")
            for h in ("server", "content-type", "via", "x-cache", "cf-ray", "x-served-by", "alt-svc", "location"):
                if r.header(h):
                    d[f"H: {h}"] = r.header(h)
        if r.error_code:
            d["Ошибка"] = f"{r.error_phase}: {r.error_text}"
            st = Status.FAIL
            summ = f"сбой на фазе {r.error_phase}: {ERROR_TEXT.get(r.error_code, r.error_text)}"
            tags += [f"http_err_{r.error_code}", f"http_phase_{r.error_phase}"]
            if r.status is not None:
                summ = f"HTTP {r.status}, но тело оборвано: {r.error_text}"
                tags.append("http_body_broken")
            self._check(Check("http", label, r.url, self._soft(st) if not route.is_proxy else st, summ, d,
                              ph.get("total"), fam, tags))
            return
        code = r.status
        if code >= 500:
            st, summ = Status.FAIL, f"HTTP {code} {r.reason} — ошибка на стороне сервиса"
            tags.append("http_5xx")
        elif code == 451:
            st, summ = Status.FAIL, "HTTP 451 — недоступно по юридическим причинам (блокировка)"
            tags.append("http_451")
        elif code in (401, 403, 407, 429):
            st, summ = Status.WARN, f"HTTP {code} {r.reason} — сервис отвечает, но не пускает"
            tags.append(f"http_{code}")
        elif code >= 400:
            st, summ = Status.WARN, f"HTTP {code} {r.reason}"
            tags.append("http_4xx")
        else:
            st, summ = Status.OK, f"HTTP {code} за {fmt_ms(ph.get('total'))} (TTFB {fmt_ms(ph.get('ttfb'))})"
            tags.append("http_ok")
        if r.redirects:
            summ += f", редиректов: {len(r.redirects)}"
        self._check(Check("http", label, r.url, st, summ, d, ph.get("total"), fam, tags))
        alt = r.header("alt-svc") or ""
        if "h3" in alt and not any("quic_advertised" in c.tags for c in self.report.checks):
            self._check(Check("http", "HTTP/3 (QUIC)", r.final_url, Status.INFO,
                              "сервер анонсирует HTTP/3: браузер может пойти по UDP/443 — здесь проверяется TCP",
                              {"Alt-Svc": alt}, tags=["quic_advertised"]))
