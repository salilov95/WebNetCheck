from __future__ import annotations
import platform
import socket
from . import __version__
from . import extip
from .httpclient import decode_body, request
from .model import Check, Status
from .proxysettings import bypassed, env_route, pac_candidates, parse_manual, read_settings, wininet_route
from .transport import DIRECT, Route
from .util import ip_kind, is_ip_literal


class NetworkChecks:
    # --- среда ------------------------------------------------------------
    def _environment(self):
        env = {
            "WebNetCheck": __version__,
            "Компьютер": socket.gethostname(),
            "ОС": f"{platform.system()} {platform.release()} ({platform.version()})",
            "Python": platform.python_version(),
        }
        for fam, probe in (("IPv4", "8.8.8.8"), ("IPv6", "2001:4860:4860::8888")):
            env[f"Исходящий {fam}"] = self._source_ip(fam, probe) or "нет маршрута"
        try:
            from .dnscheck import configured_servers
            env["DNS-серверы"] = ", ".join(configured_servers()) or "-"
        except Exception:  # noqa: BLE001
            pass
        self.report.environment = env
        self._log("Среда: " + "; ".join(f"{k}={v}" for k, v in env.items()))

    @staticmethod
    def _source_ip(fam: str, probe: str) -> str | None:
        af = socket.AF_INET6 if fam == "IPv6" else socket.AF_INET
        try:
            s = socket.socket(af, socket.SOCK_DGRAM)
            s.connect((probe, 53))  # UDP connect не шлёт пакетов — только выбирает маршрут
            ip = s.getsockname()[0]
            s.close()
            if ip_kind(ip) == "linklocal":
                return None
            return ip
        except OSError:
            return None

    def _has_route(self, fam: str) -> bool:
        return bool(self._source_ip(fam, "8.8.8.8" if fam == "IPv4" else "2001:4860:4860::8888"))

    def _routes(self) -> list[Route]:
        o = self.o
        settings = read_settings()
        self.proxy_settings = settings
        system = wininet_route(settings)
        if settings.pac_url:
            r = request(settings.pac_url, timeout=5, total_timeout=8, read_limit=512 * 1024, ca_file=o.ca_file)
            if r.ok and r.status == 200:
                settings.pac_candidates = pac_candidates(decode_body(r))
            else:
                settings.notes.append(f"PAC не загрузился: {r.error_text or r.status}")
        if o.enabled("proxy"):
            d = {"WinINET включён": settings.wininet_enabled, "WinINET сервер": settings.wininet_server or "-",
                 "Исключения": settings.wininet_bypass or "-", "PAC (AutoConfigURL)": settings.pac_url or "-",
                 "Автоопределение (WPAD)": settings.auto_detect,
                 "Прокси из PAC": ", ".join(settings.pac_candidates) or "-",
                 "WinHTTP": settings.winhttp_text or "-",
                 "Переменные окружения": settings.env or "-"}
            if settings.pac_url:
                summary = f"PAC: {settings.pac_url}"
            elif system:
                summary = f"системный прокси {system.proxy_host}:{system.proxy_port}"
            else:
                summary = "прокси не настроен — прямое подключение"
            if system and bypassed(self.t.host, settings.wininet_bypass):
                summary += f" (но {self.t.host} в исключениях)"
            self._check(Check("proxy", "Системные настройки прокси", "Windows", Status.INFO, summary, d))
            if settings.pac_url:
                self._check(Check("proxy", "Логика PAC", settings.pac_url, Status.INFO,
                                  "PAC-скрипт не исполняется; для «Через системный» берётся первый PROXY из файла",
                                  {"Найдено": settings.pac_candidates or "ничего"}))
        manual = parse_manual(o.proxy) if o.proxy.strip() else None
        sysroute = system
        if not sysroute and settings.pac_candidates:
            pr = parse_manual(settings.pac_candidates[0])
            if pr:
                pr.origin = "pac"
                sysroute = pr
        if not sysroute:
            sysroute = env_route(settings)
        self.sysroute = sysroute
        self.extips: dict[str, extip.ExternalIP] = {}
        if o.enabled("extip") and not self.cancelled:
            self._external_ip(sysroute)

        def need(r: Route | None, what: str) -> Route:
            if r is None:
                self._check(Check("proxy", "Маршрут проверки", what, Status.WARN,
                                  f"{what}: прокси не найден/не задан — проверяю напрямую", tags=["proxy_missing"]))
                return DIRECT
            return r

        if o.route == "system":
            routes = [need(sysroute, "системный прокси")]
        elif o.route == "manual":
            routes = [need(manual, "ручной прокси")]
        elif o.route == "both":
            pr = manual or sysroute
            routes = [need(pr, "прокси для сравнения"), DIRECT] if pr else [DIRECT]
        else:
            routes = [DIRECT]
        uniq: list[Route] = []
        for r in routes:
            if r not in uniq:
                uniq.append(r)
        if uniq[0].is_proxy:
            self._log(f"Основной маршрут: {uniq[0].label} ({uniq[0].origin})")
        return uniq

    def _external_ip(self, sysroute: Route | None):
        """Каким адресом и через какого оператора компьютер выходит в интернет."""
        o = self.o
        found: dict[str, extip.ExternalIP] = {}
        for label, route in (("напрямую", DIRECT), ("через системный прокси", sysroute)):
            if route is None or self.cancelled:
                continue
            ext, errors = extip.lookup(route, timeout=min(o.timeout, 5.0), ca_file=o.ca_file, cancel=self.cancel)
            kind = "direct" if route is DIRECT else "proxy"
            title = f"Внешний IP · {label}"
            if ext is None:
                self._check(Check("proxy", title, "интернет", Status.INFO,
                                  "не определён: сервисы определения адреса недоступны",
                                  {"Ошибки": errors}, tags=[f"extip_{kind}_fail"]))
                continue
            found[kind] = ext
            self.report.environment[f"Внешний IP ({label})"] = ext.summary
            self._check(Check("proxy", title, ext.ip, Status.INFO, ext.summary,
                              {"Адрес": ext.ip, "ASN": ext.asn or "-", "Оператор": ext.operator or "-",
                               "Город": ext.city or "-", "Страна": ext.country or "-",
                               "Источник": ext.source, "Маршрут": route.label},
                              tags=[f"extip_{kind}"]))
        self.extips = found
        d, p = found.get("direct"), found.get("proxy")
        if d and p and d.ip != p.ip:
            self._check(Check("proxy", "Выход напрямую и через прокси", "интернет", Status.INFO,
                              f"разные адреса: напрямую {d.ip}, через прокси {p.ip}",
                              {"Напрямую": d.summary, "Через прокси": p.summary}, tags=["extip_differs"]))

    def _quick_resolve(self, host: str) -> tuple[list[str], list[str]]:
        if host.lower() in self.overrides:
            ip = self.overrides[host.lower()]
            return ([ip], []) if ":" not in ip else ([], [ip])
        if is_ip_literal(host):
            h = host.strip("[]")
            return ([h], []) if ":" not in h else ([], [h])
        v4, v6 = [], []
        for fam, lst in ((socket.AF_INET, v4), (socket.AF_INET6, v6)):
            try:
                for i in socket.getaddrinfo(host, 443, fam, socket.SOCK_STREAM):
                    if i[4][0] not in lst:
                        lst.append(i[4][0])
            except OSError:
                pass
        return v4, v6

    @property
    def _direct_optional(self) -> bool:
        """Работаем только через прокси — прямой доступ не обязателен."""
        return self.primary.is_proxy and len(self.routes) == 1

    def _families(self):
        for fam in ("IPv4", "IPv6"):
            if self.addrs.get(fam):
                yield fam, self.addrs[fam]

    def _soft(self, st: Status) -> Status:
        """Сбой прямой проверки при работе через прокси — не ошибка, а факт."""
        return Status.INFO if (self._direct_optional and st == Status.FAIL) else st
