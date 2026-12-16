from __future__ import annotations
import re
import threading
import time
from dataclasses import asdict, dataclass, field
from urllib.parse import urlsplit
from .diagnosis import diagnose
from .dnscheck import investigate
from .httpclient import HttpResult, parse_url
from .model import Check, Diagnosis, Report, Status
from .profiles import Profile, load_all

from .check_network import NetworkChecks
from .check_path import PathChecks
from .check_tcp import TcpChecks
from .check_tls import TlsChecks
from .check_http import HttpChecks
from .check_udp import DatagramChecks
from .check_speed import SpeedChecks
from .check_hosts import HostChecks
from .check_api import ApiChecks
from .check_content import ContentChecks

ALL_CHECKS = ("proxy", "extip", "dns", "icmp", "trace", "pmtu", "tcp", "tls", "http", "udp", "quic", "hosts", "api",
              "content", "speed")



@dataclass
class Options:
    target: str = ""                   # URL или хост; если пусто — base_url профиля
    profile: str | None = None
    family: str = "auto"               # auto | v4 | v6
    route: str = "direct"              # direct | system | manual | both
    proxy: str = ""                    # host:port для route=manual (или both, если задан)
    forced_ip: str = ""                # подменить DNS для основного хоста
    ports: list[int] = field(default_factory=lambda: [443, 80])
    checks: list[str] = field(default_factory=lambda: list(ALL_CHECKS))
    public_dns: bool = True
    doh: bool = True
    asset_count: int | None = None
    min_asset_size: int | None = None
    max_asset_size: int = 25 * 1024 * 1024
    range_size: int | None = None
    timeout: float = 8.0
    stall_timeout: float = 15.0
    download_timeout: float = 90.0
    max_hosts: int = 80
    ca_file: str | None = None
    ping_count: int = 4

    def enabled(self, name: str) -> bool:
        return name in self.checks


def normalize_target(t: str) -> str:
    t = t.strip()
    if not t:
        return ""
    if not re.match(r"^[a-z]+://", t, re.I):
        t = "https://" + t
    u = urlsplit(t)
    if not u.path:
        t += "/"
    return t


class Engine(NetworkChecks, PathChecks, TcpChecks, TlsChecks, HttpChecks, DatagramChecks, SpeedChecks, HostChecks, ApiChecks, ContentChecks):
    """Один прогон диагностики. Запускать run() в фоновом потоке."""

    STAGES = ["Среда и прокси", "DNS", "ICMP и маршрут", "TCP", "TLS", "HTTP", "UDP и QUIC", "Зависимости",
              "API-пробы", "Контент и скорость", "Диагноз"]

    def __init__(self, opts: Options, on_event=None, profiles: dict[str, Profile] | None = None):
        self.o = opts
        self.emit = on_event or (lambda kind, payload: None)
        self.cancel = threading.Event()
        self.profiles = profiles if profiles is not None else load_all()
        self.profile: Profile | None = self.profiles.get(opts.profile) if opts.profile else None
        self.report: Report | None = None
        self._lock = threading.Lock()

    # --- события -----------------------------------------------------------
    def _check(self, c: Check) -> Check:
        with self._lock:
            self.report.checks.append(c)
        self.emit("check", c)
        return c

    def _log(self, msg: str):
        self.emit("log", msg)

    def _stage(self, idx: int):
        self.emit("stage", (idx, len(self.STAGES), self.STAGES[idx]))

    def stop(self):
        self.cancel.set()

    @property
    def cancelled(self) -> bool:
        return self.cancel.is_set()

    # --- основной сценарий -------------------------------------------------
    def run(self) -> Report:
        o = self.o
        p = self.profile
        base_url = o.target or (p.base_url if p else "")
        opts_dump = asdict(o)
        self.report = Report(target=base_url, profile=p.name if p else "ad-hoc", options=opts_dump)
        try:
            if not base_url:
                raise ValueError("не задан адрес: укажите URL/хост или выберите профиль")
            base_url = self.report.target = normalize_target(base_url)
            self.t = parse_url(base_url)
            self.base_url = base_url
            self.overrides = {self.t.host.lower(): o.forced_ip.strip()} if o.forced_ip.strip() else {}
            self._run_all()
        except Exception as e:  # noqa: BLE001
            self._check(Check("http", "Запуск проверки", base_url or "-", Status.FAIL,
                              f"не удалось начать: {e}", tags=["fatal"]))
        self.report.cancelled = self.cancelled
        self._stage(len(self.STAGES) - 1)
        try:
            self.report.diagnosis = diagnose(self.report)
        except Exception as e:  # noqa: BLE001
            self._log(f"ошибка построения диагноза: {e}")
            self.report.diagnosis = [Diagnosis(Status.WARN, "Не удалось сформировать вывод",
                                               "Посмотрите отдельные проверки и журнал.")]
        self.report.finished = time.time()
        self.emit("done", self.report)
        return self.report

    def _run_all(self):
        o, t = self.o, self.t
        self._stage(0)
        self._environment()
        self.routes = self._routes()
        self.primary = self.routes[0]
        if self.cancelled:
            return

        # DNS
        self._stage(1)
        want_v6 = o.family in ("auto", "v6")
        if o.enabled("dns"):
            dns_out = investigate(t.host, want_v6=want_v6, route=self.primary, public=o.public_dns, doh=o.doh,
                                  ca_file=o.ca_file, cancel=self.cancel, overrides=self.overrides)
            for c in dns_out.checks:
                self._check(c)
            v4, v6 = dns_out.system_v4, dns_out.system_v6
        else:
            v4, v6 = self._quick_resolve(t.host)
        self.addrs = {"IPv4": v4 if o.family in ("auto", "v4") else [],
                      "IPv6": v6 if o.family in ("auto", "v6") else []}
        if o.family == "v6" and not v6:
            self._check(Check("dns", "Адреса IPv6", t.host, Status.FAIL, "нет AAAA — проверка по IPv6 невозможна",
                              tags=["no_aaaa"]))
        self.local = {"IPv4": self._has_route("IPv4"), "IPv6": self._has_route("IPv6")}
        if self.addrs["IPv6"] and not self.local["IPv6"]:
            self._check(Check("path", "IPv6 на этом компьютере", "локально", Status.INFO,
                              "нет маршрута IPv6 — проверки по IPv6 пропущены", tags=["local_no_ipv6"]))
            self.addrs["IPv6"] = []
        if self.cancelled:
            return

        # ICMP / traceroute / PMTU — всегда напрямую
        self._stage(2)
        self._icmp_layer()
        if self.cancelled:
            return

        self._stage(3)
        if o.enabled("tcp"):
            self._tcp_layer()
        if self.cancelled:
            return

        self._stage(4)
        if o.enabled("tls") and t.is_https:
            self._tls_layer()
        if self.cancelled:
            return

        self._stage(5)
        self.main_page: HttpResult | None = None
        if o.enabled("http") or o.enabled("hosts") or o.enabled("content"):
            self._http_layer()
        if self.cancelled:
            return

        self._stage(6)
        if o.enabled("udp"):
            self._udp_layer()
        if o.enabled("quic") and not self.cancelled:
            self._quic_layer()
        if self.cancelled:
            return

        self._stage(7)
        self.resources: list[tuple[str, str]] = []
        if self.main_page is not None and self.main_page.body:
            self._discover()
        if o.enabled("hosts"):
            self._hosts_layer()
        if self.cancelled:
            return

        self._stage(8)
        if o.enabled("api"):
            self._api_layer()
        if self.cancelled:
            return

        self._stage(9)
        if o.enabled("content"):
            self._content_layer()
        if o.enabled("speed") and not self.cancelled:
            self._speed_layer()
