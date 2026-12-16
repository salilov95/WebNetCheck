from __future__ import annotations
import socket
from urllib.parse import urlsplit
from . import speedtest
from .model import Check, Status
from .util import human_bytes

NEUTRAL_SNI = 'www.example.com'


class SpeedChecks:
    # --- скорость ---------------------------------------------------------------
    def _speed_layer(self):
        """Замедление по имени: один объект с одного сервера — с настоящим SNI и с проверяемым."""
        o, p = self.o, self.profile
        if not p or not p.speed_tests:
            return
        for st in p.speed_tests:
            host = st.connect or (urlsplit(st.url).hostname or "")
            for route in self.routes:
                if self.cancelled:
                    return
                ip = None
                if not route.is_proxy:
                    try:
                        fam_af = socket.AF_INET6 if o.family == "v6" else socket.AF_INET
                        ip = socket.getaddrinfo(host, 443, fam_af, socket.SOCK_STREAM)[0][4][0]
                    except OSError:
                        self._check(Check("content", f"Скорость · {st.name}", host, Status.SKIP,
                                          f"имя {host} не разрешилось", tags=["speed_inconclusive"]))
                        continue
                self._speed_one(st, route, ip)

    def _speed_one(self, st, route, ip):
        o = self.o
        kw = dict(route=route, ip=ip, connect_host=st.connect or None, timeout=o.timeout, window=8.0,
                  stall=min(o.stall_timeout, 5.0), max_bytes=st.max_bytes, ca_file=o.ca_file, cancel=self.cancel)
        title = f"Скорость · {st.name}" + (f" · {route.label}" if route.is_proxy else "")
        rtags = ["via_proxy"] if route.is_proxy else ["direct"]

        def line(r: speedtest.SpeedResult) -> str:
            if r.error and not r.received:
                return r.error_text
            s = f"HTTP {r.status}, {human_bytes(r.received)} за {r.seconds:.1f} s"
            if r.kbps:
                s += f" = {r.kbps:.0f} KiB/s"
            return s + (" · передача замерла" if r.stalled else "")

        control = speedtest.measure(st.url, **kw)
        d = {"Объект": st.url, "Сервер": f"{st.connect or urlsplit(st.url).hostname} ({ip or route.label})",
             "С настоящим именем": line(control)}
        if self.cancelled:
            return
        if not st.sni:
            if control.ok and control.received and not control.stalled:
                self._check(Check("content", title, st.url, Status.OK, line(control), d, tags=["speed_ok"] + rtags))
            else:
                self._check(Check("content", title, st.url, self._soft(Status.FAIL) if not route.is_proxy
                                  else Status.FAIL, line(control), d, tags=["speed_fail"] + rtags))
            return
        if not control.ok or control.received < 256 * 1024:
            kind, why = speedtest.verdict(control, control)
            self._check(Check("content", title, st.sni, Status.SKIP, why, d, tags=["speed_inconclusive"] + rtags))
            return
        test = speedtest.measure(st.url, sni=st.sni, **kw)
        d[f"С именем {st.sni}"] = line(test)
        kind, why = speedtest.verdict(control, test)
        if kind in ("throttled", "blocked") and not self.cancelled:
            # Защита от ложного вывода: сервер мог сам плохо обслуживать любое чужое имя.
            neutral = speedtest.measure(st.url, sni=NEUTRAL_SNI, **kw)
            d[f"С нейтральным именем {NEUTRAL_SNI}"] = line(neutral)
            if speedtest.verdict(control, neutral)[0] != "ok":
                kind = "inconclusive"
                why = ("с нейтральным именем результат такой же — сервер сам не обслуживает чужие имена, "
                       "тест на нём непоказателен")
        d["Вывод"] = why
        if test.kbps is not None:
            d["KiB/s"] = {"контроль": round(control.kbps or 0), "тест": round(test.kbps)}
        status = {"ok": Status.OK, "throttled": Status.FAIL, "blocked": Status.FAIL}.get(kind, Status.SKIP)
        if status == Status.FAIL and not route.is_proxy:
            status = self._soft(status)
        tag = {"ok": "speed_ok", "throttled": "speed_throttled", "blocked": "speed_sni_blocked"}.get(
            kind, "speed_inconclusive")
        self._check(Check("content", title, st.sni, status, why, d, tags=[tag] + rtags))
