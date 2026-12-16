from __future__ import annotations
import socket
from . import quic as quicmod
from . import udp as udpmod
from .model import Check, Status
from .util import fmt_ms, is_ip_literal

QUIC_CONTROL = ('www.google.com', 'cloudflare.com', 'yandex.ru')

NEUTRAL_SNI = 'www.example.com'


class DatagramChecks:
    # --- UDP / QUIC -----------------------------------------------------------
    def _udp_layer(self):
        """Ходит ли UDP наружу и с какого адреса. Всегда напрямую: HTTP-прокси UDP не переносит."""
        p = self.profile
        replies = udpmod.probe(timeout=min(self.o.timeout, 2.0), cancel=self.cancel)
        ok = [r for r in replies if r.ok]
        d = {r.server: (f"{r.mapped_ip}:{r.mapped_port} за {fmt_ms(r.rtt_ms)}" if r.ok else
                        {"dns": "имя сервера не разрешилось", "timeout": "нет ответа"}.get(r.error, r.error))
             for r in replies}
        tags = []
        if p and p.udp_needed:
            tags.append("udp_needed")
            d["В этом сервисе по UDP"] = p.udp_needed
        if all(r.error == "dns" for r in replies):
            self._check(Check("udp", "UDP наружу (STUN)", "интернет", Status.SKIP,
                              "имена STUN-серверов не разрешились — проверить UDP нечем", d, tags=tags))
            return
        if not ok:
            self._check(Check("udp", "UDP наружу (STUN)", "интернет", Status.WARN,
                              "ни один STUN-сервер не ответил", d, tags=tags + ["udp_blocked"]))
            return
        ips = list(dict.fromkeys(r.mapped_ip for r in ok))
        ports = {r.mapped_port for r in ok}
        mapped = ips[0]
        d["Внешний адрес по UDP"] = ", ".join(ips)
        if len(ok) > 1:
            d["NAT"] = ("для разных серверов разные порты (симметричный NAT) — прямые P2P-соединения затруднены"
                        if len(ports) > 1 else "один и тот же порт для разных серверов — NAT не мешает P2P")
        tags += ["udp_ok"]
        summ = f"проходит, внешний адрес {mapped} (ответили {len(ok)} из {len(replies)})"
        direct, proxy = self.extips.get("direct"), self.extips.get("proxy")
        if proxy:
            d["Внешний адрес через прокси (TCP)"] = proxy.ip
        if direct:
            d["Внешний адрес напрямую (TCP)"] = direct.ip
        if proxy and proxy.ip not in ips:
            tags.append("udp_bypasses_proxy")
            summ += " — мимо системного прокси"
        elif proxy:
            tags.append("udp_via_tunnel")
        avg = sum(r.rtt_ms for r in ok) / len(ok)
        self._check(Check("udp", "UDP наружу (STUN)", "интернет", Status.OK, summ, d, avg, tags=tags))

    def _quic_layer(self):
        """Проба QUIC Initial на UDP/443 с настоящим SNI. Только напрямую."""
        o, t, p = self.o, self.t, self.profile
        advertised = any("quic_advertised" in c.tags for c in self.report.checks)
        if any("udp_blocked" in c.tags for c in self.report.checks):
            self._check(Check("udp", "QUIC (HTTP/3)", t.host, Status.SKIP,
                              "UDP наружу не проходит вообще — QUIC проверять бессмысленно"))
            return
        targets: list[tuple[str, str, str, bool]] = []      # host, ip, family, ожидается ли QUIC
        listed = [h.lower() for h in (p.quic_hosts if p else [])]
        if t.is_https and t.port == 443 and not is_ip_literal(t.host):
            for fam, ips in self._families():
                targets.append((t.host, ips[0], fam, advertised or t.host.lower() in listed))
        for h in listed:
            if h == t.host.lower() or o.family == "v6":
                continue
            try:
                ip = socket.getaddrinfo(h, 443, socket.AF_INET, socket.SOCK_DGRAM)[0][4][0]
            except OSError:
                self._check(Check("udp", "QUIC (HTTP/3)", h, Status.SKIP, "имя не разрешилось", family="IPv4"))
                continue
            targets.append((h, ip, "IPv4", True))
        control: list[str | None] = []                       # ленивый кэш: [] = ещё не проверяли

        def control_host() -> str | None:
            if not control:
                found = None
                for h in QUIC_CONTROL:
                    try:
                        ip = socket.getaddrinfo(h, 443, socket.AF_INET, socket.SOCK_DGRAM)[0][4][0]
                    except OSError:
                        continue
                    if quicmod.probe(ip, h, timeout=2.0, cancel=self.cancel).answered:
                        found = h
                        break
                control.append(found)
            return control[0]

        tmo = min(o.timeout, 3.0)
        for host, ip, fam, expected in targets:
            if self.cancelled:
                return
            r = quicmod.probe(ip, host, timeout=tmo, cancel=self.cancel)
            d = {"Адрес": f"{ip}:443/udp", "SNI": host, "Отправлено Initial": r.sent, "Ответ": r.detail or "-"}
            title = "QUIC (HTTP/3)"
            if r.answered:
                self._check(Check("udp", title, host, Status.OK, f"сервер отвечает по QUIC за {fmt_ms(r.rtt_ms)}",
                                  d, r.rtt_ms, fam, ["quic_ok"]))
                continue
            alt = quicmod.probe(ip, NEUTRAL_SNI, timeout=2.0, cancel=self.cancel)
            d[f"С нейтральным SNI ({NEUTRAL_SNI})"] = alt.detail or "-"
            if alt.answered:
                self._check(Check("udp", title, host, self._soft(Status.FAIL),
                                  "с настоящим именем ответа нет, с нейтральным — есть: возможна фильтрация по SNI",
                                  d, family=fam, tags=["quic_sni_filtered"]))
                continue
            ctl = control_host()
            d["Контроль QUIC"] = f"{ctl} отвечает" if ctl else "не ответил ни один из: " + ", ".join(QUIC_CONTROL)
            if not ctl:
                self._check(Check("udp", title, host, Status.WARN if expected else Status.INFO,
                                  "UDP/443 не проходит ни к этому серверу, ни к контрольным",
                                  d, family=fam, tags=["quic_udp443_closed"]))
            elif expected:
                self._check(Check("udp", title, host, self._soft(Status.WARN),
                                  "ответа нет, хотя сервис поддерживает HTTP/3, а к другим серверам QUIC проходит",
                                  d, family=fam, tags=["quic_blocked"]))
            else:
                self._check(Check("udp", title, host, Status.INFO,
                                  "сервер не отвечает по QUIC — скорее всего, не поддерживает HTTP/3",
                                  d, family=fam, tags=["quic_unsupported"]))
