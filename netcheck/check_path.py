from __future__ import annotations
import socket
from concurrent.futures import ThreadPoolExecutor
from . import icmp as icmpmod
from .model import Check, Hop, Status
from .util import fmt_ms


class PathChecks:
    # --- ICMP / маршрут -----------------------------------------------------
    def _icmp_layer(self):
        o = self.o
        for fam, ips in self._families():
            ip = ips[0]
            if o.enabled("icmp"):
                try:
                    st = icmpmod.ping(ip, count=o.ping_count, cancel=self.cancel)
                except icmpmod.IcmpUnavailable as e:
                    self._check(Check("icmp", f"Ping {fam}", ip, Status.SKIP, f"ICMP недоступен: {e}", family=fam))
                    continue
                d = {"Отправлено": st.sent, "Получено": st.received, "Потери": f"{st.loss_pct:.0f}%",
                     "RTT avg": fmt_ms(st.avg), "RTT min/max": f"{fmt_ms(min(st.rtts))} / {fmt_ms(max(st.rtts))}"
                     if st.rtts else "-", "Джиттер": fmt_ms(st.jitter),
                     "Статусы": ", ".join(icmpmod.STATUS_TEXT.get(s, s) for s in dict.fromkeys(st.statuses))}
                if st.received == st.sent:
                    status, summ, tags = Status.OK, f"0% потерь, avg {fmt_ms(st.avg)}", ["icmp_ok"]
                elif st.received:
                    status, summ, tags = Status.WARN, f"потери {st.loss_pct:.0f}%, avg {fmt_ms(st.avg)}", ["icmp_loss"]
                else:
                    status = Status.WARN
                    tags = ["icmp_blocked"]
                    summ = "нет ответов — ICMP фильтруется или хост недоступен"
                    if any(s in ("host_unreachable", "net_unreachable") for s in st.statuses):
                        tags.append("icmp_unreachable")
                        summ = "ICMP unreachable — нет маршрута до хоста"
                self._check(Check("icmp", f"Ping {fam}", ip, status, summ, d, st.avg, fam, tags))
            if self.cancelled:
                return
            if o.enabled("trace"):
                self._trace(fam, ip)
            if self.cancelled:
                return
            if o.enabled("pmtu"):
                if fam == "IPv4":
                    try:
                        mtu, note = icmpmod.path_mtu_v4(ip, cancel=self.cancel)
                    except icmpmod.IcmpUnavailable as e:
                        self._check(Check("path", "Path MTU", ip, Status.SKIP, str(e), family=fam))
                        continue
                    if mtu is None:
                        self._check(Check("path", "Path MTU (DF)", ip, Status.SKIP, note, family=fam,
                                          tags=["pmtu_unknown"]))
                    elif mtu >= 1500:
                        self._check(Check("path", "Path MTU (DF)", ip, Status.OK, f"{mtu} байт", {"Пояснение": note},
                                          family=fam, tags=["pmtu_ok"]))
                    else:
                        self._check(Check("path", "Path MTU (DF)", ip, Status.WARN,
                                          f"{mtu} байт < 1500 — туннель/PPPoE/VPN на пути",
                                          {"Пояснение": note, "MTU": mtu}, family=fam, tags=["pmtu_low"]))
                else:
                    self._check(Check("path", "Path MTU (DF)", ip, Status.SKIP,
                                      "для IPv6 ОС фрагментирует сама — поиск через ICMP недостоверен", family=fam))

    def _trace(self, fam: str, ip: str):
        try:
            raw = icmpmod.traceroute(ip, cancel=self.cancel)
        except icmpmod.IcmpUnavailable as e:
            self._check(Check("path", f"Traceroute {fam}", ip, Status.SKIP, f"ICMP недоступен: {e}", family=fam))
            return
        names: dict[str, str | None] = {}
        hop_ips = sorted({h[1] for h in raw if h[1]})

        def rdns(a):
            try:
                return a, socket.gethostbyaddr(a)[0]
            except OSError:
                return a, None

        if hop_ips and not self.cancelled:
            with ThreadPoolExecutor(max_workers=8) as ex:
                futs = [ex.submit(rdns, a) for a in hop_ips]
                for f in futs:
                    try:
                        a, n = f.result(timeout=3)
                        names[a] = n
                    except Exception:  # noqa: BLE001
                        pass
        hops = []
        for ttl, hip, rtt, reached in raw:
            h = Hop(fam, ttl, hip, rtt, names.get(hip) if hip else None, reached)
            hops.append(h)
            self.report.hops.append(h)
            self.emit("hop", h)
        reached = any(h.reached for h in hops)
        answered = [h for h in hops if h.ip]
        last = answered[-1] if answered else None
        d = {"Хопов": len(hops), "Ответили": len(answered),
             "Последний ответивший": f"#{last.ttl} {last.ip} {last.name or ''}".strip() if last else "-"}
        if reached:
            self._check(Check("path", f"Traceroute {fam}", ip, Status.OK, f"цель достигнута за {len(hops)} хоп(ов)",
                              d, family=fam, tags=["trace_ok"]))
        else:
            self._check(Check("path", f"Traceroute {fam}", ip, Status.INFO,
                              f"цель не ответила; последний хоп #{last.ttl} {last.ip}" if last else
                              "ни один хоп не ответил", d, family=fam,
                              tags=["trace_incomplete"]))
