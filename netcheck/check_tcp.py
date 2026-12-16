from __future__ import annotations
import socket
import time
from concurrent.futures import ThreadPoolExecutor
from .model import Check, Status
from .util import ERROR_TEXT, fmt_ms

TCP_CONTROL = (('1.1.1.1', 443), ('8.8.8.8', 443), ('77.88.8.8', 443))


class TcpChecks:
    # --- TCP ----------------------------------------------------------------
    def _tcp_layer(self):
        o, t = self.o, self.t
        ports = list(dict.fromkeys([t.port] + (self.profile.tcp_ports if self.profile and self.profile.tcp_ports
                                               else o.ports)))
        jobs = []
        with ThreadPoolExecutor(max_workers=8) as ex:
            for fam, ips in self._families():
                for ip in ips[:2]:
                    for port in ports:
                        jobs.append((fam, ip, port, ex.submit(self._tcp_one, ip, port)))
            for fam, ip, port, f in jobs:
                ms, code, text = f.result()
                main = port == t.port
                if code is None:
                    self._check(Check("tcp", f"TCP {port}", ip, Status.OK, f"соединение за {fmt_ms(ms)}",
                                      {"Адрес": f"{ip}:{port}"}, ms, fam, ["tcp_ok"] + (["tcp_main_ok"] if main else [])))
                else:
                    st = Status.FAIL if main else Status.WARN
                    if code == "refused":
                        hint = "хост жив и отвечает RST: порт закрыт или отклонён фильтром"
                    elif code == "timeout":
                        hint = "SYN без ответа: пакеты отбрасываются (firewall/DROP) или хост лежит"
                    else:
                        hint = ERROR_TEXT.get(code, text)
                    self._check(Check("tcp", f"TCP {port}", ip, self._soft(st), hint,
                                      {"Адрес": f"{ip}:{port}", "Ошибка": text, "Код": code}, ms, fam,
                                      [f"tcp_{code}"] + ([f"tcp_main_{code}"] if main else [])))
            main_jobs = [j for j in jobs if j[2] == t.port]
            if main_jobs and all(j[3].result()[1] is not None for j in main_jobs) and not self.cancelled:
                self._tcp_control(ex)

    def _tcp_control(self, ex):
        """Основной порт недоступен: есть ли вообще интернет по TCP — или закрыт именно этот сервис."""
        res = [(ip, port, f) for ip, port, f in ((i, p, ex.submit(self._tcp_one, i, p)) for i, p in TCP_CONTROL)]
        ok = [f"{ip}:{port} за {fmt_ms(f.result()[0])}" for ip, port, f in res if f.result()[1] is None]
        d = {"Проверены": ", ".join(f"{ip}:{port}" for ip, port, _ in res), "Ответили": ok or "никто"}
        if ok:
            self._check(Check("tcp", "Контроль: другие адреса", "интернет", Status.INFO,
                              f"интернет по TCP есть ({len(ok)} из {len(res)}) — недоступны именно адреса сервиса",
                              d, tags=["control_ok"]))
        else:
            self._check(Check("tcp", "Контроль: другие адреса", "интернет", Status.INFO,
                              "контрольные адреса тоже недоступны — похоже, прямого выхода в интернет нет",
                              d, tags=["control_fail"]))

    def _tcp_one(self, ip, port):
        t0 = time.perf_counter()
        try:
            s = socket.socket(socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(self.o.timeout)
            s.connect((ip, port))
            ms = (time.perf_counter() - t0) * 1000
            s.close()
            return ms, None, ""
        except OSError as e:
            from .util import classify_error
            return (time.perf_counter() - t0) * 1000, classify_error(e), str(e)
