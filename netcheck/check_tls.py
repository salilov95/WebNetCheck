from __future__ import annotations
from .model import Check, Status
from .transport import NetError, Route, interception_marker, open_stream, tls_wrap
from .util import ERROR_TEXT, fmt_ms, is_ip_literal


class TlsChecks:
    # --- TLS ----------------------------------------------------------------
    def _tls_layer(self):
        t = self.t
        sni = None if is_ip_literal(t.host) else t.host
        targets: list[tuple[str | None, Route, str | None]] = []
        for r in self.routes:
            if r.is_proxy:
                targets.append((None, r, None))
            else:
                for fam, ips in self._families():
                    targets.append((fam, r, ips[0]))
        for fam, route, ip in targets:
            if self.cancelled:
                return
            self._tls_one(fam, route, ip, sni)

    def _tls_session(self, route, ip, sni, verify=True, only=None):
        sock, _ = open_stream(route, self.t.host, self.t.port, ip, self.o.timeout)
        ss, info = tls_wrap(sock, sni, self.o.timeout, verify=verify, only=only, ca_file=self.o.ca_file)
        try:
            ss.close()
        except OSError:
            pass
        return info

    def _tls_one(self, fam, route, ip, sni):
        t = self.t
        label = f"TLS {fam or ''} {'· ' + route.label if route.is_proxy else ''}".replace("  ", " ").strip()
        target = ip or t.host
        tags_route = ["via_proxy"] if route.is_proxy else ["direct"]
        try:
            info = self._tls_session(route, ip, sni)
        except NetError as e:
            if e.phase in ("tcp", "proxy"):
                self._check(Check("tls", label, target, self._soft(Status.FAIL) if not route.is_proxy else Status.FAIL,
                                  f"до TLS не дошли: {e.phase} — {ERROR_TEXT.get(e.code, e.text)}",
                                  {"Ошибка": e.text}, family=fam, tags=[f"tls_pre_{e.code}", f"{e.phase}_fail"] + tags_route))
                return
            if e.code == "tls_verify":
                self._tls_verify_failed(fam, route, ip, sni, label, target, e, tags_route)
                return
            # сетевой обрыв на рукопожатии — проверяем фильтрацию по SNI
            d = {"Ошибка": e.text, "Код": e.code}
            sni_tag = []
            if sni and e.code in ("reset", "timeout", "eof", "tls_proto", "aborted"):
                alt = self._sni_probe(route, ip)
                d["Рукопожатие с нейтральным SNI"] = alt
                if alt.startswith("OK") and not self.cancelled:
                    # Отличаем разовый обрыв от воспроизводимой разницы при смене имени.
                    try:
                        retry = self._tls_session(route, ip, sni)
                    except NetError as second:
                        d["Повтор с исходным SNI"] = second.text
                        if second.phase == e.phase and second.code == e.code:
                            sni_tag = ["tls_sni_filtered"]
                    else:
                        self._check(Check("tls", label, target, Status.WARN,
                                          "повторное подключение прошло после сбоя", d, family=fam,
                                          tags=["tls_transient"] + tags_route))
                        self._tls_report(fam, route, ip, label, target, retry, tags_route)
                        return
            self._check(Check("tls", label, target, self._soft(Status.FAIL) if not route.is_proxy else Status.FAIL,
                              f"рукопожатие сорвано: {ERROR_TEXT.get(e.code, e.text)}"
                              + (" — похоже на фильтрацию по SNI" if sni_tag else ""),
                              d, family=fam, tags=[f"tls_net_{e.code}", "tls_fail"] + sni_tag + tags_route))
            return
        self._tls_report(fam, route, ip, label, target, info, tags_route)
        # Матрица версий — ловит DPI, ломающие только TLS 1.3 (или наоборот)
        for ver in ("1.2", "1.3"):
            try:
                vinfo = self._tls_session(route, ip, sni, verify=False, only=ver)
                vlabel = f"Только TLS {ver}" + (f" · {route.label}" if route.is_proxy else "")
                self._check(Check("tls", vlabel, target, Status.OK,
                                  f"{vinfo.cipher} за {fmt_ms(vinfo.handshake_ms)}", {"Шифр": vinfo.cipher},
                                  vinfo.handshake_ms, fam, [f"tls{ver.replace('.', '')}_ok"] + tags_route))
            except NetError as e:
                proto = e.code == "tls_proto" and any(w in e.text.lower() for w in ("version", "protocol"))
                st = Status.INFO if proto else Status.WARN
                why = "сервер не поддерживает эту версию" if proto else ERROR_TEXT.get(e.code, e.text)
                vlabel = f"Только TLS {ver}" + (f" · {route.label}" if route.is_proxy else "")
                self._check(Check("tls", vlabel, target, st, why, {"Ошибка": e.text}, family=fam,
                                  tags=[f"tls{ver.replace('.', '')}_{'unsupported' if proto else 'fail'}"] + tags_route))

    def _sni_probe(self, route, ip) -> str:
        results = []
        for alt in ("www.example.com", None):
            try:
                info = self._tls_session(route, ip, alt, verify=False)
                return f"OK с SNI={alt or 'без SNI'} ({info.version}) — результат зависит от имени"
            except NetError as e:
                results.append(f"SNI={alt or 'без SNI'}: {ERROR_TEXT.get(e.code, e.code)}")
        return "тоже не работает: " + "; ".join(results)

    def _tls_verify_failed(self, fam, route, ip, sni, label, target, e, tags_route):
        d = {"Ошибка проверки": e.text}
        tags = ["tls_verify"] + tags_route
        reason = "сертификат не прошёл проверку"
        try:
            info = self._tls_session(route, ip, sni, verify=False)
            c = info.cert
            d.update(self._cert_details(info))
            if c.get("days_left", 1) < 0:
                reason, tags = f"сертификат истёк {c.get('not_after')}", tags + ["tls_expired"]
            elif c.get("name_match") is False:
                reason, tags = f"сертификат выдан не на {sni}", tags + ["tls_name_mismatch"]
            elif c.get("self_signed"):
                reason, tags = "самоподписанный сертификат", tags + ["tls_untrusted"]
            else:
                reason, tags = f"недоверенный издатель: {c.get('issuer')}", tags + ["tls_untrusted"]
            m = interception_marker(c.get("issuer", ""))
            if m:
                tags.append("tls_intercept")
                reason += f" — трафик перехватывает {m}"
        except NetError:
            pass
        self._check(Check("tls", label, target, Status.FAIL, reason, d, family=fam, tags=tags))

    @staticmethod
    def _cert_details(info) -> dict:
        c = info.cert
        d = {"Версия": info.version, "Шифр": info.cipher, "ALPN": info.alpn or "-", "SNI": info.sni or "-",
             "Субъект": c.get("subject", "-"), "Издатель": c.get("issuer", "-"),
             "Действителен": f"{c.get('not_before', '?')} — {c.get('not_after', '?')} "
                             f"(осталось {c.get('days_left', '?')} дн.)",
             "Ключ / подпись": f"{c.get('key', '?')} / {c.get('signature', '?')}",
             "SAN": ", ".join(c.get("san", [])[:12]) + (f" … всего {c.get('san_count')}" if c.get("san_count", 0) > 12 else "")}
        if info.chain:
            d["Цепочка"] = info.chain
        if c.get("note"):
            d["Примечание"] = c["note"]
        return d

    def _tls_report(self, fam, route, ip, label, target, info, tags_route):
        c = info.cert
        d = self._cert_details(info)
        tags = ["tls_ok"] + tags_route
        status = Status.OK
        summ = f"{info.version}, {info.cipher}, ALPN {info.alpn or '-'}, {fmt_ms(info.handshake_ms)}"
        days = c.get("days_left")
        if isinstance(days, int) and days < 14:
            status = Status.WARN
            tags.append("tls_expiring")
            summ += f" · сертификат истекает через {days} дн."
        m = interception_marker(c.get("issuer", ""))
        if m:
            status = Status.WARN
            tags.append("tls_intercept")
            summ += f" · сертификат выдан {c.get('issuer')} — TLS перехватывается ({m})"
        if info.version in ("TLSv1", "TLSv1.1"):
            status = Status.WARN
            summ += " · устаревшая версия TLS"
        self._check(Check("tls", label, target, status, summ, d, info.handshake_ms, fam, tags))
