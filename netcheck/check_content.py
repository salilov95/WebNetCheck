from __future__ import annotations
import random
import re
import time
from concurrent.futures import ThreadPoolExecutor
from .httpclient import Resolver, request
from .model import AssetRow, Check, Status
from .util import ERROR_TEXT, fmt_ms, human_bytes


class ContentChecks:
    # --- целостность контента --------------------------------------------------
    def _content_layer(self):
        o, p = self.o, self.profile
        if p and not p.check_assets:
            self._check(Check("content", "Целостность контента", self.t.host, Status.SKIP,
                              "в профиле отключено (сервис — API, не веб-страница)"))
            return
        if not self.resources:
            why = "главная страница не загрузилась" if self.main_page is None else "на странице нет ресурсов"
            self._check(Check("content", "Целостность контента", self.t.host, Status.WARN if self.main_page is None
                              else Status.SKIP, f"нечего проверять: {why}", tags=["content_nothing"]))
            return
        count = o.asset_count or (p.asset_count if p else 3)
        min_size = o.min_asset_size or (p.min_asset_size if p else 32 * 1024)
        rsize = o.range_size or (p.range_size if p else 4096)
        rx = re.compile(p.asset_url_regex if p else r"^https?://")
        cands = [u for u, tag in self.resources if rx.search(u) and not tag.startswith("iframe")]
        random.shuffle(cands)
        cands = cands[:40]
        self._log(f"Кандидатов для проверки целостности: {len(cands)}")
        sizes: list[tuple[str, int]] = []
        with ThreadPoolExecutor(max_workers=8) as ex:
            for url, size in ex.map(self._probe_size, cands):
                if size is not None:
                    sizes.append((url, size))
        fit = [(u, s) for u, s in sizes if min_size <= s <= o.max_asset_size]
        fit.sort(key=lambda x: -x[1])
        chosen = fit[:count]
        info = {"Кандидатов": len(cands), "С известным размером": len(sizes),
                "Подходят (≥ мин. размера)": len(fit), "Минимальный размер": human_bytes(min_size)}
        if not chosen:
            self._check(Check("content", "Выбор объектов", self.t.host, Status.WARN,
                              f"нет объектов ≥ {human_bytes(min_size)} — тест обрыва передачи невозможен",
                              info, tags=["content_none_big"]))
            return
        st = Status.OK if len(chosen) >= count else Status.WARN
        self._check(Check("content", "Выбор объектов", self.t.host, st,
                          f"выбрано {len(chosen)}/{count} (крупнейшие из найденных)", info))
        for i, (url, size) in enumerate(chosen, 1):
            if self.cancelled:
                return
            self._asset(i, url, size, rsize)

    def _probe_size(self, url) -> tuple[str, int | None]:
        o = self.o
        r = request(url, method="HEAD", route=self.primary, resolver=Resolver(overrides=self.overrides),
                    timeout=o.timeout, total_timeout=o.timeout * 2, ca_file=o.ca_file, cancel=self.cancel)
        if r.ok and r.status == 200 and r.content_length and not r.header("content-encoding"):
            return r.final_url or url, r.content_length
        r = request(url, route=self.primary, resolver=Resolver(overrides=self.overrides), range_=(0, 0),
                    timeout=o.timeout, total_timeout=o.timeout * 2, read_limit=4096, ca_file=o.ca_file,
                    cancel=self.cancel)
        cr = r.header("content-range") or ""
        m = re.match(r"bytes\s+\d+-\d+/(\d+)", cr)
        if r.status == 206 and m:
            return r.final_url or url, int(m.group(1))
        return url, None

    def _asset(self, idx: int, url: str, expected: int, rsize: int):
        o = self.o
        row = AssetRow(url=url, expected=expected)
        last_emit = [0.0]

        def progress(got, total):
            now = time.perf_counter()
            if now - last_emit[0] > 0.25:
                last_emit[0] = now
                self.emit("asset_progress", (idx, url, got, expected))

        full = request(url, route=self.primary, resolver=Resolver(overrides=self.overrides), keep_body=False,
                       hash_body=True, tail_size=rsize, read_limit=None, timeout=o.timeout,
                       total_timeout=o.download_timeout, stall_timeout=o.stall_timeout, ca_file=o.ca_file,
                       cancel=self.cancel, progress=progress)
        row.received, row.http, row.sha256 = full.body_len, str(full.status or "-"), full.sha256
        row.speed_kbps = full.speed_kbps
        d = {"URL": url, "Ожидалось": f"{expected} байт ({human_bytes(expected)})",
             "Получено": f"{full.body_len} байт ({human_bytes(full.body_len)})", "HTTP": full.status,
             "SHA-256": full.sha256 or "-", "Скорость": f"{full.speed_kbps:.0f} KiB/s" if full.speed_kbps else "-",
             "Фазы": " · ".join(f"{k} {fmt_ms(v)}" for k, v in full.phases.items())}
        title = f"Объект #{idx} · {human_bytes(expected)}"
        tags: list[str] = []
        if full.error_code or full.status is None or not (200 <= full.status < 300):
            row.full = "FAIL"
            if full.stalled:
                tags += ["content_stall", f"stall_at_{full.body_len}"]
                why = f"передача зависла после {human_bytes(full.body_len)} из {human_bytes(expected)}"
            elif full.truncated:
                tags += ["content_trunc", f"trunc_at_{full.body_len}"]
                why = f"соединение оборвано после {human_bytes(full.body_len)} из {human_bytes(expected)}"
            elif full.status is not None and not (200 <= full.status < 300):
                tags.append("content_http")
                why = f"HTTP {full.status} при загрузке объекта"
            else:
                tags.append("content_net")
                why = f"{full.error_phase}: {ERROR_TEXT.get(full.error_code, full.error_text)}"
            d["Ошибка"] = full.error_text
            row.status, row.note = Status.FAIL, why
            self._finish_asset(row, Check("content", title, url, Status.FAIL, why, d, full.phases.get("total"),
                                          tags=tags))
            return
        if full.body_len != expected and full.content_length == full.body_len:
            # HEAD и GET заявили разный размер, а GET доставлен целиком по своему Content-Length:
            # объект собирается на лету и меняется между запросами — сверять повторную выборку не с чем
            d["Примечание"] = (f"размер по HEAD {expected}, по GET {full.body_len}: объект меняется между запросами, "
                               "сверка хвоста пропущена")
            row.expected = full.body_len
            row.full, row.tail, row.status = "OK", "-", Status.OK
            row.note = "доставлен целиком по Content-Length ответа; объект меняется между запросами"
            self._finish_asset(row, Check("content", title, url, Status.OK, row.note, d, full.phases.get("total"),
                                          tags=["content_ok", "content_unstable"]))
            return
        if full.body_len != expected:
            row.full = "SIZE"
            tags.append("content_size_mismatch")
            why = f"размер {full.body_len} ≠ заявленного {expected}"
            row.status, row.note = Status.FAIL, why
            self._finish_asset(row, Check("content", title, url, Status.FAIL, why, d, tags=tags))
            return
        row.full = "OK"
        # Независимый Range-запрос хвоста
        rsz = min(rsize, expected)
        start, end = expected - rsz, expected - 1
        tail = request(url, route=self.primary, resolver=Resolver(overrides=self.overrides), range_=(start, end),
                       keep_body=True, hash_body=True, read_limit=rsz + 1024, timeout=o.timeout,
                       total_timeout=o.download_timeout, stall_timeout=o.stall_timeout, ca_file=o.ca_file,
                       cancel=self.cancel)
        d["Range-запрос"] = f"bytes={start}-{end} → HTTP {tail.status} {tail.header('content-range') or ''}".strip()
        if tail.error_code:
            row.tail, row.status, row.note = "FAIL", Status.FAIL, f"Range-запрос сорвался: {tail.error_text}"
            tags.append("content_tail_net")
        elif tail.status == 206:
            want_cr = f"bytes {start}-{end}/{expected}"
            cr = (tail.header("content-range") or "").strip()
            if len(tail.body) != rsz:
                row.tail, row.status = "FAIL", Status.FAIL
                row.note = f"хвост {len(tail.body)} байт вместо {rsz}"
                tags.append("content_tail_mismatch")
            elif cr and cr != want_cr:
                row.tail, row.status = "FAIL", Status.FAIL
                row.note = f"Content-Range «{cr}», ожидался «{want_cr}»"
                tags.append("content_tail_mismatch")
            elif tail.body != full.tail:
                row.tail, row.status = "FAIL", Status.FAIL
                row.note = "последние байты отличаются — объект менялся или повреждён в пути"
                tags.append("content_tail_mismatch")
            else:
                row.tail, row.status = "OK", Status.OK
                row.note = f"последние {human_bytes(rsz)} совпадают с независимым Range-ответом"
                tags.append("content_ok")
        elif tail.status == 200:
            if tail.body_len == expected and tail.sha256 == full.sha256:
                row.tail, row.status = "NO-RANGE", Status.OK
                row.note = "сервер игнорирует Range; повторная полная загрузка совпала побайтно"
                tags += ["content_ok", "range_unsupported"]
            else:
                row.tail, row.status = "FAIL", Status.FAIL
                row.note = "сервер игнорирует Range, повторная загрузка отличается"
                tags.append("content_tail_mismatch")
        else:
            row.tail, row.status = "FAIL", Status.FAIL
            row.note = f"Range-запрос вернул HTTP {tail.status}"
            tags.append("content_tail_http")
        self._finish_asset(row, Check("content", title, url, row.status, row.note, d, full.phases.get("total"),
                                      tags=tags))

    def _finish_asset(self, row: AssetRow, check: Check):
        self.report.assets.append(row)
        self.emit("asset", row)
        self._check(check)
