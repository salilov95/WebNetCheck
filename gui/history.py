import os
import sqlite3
from datetime import datetime
from pathlib import Path

from PySide6.QtWidgets import (QAbstractItemView, QCheckBox, QHBoxLayout, QHeaderView, QLabel,
                               QMessageBox, QPlainTextEdit, QPushButton, QTableWidget,
                               QTableWidgetItem, QVBoxLayout, QWidget)

from netcheck.history import History, compare, snapshot
from netcheck.model import LAYERS
from .storage import portable_dir


class HistoryPanel(QWidget):
    def __init__(self, settings):
        super().__init__()
        folder = portable_dir() or Path(os.environ.get("LOCALAPPDATA", Path.home())) / "WebNetCheck"
        self.store = History(folder / "history.sqlite3")
        layout = QVBoxLayout(self)
        row = QHBoxLayout()
        self.enabled = QCheckBox("Сохранять последние 200 запусков")
        self.enabled.setChecked(settings.value("history", True, type=bool))
        self.enabled.toggled.connect(lambda on: settings.setValue("history", on))
        row.addWidget(self.enabled)
        row.addStretch()
        clear = QPushButton("Очистить историю")
        clear.clicked.connect(self.clear)
        row.addWidget(clear)
        layout.addLayout(row)
        self.table = QTableWidget(0, 7)
        self.table.setHorizontalHeaderLabels(["Дата и время", "Хост", "Профиль", "Маршрут", "IP", "Итог", "Время"])
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.verticalHeader().hide()
        self.table.setShowGrid(False)
        self.table.setAlternatingRowColors(True)
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self.table.itemSelectionChanged.connect(self.describe)
        layout.addWidget(self.table, 2)
        self.hint = QLabel("Выберите запуск или две строки с Ctrl для сравнения по разделам.")
        layout.addWidget(self.hint)
        self.detail = QPlainTextEdit(readOnly=True)
        layout.addWidget(self.detail, 1)
        self.refresh()

    def clear(self):
        if QMessageBox.question(self, "История", "Удалить все сохранённые сводки?") == QMessageBox.StandardButton.Yes:
            self.refresh(clear=True)

    def refresh(self, report=None, clear=False):
        if report and (not self.enabled.isChecked() or report.cancelled):
            return
        try:
            self.records = self.store.update(snapshot(report) if report else None, clear=clear)
        except (OSError, sqlite3.Error, ValueError) as exc:
            self.hint.setText(f"История недоступна · {exc}")
            return
        self.table.clearSelection()
        self.table.setRowCount(len(self.records))
        for i, r in enumerate(self.records):
            stamp = datetime.fromtimestamp(r["start"]).strftime("%d.%m.%y  %H:%M:%S")
            route = {"direct": "Прямой", "system": "Системный", "manual": "Прокси", "both": "Оба"}
            for j, value in enumerate((stamp, r["host"], r["profile"], route.get(r["route"], "—"),
                                       r["family"], r["status"], f'{r["seconds"]:.2f} с')):
                self.table.setItem(i, j, QTableWidgetItem(value))
        if self.records:
            self.table.selectRow(0)
        else:
            self.detail.setPlainText("Здесь появятся сводки завершённых проверок.")

    def describe(self):
        rows = sorted(index.row() for index in self.table.selectionModel().selectedRows())
        if len(rows) == 1:
            r = self.records[rows[0]]
            lines = ["    ".join(f"{key}  {n}" for key, n in r["counts"].items())]
            lines.extend(f'{name}    {r["layers"][key]}' for key, name in LAYERS if key in r["layers"])
        elif len(rows) == 2:
            a, b = self.records[rows[1]], self.records[rows[0]]
            lines = [f'{a["host"]} → {b["host"]}    {a["status"]} → {b["status"]}    '
                     f'Δ времени {b["seconds"] - a["seconds"]:+.2f} с']
            lines.extend(compare(a, b) or ["Статусы разделов совпадают."])
        else:
            lines = ["Для сравнения выберите ровно две строки."]
        self.detail.setPlainText("\n".join(lines))
