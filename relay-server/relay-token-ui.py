#!/usr/bin/env python3
"""
Relay Token Manager — PyQt5 system tray + GUI for web-adb-inspector Pi OS relay.
Always stays in the Pi OS toolbar from boot-up, showing token details, traffic usage,
and one-click Add / Copy / Rename / Rotate / Revoke / Delete actions.
"""

import argparse
import csv
import io
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Dict, List, Optional

from PyQt5.QtCore import Qt, QTimer
from PyQt5.QtGui import QColor, QIcon, QPainter, QPen, QPixmap
from PyQt5.QtNetwork import QLocalServer, QLocalSocket
from PyQt5.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QCheckBox,
    QFileDialog,
    QHBoxLayout,
    QHeaderView,
    QInputDialog,
    QLabel,
    QMainWindow,
    QMenu,
    QMessageBox,
    QPushButton,
    QSystemTrayIcon,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

TOKENS_FILE = "/etc/web-adb-inspector-relay/tokens.json"
TRAFFIC_CSV = "/var/lib/web-adb-inspector-relay/traffic.csv"
RELAY_TOKEN_BIN = "/usr/local/bin/relay-token"
SERVICE_NAME = "web-adb-inspector-relay.service"


def run_sudo(args: List[str], timeout: int = 8) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["sudo", "-n"] + args,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def format_bytes(n: int) -> str:
    if n < 1024:
        return f"{n} B"
    if n < 1024 * 1024:
        return f"{n / 1024:.1f} KB"
    if n < 1024 * 1024 * 1024:
        return f"{n / (1024 * 1024):.2f} MB"
    return f"{n / (1024 * 1024 * 1024):.2f} GB"


def format_duration(sec: int) -> str:
    if sec < 60:
        return f"{sec}s"
    if sec < 3600:
        return f"{sec // 60}m {sec % 60}s"
    h = sec // 3600
    m = (sec % 3600) // 60
    return f"{h}h {m}m"


def make_key_icon(active: bool = True) -> QIcon:
    """Draw a crisp key badge icon so the tray icon always looks sharp on the toolbar."""
    size = 64
    pm = QPixmap(size, size)
    pm.fill(Qt.transparent)
    p = QPainter(pm)
    p.setRenderHint(QPainter.Antialiasing)

    bg = QColor("#0a84ff") if active else QColor("#ff453a")
    p.setBrush(bg)
    p.setPen(Qt.NoPen)
    p.drawRoundedRect(4, 4, 56, 56, 14, 14)

    pen = QPen(QColor("#ffffff"), 4.5, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin)
    p.setPen(pen)
    p.setBrush(Qt.NoBrush)
    # Key ring
    p.drawEllipse(15, 22, 18, 18)
    # Key shaft
    p.drawLine(33, 31, 50, 31)
    # Key teeth
    p.drawLine(43, 31, 43, 39)
    p.drawLine(49, 31, 49, 37)
    p.end()
    return QIcon(pm)


def read_tokens() -> List[Dict]:
    res = run_sudo(["cat", TOKENS_FILE])
    if res.returncode != 0 or not res.stdout.strip():
        return []
    try:
        data = json.loads(res.stdout)
        if isinstance(data, list):
            return data
        return data.get("tokens", []) if isinstance(data, dict) else []
    except Exception:
        return []


def read_traffic_rows() -> List[Dict[str, str]]:
    res = run_sudo(["cat", TRAFFIC_CSV])
    if res.returncode != 0 or not res.stdout.strip():
        return []
    reader = csv.DictReader(io.StringIO(res.stdout))
    return list(reader)


def aggregate_usage(rows: List[Dict[str, str]]) -> Dict[str, Dict[str, int]]:
    agg: Dict[str, Dict[str, int]] = {}
    for row in rows:
        if row.get("record_type") != "client":
            continue
        raw_name = (row.get("token_name") or "").strip()
        if not raw_name:
            continue
        # Roll viewer traffic (e.g. "ethan:viewer") into the owner's token row too
        owner = raw_name.split(":", 1)[0]
        entry = agg.setdefault(owner, {"conns": 0, "duration": 0, "bytes": 0, "msgs": 0})
        entry["conns"] += 1
        try:
            entry["duration"] += int(row.get("duration_sec") or 0)
            entry["bytes"] += int(row.get("bytes_in") or 0) + int(row.get("bytes_out") or 0)
            entry["msgs"] += int(row.get("msgs_in") or 0)
        except ValueError:
            pass
    return agg


def get_service_status() -> str:
    res = subprocess.run(["systemctl", "is-active", SERVICE_NAME], capture_output=True, text=True, timeout=5)
    return (res.stdout or res.stderr or "unknown").strip()


DARK_QSS = """
QMainWindow, QWidget {
    background-color: #1c1c1e;
    color: #f2f2f7;
    font-family: "DejaVu Sans", "Liberation Sans", sans-serif;
    font-size: 13px;
}
QTabWidget::pane {
    border: 1px solid #38383a;
    border-radius: 8px;
    background-color: #1c1c1e;
}
QTabBar::tab {
    background: #2c2c2e;
    color: #aeaeb2;
    padding: 7px 16px;
    border-top-left-radius: 6px;
    border-top-right-radius: 6px;
    margin-right: 4px;
}
QTabBar::tab:selected {
    background: #0a84ff;
    color: #ffffff;
    font-weight: bold;
}
QTableWidget {
    background-color: #141416;
    alternate-background-color: #1c1c1e;
    gridline-color: #2c2c2e;
    border: 1px solid #38383a;
    border-radius: 6px;
    selection-background-color: #0a84ff;
    selection-color: #ffffff;
}
QHeaderView::section {
    background-color: #2c2c2e;
    color: #e5e5ea;
    padding: 6px 8px;
    border: none;
    border-right: 1px solid #38383a;
    font-weight: bold;
}
QPushButton {
    background-color: #2c2c2e;
    color: #f2f2f7;
    border: 1px solid #48484a;
    border-radius: 6px;
    padding: 6px 12px;
}
QPushButton:hover {
    background-color: #3a3a3c;
}
QPushButton:disabled {
    color: #636366;
    background-color: #232325;
}
QPushButton#primaryBtn {
    background-color: #0a84ff;
    border-color: #0a84ff;
    color: #ffffff;
    font-weight: bold;
}
QPushButton#primaryBtn:hover {
    background-color: #3399ff;
}
QPushButton#dangerBtn {
    color: #ff6961;
    border-color: #5a2a2a;
}
QPushButton#dangerBtn:hover {
    background-color: #3d1c1c;
}
QCheckBox {
    color: #e5e5ea;
}
"""


class RelayTokenManager(QMainWindow):
    def __init__(self, start_in_tray: bool = False):
        super().__init__()
        self.setWindowTitle("Web ADB Relay — Token Manager")
        self.resize(960, 560)
        self.tokens: List[Dict] = []
        self.traffic_rows: List[Dict[str, str]] = []
        self.show_raw_tokens = False

        self.icon_ok = make_key_icon(True)
        self.icon_err = make_key_icon(False)
        self.setWindowIcon(self.icon_ok)

        self._build_ui()
        self._setup_tray()
        self.refresh_all()

        # Refresh service status & counts every 30s in the background
        self.poll_timer = QTimer(self)
        self.poll_timer.timeout.connect(self._poll_status_only)
        self.poll_timer.start(30000)

        if not start_in_tray:
            self.show()

    def _build_ui(self) -> None:
        root = QWidget()
        self.setCentralWidget(root)
        main = QVBoxLayout(root)
        main.setContentsMargins(14, 14, 14, 14)
        main.setSpacing(10)

        # Header bar
        header = QHBoxLayout()
        title = QLabel("<b>Web ADB Inspector — Pi Relay Token Manager</b>")
        title.setStyleSheet("font-size: 16px;")
        self.status_badge = QLabel("Relay: checking...")
        self.status_badge.setStyleSheet(
            "padding: 4px 10px; border-radius: 10px; background: #2c2c2e; font-weight: bold;"
        )
        btn_restart = QPushButton("Restart Relay")
        btn_restart.clicked.connect(self.restart_relay)
        btn_refresh = QPushButton("Refresh")
        btn_refresh.clicked.connect(self.refresh_all)
        header.addWidget(title)
        header.addStretch()
        header.addWidget(self.status_badge)
        header.addWidget(btn_restart)
        header.addWidget(btn_refresh)
        main.addLayout(header)

        # Tabs: Tokens + Traffic History
        self.tabs = QTabWidget()
        main.addWidget(self.tabs, 1)

        # --- Tab 1: Tokens ---
        tok_tab = QWidget()
        tok_layout = QVBoxLayout(tok_tab)
        tok_layout.setContentsMargins(10, 10, 10, 10)
        tok_layout.setSpacing(8)

        action_bar = QHBoxLayout()
        btn_add = QPushButton("+ Add Token")
        btn_add.setObjectName("primaryBtn")
        btn_add.clicked.connect(self.add_token)

        self.btn_copy = QPushButton("Copy Token")
        self.btn_copy.clicked.connect(self.copy_selected_token)
        self.btn_rename = QPushButton("Rename")
        self.btn_rename.clicked.connect(self.rename_selected_token)
        self.btn_rotate = QPushButton("Rotate")
        self.btn_rotate.clicked.connect(self.rotate_selected_token)
        self.btn_revoke = QPushButton("Revoke")
        self.btn_revoke.setObjectName("dangerBtn")
        self.btn_revoke.clicked.connect(self.revoke_selected_token)
        self.btn_delete = QPushButton("Delete")
        self.btn_delete.setObjectName("dangerBtn")
        self.btn_delete.clicked.connect(self.delete_selected_token)

        self.chk_show = QCheckBox("Show full tokens")
        self.chk_show.stateChanged.connect(self._toggle_show_tokens)

        action_bar.addWidget(btn_add)
        action_bar.addWidget(self.btn_copy)
        action_bar.addWidget(self.btn_rename)
        action_bar.addWidget(self.btn_rotate)
        action_bar.addWidget(self.btn_revoke)
        action_bar.addWidget(self.btn_delete)
        action_bar.addStretch()
        action_bar.addWidget(self.chk_show)
        tok_layout.addLayout(action_bar)

        self.tok_table = QTableWidget(0, 7)
        self.tok_table.setHorizontalHeaderLabels(
            ["Name", "Status", "Token", "Created", "Last Changed", "Sessions", "Traffic"]
        )
        self.tok_table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.tok_table.setSelectionMode(QAbstractItemView.SingleSelection)
        self.tok_table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.tok_table.setAlternatingRowColors(True)
        self.tok_table.verticalHeader().setVisible(False)
        self.tok_table.itemSelectionChanged.connect(self._update_token_buttons)
        self.tok_table.itemDoubleClicked.connect(lambda _: self.copy_selected_token())
        hdr = self.tok_table.horizontalHeader()
        hdr.setSectionResizeMode(0, QHeaderView.ResizeToContents)
        hdr.setSectionResizeMode(1, QHeaderView.ResizeToContents)
        hdr.setSectionResizeMode(2, QHeaderView.Stretch)
        hdr.setSectionResizeMode(3, QHeaderView.ResizeToContents)
        hdr.setSectionResizeMode(4, QHeaderView.ResizeToContents)
        hdr.setSectionResizeMode(5, QHeaderView.ResizeToContents)
        hdr.setSectionResizeMode(6, QHeaderView.ResizeToContents)
        tok_layout.addWidget(self.tok_table, 1)

        self.tabs.addTab(tok_tab, "Tokens")

        # --- Tab 2: Traffic Log ---
        log_tab = QWidget()
        log_layout = QVBoxLayout(log_tab)
        log_layout.setContentsMargins(10, 10, 10, 10)
        log_layout.setSpacing(8)

        log_bar = QHBoxLayout()
        self.log_summary = QLabel("Traffic log: /var/lib/web-adb-inspector-relay/traffic.csv")
        self.log_summary.setStyleSheet("color: #aeaeb2;")
        btn_export = QPushButton("Export CSV...")
        btn_export.clicked.connect(self.export_csv)
        log_bar.addWidget(self.log_summary)
        log_bar.addStretch()
        log_bar.addWidget(btn_export)
        log_layout.addLayout(log_bar)

        self.log_table = QTableWidget(0, 8)
        self.log_table.setHorizontalHeaderLabels(
            ["Type", "Start (UTC)", "Duration", "Token", "Client IP", "Peers", "Msgs", "Data (In / Out)"]
        )
        self.log_table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.log_table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.log_table.setAlternatingRowColors(True)
        self.log_table.verticalHeader().setVisible(False)
        lhdr = self.log_table.horizontalHeader()
        for col in range(8):
            lhdr.setSectionResizeMode(col, QHeaderView.ResizeToContents)
        lhdr.setSectionResizeMode(5, QHeaderView.Stretch)
        log_layout.addWidget(self.log_table, 1)

        self.tabs.addTab(log_tab, "Traffic Log")

        self.statusBar().showMessage("Ready — changes apply immediately without restarting the relay.")

    def _setup_tray(self) -> None:
        self.tray = QSystemTrayIcon(self.icon_ok, self)
        self.tray.setToolTip("Web ADB Relay — Token Manager")

        self.tray_menu = QMenu()
        self.tray_status_action = self.tray_menu.addAction("Relay: checking...")
        self.tray_status_action.setEnabled(False)
        self.tray_menu.addSeparator()

        act_open = self.tray_menu.addAction("Open Token Manager")
        act_open.triggered.connect(self.bring_to_front)
        act_add = self.tray_menu.addAction("+ Add New Token...")
        act_add.triggered.connect(self._tray_add_token)
        act_restart = self.tray_menu.addAction("Restart Relay Service")
        act_restart.triggered.connect(self.restart_relay)
        self.tray_menu.addSeparator()

        act_quit = self.tray_menu.addAction("Quit")
        act_quit.triggered.connect(self.quit_app)

        self.tray.setContextMenu(self.tray_menu)
        self.tray.activated.connect(self._on_tray_activated)
        self.tray.show()

    def _on_tray_activated(self, reason: QSystemTrayIcon.ActivationReason) -> None:
        if reason in (QSystemTrayIcon.Trigger, QSystemTrayIcon.DoubleClick):
            if self.isVisible() and not self.isMinimized():
                self.hide()
            else:
                self.bring_to_front()

    def _tray_add_token(self) -> None:
        self.bring_to_front()
        self.add_token()

    def bring_to_front(self) -> None:
        self.refresh_all()
        self.showNormal()
        self.raise_()
        self.activateWindow()

    def closeEvent(self, event) -> None:
        # Minimize to toolbar tray instead of quitting
        event.ignore()
        self.hide()

    def quit_app(self) -> None:
        self.tray.hide()
        QApplication.quit()

    def _toggle_show_tokens(self, state: int) -> None:
        self.show_raw_tokens = state == Qt.Checked
        self._render_tokens_table()

    def _selected_token(self) -> Optional[Dict]:
        row = self.tok_table.currentRow()
        if row < 0 or row >= len(self.tokens):
            return None
        return self.tokens[row]

    def _update_token_buttons(self) -> None:
        sel = self._selected_token()
        has_sel = sel is not None
        is_active = bool(sel and not sel.get("revoked"))
        self.btn_copy.setEnabled(is_active)
        self.btn_rename.setEnabled(has_sel)
        self.btn_rotate.setEnabled(has_sel)
        self.btn_revoke.setEnabled(is_active)
        self.btn_delete.setEnabled(has_sel)

    def _poll_status_only(self) -> None:
        status = get_service_status()
        active_count = sum(1 for t in self.tokens if not t.get("revoked"))
        self._apply_status_ui(status, active_count)

    def _apply_status_ui(self, status: str, active_count: int) -> None:
        is_ok = status == "active"
        icon = self.icon_ok if is_ok else self.icon_err
        self.tray.setIcon(icon)
        self.setWindowIcon(icon)
        color = "#30d158" if is_ok else "#ff453a"
        text = f"Relay: {status} ({active_count} active token{'s' if active_count != 1 else ''})"
        self.status_badge.setText(text)
        self.status_badge.setStyleSheet(
            f"padding: 4px 10px; border-radius: 10px; background: #2c2c2e; color: {color}; font-weight: bold;"
        )
        self.tray_status_action.setText(text)
        self.tray.setToolTip(f"Web ADB Relay — {text}")

    def refresh_all(self) -> None:
        self.tokens = read_tokens()
        self.traffic_rows = read_traffic_rows()
        self.usage_by_token = aggregate_usage(self.traffic_rows)
        status = get_service_status()
        active_count = sum(1 for t in self.tokens if not t.get("revoked"))
        self._apply_status_ui(status, active_count)
        self._render_tokens_table()
        self._render_traffic_table()
        self._update_token_buttons()

    def _render_tokens_table(self) -> None:
        selected_name = self._selected_token().get("name") if self._selected_token() else None
        self.tok_table.setRowCount(len(self.tokens))
        reselect_row = -1
        for i, t in enumerate(self.tokens):
            name = str(t.get("name", ""))
            if name == selected_name:
                reselect_row = i
            revoked = bool(t.get("revoked"))
            raw_tok = str(t.get("token", ""))
            if revoked:
                tok_display = "(revoked)"
            elif self.show_raw_tokens:
                tok_display = raw_tok
            else:
                tok_display = (raw_tok[:8] + "••••••••••••" + raw_tok[-4:]) if len(raw_tok) > 14 else "••••••••"

            created = str(t.get("createdAt", "")).replace("T", " ").replace("Z", "")[:19]
            changed = (
                str(t.get("revokedAt") or t.get("rotatedAt") or t.get("renamedAt") or "—")
                .replace("T", " ")
                .replace("Z", "")[:19]
            )
            usage = self.usage_by_token.get(name, {"conns": 0, "duration": 0, "bytes": 0})
            sess_str = f"{usage['conns']} ({format_duration(usage['duration'])})" if usage["conns"] else "0"
            bytes_str = format_bytes(usage["bytes"]) if usage["bytes"] else "0 B"

            vals = [name, "Revoked" if revoked else "Active", tok_display, created, changed, sess_str, bytes_str]
            for col, val in enumerate(vals):
                item = QTableWidgetItem(val)
                if col == 1:
                    item.setForeground(QColor("#ff453a" if revoked else "#30d158"))
                self.tok_table.setItem(i, col, item)
        if reselect_row >= 0:
            self.tok_table.selectRow(reselect_row)

    def _render_traffic_table(self) -> None:
        recent = list(reversed(self.traffic_rows[-200:]))
        self.log_summary.setText(
            f"Showing {len(recent)} of {len(self.traffic_rows)} total logged events ({TRAFFIC_CSV})"
        )
        self.log_table.setRowCount(len(recent))
        for i, row in enumerate(recent):
            b_in = int(row.get("bytes_in") or 0)
            b_out = int(row.get("bytes_out") or 0)
            dur = int(row.get("duration_sec") or 0)
            start = (row.get("start_time") or "").replace("T", " ").replace("Z", "")[:19]
            vals = [
                row.get("record_type", ""),
                start,
                format_duration(dur),
                row.get("token_name", ""),
                row.get("client_ip", ""),
                row.get("peer_ips", ""),
                row.get("msgs_in", "0"),
                f"{format_bytes(b_in)} / {format_bytes(b_out)}",
            ]
            for col, val in enumerate(vals):
                self.log_table.setItem(i, col, QTableWidgetItem(val))

    def _run_token_cmd(self, subargs: List[str]) -> Optional[str]:
        res = run_sudo([RELAY_TOKEN_BIN] + subargs)
        if res.returncode != 0:
            err = (res.stderr or res.stdout or "Unknown error").strip()
            QMessageBox.warning(self, "Relay Token Error", err)
            return None
        self.refresh_all()
        return res.stdout.strip()

    def add_token(self) -> None:
        name, ok = QInputDialog.getText(self, "Add Relay Token", "Enter token name (e.g. alice, qa-lab-1):")
        if not ok or not name.strip():
            return
        out = self._run_token_cmd(["add", name.strip()])
        if out is None:
            return
        # Find the created token and copy it automatically
        created = next((t for t in self.tokens if t.get("name") == name.strip()), None)
        if created and created.get("token"):
            QApplication.clipboard().setText(created["token"])
            QMessageBox.information(
                self,
                "Token Created",
                f"Created token for '{name.strip()}' (copied to clipboard!):\n\n{created['token']}\n\nActive immediately — no restart needed.",
            )
            self.statusBar().showMessage(f"Created & copied token for '{name.strip()}'", 5000)

    def copy_selected_token(self) -> None:
        sel = self._selected_token()
        if not sel or sel.get("revoked"):
            return
        QApplication.clipboard().setText(sel.get("token", ""))
        self.statusBar().showMessage(f"Copied token for '{sel.get('name')}' to clipboard", 4000)

    def rename_selected_token(self) -> None:
        sel = self._selected_token()
        if not sel:
            return
        old_name = sel.get("name", "")
        new_name, ok = QInputDialog.getText(self, "Rename Token", f"New name for '{old_name}':", text=old_name)
        if not ok or not new_name.strip() or new_name.strip() == old_name:
            return
        if self._run_token_cmd(["rename", old_name, new_name.strip()]) is not None:
            self.statusBar().showMessage(f"Renamed '{old_name}' -> '{new_name.strip()}'", 4000)

    def rotate_selected_token(self) -> None:
        sel = self._selected_token()
        if not sel:
            return
        name = sel.get("name", "")
        ans = QMessageBox.question(
            self,
            "Rotate Token",
            f"Generate a new token value for '{name}'?\nThe previous token value will stop working immediately.",
        )
        if ans != QMessageBox.Yes:
            return
        if self._run_token_cmd(["rotate", name]) is not None:
            updated = next((t for t in self.tokens if t.get("name") == name), None)
            if updated and updated.get("token"):
                QApplication.clipboard().setText(updated["token"])
                QMessageBox.information(
                    self,
                    "Token Rotated",
                    f"New token for '{name}' (copied to clipboard!):\n\n{updated['token']}",
                )
            self.statusBar().showMessage(f"Rotated & copied token for '{name}'", 5000)

    def revoke_selected_token(self) -> None:
        sel = self._selected_token()
        if not sel or sel.get("revoked"):
            return
        name = sel.get("name", "")
        ans = QMessageBox.question(
            self,
            "Revoke Token",
            f"Revoke token '{name}'?\nNew connections and Share requests using this token will be rejected immediately.",
        )
        if ans != QMessageBox.Yes:
            return
        if self._run_token_cmd(["revoke", name]) is not None:
            self.statusBar().showMessage(f"Revoked token '{name}'", 4000)

    def delete_selected_token(self) -> None:
        sel = self._selected_token()
        if not sel:
            return
        name = sel.get("name", "")
        ans = QMessageBox.question(
            self,
            "Delete Token",
            f"Permanently delete token '{name}' from tokens.json?",
        )
        if ans != QMessageBox.Yes:
            return
        if self._run_token_cmd(["delete", name]) is not None:
            self.statusBar().showMessage(f"Deleted token '{name}'", 4000)

    def restart_relay(self) -> None:
        res = run_sudo(["systemctl", "restart", SERVICE_NAME])
        if res.returncode != 0:
            QMessageBox.warning(self, "Restart Failed", (res.stderr or res.stdout).strip())
            return
        self.refresh_all()
        self.statusBar().showMessage("Restarted web-adb-inspector-relay.service", 4000)

    def export_csv(self) -> None:
        dest, _ = QFileDialog.getSaveFileName(
            self, "Export Traffic CSV", str(Path.home() / "relay-traffic.csv"), "CSV Files (*.csv)"
        )
        if not dest:
            return
        res = run_sudo(["cat", TRAFFIC_CSV])
        if res.returncode != 0:
            QMessageBox.warning(self, "Export Failed", "No traffic log available yet.")
            return
        try:
            Path(dest).write_text(res.stdout, encoding="utf-8")
            self.statusBar().showMessage(f"Exported traffic log to {dest}", 5000)
        except Exception as err:
            QMessageBox.warning(self, "Export Failed", str(err))


def main() -> None:
    parser = argparse.ArgumentParser(description="Web ADB Relay Token Manager UI")
    parser.add_argument("--tray", action="store_true", help="Start minimized in the toolbar system tray")
    args = parser.parse_args()

    app = QApplication(sys.argv)
    app.setQuitOnLastWindowClosed(False)
    app.setStyleSheet(DARK_QSS)

    # Single-instance guard per X11/Wayland display
    disp = (os.environ.get("DISPLAY") or "0").replace(":", "_").replace("/", "_")
    sock_name = f"web-adb-relay-token-ui-{disp}"
    probe = QLocalSocket()
    probe.connectToServer(sock_name)
    if probe.waitForConnected(250):
        probe.write(b"show")
        probe.flush()
        probe.waitForBytesWritten(250)
        probe.disconnectFromServer()
        sys.exit(0)

    QLocalServer.removeServer(sock_name)
    server = QLocalServer()
    server.listen(sock_name)

    win = RelayTokenManager(start_in_tray=args.tray)

    def on_new_conn() -> None:
        conn = server.nextPendingConnection()
        if conn:
            conn.waitForReadyRead(200)
            conn.close()
        win.bring_to_front()

    server.newConnection.connect(on_new_conn)
    sys.exit(app.exec_())


if __name__ == "__main__":
    main()
