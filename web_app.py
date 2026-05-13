#!/usr/bin/env python3
"""Local/deployable browser UI for the VIN key fob agent."""

from __future__ import annotations

import argparse
import html
import json
import os
import re
import threading
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from vin_key_fob_agent import lookup_part_number


DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8787
DATA_DIR = Path(os.environ.get("DATA_DIR") or os.environ.get("PRIVATE_DATA_DIR") or ".private_data")
DATA_LOCK = threading.Lock()
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


STYLE = r"""
:root {
  --bg: #f5f7fb;
  --ink: #172033;
  --muted: #667085;
  --line: #d9e1ec;
  --panel: #ffffff;
  --primary: #0f766e;
  --primary-dark: #115e59;
  --accent: #2563eb;
  --danger: #b42318;
  --soft-blue: #eff6ff;
  --soft-green: #ecfdf3;
  --soft-yellow: #fffbeb;
  --soft-red: #fff1f3;
}
* { box-sizing: border-box; }
html { color-scheme: light; }
body {
  margin: 0;
  font-family: Inter, Segoe UI, Arial, Helvetica, sans-serif;
  background:
    radial-gradient(circle at top left, rgba(20, 184, 166, .14), transparent 34%),
    linear-gradient(180deg, #fbfcff 0%, var(--bg) 100%);
  color: var(--ink);
}
button, input, textarea { font: inherit; }
button {
  border: 0;
  border-radius: 7px;
  padding: 10px 14px;
  font-weight: 700;
  background: var(--primary);
  color: #fff;
  cursor: pointer;
}
button:hover { background: var(--primary-dark); }
button:disabled { background: #94a3b8; cursor: wait; }
button.secondary {
  background: #eef2f7;
  color: #243044;
}
button.secondary:hover { background: #dfe7f1; }
button.ghost {
  background: transparent;
  color: var(--primary);
  border: 1px solid var(--line);
}
input, textarea {
  width: 100%;
  border: 1px solid #cbd5e1;
  border-radius: 7px;
  background: #fff;
  color: var(--ink);
  padding: 11px 12px;
  outline: none;
}
input:focus, textarea:focus {
  border-color: #0f766e;
  box-shadow: 0 0 0 3px rgba(15, 118, 110, .14);
}
textarea { min-height: 112px; resize: vertical; }
.app {
  max-width: 1120px;
  margin: 0 auto;
  padding: 28px 18px 52px;
}
.topbar {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 16px;
  margin-bottom: 18px;
}
.brand h1 {
  margin: 0;
  font-size: 26px;
  letter-spacing: 0;
}
.brand p {
  margin: 5px 0 0;
  color: var(--muted);
  font-size: 14px;
}
.account {
  display: flex;
  align-items: center;
  gap: 8px;
  color: var(--muted);
  font-size: 13px;
}
.shell {
  border: 1px solid var(--line);
  background: rgba(255, 255, 255, .88);
  border-radius: 10px;
  overflow: hidden;
  box-shadow: 0 18px 45px rgba(15, 23, 42, .08);
}
.tabs {
  display: flex;
  gap: 2px;
  padding: 8px;
  border-bottom: 1px solid var(--line);
  background: #f8fafc;
}
.tab {
  background: transparent;
  color: #475569;
  border-radius: 7px;
  padding: 9px 13px;
}
.tab:hover { background: #e9eef6; }
.tab.active {
  background: #fff;
  color: var(--ink);
  box-shadow: 0 1px 3px rgba(15, 23, 42, .08);
}
.view { display: none; padding: 20px; }
.view.active { display: block; }
.lookup-form {
  display: grid;
  grid-template-columns: minmax(260px, 1fr) auto;
  gap: 10px;
  margin-bottom: 16px;
}
.vin-input { text-transform: uppercase; font-family: Consolas, Monaco, monospace; }
.panel {
  border: 1px solid var(--line);
  background: var(--panel);
  border-radius: 8px;
  padding: 16px;
}
.empty { color: var(--muted); background: #fbfcff; }
.error { color: var(--danger); border-color: #fecdd3; background: var(--soft-red); }
.loading {
  display: none;
  border-color: #bfdbfe;
  background: var(--soft-blue);
  color: #1e3a8a;
  margin-bottom: 16px;
}
body.is-searching .loading { display: block; }
.spinner {
  display: inline-block;
  width: 15px;
  height: 15px;
  margin-right: 8px;
  border: 2px solid #93c5fd;
  border-top-color: #1d4ed8;
  border-radius: 999px;
  vertical-align: -2px;
  animation: spin .8s linear infinite;
}
@keyframes spin { to { transform: rotate(360deg); } }
.vehicle-line {
  display: flex;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
  margin-bottom: 12px;
}
.verified {
  display: inline-flex;
  align-items: center;
  border-radius: 999px;
  padding: 4px 9px;
  background: var(--soft-green);
  color: #067647;
  font-size: 12px;
  font-weight: 800;
}
.results-grid {
  display: block;
  margin-top: 12px;
}
.part-card {
  border: 1px solid var(--line);
  border-radius: 8px;
  background: #fff;
  padding: 18px;
}
.part-head {
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  gap: 10px;
}
.part-number {
  font-family: Consolas, Monaco, monospace;
  font-size: 26px;
  font-weight: 800;
  word-break: break-word;
}
.result-label {
  margin-bottom: 6px;
  color: var(--muted);
  font-size: 12px;
  font-weight: 800;
  letter-spacing: .04em;
  text-transform: uppercase;
}
.confidence {
  display: inline-block;
  border-radius: 999px;
  padding: 4px 9px;
  font-size: 12px;
  font-weight: 800;
  background: #dcfce7;
  color: #166534;
  white-space: nowrap;
}
.confidence.medium { background: var(--soft-yellow); color: #92400e; }
.confidence.low { background: var(--soft-red); color: #b42318; }
.copy-row {
  display: flex;
  gap: 8px;
  margin-top: 12px;
}
.copy-row button { flex: 1; }
.replacement {
  margin-top: 12px;
  padding-top: 12px;
  border-top: 1px solid #edf2f7;
  color: var(--muted);
  font-size: 13px;
}
.replacement strong { color: var(--ink); }
.pill-list {
  display: flex;
  gap: 6px;
  flex-wrap: wrap;
  margin-top: 7px;
}
.pill {
  border: 1px solid #cbd5e1;
  border-radius: 999px;
  padding: 4px 8px;
  font-family: Consolas, Monaco, monospace;
  color: #334155;
  background: #f8fafc;
}
.hint {
  margin-top: 10px;
  color: var(--muted);
  font-size: 13px;
}
.history-item {
  display: grid;
  grid-template-columns: 1fr auto;
  gap: 10px;
  border-bottom: 1px solid #edf2f7;
  padding: 12px 0;
}
.history-item:last-child { border-bottom: 0; }
.history-parts {
  margin-top: 5px;
  font-family: Consolas, Monaco, monospace;
  font-weight: 700;
}
.report-grid {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 12px;
}
.report-grid .full { grid-column: 1 / -1; }
.auth-screen {
  position: fixed;
  inset: 0;
  z-index: 30;
  display: grid;
  place-items: center;
  padding: 18px;
  background: rgba(245, 247, 251, .96);
}
.auth-card {
  width: min(460px, 100%);
  border: 1px solid var(--line);
  border-radius: 10px;
  background: #fff;
  padding: 24px;
  box-shadow: 0 22px 55px rgba(15, 23, 42, .12);
}
.auth-card h2 { margin: 0 0 8px; font-size: 23px; }
.auth-card p { margin: 0 0 16px; color: var(--muted); }
.auth-card form { display: grid; gap: 10px; }
.toast {
  position: fixed;
  right: 16px;
  bottom: 16px;
  z-index: 50;
  display: none;
  max-width: 320px;
  border-radius: 8px;
  background: #172033;
  color: #fff;
  padding: 11px 13px;
  box-shadow: 0 12px 30px rgba(15, 23, 42, .22);
}
.toast.show { display: block; }
@media (max-width: 700px) {
  .topbar { align-items: flex-start; flex-direction: column; }
  .lookup-form { grid-template-columns: 1fr; }
  .tabs { overflow-x: auto; }
  .report-grid { grid-template-columns: 1fr; }
  .history-item { grid-template-columns: 1fr; }
}
"""


def esc(value: object) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def client_ip(handler: BaseHTTPRequestHandler) -> str:
    forwarded = handler.headers.get("x-forwarded-for", "")
    if forwarded:
        return forwarded.split(",", 1)[0].strip()
    return handler.client_address[0] if handler.client_address else ""


def save_private_record(name: str, record: dict[str, object]) -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    path = DATA_DIR / name
    with DATA_LOCK:
        with path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=True, sort_keys=True) + "\n")


def first_form_value(form: dict[str, list[str]], key: str) -> str:
    return (form.get(key) or [""])[0].strip()


def confidence_label(score: object) -> tuple[str, str]:
    try:
        numeric_score = int(score or 0)
    except Exception:
        numeric_score = 0
    if numeric_score >= 120:
        return "High", ""
    if numeric_score >= 70:
        return "Medium", "medium"
    return "Low", "low"


def result_html(result: dict[str, object]) -> str:
    vehicle = esc(result.get("vehicle_label") or "")
    parts = result.get("recommended_parts") or []
    primary = parts[0] if isinstance(parts, list) and parts and isinstance(parts[0], dict) else None
    if primary:
        part = esc(primary.get("part_number"))
        label, klass = confidence_label(primary.get("score"))
        replacements = primary.get("replacements") or []
        if isinstance(replacements, list) and replacements:
            repl_html = (
                '<div class="replacement"><strong>Replacement / alternate numbers found</strong>'
                '<div class="pill-list">'
                + "".join(f'<span class="pill">{esc(p)}</span>' for p in replacements[:8])
                + "</div></div>"
            )
        else:
            repl_html = '<div class="replacement">No dealer replacement/supersession info found on checked pages.</div>'
        result_block = (
            '<article class="part-card">'
            '<div class="part-head">'
            '<div>'
            '<div class="result-label">Recommended OEM part number</div>'
            f'<div class="part-number">{part}</div>'
            '</div>'
            f'<span class="confidence {klass}">{label}</span>'
            "</div>"
            '<div class="copy-row">'
            f'<button type="button" class="secondary" data-copy="{part}">Copy part number</button>'
            f'<button type="button" class="ghost" data-report-part="{part}">Report issue</button>'
            "</div>"
            f"{repl_html}"
            "</article>"
        )
    else:
        result_block = '<div class="panel empty">No VIN-verified OEM key part number found.</div>'
    verified = '<span class="verified">VIN verified</span>' if result.get("vin_verified") else ""
    return (
        '<section class="panel result-panel" data-result="true">'
        '<div class="vehicle-line">'
        f"<div><strong>Vehicle:</strong> {vehicle}</div>{verified}"
        "</div>"
        '<div class="results-grid">'
        + result_block
        + "</div>"
        '<p class="hint">Confidence is the app ranking based on VIN decode match, OEM source match, and key/transmitter context. The locksmith should buy the recommended part number unless a replacement or alternate number is shown.</p>'
        "</section>"
    )


def page(body: str = "") -> bytes:
    html_doc = r"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>VIN Key Fob Agent</title>
  <style>__STYLE__</style>
</head>
<body>
  <div class="auth-screen" id="auth-screen">
    <div class="auth-card">
      <h2>VIN Key Fob Agent</h2>
      <p>Enter your email to use the lookup workspace.</p>
      <form id="auth-form">
        <input id="auth-email" type="email" placeholder="you@example.com" required>
        <button type="submit">Continue</button>
      </form>
    </div>
  </div>

  <div class="toast" id="toast"></div>

  <main class="app">
    <header class="topbar">
      <div class="brand">
        <h1>VIN Key Fob Agent</h1>
        <p>VIN-verified OEM key fob and transmitter lookup.</p>
      </div>
      <div class="account">
        <span id="account-email"></span>
        <button type="button" class="secondary" id="change-email">Change</button>
      </div>
    </header>

    <section class="shell">
      <nav class="tabs" aria-label="Agent tabs">
        <button type="button" class="tab active" data-tab="search">Search</button>
        <button type="button" class="tab" data-tab="history">Last Searches</button>
        <button type="button" class="tab" data-tab="report">Report Error</button>
      </nav>

      <section class="view active" id="view-search">
        <form class="lookup-form" id="lookup-form">
          <input class="vin-input" name="vin" minlength="17" maxlength="17"
                 pattern="[A-HJ-NPR-Za-hj-npr-z0-9]{17}" placeholder="Enter VIN" required autofocus>
          <button id="lookup-button" type="submit">Find OEM Key Part</button>
        </form>
        <div class="panel loading" aria-live="polite">
          <span class="spinner"></span>
          Searching live VIN decode, OEM catalogs, and key transmitter pages. This may take a minute.
        </div>
        <div id="result-container">__BODY__</div>
      </section>

      <section class="view" id="view-history">
        <div class="panel">
          <div class="vehicle-line">
            <strong>Last Searches</strong>
            <button type="button" class="secondary" id="clear-history">Clear</button>
          </div>
          <div id="history-list" class="empty panel">No searches yet.</div>
        </div>
      </section>

      <section class="view" id="view-report">
        <div class="panel">
          <form id="report-form" class="report-grid">
            <label>Email
              <input id="report-email" name="email" type="email" required>
            </label>
            <label>VIN
              <input id="report-vin" name="vin" maxlength="17" placeholder="VIN with issue">
            </label>
            <label>Part shown
              <input id="report-part" name="shown_part" placeholder="Part number shown">
            </label>
            <label>Correct part, if known
              <input name="correct_part" placeholder="Correct part number">
            </label>
            <label class="full">What happened?
              <textarea name="notes" placeholder="Tell us what was wrong or what the dealer said."></textarea>
            </label>
            <div class="full copy-row">
              <button type="submit">Save report</button>
              <button type="button" class="secondary" id="copy-report">Copy report</button>
            </div>
          </form>
          <p class="hint">Reports and access emails are saved privately on the server. On Render, set DATA_DIR to a mounted persistent disk path if you need them to survive redeploys.</p>
        </div>
      </section>
    </section>
  </main>

  <script>
    const authScreen = document.getElementById('auth-screen');
    const authForm = document.getElementById('auth-form');
    const authEmail = document.getElementById('auth-email');
    const accountEmail = document.getElementById('account-email');
    const reportEmail = document.getElementById('report-email');
    const form = document.getElementById('lookup-form');
    const button = document.getElementById('lookup-button');
    const resultContainer = document.getElementById('result-container');
    const toast = document.getElementById('toast');

    function showToast(message) {
      toast.textContent = message;
      toast.classList.add('show');
      setTimeout(() => toast.classList.remove('show'), 2200);
    }

    function getEmail() {
      return localStorage.getItem('vinAgentEmail') || '';
    }

    function setEmail(email) {
      localStorage.setItem('vinAgentEmail', email);
      accountEmail.textContent = email;
      reportEmail.value = email;
      authScreen.style.display = 'none';
      fetch('/access-email', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ email })
      }).catch(() => {});
    }

    function requireEmail() {
      const email = getEmail();
      if (email) setEmail(email);
      else authScreen.style.display = 'grid';
    }

    authForm.addEventListener('submit', event => {
      event.preventDefault();
      if (!authForm.checkValidity()) return;
      setEmail(authEmail.value.trim());
    });

    document.getElementById('change-email').addEventListener('click', () => {
      authEmail.value = getEmail();
      authScreen.style.display = 'grid';
      authEmail.focus();
    });

    document.querySelectorAll('.tab').forEach(tab => {
      tab.addEventListener('click', () => {
        document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
        document.querySelectorAll('.view').forEach(v => v.classList.remove('active'));
        tab.classList.add('active');
        document.getElementById('view-' + tab.dataset.tab).classList.add('active');
        if (tab.dataset.tab === 'history') renderHistory();
      });
    });

    function parseResult(html) {
      const doc = new DOMParser().parseFromString(html, 'text/html');
      const vehicle = doc.querySelector('.vehicle-line div')?.textContent?.replace('Vehicle:', '').trim() || '';
      const parts = Array.from(doc.querySelectorAll('.part-number')).map(x => x.textContent.trim());
      const vin = new FormData(form).get('vin').toString().toUpperCase();
      return { vin, vehicle, parts, when: new Date().toISOString() };
    }

    function saveHistory(item) {
      const existing = JSON.parse(localStorage.getItem('vinAgentHistory') || '[]');
      const next = [item, ...existing.filter(x => x.vin !== item.vin)].slice(0, 12);
      localStorage.setItem('vinAgentHistory', JSON.stringify(next));
      renderHistory();
    }

    function renderHistory() {
      const box = document.getElementById('history-list');
      const rows = JSON.parse(localStorage.getItem('vinAgentHistory') || '[]');
      if (!rows.length) {
        box.className = 'empty panel';
        box.innerHTML = 'No searches yet.';
        return;
      }
      box.className = '';
      box.innerHTML = rows.map(row => `
        <div class="history-item">
          <div>
            <strong>${escapeHtml(row.vin)}</strong>
            <div class="muted">${escapeHtml(row.vehicle || 'Vehicle unavailable')} &middot; ${new Date(row.when).toLocaleString()}</div>
            <div class="history-parts">${escapeHtml((row.parts || []).join(', ') || 'No parts found')}</div>
          </div>
          <div class="copy-row">
            <button type="button" class="secondary" data-history-vin="${escapeHtml(row.vin)}">Search again</button>
            <button type="button" class="ghost" data-copy="${escapeHtml((row.parts || []).join(', '))}">Copy parts</button>
          </div>
        </div>
      `).join('');
    }

    function escapeHtml(value) {
      return String(value ?? '').replace(/[&<>"']/g, ch => ({
        '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
      }[ch]));
    }

    async function copyText(value) {
      try {
        await navigator.clipboard.writeText(value);
      } catch {
        const input = document.createElement('textarea');
        input.value = value;
        document.body.appendChild(input);
        input.select();
        document.execCommand('copy');
        input.remove();
      }
      showToast('Copied');
    }

    document.addEventListener('click', event => {
      const copy = event.target.closest('[data-copy]');
      if (copy) copyText(copy.dataset.copy || '');
      const report = event.target.closest('[data-report-part]');
      if (report) {
        document.getElementById('report-part').value = report.dataset.reportPart || '';
        document.getElementById('report-vin').value = new FormData(form).get('vin') || '';
        document.querySelector('[data-tab="report"]').click();
      }
      const historyVin = event.target.closest('[data-history-vin]');
      if (historyVin) {
        document.querySelector('[data-tab="search"]').click();
        form.elements.vin.value = historyVin.dataset.historyVin || '';
      }
    });

    document.getElementById('clear-history').addEventListener('click', () => {
      localStorage.removeItem('vinAgentHistory');
      renderHistory();
      showToast('History cleared');
    });

    form.addEventListener('submit', event => {
      event.preventDefault();
      if (!form.checkValidity()) return;
      if (!getEmail()) {
        authScreen.style.display = 'grid';
        return;
      }
      document.body.classList.add('is-searching');
      button.textContent = 'Searching...';
      button.disabled = true;
      form.elements.vin.readOnly = true;
      resultContainer.innerHTML = '';
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 135000);
      fetch('/lookup-fragment', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams(new FormData(form)),
        signal: controller.signal
      })
        .then(response => response.text())
        .then(html => {
          resultContainer.innerHTML = html;
          if (html.includes('data-result="true"')) saveHistory(parseResult(html));
        })
        .catch(error => {
          resultContainer.innerHTML = '<div class="panel error">Lookup timed out or failed. Try again with fewer network delays, or report this VIN from the Report Error tab.</div>';
        })
        .finally(() => {
          clearTimeout(timer);
          document.body.classList.remove('is-searching');
          button.textContent = 'Find OEM Key Part';
          button.disabled = false;
          form.elements.vin.readOnly = false;
        });
    });

    function reportText() {
      const data = new FormData(document.getElementById('report-form'));
      return [
        'VIN Key Fob Agent Error Report',
        '',
        `Email: ${data.get('email') || ''}`,
        `VIN: ${data.get('vin') || ''}`,
        `Part shown: ${data.get('shown_part') || ''}`,
        `Correct part: ${data.get('correct_part') || ''}`,
        '',
        `Notes: ${data.get('notes') || ''}`
      ].join('\n');
    }

    async function saveReport() {
      const reportForm = document.getElementById('report-form');
      const response = await fetch('/report-error', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams(new FormData(reportForm))
      });
      if (!response.ok) throw new Error('save failed');
      showToast('Report saved privately');
    }

    document.getElementById('report-form').addEventListener('submit', event => {
      event.preventDefault();
      saveReport().catch(() => showToast('Report save failed'));
    });

    document.getElementById('copy-report').addEventListener('click', () => {
      copyText(reportText());
    });

    requireEmail();
    renderHistory();
  </script>
</body>
</html>"""
    html_doc = html_doc.replace("__STYLE__", STYLE)
    html_doc = html_doc.replace("__BODY__", body)
    return html_doc.encode("utf-8")


def home() -> bytes:
    return page('<div class="panel empty">Enter a VIN to start a live lookup.</div>')


class Handler(BaseHTTPRequestHandler):
    server_version = "VinKeyFobAgent/2.0"

    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/healthz":
            self.send_text("ok")
            return
        if parsed.path != "/":
            self.send_error(404)
            return
        self.send_html(home())

    def do_POST(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path not in {"/lookup", "/lookup-fragment", "/access-email", "/report-error"}:
            self.send_error(404)
            return
        length = int(self.headers.get("content-length") or "0")
        raw = self.rfile.read(length).decode("utf-8", errors="replace")
        form = urllib.parse.parse_qs(raw)

        if parsed.path == "/access-email":
            self.handle_access_email(form)
            return
        if parsed.path == "/report-error":
            self.handle_report_error(form)
            return

        vin = first_form_value(form, "vin").upper()
        if not re.fullmatch(r"[A-HJ-NPR-Z0-9]{17}", vin):
            error_html = '<div class="panel error">Enter a valid 17-character VIN.</div>'
            self.respond_fragment_or_page(parsed.path, error_html)
            return
        try:
            result = lookup_part_number(vin, max_direct_fetches=10, max_queries=8, max_fetches=4, delay=0.05)
            self.respond_fragment_or_page(parsed.path, result_html(result))
        except Exception as exc:
            message = esc(f"{type(exc).__name__}: {exc}")
            self.respond_fragment_or_page(parsed.path, f'<div class="panel error">{message}</div>')

    def handle_access_email(self, form: dict[str, list[str]]) -> None:
        email = first_form_value(form, "email").lower()
        if not EMAIL_RE.fullmatch(email):
            self.send_json({"ok": False, "error": "invalid email"}, status=400)
            return
        save_private_record(
            "access_emails.jsonl",
            {
                "created_at": now_iso(),
                "email": email,
                "ip": client_ip(self),
                "user_agent": self.headers.get("user-agent", ""),
            },
        )
        self.send_json({"ok": True})

    def handle_report_error(self, form: dict[str, list[str]]) -> None:
        email = first_form_value(form, "email").lower()
        if not EMAIL_RE.fullmatch(email):
            self.send_json({"ok": False, "error": "invalid email"}, status=400)
            return
        vin = first_form_value(form, "vin").upper()
        if vin and not re.fullmatch(r"[A-HJ-NPR-Z0-9]{17}", vin):
            self.send_json({"ok": False, "error": "invalid vin"}, status=400)
            return
        save_private_record(
            "error_reports.jsonl",
            {
                "created_at": now_iso(),
                "email": email,
                "vin": vin,
                "shown_part": first_form_value(form, "shown_part").upper(),
                "correct_part": first_form_value(form, "correct_part").upper(),
                "notes": first_form_value(form, "notes"),
                "ip": client_ip(self),
                "user_agent": self.headers.get("user-agent", ""),
            },
        )
        self.send_json({"ok": True})

    def respond_fragment_or_page(self, path: str, rendered: str) -> None:
        if path == "/lookup-fragment":
            self.send_fragment(rendered)
        else:
            self.send_html(page(rendered))

    def log_message(self, fmt: str, *args: object) -> None:
        print(f"{self.address_string()} - {fmt % args}")

    def send_html(self, data: bytes) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def send_fragment(self, value: str) -> None:
        data = value.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def send_text(self, value: str) -> None:
        data = value.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def send_json(self, value: dict[str, object], status: int = 200) -> None:
        data = json.dumps(value, ensure_ascii=True).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def main() -> int:
    parser = argparse.ArgumentParser(description="Browser UI for VIN key fob agent.")
    parser.add_argument("--host", default=os.environ.get("HOST", DEFAULT_HOST))
    parser.add_argument("--port", type=int, default=int(os.environ.get("PORT", DEFAULT_PORT)))
    args = parser.parse_args()
    server = ThreadingHTTPServer((args.host, args.port), Handler)
    print(f"VIN key fob browser UI: http://{args.host}:{args.port}")
    server.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
