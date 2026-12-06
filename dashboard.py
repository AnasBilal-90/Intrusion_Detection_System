"""Read-only local Flask dashboard for persisted NIDS alerts."""

import json
import os
import secrets
import sqlite3
from contextlib import closing
from collections import Counter
from pathlib import Path

from flask import Flask, abort, jsonify, redirect, render_template_string, request, session, url_for

from auth import (
    PASSWORD_MAX_LENGTH,
    PASSWORD_MIN_LENGTH,
    _DUMMY_PASSWORD_HASH,
    csrf_token,
    initialize_user_database,
    login_required,
    password_hash,
    require_valid_csrf,
    valid_username,
    verify_password,
)


_AUTH_PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="theme-color" content="#eef2f5"><title>{{ title }} | NIDS</title>
<style>
:root{font-family:Inter,ui-sans-serif,system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;color:#172a3d;background:#eef2f5;font-synthesis:none}
*{box-sizing:border-box}body{display:grid;min-height:100vh;place-items:center;margin:0;padding:24px}
.auth{width:min(100%,410px);padding:30px;border:1px solid #d7e0e7;border-radius:13px;background:#fff;box-shadow:0 12px 30px rgb(22 43 61 / 7%)}
.brand{display:flex;align-items:center;gap:11px;margin-bottom:26px}.mark{display:grid;width:38px;height:38px;place-items:center;border:1px solid #668299;border-radius:10px;background:#102a40;color:#89d7c8}
.mark svg{width:21px;height:21px}.brand-name{font-size:15px;font-weight:720;letter-spacing:-.025em;color:#102a40}.brand-sub{margin-top:2px;color:#526579;font-size:11px;letter-spacing:.075em;text-transform:uppercase}
h1{margin:0;color:#102a40;font-size:24px;letter-spacing:-.035em}.intro{margin:7px 0 23px;color:#526579;font-size:13px;line-height:1.55}
label{display:block;margin:15px 0 6px;color:#33495d;font-size:12px;font-weight:650}
input{width:100%;height:42px;padding:0 12px;border:1px solid #cbd6de;border-radius:7px;background:#fff;color:#172a3d;font:inherit;font-size:13px}
input:focus{border-color:#155e9a;outline:3px solid rgb(21 94 154 / 18%)}.hint{margin:6px 0 0;color:#526579;font-size:11px;line-height:1.45}
.submit{width:100%;height:42px;margin-top:22px;border:1px solid #102a40;border-radius:7px;background:#102a40;color:#fff;font:inherit;font-size:13px;font-weight:650;cursor:pointer}
.submit:hover{background:#1b3c55}.error{margin:0 0 14px;padding:10px 12px;border:1px solid #e4b7b7;border-radius:7px;background:#fbeaea;color:#782929;font-size:12px;line-height:1.45}
.switch{margin:20px 0 0;color:#526579;font-size:12px;text-align:center}.switch a{color:#155e9a;font-weight:650}.local{margin:18px 0 0;padding-top:14px;border-top:1px solid #e8edf1;color:#64788a;font-size:10px;line-height:1.5;text-align:center}
button:focus-visible,a:focus-visible{outline:3px solid #155e9a;outline-offset:2px}
</style></head>
<body><main class="auth">
<div class="brand"><div class="mark" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none"><path d="M12 3.5 19 6v5.3c0 4.2-2.8 7.3-7 9.2-4.2-1.9-7-5-7-9.2V6l7-2.5Z" stroke="currentColor" stroke-width="1.6"/><path d="m8.7 12.2 2.1 2.1 4.7-4.8" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/></svg></div>
<div><div class="brand-name">NIDS</div><div class="brand-sub">Signal desk</div></div></div>
<h1>{{ title }}</h1><p class="intro">{{ intro }}</p>
{% if error %}<p class="error" role="alert">{{ error }}</p>{% endif %}
<form method="post" autocomplete="on">
<input type="hidden" name="csrf_token" value="{{ csrf }}">
<label for="username">Username</label>
<input id="username" name="username" type="text" required minlength="3" maxlength="32" pattern="[A-Za-z0-9_.-]{3,32}" autocomplete="username" value="{{ username }}" autofocus>
{% if signup %}<p class="hint">3–32 characters: letters, numbers, period, underscore, or hyphen.</p>{% endif %}
<label for="password">Password</label>
<input id="password" name="password" type="password" required minlength="{{ min_password }}" maxlength="{{ max_password }}" autocomplete="{{ 'new-password' if signup else 'current-password' }}">
{% if signup %}<p class="hint">Use at least {{ min_password }} characters. Passwords are stored as salted hashes.</p>{% endif %}
<button class="submit" type="submit">{{ title }}</button>
</form>
<p class="switch">{% if signup %}Already registered? <a href="{{ url_for('login') }}">Sign in</a>{% else %}New to this dashboard? <a href="{{ url_for('signup') }}">Create an account</a>{% endif %}</p>
<p class="local">Accounts are stored locally on this device. This dashboard is intended for loopback-only use.</p>
</main></body></html>"""


_PAGE = """<!doctype html>
<!--
THESIS: Replace the alert dump with a calm signal desk built for fast triage.
OWN-WORLD: Cool mineral canvas, ink-blue type, thin instrument rules, and restrained teal/amber/red state marks.
STORY: Analysts scan recorded activity, spot priority patterns, then narrow the event stream.
FIRST VIEWPORT: A compact left rail frames a live summary, priority strip, and searchable event ledger.
FORM: Responsive operations console; the ledger and its filters, not decorative metrics, own the page.
-->
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="theme-color" content="#eef2f5">
  <title>NIDS | Signal desk</title>
  <style>
    :root {
      color-scheme: light;
      --canvas: #eef2f5;
      --surface: #ffffff;
      --surface-alt: #f7f9fa;
      --ink: #172a3d;
      --muted: #526579;
      --quiet: #6a7d8f;
      --rule: #d7e0e7;
      --navy: #102a40;
      --navy-soft: #1b3c55;
      --teal: #087c72;
      --teal-wash: #e4f3f0;
      --amber: #946009;
      --amber-wash: #fff3d9;
      --red: #b33a3a;
      --red-wash: #fbeaea;
      --blue: #2e638d;
      --blue-wash: #e8f1f8;
      --focus: #155e9a;
      --shadow: 0 12px 30px rgb(22 43 61 / 7%);
      font-family: Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      font-synthesis: none;
      text-rendering: optimizeLegibility;
    }
    * { box-sizing: border-box; }
    body { margin: 0; min-width: 320px; background: var(--canvas); color: var(--ink); }
    button, input, select { font: inherit; }
    button, select { color: inherit; }
    button:focus-visible, input:focus-visible, select:focus-visible, a:focus-visible {
      outline: 3px solid var(--focus); outline-offset: 2px;
    }
    .shell { display: grid; grid-template-columns: 236px minmax(0, 1fr); min-height: 100vh; }
    .rail {
      position: sticky; top: 0; display: flex; height: 100vh; flex-direction: column;
      padding: 27px 16px 18px; background: var(--navy); color: #edf5f8;
    }
    .brand { display: flex; align-items: center; gap: 11px; padding: 2px 9px 28px; }
    .brand-mark {
      display: grid; width: 36px; height: 36px; place-items: center; border: 1px solid #668299;
      border-radius: 10px; color: #89d7c8; background: #193950;
    }
    .brand-mark svg { width: 21px; height: 21px; }
    .brand-name { font-size: 15px; font-weight: 720; letter-spacing: -.025em; }
    .brand-sub { margin-top: 2px; color: #b5c8d4; font-size: 11px; letter-spacing: .075em; text-transform: uppercase; }
    .rail-label { padding: 0 11px; color: #b5c8d4; font-size: 10px; font-weight: 700; letter-spacing: .12em; text-transform: uppercase; }
    .nav { display: grid; gap: 5px; margin-top: 11px; }
    .nav a {
      display: flex; align-items: center; gap: 11px; min-height: 42px; padding: 0 11px;
      border: 1px solid transparent; border-radius: 8px; color: #d7e3ea; font-size: 13px;
      font-weight: 570; text-decoration: none; transition: background .16s ease, color .16s ease;
    }
    .nav a:hover { background: #193950; color: #fff; }
    .nav a[aria-current="page"] { border-color: #3a5b70; background: #24485e; color: #fff; }
    .nav svg { width: 17px; height: 17px; flex: none; opacity: .9; }
    .rail-bottom { margin-top: auto; padding: 15px 10px 0; border-top: 1px solid #365166; }
    .feed-label { color: #b5c8d4; font-size: 11px; }
    .feed-state { display: flex; align-items: center; gap: 8px; margin-top: 9px; font-size: 12px; }
    .feed-dot { width: 8px; height: 8px; flex: none; border-radius: 50%; background: #79c7a6; box-shadow: 0 0 0 3px rgb(121 199 166 / 15%); }
    .rail-note { margin-top: 12px; color: #b5c8d4; font-size: 11px; line-height: 1.55; }
    main { min-width: 0; padding: 30px clamp(20px, 4vw, 58px) 42px; }
    .topline { display: flex; justify-content: space-between; align-items: center; gap: 16px; max-width: 1420px; margin: 0 auto 23px; }
    .crumb { color: var(--muted); font-size: 12px; }
    .top-actions { display: flex; align-items: center; gap: 9px; }
    .account-name { max-width: 180px; overflow: hidden; color: var(--muted); font-size: 11px; text-overflow: ellipsis; white-space: nowrap; }
    .signout-form { margin: 0; }
    .signout-button {
      min-height: 35px; padding: 0 11px; border: 1px solid var(--rule); border-radius: 8px;
      background: var(--surface); color: #33495d; font-size: 11px; font-weight: 620; cursor: pointer;
    }
    .signout-button:hover { border-color: #aebfcb; background: var(--surface-alt); }
    .read-only {
      display: inline-flex; align-items: center; gap: 7px; padding: 7px 10px;
      border: 1px solid var(--rule); border-radius: 999px; background: var(--surface);
      color: #3c5265; font-size: 11px; font-weight: 650;
    }
    .read-only svg { width: 14px; height: 14px; color: var(--teal); }
    .icon-button {
      display: inline-grid; width: 35px; height: 35px; place-items: center;
      border: 1px solid var(--rule); border-radius: 9px; background: var(--surface);
      cursor: pointer; transition: background .16s ease, border-color .16s ease;
    }
    .icon-button:hover { border-color: #aebfcb; background: var(--surface-alt); }
    .icon-button svg { width: 16px; height: 16px; }
    .content { max-width: 1420px; margin: 0 auto; }
    .heading { display: flex; align-items: end; justify-content: space-between; gap: 20px; margin-bottom: 20px; }
    h1 { margin: 0; color: var(--navy); font-size: 27px; font-weight: 720; letter-spacing: -.04em; }
    .subtitle { margin: 6px 0 0; color: var(--muted); font-size: 13px; }
    .updated { color: var(--muted); font-size: 11px; white-space: nowrap; }
    .priority {
      position: relative; display: grid; grid-template-columns: minmax(0, 1fr) auto; align-items: center;
      gap: 18px; min-height: 142px; overflow: hidden; padding: 23px 27px;
      border: 1px solid #27465c; border-radius: 12px; background:
        linear-gradient(110deg, #102a40 0%, #173a53 68%, #1c465a 100%); color: #f0f6f7;
      box-shadow: var(--shadow);
    }
    .priority::after {
      position: absolute; top: -70px; right: 90px; width: 310px; height: 310px;
      border: 1px solid rgb(187 220 225 / 13%); border-radius: 50%; content: "";
      box-shadow: 0 0 0 28px rgb(187 220 225 / 4%), 0 0 0 58px rgb(187 220 225 / 3%);
      pointer-events: none;
    }
    .priority h2 { position: relative; z-index: 1; margin: 0; font-size: 19px; font-weight: 640; letter-spacing: -.02em; }
    .priority p { position: relative; z-index: 1; max-width: 58ch; margin: 7px 0 0; color: #d0e0e6; font-size: 12px; line-height: 1.6; }
    .priority-count { position: relative; z-index: 1; min-width: 100px; text-align: right; }
    .priority-count strong { display: block; font-size: 39px; font-weight: 680; letter-spacing: -.055em; line-height: 1; }
    .priority-count span { display: block; margin-top: 7px; color: #d0e0e6; font-size: 11px; }
    .metrics { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); margin: 15px 0 24px; border: 1px solid var(--rule); border-radius: 11px; background: var(--surface); }
    .metric { min-width: 0; padding: 17px 20px 16px; }
    .metric + .metric { border-left: 1px solid var(--rule); }
    .metric-label { color: var(--muted); font-size: 11px; font-weight: 600; }
    .metric-value { margin-top: 8px; color: var(--navy); font-size: 24px; font-weight: 690; letter-spacing: -.04em; font-variant-numeric: tabular-nums; }
    .metric-note { margin-top: 3px; color: var(--quiet); font-size: 10px; }
    .analysis { display: grid; grid-template-columns: minmax(0, 1.35fr) minmax(250px, .85fr); gap: 15px; margin-bottom: 25px; }
    .panel { min-width: 0; padding: 19px 20px; border: 1px solid var(--rule); border-radius: 11px; background: var(--surface); }
    .panel-head { display: flex; justify-content: space-between; align-items: start; gap: 12px; margin-bottom: 17px; }
    .panel h2 { margin: 0; color: var(--navy); font-size: 14px; font-weight: 680; letter-spacing: -.015em; }
    .panel-sub { margin: 4px 0 0; color: var(--muted); font-size: 11px; }
    .type-list { display: grid; gap: 12px; }
    .type-row { display: grid; grid-template-columns: minmax(110px, 1fr) minmax(90px, 2fr) 32px; align-items: center; gap: 12px; }
    .type-name { overflow: hidden; color: #33495d; font-size: 11px; text-overflow: ellipsis; white-space: nowrap; }
    .track { height: 7px; overflow: hidden; border-radius: 999px; background: #e9eef2; }
    .track-fill { height: 100%; min-width: 2px; border-radius: inherit; background: var(--teal); transition: width .22s ease; }
    .type-count { color: #33495d; font-size: 11px; font-variant-numeric: tabular-nums; text-align: right; }
    .severity-list { display: grid; gap: 12px; }
    .severity-row { display: flex; align-items: center; justify-content: space-between; gap: 10px; }
    .severity-name { display: flex; align-items: center; gap: 9px; color: #33495d; font-size: 11px; }
    .severity-dot { width: 8px; height: 8px; border-radius: 50%; background: var(--blue); }
    .severity-dot.medium { background: #c28a25; }
    .severity-dot.high { background: #d66a42; }
    .severity-dot.critical { background: var(--red); }
    .severity-value { color: var(--navy); font-size: 12px; font-weight: 650; font-variant-numeric: tabular-nums; }
    .empty-chart { padding: 13px 0; color: var(--muted); font-size: 12px; }
    .events { overflow: hidden; border: 1px solid var(--rule); border-radius: 11px; background: var(--surface); }
    .events-head { display: flex; justify-content: space-between; align-items: center; gap: 15px; padding: 18px 20px; }
    .events-title h2 { margin: 0; color: var(--navy); font-size: 15px; font-weight: 680; }
    .events-title p { margin: 4px 0 0; color: var(--muted); font-size: 11px; }
    .event-count { color: var(--muted); font-size: 11px; white-space: nowrap; }
    .filters { display: flex; gap: 9px; padding: 0 20px 15px; }
    .search-wrap { position: relative; flex: 1; min-width: 140px; }
    .search-wrap svg { position: absolute; top: 10px; left: 11px; width: 15px; height: 15px; color: var(--quiet); pointer-events: none; }
    .search, .filter-select {
      width: 100%; height: 36px; border: 1px solid var(--rule); border-radius: 7px;
      background: #fff; color: var(--ink); font-size: 11px;
    }
    .search { padding: 0 12px 0 34px; }
    .search::placeholder { color: #64788a; opacity: 1; }
    .filter-select { width: 142px; padding: 0 10px; }
    .table-wrap { overflow-x: auto; }
    table { width: 100%; border-collapse: collapse; text-align: left; }
    thead { background: #f5f8fa; }
    th { padding: 10px 14px; border-top: 1px solid var(--rule); border-bottom: 1px solid var(--rule); color: #53687b; font-size: 10px; font-weight: 680; letter-spacing: .055em; text-transform: uppercase; white-space: nowrap; }
    th:first-child, td:first-child { padding-left: 20px; }
    th:last-child, td:last-child { padding-right: 20px; }
    td { padding: 13px 14px; border-bottom: 1px solid #e8edf1; color: #33495d; font-size: 11px; vertical-align: middle; }
    tbody tr:last-child td { border-bottom: 0; }
    tbody tr:hover { background: #f8fafb; }
    .time-cell { min-width: 144px; color: #53687b; white-space: nowrap; }
    .attack-cell { min-width: 185px; color: var(--navy); font-weight: 630; }
    .endpoint { min-width: 150px; color: #344b60; font-variant-numeric: tabular-nums; }
    .mac { display: block; margin-top: 3px; color: #64788a; font-size: 10px; }
    .description { min-width: 190px; max-width: 330px; line-height: 1.45; }
    .badge { display: inline-flex; align-items: center; min-height: 22px; padding: 3px 8px; border-radius: 999px; font-size: 9px; font-weight: 740; letter-spacing: .045em; white-space: nowrap; }
    .badge.low { background: var(--blue-wash); color: #285d84; }
    .badge.medium { background: var(--amber-wash); color: #79500b; }
    .badge.high { background: #fff0e8; color: #963f20; }
    .badge.critical { background: var(--red-wash); color: #912d2d; }
    .empty-row td { padding: 34px 20px; color: var(--muted); text-align: center; }
    .empty-row strong { display: block; margin-bottom: 5px; color: var(--navy); font-size: 12px; }
    .error-banner { display: none; margin-bottom: 14px; padding: 11px 14px; border: 1px solid #e4b7b7; border-radius: 8px; background: var(--red-wash); color: #782929; font-size: 12px; }
    .error-banner.visible { display: block; }
    .footnote { margin-top: 12px; color: var(--muted); font-size: 10px; line-height: 1.5; }
    @media (max-width: 1040px) {
      .shell { grid-template-columns: 205px minmax(0, 1fr); }
      main { padding-right: 25px; padding-left: 25px; }
      .analysis { grid-template-columns: minmax(0, 1fr) minmax(220px, .8fr); }
      .metric { padding-right: 14px; padding-left: 14px; }
      .metric-value { font-size: 22px; }
    }
    @media (max-width: 760px) {
      .shell { display: block; }
      .rail { position: relative; height: auto; padding: 13px 18px 11px; }
      .brand { padding: 0 0 12px; }
      .rail-label, .rail-bottom { display: none; }
      .nav { display: flex; gap: 5px; margin: 0; overflow-x: auto; }
      .nav a { min-height: 36px; padding: 0 10px; white-space: nowrap; }
      main { padding: 20px 18px 30px; }
      .topline { margin-bottom: 19px; }
      .heading { align-items: start; flex-direction: column; gap: 8px; }
      .updated { align-self: flex-end; }
      .metrics { grid-template-columns: repeat(2, minmax(0, 1fr)); }
      .metric:nth-child(3) { border-left: 0; border-top: 1px solid var(--rule); }
      .metric:nth-child(4) { border-top: 1px solid var(--rule); }
      .analysis { grid-template-columns: 1fr; }
    }
    @media (max-width: 500px) {
      main { padding-right: 12px; padding-left: 12px; }
      .rail { padding-right: 12px; padding-left: 12px; }
      .priority { grid-template-columns: 1fr auto; min-height: 130px; gap: 10px; padding: 18px; }
      .priority-count { min-width: 62px; }
      .priority-count strong { font-size: 32px; }
      .metrics { margin-bottom: 16px; }
      .metric { padding: 13px 12px; }
      .metric-value { font-size: 20px; }
      .panel { padding: 16px 14px; }
      .events-head { align-items: start; padding: 16px 14px; }
      .filters { flex-direction: column; padding: 0 14px 13px; }
      .filter-select { width: 100%; }
      th { padding: 9px 10px; }
      td { padding: 11px 10px; }
      th:first-child, td:first-child { padding-left: 14px; }
      th:last-child, td:last-child { padding-right: 14px; }
      .type-row { grid-template-columns: minmax(95px, 1fr) minmax(50px, 1fr) 25px; gap: 8px; }
      h1 { font-size: 24px; }
    }
    @media (prefers-reduced-motion: reduce) {
      *, *::before, *::after { scroll-behavior: auto !important; transition-duration: .01ms !important; }
    }
  </style>
</head>
<body>
  <div class="shell">
    <aside class="rail" aria-label="Dashboard navigation">
      <div class="brand">
        <div class="brand-mark" aria-hidden="true">
          <svg viewBox="0 0 24 24" fill="none"><path d="M12 3.5 19 6v5.3c0 4.2-2.8 7.3-7 9.2-4.2-1.9-7-5-7-9.2V6l7-2.5Z" stroke="currentColor" stroke-width="1.6"/><path d="m8.7 12.2 2.1 2.1 4.7-4.8" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/></svg>
        </div>
        <div><div class="brand-name">NIDS</div><div class="brand-sub">Signal desk</div></div>
      </div>
      <div class="rail-label">Workspace</div>
      <nav class="nav">
        <a href="#overview" aria-current="page">
          <svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><rect x="4" y="4" width="6" height="6" rx="1" stroke="currentColor" stroke-width="1.6"/><rect x="14" y="4" width="6" height="6" rx="1" stroke="currentColor" stroke-width="1.6"/><rect x="4" y="14" width="6" height="6" rx="1" stroke="currentColor" stroke-width="1.6"/><path d="M14 17h6m-3-3v6" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/></svg>
          Overview
        </a>
        <a href="#event-stream">
          <svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M5 6h14M5 12h14M5 18h14" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"/><circle cx="8" cy="6" r="1" fill="currentColor"/><circle cx="15" cy="12" r="1" fill="currentColor"/><circle cx="10" cy="18" r="1" fill="currentColor"/></svg>
          Event stream
        </a>
      </nav>
      <div class="rail-bottom">
        <div class="feed-label">Alert source</div>
        <div class="feed-state"><span class="feed-dot" aria-hidden="true"></span><span>Local JSON · read-only</span></div>
        <div class="rail-note">This view reports recorded alerts. It does not control or verify packet capture.</div>
      </div>
    </aside>

    <main>
      <div class="topline">
        <div class="crumb">Workspace <span aria-hidden="true">/</span> Overview</div>
        <div class="top-actions">
          <span class="account-name">Signed in as {{ username }}</span>
          <form class="signout-form" method="post" action="{{ url_for('logout') }}">
            <input type="hidden" name="csrf_token" value="{{ csrf_token }}">
            <button class="signout-button" type="submit">Sign out</button>
          </form>
          <span class="read-only"><svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><rect x="5" y="10" width="14" height="10" rx="2" stroke="currentColor" stroke-width="1.7"/><path d="M8 10V7a4 4 0 0 1 8 0v3" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"/></svg>Read-only</span>
          <button class="icon-button" id="refresh-button" type="button" aria-label="Refresh alert data" title="Refresh alert data">
            <svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M20 7v5h-5M4 17v-5h5" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/><path d="M6.1 9a6.5 6.5 0 0 1 10.8-2L20 12M4 12l3.1 5a6.5 6.5 0 0 0 10.8-2" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/></svg>
          </button>
        </div>
      </div>

      <div class="content" id="overview">
        <div class="heading">
          <div><h1>Network activity</h1><p class="subtitle">A clear view of the alerts your sensor has recorded.</p></div>
          <div class="updated" id="updated-at" aria-live="polite">Loading alert data…</div>
        </div>
        <div class="error-banner" id="error-banner" role="status"></div>
        <section class="priority" aria-labelledby="priority-title">
          <div><h2 id="priority-title">Priority events</h2><p>High and critical alerts in the recorded feed. Severity is a detection signal, not confirmation of a successful attack.</p></div>
          <div class="priority-count"><strong id="priority-count">—</strong><span>high · critical</span></div>
        </section>

        <section class="metrics" aria-label="Recorded alert summary">
          <div class="metric"><div class="metric-label">Recorded events</div><div class="metric-value" id="metric-total">—</div><div class="metric-note">In the current alert file</div></div>
          <div class="metric"><div class="metric-label">Priority events</div><div class="metric-value" id="metric-priority">—</div><div class="metric-note">High and critical severity</div></div>
          <div class="metric"><div class="metric-label">Source addresses</div><div class="metric-value" id="metric-sources">—</div><div class="metric-note">Distinct observed source IPs</div></div>
          <div class="metric"><div class="metric-label">Detection types</div><div class="metric-value" id="metric-types">—</div><div class="metric-note">Distinct alert categories</div></div>
        </section>

        <section class="analysis" aria-label="Alert breakdowns">
          <div class="panel">
            <div class="panel-head"><div><h2>Detection mix</h2><p class="panel-sub">Recorded alerts grouped by type</p></div></div>
            <div class="type-list" id="type-list"><div class="empty-chart">Loading detection mix…</div></div>
          </div>
          <div class="panel">
            <div class="panel-head"><div><h2>Severity profile</h2><p class="panel-sub">Recorded alerts grouped by severity</p></div></div>
            <div class="severity-list" id="severity-list"><div class="empty-chart">Loading severity profile…</div></div>
          </div>
        </section>

        <section class="events" id="event-stream" aria-labelledby="events-title">
          <div class="events-head">
            <div class="events-title"><h2 id="events-title">Event stream</h2><p>Newest recorded alerts first</p></div>
            <div class="event-count" id="event-count" aria-live="polite">—</div>
          </div>
          <div class="filters">
            <label class="search-wrap">
              <span class="sr-only" style="position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;clip:rect(0,0,0,0);white-space:nowrap;border:0">Search events</span>
              <svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><circle cx="10.8" cy="10.8" r="6.3" stroke="currentColor" stroke-width="1.7"/><path d="m15.5 15.5 4 4" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"/></svg>
              <input class="search" id="search-input" type="search" placeholder="Search type, address, description…" autocomplete="off">
            </label>
            <label>
              <span class="sr-only" style="position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;clip:rect(0,0,0,0);white-space:nowrap;border:0">Filter by severity</span>
              <select class="filter-select" id="severity-filter">
                <option value="">All severities</option><option value="CRITICAL">Critical</option>
                <option value="HIGH">High</option><option value="MEDIUM">Medium</option><option value="LOW">Low</option>
              </select>
            </label>
          </div>
          <div class="table-wrap">
            <table>
              <thead><tr><th scope="col">Time</th><th scope="col">Severity</th><th scope="col">Detection</th><th scope="col">Source</th><th scope="col">Destination</th><th scope="col">Description</th></tr></thead>
              <tbody id="alert-rows"><tr class="empty-row"><td colspan="6">Loading recorded alerts…</td></tr></tbody>
            </table>
          </div>
        </section>
        <p class="footnote">Alert summaries describe recorded heuristic indicators. Review relevant network context before taking action.</p>
      </div>
    </main>
  </div>
  <script>
    (() => {
      const state = { alerts: [], total: 0, hasData: false, loading: false };
      const severityOrder = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];
      const severityColors = { CRITICAL: "critical", HIGH: "high", MEDIUM: "medium", LOW: "low" };
      const severityNames = { CRITICAL: "Critical", HIGH: "High", MEDIUM: "Medium", LOW: "Low" };
      const $ = (id) => document.getElementById(id);
      const text = (value) => value == null || value === "" ? "—" : String(value);

      function cell(row, value, className) {
        const element = document.createElement("td");
        if (className) element.className = className;
        element.textContent = text(value);
        row.appendChild(element);
        return element;
      }

      function renderRows() {
        const search = $("search-input").value.trim().toLocaleLowerCase();
        const severity = $("severity-filter").value;
        const filtered = state.alerts.filter((alert) => {
          if (severity && String(alert.severity).toUpperCase() !== severity) return false;
          if (!search) return true;
          return [alert.attack_type, alert.source_ip, alert.source_mac, alert.destination_ip,
            alert.destination_port, alert.description].some((value) =>
            String(value == null ? "" : value).toLocaleLowerCase().includes(search));
        });
        const body = $("alert-rows");
        body.replaceChildren();
        $("event-count").textContent = filtered.length + " shown · " + state.total + " recorded";
        if (!filtered.length) {
          const row = document.createElement("tr");
          row.className = "empty-row";
          const empty = document.createElement("td");
          empty.colSpan = 6;
          const title = document.createElement("strong");
          title.textContent = state.alerts.length ? "No events match these filters" : "No alerts recorded";
          const hint = document.createElement("span");
          hint.textContent = state.alerts.length ? "Adjust the search or severity filter." : "Alerts will appear here when the NIDS writes to this file.";
          empty.append(title, hint);
          row.appendChild(empty);
          body.appendChild(row);
          return;
        }
        filtered.forEach((alert) => {
          const row = document.createElement("tr");
          const when = cell(row, alert.timestamp, "time-cell");
          const parsed = new Date(alert.timestamp);
          if (!Number.isNaN(parsed.getTime())) {
            when.textContent = new Intl.DateTimeFormat(undefined, {
              month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit"
            }).format(parsed);
            when.title = String(alert.timestamp);
          }
          const severityCell = document.createElement("td");
          const badge = document.createElement("span");
          const normalized = String(alert.severity || "").toUpperCase();
          badge.className = "badge " + (severityColors[normalized] || "low");
          badge.textContent = severityNames[normalized] || text(alert.severity);
          severityCell.appendChild(badge);
          row.appendChild(severityCell);
          cell(row, alert.attack_type, "attack-cell");
          const sourceCell = cell(row, alert.source_ip, "endpoint");
          if (alert.source_mac) {
            const mac = document.createElement("span");
            mac.className = "mac";
            mac.textContent = String(alert.source_mac);
            sourceCell.appendChild(mac);
          }
          const destination = alert.destination_ip
            ? String(alert.destination_ip) + (alert.destination_port ? ":" + String(alert.destination_port) : "")
            : "—";
          cell(row, destination, "endpoint");
          cell(row, alert.description, "description");
          body.appendChild(row);
        });
      }

      function renderBreakdowns(data) {
        const mix = $("type-list");
        mix.replaceChildren();
        const types = Object.entries(data.by_type || {}).sort((a, b) => b[1] - a[1]);
        if (!types.length) {
          const empty = document.createElement("div");
          empty.className = "empty-chart";
          empty.textContent = "Detection categories will appear when alerts are recorded.";
          mix.appendChild(empty);
        } else {
          const max = Math.max(...types.map((item) => item[1]), 1);
          types.slice(0, 6).forEach(([name, count]) => {
            const row = document.createElement("div");
            row.className = "type-row";
            const label = document.createElement("div");
            label.className = "type-name";
            label.title = name;
            label.textContent = name;
            const track = document.createElement("div");
            track.className = "track";
            track.setAttribute("role", "img");
            track.setAttribute("aria-label", name + ": " + count);
            const fill = document.createElement("div");
            fill.className = "track-fill";
            fill.style.width = Math.max(2, count / max * 100) + "%";
            track.appendChild(fill);
            const amount = document.createElement("div");
            amount.className = "type-count";
            amount.textContent = String(count);
            row.append(label, track, amount);
            mix.appendChild(row);
          });
        }

        const severityList = $("severity-list");
        severityList.replaceChildren();
        severityOrder.forEach((name) => {
          const row = document.createElement("div");
          row.className = "severity-row";
          const label = document.createElement("div");
          label.className = "severity-name";
          const dot = document.createElement("span");
          dot.className = "severity-dot " + severityColors[name];
          dot.setAttribute("aria-hidden", "true");
          const labelText = document.createElement("span");
          labelText.textContent = severityNames[name];
          label.append(dot, labelText);
          const count = document.createElement("span");
          count.className = "severity-value";
          count.textContent = String((data.by_severity || {})[name] || 0);
          row.append(label, count);
          severityList.appendChild(row);
        });
      }

      function render(data) {
        state.alerts = Array.isArray(data.alerts) ? data.alerts : [];
        state.total = Number(data.total) || 0;
        const summary = data.summary || {};
        $("priority-count").textContent = String(summary.priority || 0);
        $("metric-total").textContent = String(state.total);
        $("metric-priority").textContent = String(summary.priority || 0);
        $("metric-sources").textContent = String(summary.sources || 0);
        $("metric-types").textContent = String(summary.types || 0);
        $("updated-at").textContent = "Updated " + new Intl.DateTimeFormat(undefined, {
          hour: "2-digit", minute: "2-digit", second: "2-digit"
        }).format(new Date());
        renderBreakdowns(data);
        renderRows();
        state.hasData = true;
      }

      function renderUnavailable() {
        if (state.hasData) {
          $("updated-at").textContent = "Refresh failed; showing last loaded data";
          return;
        }
        ["priority-count", "metric-total", "metric-priority", "metric-sources", "metric-types"]
          .forEach((id) => { $(id).textContent = "Unavailable"; });
        $("updated-at").textContent = "Alert data unavailable";
        $("event-count").textContent = "Data unavailable";
        ["type-list", "severity-list"].forEach((id) => {
          const message = document.createElement("div");
          message.className = "empty-chart";
          message.textContent = "Could not load alert data.";
          $(id).replaceChildren(message);
        });
        const row = document.createElement("tr");
        row.className = "empty-row";
        const cell = document.createElement("td");
        cell.colSpan = 6;
        const title = document.createElement("strong");
        title.textContent = "Alert data unavailable";
        const hint = document.createElement("span");
        hint.textContent = "Check that the alert file is readable, then use Refresh to try again.";
        cell.append(title, hint);
        row.appendChild(cell);
        $("alert-rows").replaceChildren(row);
      }

      async function refresh() {
        if (state.loading) return;
        state.loading = true;
        const error = $("error-banner");
        const controller = new AbortController();
        const timeout = window.setTimeout(() => controller.abort(), 8000);
        try {
          const response = await fetch("/api/alerts", {
            headers: { Accept: "application/json" }, cache: "no-store",
            signal: controller.signal
          });
          if (!response.ok) throw new Error("Alert feed returned " + response.status);
          render(await response.json());
          error.classList.remove("visible");
          error.textContent = "";
        } catch (_error) {
          error.textContent = "Alert data could not be refreshed. Check that the alert file is valid JSON and readable, then try again.";
          error.classList.add("visible");
          renderUnavailable();
        } finally {
          window.clearTimeout(timeout);
          state.loading = false;
        }
      }

      $("search-input").addEventListener("input", renderRows);
      $("severity-filter").addEventListener("change", renderRows);
      $("refresh-button").addEventListener("click", refresh);
      refresh();
      window.setInterval(refresh, 5000);
    })();
  </script>
</body>
</html>"""


def _read_alerts(path):
    try:
        with path.open("r", encoding="utf-8-sig") as file:
            alerts = json.load(file)
    except FileNotFoundError:
        return []
    if not isinstance(alerts, list) or any(not isinstance(item, dict) for item in alerts):
        raise ValueError("alerts file must contain a JSON array of alert objects")
    return alerts


def _dashboard_data(alerts):
    by_type = Counter(str(item.get("attack_type") or "Unknown") for item in alerts)
    by_severity = Counter(str(item.get("severity") or "").upper() for item in alerts)
    sources = {item.get("source_ip") for item in alerts if item.get("source_ip")}
    priority = by_severity["HIGH"] + by_severity["CRITICAL"]
    return {
        "alerts": list(reversed(alerts[-200:])),
        "total": len(alerts),
        "summary": {
            "priority": priority,
            "sources": len(sources),
            "types": len(by_type),
        },
        "by_type": dict(by_type),
        "by_severity": dict(by_severity),
    }


def create_app(alerts_path="alerts.json", users_path=None):
    app = Flask(__name__)
    path = Path(alerts_path)
    user_path = Path(users_path or os.environ.get("NIDS_USERS_DB", "users.sqlite3"))
    app.secret_key = os.environ.get("NIDS_SECRET_KEY") or secrets.token_hex(32)
    app.config.update(
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=False,
    )
    initialize_user_database(user_path)

    @app.before_request
    def protect_form_submissions():
        if request.method == "POST":
            require_valid_csrf()

    @app.after_request
    def set_security_headers(response):
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    @app.get("/signup")
    def signup():
        if session.get("user_id"):
            return redirect(url_for("index"))
        return render_template_string(
            _AUTH_PAGE, title="Create your account",
            intro="Create a local account to access this NIDS dashboard.",
            signup=True, csrf=csrf_token(), username="",
            min_password=PASSWORD_MIN_LENGTH, max_password=PASSWORD_MAX_LENGTH,
            error=None,
        )

    @app.post("/signup")
    def create_account():
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        error = None
        status = 400
        if not valid_username(username):
            error = "Use 3–32 letters, numbers, periods, underscores, or hyphens for the username."
        elif not PASSWORD_MIN_LENGTH <= len(password) <= PASSWORD_MAX_LENGTH:
            error = "Choose a password between {} and {} characters.".format(
                PASSWORD_MIN_LENGTH, PASSWORD_MAX_LENGTH
            )
        else:
            try:
                with closing(sqlite3.connect(str(user_path), timeout=10)) as connection:
                    with connection:
                        cursor = connection.execute(
                            "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                            (username, password_hash(password)),
                        )
                        user_id = cursor.lastrowid
            except sqlite3.IntegrityError:
                error = "That username is unavailable. Try another one."
                status = 409
            else:
                session.clear()
                session["user_id"] = user_id
                session["username"] = username
                csrf_token()
                return redirect(url_for("index"))
        return render_template_string(
            _AUTH_PAGE, title="Create your account",
            intro="Create a local account to access this NIDS dashboard.",
            signup=True, csrf=csrf_token(), username=username,
            min_password=PASSWORD_MIN_LENGTH, max_password=PASSWORD_MAX_LENGTH,
            error=error,
        ), status

    @app.get("/login")
    def login():
        if session.get("user_id"):
            return redirect(url_for("index"))
        return render_template_string(
            _AUTH_PAGE, title="Sign in",
            intro="Sign in to review alerts recorded by this local NIDS.",
            signup=False, csrf=csrf_token(), username="",
            min_password=PASSWORD_MIN_LENGTH, max_password=PASSWORD_MAX_LENGTH,
            error=None,
        )

    @app.post("/login")
    def authenticate():
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        user = None
        if valid_username(username):
            with closing(sqlite3.connect(str(user_path), timeout=10)) as connection:
                connection.row_factory = sqlite3.Row
                user = connection.execute(
                    "SELECT id, username, password_hash FROM users WHERE username = ?",
                    (username,),
                ).fetchone()
        stored_hash = user["password_hash"] if user else _DUMMY_PASSWORD_HASH
        password_valid = (
            0 < len(password) <= PASSWORD_MAX_LENGTH
            and verify_password(password, stored_hash)
        )
        if not user or not password_valid:
            return render_template_string(
                _AUTH_PAGE, title="Sign in",
                intro="Sign in to review alerts recorded by this local NIDS.",
                signup=False, csrf=csrf_token(), username=username,
                min_password=PASSWORD_MIN_LENGTH, max_password=PASSWORD_MAX_LENGTH,
                error="The username or password was not recognized.",
            ), 401
        session.clear()
        session["user_id"] = user["id"]
        session["username"] = user["username"]
        csrf_token()
        return redirect(url_for("index"))

    @app.post("/logout")
    @login_required
    def logout():
        session.clear()
        return redirect(url_for("login"))

    @app.get("/")
    @login_required
    def index():
        return render_template_string(
            _PAGE, username=session.get("username"), csrf_token=csrf_token()
        )

    @app.get("/api/alerts")
    @login_required
    def api_alerts():
        try:
            return jsonify(_dashboard_data(_read_alerts(path)))
        except (OSError, json.JSONDecodeError, ValueError):
            app.logger.exception("Unable to read NIDS alert file")
            return jsonify({"error": "Alert data is unavailable or invalid."}), 500

    return app
