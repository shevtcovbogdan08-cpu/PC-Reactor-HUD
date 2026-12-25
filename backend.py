"""PC Reactor HUD • Windows x64."""
from __future__ import annotations

import asyncio
import ctypes as ct
from ctypes import wintypes as wt
from contextlib import asynccontextmanager, suppress
from dataclasses import dataclass, field
import json
import logging
import math
import os
import sys
if sys.stderr is None:
    sys.stderr = open(os.devnull,"w",encoding="utf-8")
if sys.stdout is None:
    sys.stdout = open(os.devnull,"w",encoding="utf-8")
from pathlib import Path
import secrets
import socket
import stat
import statistics
import tempfile
import threading
import time
from typing import Literal

import desktop_info
import monitors
import psutil
import pythoncom
import uvicorn
import webview
import win32con
import win32gui
import win32process
from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, Field
from webview.dom import DOMEventHandler
from win32com.shell import shell, shellcon
from win32com.server.exception import COMException
from win32com.server.policy import DesignatedWrapPolicy

ROOT = Path(__file__).resolve().parent
DATA = Path(os.environ["LOCALAPPDATA"]) / "PCReactor"
MODULES = {1: "reactor", 2: "ready", 3: "launch", 4: "crash", 5: "thermal",
           6: "screen_time", 7: "unlock", 8: "xray"}
ACTIVE = tuple(MODULES)
MIB = 1024 ** 2
TICK = 0.45
IGNORED_LAUNCHES = set("""
svchost.exe runtimebroker.exe tiworker.exe conhost.exe dllhost.exe backgroundtaskhost.exe
searchindexer.exe taskhostw.exe sihost.exe ctfmon.exe smartscreen.exe msiexec.exe wuauclt.exe
trustedinstaller.exe 360tsliveupd.exe services.exe wininit.exe winlogon.exe dwm.exe csrss.exe
lsass.exe werfault.exe wermgr.exe searchhost.exe startmenuexperiencehost.exe shellexperiencehost.exe
msedgewebview2.exe steamwebhelper.exe epicwebhelper.exe crashpad_handler.exe audiodg.exe
""".split())
APP_NAMES = {
    "discord.exe":"Discord", "chrome.exe":"Google Chrome", "browser.exe":"Яндекс Браузер",
    "telegram.exe":"Telegram", "steam.exe":"Steam", "code.exe":"VS Code",
    "msedge.exe":"Microsoft Edge", "firefox.exe":"Firefox", "brave.exe":"Brave",
    "opera.exe":"Opera", "epicgameslauncher.exe":"Epic Games Launcher",
    "devenv.exe":"Visual Studio", "idea64.exe":"IntelliJ IDEA", "pycharm64.exe":"PyCharm",
    "notepad++.exe":"Notepad++", "spotify.exe":"Spotify", "slack.exe":"Slack",
    "winword.exe":"Microsoft Word", "excel.exe":"Microsoft Excel", "obs64.exe":"OBS Studio",
}
LAUNCHERS = {"explorer.exe","steam.exe","epicgameslauncher.exe","playnite.desktopapp.exe",
             "gog galaxy.exe","galaxyclient.exe","battle.net.exe","riotclientservices.exe"}
WINDOWS_DIR = Path(os.environ.get("SystemRoot", r"C:\Windows"))
SYSTEM = {"system", "smss", "csrss", "wininit", "winlogon", "services",
          "lsass", "svchost", "dwm", "registry", "secure system", "memory compression"}
GONE = (psutil.Error, OSError)
LOG = logging.getLogger("reactor")


def identity(p):
    return p.pid, p.create_time()


def protected(p, name):
    if p.pid in (0, 4, os.getpid()) or name.lower().removesuffix(".exe") in SYSTEM:
        return True
    try:
        return any(parent.pid == os.getpid() for parent in p.parents())
    except GONE:
        return True


def windows():
    result = {}

    def visit(hwnd, _):
        try:
            if not win32gui.IsWindowVisible(hwnd):
                return
            _, pid = win32process.GetWindowThreadProcessId(hwnd)
            x, y, right, bottom = win32gui.GetWindowRect(hwnd)
            style = win32gui.GetWindowLong(hwnd, win32con.GWL_STYLE)
            ext = win32gui.GetWindowLong(hwnd, win32con.GWL_EXSTYLE)
            if (right - x < 280 or bottom - y < 170 or ext & win32con.WS_EX_TOOLWINDOW
                    or "splash" in win32gui.GetClassName(hwnd).lower()
                    or "splash" in win32gui.GetWindowText(hwnd).lower()
                    or win32gui.GetWindow(hwnd, win32con.GW_OWNER) and not ext & win32con.WS_EX_APPWINDOW):
                return
            normal = bool(style & (win32con.WS_THICKFRAME | win32con.WS_SYSMENU))
            if normal or (right - x >= 640 and bottom - y >= 360):
                result[pid] = (hwnd, 0.4 if normal else 1.8)
        except win32gui.error:
            return

    win32gui.EnumWindows(visit, None)
    return result


class History:
    def __init__(self, path):
        self.path = path
        self.data = {}
        self.error = ""
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(raw, dict):
                raise ValueError
            for key, row in raw.items():
                if not isinstance(row, dict):
                    continue
                count = row.get("count")
                samples = row.get("samples")
                if (type(count) is int and 0 < count < 10**10 and isinstance(samples, list)
                        and 0 < len(samples) <= count and all(
                            type(v) in (int, float) and 0 <= v <= 10**16
                            for v in [*samples, row.get("mean"), row.get("median"), row.get("read_bytes")])):
                    self.data[key] = row
        except FileNotFoundError:
            self.data = {}
        except (OSError, ValueError, RecursionError):
            self.error = "История недоступна или повреждена. Начата новая калибровка."

    def record(self, path, seconds, size):
        old = self.data.get(path, {})
        n = old.get("count", 0)
        samples = old.get("samples", []) + [round(seconds, 3)]
        self.data[path] = dict(count=n + 1, samples=samples,
                               mean=round((old.get("mean", 0) * n + seconds) / (n + 1), 4),
                               median=statistics.median(samples),
                               read_bytes=round((old.get("read_bytes", 0) * n + size) / (n + 1)))
        tmp = None
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile("w", dir=self.path.parent, encoding="utf-8",
                                             delete=False) as stream:
                tmp = Path(stream.name)
                json.dump(self.data, stream, ensure_ascii=False, allow_nan=False)
                stream.flush()
                os.fsync(stream)
            os.replace(tmp, self.path)
            self.error = ""
        except (OSError, ValueError):
            self.error = "Не удалось записать историю."
            if tmp:
                with suppress(OSError):
                    tmp.unlink()


@dataclass
class Launch:
    path: str
    started: float
    members: dict = field(default_factory=dict)
    seen: dict = field(default_factory=dict)
    progress: int = 0
    announce: bool = False


class Predictor:
    def __init__(self, history):
        self.history = history
        self.previous = None
        self.groups = {}
        self.finished = None
        self.recent = []
        self.epoch = time.time()

    def update(self, rows, visible, now, cpu, busy, speed):
        # A new root may exit while its new child is still opening the real window.
        if self.previous is not None:
            owners = {k: root for root, g in self.groups.items() for k in g.members}
            names = {k[0]: Path(row["exe"]).name.casefold() for k,row in rows.items()}
            existing = {os.path.normcase(rows[k]["exe"]) for k in self.previous & rows.keys()}
            for k in sorted(rows.keys() - self.previous, key=lambda key: key[1]):
                r = rows[k]
                if not r["exe"] or k[1] < self.epoch or k[0] == os.getpid():
                    continue
                path = os.path.normcase(r["exe"])
                file = Path(path)
                if file.name in IGNORED_LAUNCHES or file.suffix != ".exe":
                    continue
                system = any(file.is_relative_to(WINDOWS_DIR / sub) for sub in ("System32","SysWOW64"))
                parent_name = names.get(r["parent"], "")
                parent = max((pk for pk in owners if pk[0] == r["parent"] and pk[1] <= k[1]),
                             key=lambda pk: pk[1], default=None)
                root = owners.get(parent, k)
                if root == k:
                    # Quiet candidates can prove they are GUI apps later. Never announce background I/O alone.
                    if parent_name in {"services.exe","svchost.exe","taskhostw.exe"} and k[0] not in visible:
                        continue
                    if path in existing and parent_name == file.name and k[0] not in visible:
                        continue
                    known = file.name in APP_NAMES or path in self.history.data
                    announce = not system and (known or parent_name in LAUNCHERS)
                    if file.stem.endswith(("helper","updater","service","crashreporter")):
                        announce = False
                    self.groups[k] = Launch(path,k[1],announce=announce)
                owners[k] = root
                self.groups[root].members[k] = 0
        self.previous = set(rows)
        widgets = []
        for root, group in list(self.groups.items()):
            elapsed = now - group.started
            live = rows.keys() & group.members.keys()
            if not live or elapsed > 120:
                del self.groups[root]
                continue
            present = {}
            for k in live:
                group.members[k] = max(group.members[k], rows[k]["read"])
                if k[0] in visible:
                    hwnd, delay = visible[k[0]]
                    match = (k, hwnd)
                    present[match] = (group.seen.get(match, (now, delay))[0], delay)
            group.seen = present
            size = sum(group.members.values())
            base = self.history.data.get(group.path)
            file = Path(group.path)
            name = APP_NAMES.get(file.name, file.stem.replace("_"," ").capitalize())
            arrivals = [t for t, delay in present.values() if now - t >= delay]
            if arrivals:
                duration = max(0.01, min(arrivals) - group.started)
                self.history.record(group.path, duration, size)
                result = dict(name=name, seconds=round(duration,1), stamp=now)
                self.recent = [result, *self.recent[:3]]
                self.finished = (now, dict(**result, phase="done", percent=100, remaining=0))
                del self.groups[root]
                continue
            if not group.announce:
                continue
            typical = (0.6 * base["median"] + 0.4 * base["mean"]) if base else 3
            target = base["read_bytes"] if base else 96*MIB
            io_time = max(0,target-size) / max(speed, 12*MIB)
            pressure = 1 + cpu*.003 + busy*.004
            estimate = max(typical, min(typical*1.5,elapsed+io_time)) if io_time else typical
            remaining = max(.05,estimate*pressure-elapsed)
            group.progress = min(99, max(group.progress, int(100 * elapsed / (elapsed + remaining))))
            widgets.append(dict(name=name, phase="starting", first=not base,
                                percent=group.progress, remaining=math.ceil(remaining)))
        if widgets:
            return widgets[-1]
        if self.finished and now-self.finished[0] < 5:
            return self.finished[1]
        return None


class Collector:
    def __init__(self, data):
        self.predictor = Predictor(History(data / "launch_history.json"))
        self.snapshot = dict(schema=1, active=ACTIVE, modules=MODULES, processes=[], ready=False)
        self.stop = threading.Event()
        self.monitor = monitors.Monitor(data,self.stop)
        self.demo = False
        self.screen = desktop_info.ScreenTime(data / "screentime.json")
        self.thread = threading.Thread(target=self.run, name="HUD collector", daemon=True)
        self.paths = {}
        self.loads = {}
        self.disk = None
        self.at = time.monotonic()
        self.speed = 0

    def run(self):
        pythoncom.CoInitialize()
        self.monitor.sources.thread.start()
        nv = gpu = None
        try:
            try:
                import pynvml
                pynvml.nvmlInit()
                nv = pynvml
                gpu = nv.nvmlDeviceGetHandleByIndex(0)
            except Exception as exc:
                LOG.debug("NVML unavailable: %s", exc)
            while not self.stop.is_set():
                start = time.monotonic()
                try:
                    temp = None
                    if gpu:
                        with suppress(nv.NVMLError):
                            temp = nv.nvmlDeviceGetTemperature(gpu, nv.NVML_TEMPERATURE_GPU)
                    gpu_load,usage = None,{}
                    if gpu:
                        with suppress(nv.NVMLError):
                            gpu_load = nv.nvmlDeviceGetUtilizationRates(gpu).gpu
                        with suppress(nv.NVMLError,AttributeError):
                            for entry in nv.nvmlDeviceGetProcessUtilization(gpu,int((time.time()-2)*1e6)):
                                if 0 <= entry.smUtil <= 100:
                                    usage[entry.pid] = entry.smUtil
                    self.sample(temp,gpu_load,usage)
                except Exception:
                    LOG.exception("Telemetry sample failed")
                self.stop.wait(max(.02, TICK - (time.monotonic() - start)))
        finally:
            self.screen.save()
            self.monitor.detector.close()
            self.monitor.sources.thread.join(timeout=5)
            if nv:
                with suppress(nv.NVMLError):
                    nv.nvmlShutdown()
            pythoncom.CoUninitialize()

    def sample(self, temp, gpu_load=None, usage=None):
        cpu = psutil.cpu_percent()
        ram = psutil.virtual_memory()
        rows = {}
        cores = psutil.cpu_count() or 1
        watched = {key for group in self.predictor.groups.values() for key in group.members}
        for p in psutil.process_iter(["pid", "name", "ppid", "create_time"]):
            try:
                info = p.info
                if not p.pid or not info["create_time"] or not info["name"]:
                    continue
                key = (p.pid, info["create_time"])
                if key not in self.paths:
                    self.paths[key] = ""
                    with suppress(*GONE):
                        self.paths[key] = p.exe()
                read = 0
                if key in watched or (key[1] >= self.predictor.epoch and key not in (self.predictor.previous or ())):
                    with suppress(*GONE):
                        read = p.io_counters().read_bytes
                # Access-restricted system processes use a costly psutil fallback on Windows.
                load, rss, due = self.loads.get(key, (0, 0, 0))
                if time.monotonic() >= due:
                    before = time.perf_counter()
                    with p.oneshot():
                        self.monitor.rank(p,key,info["name"])
                        with suppress(*GONE):
                            load = round(min(100, p.cpu_percent() / cores), 1)
                        with suppress(*GONE):
                            rss = p.memory_info().rss
                    interval = 0 if time.perf_counter() - before < .002 else 3 + p.pid % 31 / 10
                    self.loads[key] = load, rss, time.monotonic() + interval
                rows[key] = dict(pid=p.pid, created=key[1], name=info["name"],
                                 ram=rss, cpu=load,
                                 read=read,
                                 parent=info["ppid"], exe=self.paths[key])
            except GONE:
                continue
        self.paths = {k: self.paths[k] for k in rows}
        self.loads = {k: self.loads[k] for k in rows}
        top = sorted(rows.values(), key=lambda r: r["ram"] / MIB + 60 * r["cpu"], reverse=True)[:30]
        processes = []
        family = {os.getpid()}
        parents = {k[0]: r["parent"] for k, r in rows.items()}
        while True:
            children = {pid for pid, parent in parents.items() if parent in family}
            if children <= family:
                break
            family.update(children)
        for row in top:
            item = {k: row[k] for k in ("pid", "created", "name", "cpu", "ram")}
            item["protected"] = (row["pid"] in family or row["pid"] == 4
                                 or row["name"].lower().removesuffix(".exe") in SYSTEM)
            processes.append(item)
        now = time.monotonic()
        disk = None
        with suppress(*GONE):
            disk = psutil.disk_io_counters()
        busy = rate = 0
        has_delta = bool(disk and self.disk)
        if has_delta:
            dt = max(.001, now - self.at)
            rate = max(0, (disk.read_bytes - self.disk.read_bytes) / dt)
            ms = (disk.read_time + disk.write_time) - (self.disk.read_time + self.disk.write_time)
            busy = round(max(0, min(100, ms / (10 * dt))))
            self.speed = .7 * self.speed + .3 * rate
        self.disk, self.at = disk, now
        visible = {}
        with suppress(win32gui.error):
            visible = windows()
        launch = self.predictor.update(rows, visible, time.time(), cpu, busy, self.speed)
        extra = self.monitor.update(rows,visible,cpu,ram.percent,processes,
                                    busy if has_delta else None,temp,gpu_load,usage or {})
        # Reserve orbital slots for sustained GPU or CPU leaders outside the usual top 30.
        for reading in extra["heat"].values():
            owner = reading["owner"]
            if owner:
                owner["protected"] = (owner["pid"] in family or owner["pid"] == 4 or
                                      owner["name"].lower().removesuffix(".exe") in SYSTEM)
                processes = [owner] + [p for p in processes if p["pid"] != owner["pid"]]
        processes = processes[:30]
        self.snapshot = dict(schema=1, active=ACTIVE, modules=MODULES, ready=True, stamp=time.time(),
                             monitor=extra,demo=self.demo,screen=self.screen.sample(rows),
                             cpu=cpu, ram=ram.percent, used=ram.total - ram.available, total=ram.total,
                             temp=temp, disk=busy if disk else None, rate=round(rate / MIB, 1),
                             count=len(rows), processes=processes, launch=launch,
                             launches=self.predictor.recent,
                             notice=self.predictor.history.error)


class UniqueProcess(ct.Structure):
    _fields_ = [("pid", wt.DWORD), ("start", wt.FILETIME)]


class ProcessInfo(ct.Structure):
    _fields_ = [("process", UniqueProcess), ("name", wt.WCHAR * 256), ("service", wt.WCHAR * 64),
                ("kind", ct.c_int), ("status", wt.ULONG), ("session", wt.DWORD), ("restart", wt.BOOL)]


def restart_manager(files):
    rm = ct.WinDLL("rstrtmgr.dll", winmode=0x800)
    ptr = ct.POINTER
    rm.RmStartSession.argtypes = [ptr(wt.DWORD), wt.DWORD, wt.LPWSTR]
    rm.RmRegisterResources.argtypes = [wt.DWORD, wt.UINT, ptr(wt.LPCWSTR), wt.UINT,
                                       ptr(UniqueProcess), wt.UINT, ptr(wt.LPCWSTR)]
    rm.RmGetList.argtypes = [wt.DWORD, ptr(wt.UINT), ptr(wt.UINT), ptr(ProcessInfo), ptr(wt.DWORD)]
    rm.RmEndSession.argtypes = [wt.DWORD]

    def check(code):
        if code:
            raise ct.WinError(code)

    handle = wt.DWORD()
    check(rm.RmStartSession(ct.byref(handle), 0, ct.create_unicode_buffer(33)))
    try:
        for i in range(0, len(files), 64):
            batch = files[i:i + 64]
            names = (wt.LPCWSTR * len(batch))(*batch)
            check(rm.RmRegisterResources(handle, len(batch), names, 0, None, 0, None))
        needed, n, reasons = wt.UINT(), wt.UINT(), wt.DWORD()
        buf = None
        for _ in range(10):
            code = rm.RmGetList(handle, ct.byref(needed), ct.byref(n), buf, ct.byref(reasons))
            if code == 234:
                n.value = max(needed.value, n.value + 1)
                buf = (ProcessInfo * n.value)()
                continue
            check(code)
            matches = []
            for i in range(n.value):
                r = buf[i].process
                birth = ((r.start.dwHighDateTime << 32) + r.start.dwLowDateTime - 116444736000000000) / 1e7
                matches.append((r.pid, birth, buf[i].name))
            return matches
        raise OSError("Restart Manager: список меняется")
    finally:
        rm.RmEndSession(handle)


def resolve_target(raw):
    value = raw.strip().strip('"')
    p = Path(value)
    if (not p.is_absolute() or len(p.drive) != 2 or ":" in value[2:] or "\0" in value
            or any(part.endswith((" ", ".")) and part != ".." for part in p.parts)):
        raise HTTPException(400, "Укажите абсолютный путь на локальном диске.")
    p = Path(os.path.abspath(p))
    try:
        for node in [*reversed(p.parents), p]:
            if node.lstat().st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                raise HTTPException(403, "Ссылки и точки соединения исключены.")
        return p.resolve(strict=True)
    except (OSError, ValueError, RuntimeError) as exc:
        raise HTTPException(400, "Путь не найден или нет доступа.") from exc


def forbidden(p):
    directories = [ROOT, DATA.resolve()]
    if getattr(sys,"frozen",False):
        directories.append(Path(sys.executable).resolve().parent)
    for name in ("SystemRoot", "WINDIR", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "ProgramData"):
        if os.getenv(name):
            directories.append(Path(os.environ[name]).resolve())
    home = Path.home().resolve()
    return (p.parent == p or p == home or p in home.parents
            or any(p.is_relative_to(d) or p in d.parents for d in directories))


def contents(p):
    if not p.is_dir():
        return [str(p)], False
    pending, files, partial = [p], [], False
    budget = 512
    while pending:
        try:
            node = pending.pop()
            if node.lstat().st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                partial = True
                continue
            with os.scandir(node) as entries:
                for entry in entries:
                    if budget == 0:
                        return files, True
                    budget -= 1
                    if entry.stat(follow_symlinks=False).st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                        partial = True
                    elif entry.is_dir(follow_symlinks=False):
                        pending.append(Path(entry.path))
                    else:
                        files.append(entry.path)
        except OSError:
            partial = True
    return files, partial


def inspect_path(p):
    try:
        info = p.stat()
        files, partial = contents(p)
    except OSError as exc:
        raise HTTPException(409, "Объект недоступен.") from exc
    directory = p.is_dir()
    notes, holders = [], {}
    if partial:
        notes.append("Проверено не всё. Лимит 512 записей, ссылка или ошибка доступа.")
    if info.st_file_attributes & stat.FILE_ATTRIBUTE_READONLY:
        notes.append("Установлен атрибут «только чтение».")
    if not os.access(p, os.W_OK) or not os.access(p.parent, os.W_OK):
        notes.append("Возможны ограничения прав. os.access даёт лишь подсказку.")
    blocked = forbidden(p)
    if blocked:
        notes.append("Защищённый путь. Удаление запрещено.")

    def add(proc, source):
        pid, birth = identity(proc)
        name = proc.name()
        if not proc.is_running():
            return
        key = pid, birth
        if key not in holders:
            holders[key] = dict(pid=pid, created=birth, name=name, sources=[],
                                protected=protected(proc, name))
        holders[key]["sources"].append(source)

    if files:
        try:
            for pid, birth, name in restart_manager(files):
                try:
                    proc = psutil.Process(pid)
                    if abs(proc.create_time() - birth) < .001:
                        add(proc, "Restart Manager")
                    else:
                        partial = True
                        notes.append(f"Не удалось подтвердить время запуска PID {pid}.")
                except GONE:
                    partial = True
                    notes.append(f"{name or 'Процесс'} · PID {pid} недоступен.")
        except OSError:
            partial = True
            notes.append("Restart Manager недоступен. Результат неполный.")
    hidden = 0
    candidates = list(psutil.process_iter())
    priority = {pid for pid, _ in holders}
    with suppress(win32gui.error):
        visible = set(windows())
        candidates.sort(key=lambda proc: (proc.pid not in priority, proc.pid not in visible, -proc.pid))
    if directory:
        for proc in candidates:
            try:
                if proc.pid and Path(proc.cwd()).is_relative_to(p):
                    add(proc, "рабочая папка")
            except GONE:
                hidden += 1
    # On Windows each open_files call may enumerate the entire system handle table.
    deadline = time.monotonic() + 3
    for proc in candidates:
        if time.monotonic() > deadline:
            notes.append("Дополнительный обход открытых файлов psutil ограничен по времени.")
            break
        if not proc.pid:
            continue
        try:
            if any((Path(f.path).is_relative_to(p) if directory else Path(f.path) == p)
                   for f in proc.open_files()):
                add(proc, "открытый файл")
        except GONE:
            hidden += 1
    if not holders:
        notes.append("Определить процесс-держатель не удалось.")
    if hidden:
        notes.append("Часть сведений о процессах недоступна.")
    can = not blocked and not partial and not any(h["protected"] for h in holders.values())
    if any(h["protected"] for h in holders.values()):
        notes.append("Обнаружен защищённый процесс. Автоматическое закрытие запрещено.")
    return dict(path=str(p), holders=list(holders.values()), notes=notes, checked=len(files),
                partial=partial, allowed=can, protected=blocked)


class Target(BaseModel):
    path: str = Field(min_length=1, max_length=32767)


class Ref(BaseModel):
    pid: int = Field(gt=0, le=0xffffffff)
    created: float = Field(gt=0, allow_inf_nan=False)


class Action(Ref):
    confirmed: Literal[True]
    explorer: bool = False
    force_code: str = ""


class Priority(Ref):
    confirmed: Literal[True]
    restore: bool


class Delete(Target):
    holders: list[Ref]
    code: str
    confirmed: Literal[True]
    explorer: bool = False
    force: bool = False


def validate(ref, explorer):
    try:
        p = psutil.Process(ref.pid)
        name = p.name()
        if p.create_time() != ref.created or not p.is_running():
            raise HTTPException(409, "Процесс уже сменился.")
        if protected(p, name):
            raise HTTPException(403, "Этот процесс защищён.")
        if name.lower() == "explorer.exe" and not explorer:
            raise HTTPException(403, "Подтвердите отдельное предупреждение для Проводника.")
        return p
    except GONE as exc:
        raise HTTPException(409, "Процесс исчез или недоступен.") from exc


def close_apps(refs, explorer, force):
    processes = [validate(ref, explorer) for ref in refs]
    if force:
        for ref in refs:
            try:
                validate(ref, explorer).kill()
            except GONE as exc:
                raise HTTPException(409, "Не удалось завершить процесс.") from exc
    else:
        by_pid = {p.pid: p for p in processes}

        def request_close(hwnd, _):
            with suppress(win32gui.error, *GONE):
                pid = win32process.GetWindowThreadProcessId(hwnd)[1]
                if (pid in by_pid and win32gui.IsWindowVisible(hwnd) and by_pid[pid].is_running()
                        and win32process.GetWindowThreadProcessId(hwnd)[1] == pid):
                    win32gui.PostMessage(hwnd, win32con.WM_CLOSE, 0, 0)

        win32gui.EnumWindows(request_close, None)
    return psutil.wait_procs(processes, timeout=3)[1]


def fingerprint(p):
    try:
        info = p.stat()
        return info.st_dev, info.st_ino, info.st_ctime_ns
    except OSError as exc:
        raise HTTPException(409, "Объект изменился.") from exc


class RecycleGuard:
    _com_interfaces_ = [shell.IID_IFileOperationProgressSink]
    _public_methods_ = ["PreDeleteItem", "PostDeleteItem"]

    def __init__(self):
        self.recycled = False

    def as_sink(self):
        return pythoncom.WrapObject(DesignatedWrapPolicy(self), shell.IID_IFileOperationProgressSink)

    def PreDeleteItem(self, flags, item):
        if not flags & shellcon.TSF_DELETE_RECYCLE_IF_POSSIBLE:
            raise COMException(desc="Корзина недоступна", scode=-2147467260)

    def PostDeleteItem(self, flags, item, status, destination):
        self.recycled = status >= 0 and destination is not None


def recycle(p, expected):
    if resolve_target(str(p)) != p or forbidden(p) or fingerprint(p) != expected:
        raise HTTPException(403, "Путь защищён или изменился.")
    pythoncom.CoInitialize()
    try:
        operation = pythoncom.CoCreateInstance(shell.CLSID_FileOperation, None, pythoncom.CLSCTX_ALL,
                                               shell.IID_IFileOperation)
        # FOFX_RECYCLEONDELETE, FOFX_EARLYFAILURE. Never retry with direct deletion.
        operation.SetOperationFlags(0x80000 | 0x100000 | shellcon.FOF_ALLOWUNDO |
                                    shellcon.FOF_WANTNUKEWARNING | shellcon.FOF_NOERRORUI)
        item = shell.SHCreateItemFromParsingName(str(p), None, shell.IID_IShellItem)
        guard = RecycleGuard()
        sink = guard.as_sink()
        operation.DeleteItem(item, sink)
        operation.PerformOperations()
        if operation.GetAnyOperationsAborted() or not guard.recycled or p.exists():
            raise HTTPException(409, "Перемещение в Корзину отменено или недоступно.")
    except (pythoncom.com_error, OSError) as exc:
        raise HTTPException(409, "Не удалось переместить объект в Корзину.") from exc
    finally:
        pythoncom.CoUninitialize()


def refs_of(result):
    return [Ref.model_validate(row) for row in result["holders"]]


def keys(refs):
    return tuple(sorted((r.pid, r.created) for r in refs))


class Actions:
    def __init__(self):
        self.lock = threading.Lock()
        self.codes = {}
        self.priorities = {}

    def issue(self, purpose, refs, target=None):
        now = time.monotonic()
        self.codes = {k: v for k, v in self.codes.items() if v[0] > now}
        code = secrets.token_urlsafe(32)
        self.codes[code] = (now + 90, purpose, keys(refs), target)
        return code

    def consume(self, code, purpose, refs, target=None):
        ticket = self.codes.pop(code, None)
        if not ticket or ticket[0] < time.monotonic() or ticket[1:] != (purpose, keys(refs), target):
            raise HTTPException(409, "Подтверждение недействительно. Повторите проверку.")

    def check(self, body):
        with self.lock:
            p = resolve_target(body.path)
            original = fingerprint(p)
            result = inspect_path(p)
            if result["allowed"] and fingerprint(p) == original:
                result["code"] = self.issue("delete", refs_of(result), (p, original))
            return result

    def terminate(self, body):
        with self.lock:
            if body.force_code:
                self.consume(body.force_code, "kill", [body])
            alive = close_apps([body], body.explorer, bool(body.force_code))
            if alive and not body.force_code:
                return {"force_code": self.issue("kill", [body])}
            if alive:
                raise HTTPException(409, "Процесс продолжает работать.")
            return {"message": "Процесс завершён."}

    def delete(self, body):
        with self.lock:
            p = resolve_target(body.path)
            if forbidden(p):
                raise HTTPException(403, "Защищённый путь.")
            original = fingerprint(p)
            self.consume(body.code, "force" if body.force else "delete", body.holders, (p, original))
            result = inspect_path(p)
            if (not result["allowed"] or keys(refs_of(result)) != keys(body.holders)
                    or fingerprint(p) != original):
                raise HTTPException(409, "Объект или список процессов изменился. Повторите проверку.")
            if body.holders:
                close_apps(body.holders, body.explorer, body.force)
                result = inspect_path(p)
                remaining = refs_of(result)
                if not result["allowed"] or not set(keys(remaining)).issubset(keys(body.holders)):
                    raise HTTPException(409, "Изменились условия блокировки. Повторите проверку.")
                if remaining:
                    if body.force:
                        raise HTTPException(409, "Объект всё ещё занят.")
                    result["force"] = True
                    result["code"] = self.issue("force", remaining, (p, original))
                    return result
            recycle(p, original)
            return {"message": "Объект перемещён в Корзину."}


class CopyOptions(BaseModel):
    include_network: bool = False


class ClearHistory(BaseModel):
    confirmed: Literal[True]


class Pick(BaseModel):
    kind: Literal["file", "folder"]


class LocalOnly:
    def __init__(self, app, host, token):
        self.app, self.host, self.token = app, host.encode(), token.encode()

    async def __call__(self, scope, receive, send):
        if scope["type"] not in ("http", "websocket"):
            return await self.app(scope, receive, send)
        ws = scope["type"] == "websocket"

        def values(key):
            return [v for k, v in scope["headers"] if k.lower() == key]

        origins = values(b"origin")
        public = not ws and scope["path"] == "/" and scope["method"] == "GET"
        valid = (values(b"host") == [self.host] and
                 (origins == [b"http://" + self.host] or (public and not origins)
                  or (not origins and scope.get("method")=="GET" and scope["path"]=="/api/hardware-specs"
                      and values(b"sec-fetch-site")==[b"same-origin"])))
        if ws:
            protocols = values(b"sec-websocket-protocol")
            valid = valid and len(protocols) == 1 and secrets.compare_digest(protocols[0], self.token)
        elif not public:
            auth = values(b"authorization")
            valid = valid and len(auth) == 1 and secrets.compare_digest(auth[0], b"Bearer " + self.token)
        if not valid:
            if ws:
                return await send({"type": "websocket.close", "code": 1008})
            return await JSONResponse({"detail": "Доступ запрещён."}, 403)(scope, receive, send)
        return await self.app(scope, receive, send)


class Desktop:
    def __init__(self, data=DATA, offline_test=False):
        self.window = None
        self.offline_test = offline_test
        self.token = secrets.token_urlsafe(32)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.bind(("127.0.0.1", 0))
        self.host = "127.0.0.1:" + str(self.sock.getsockname()[1])
        self.url = "http://" + self.host
        self.collector = Collector(data)
        self.actions = Actions()
        self.hardware = desktop_info.Hardware()
        self.ready = threading.Event()
        config = uvicorn.Config(self.make_app(), host="127.0.0.1", port=self.sock.getsockname()[1],
                                access_log=False, log_level="warning", proxy_headers=False,
                                ws="websockets-sansio", ws_max_size=4096)
        self.server = uvicorn.Server(config)
        self.thread = threading.Thread(target=self.server.run, kwargs={"sockets": [self.sock]},
                                       name="HUD server", daemon=True)

    def make_app(self):
        collector = self.collector

        @asynccontextmanager
        async def lifespan(_):
            collector.thread.start()
            try:
                yield
            finally:
                collector.stop.set()
                await asyncio.to_thread(collector.thread.join)

        app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
        app.add_middleware(LocalOnly, host=self.host, token=self.token)
        page = (ROOT / "ui.html").read_text(encoding="utf-8")
        cdn = "" if self.offline_test else "https://cdn.jsdelivr.net/npm/three@0.180.0/"

        @app.get("/")
        async def index():
            return HTMLResponse(page, headers={
                "Cache-Control": "no-store", "Referrer-Policy": "no-referrer",
                "X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff",
                "Content-Security-Policy": "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; "
                    f"style-src 'unsafe-inline'; script-src 'unsafe-inline' 'unsafe-eval' {cdn}; "
                    f"connect-src 'self' ws://{self.host}; img-src data:; form-action 'none'"
            })

        @app.get("/api/hardware-specs")
        def hardware_specs():
            return JSONResponse(self.hardware.get(),headers={"Cache-Control":"no-store"})

        @app.post("/api/copy-config")
        def copy_config(options: CopyOptions):
            try:
                self.hardware.copy(options.include_network)
            except win32gui.error as exc:
                raise HTTPException(409,"Буфер обмена занят.") from exc
            return {"ok":True}

        @app.post("/api/clear-screen")
        def clear_screen(options: ClearHistory):
            if not collector.screen.clear():
                raise HTTPException(409,"Не удалось сохранить изменения.")
            return {"ok":True}

        @app.post("/api/snapshot")
        async def snapshot():
            return collector.snapshot

        @app.websocket("/ws")
        async def stream(ws: WebSocket):
            await ws.accept(subprotocol=self.token)
            try:
                while not collector.stop.is_set():
                    await ws.send_json(collector.snapshot)
                    await asyncio.sleep(TICK)
            except (OSError, RuntimeError, WebSocketDisconnect):
                return

        @app.post("/api/check-lock")
        def check(body: Target):
            return self.actions.check(body)

        @app.post("/api/unlock-delete")
        def delete(body: Delete):
            return self.actions.delete(body)

        @app.post("/api/terminate")
        def terminate(body: Action):
            return self.actions.terminate(body)

        @app.post("/api/priority")
        def priority(body: Priority):
            with self.actions.lock:
                proc = validate(body, False)
                key = identity(proc)
                saved = self.actions.priorities
                try:
                    current = proc.nice()
                    if body.restore:
                        if key not in saved or current != psutil.BELOW_NORMAL_PRIORITY_CLASS:
                            raise HTTPException(409,"Исходный приоритет неизвестен или уже изменён.")
                        proc.nice(saved[key])
                        del saved[key]
                    else:
                        if current in (psutil.IDLE_PRIORITY_CLASS,psutil.BELOW_NORMAL_PRIORITY_CLASS,
                                       psutil.REALTIME_PRIORITY_CLASS) or key in saved:
                            raise HTTPException(409,"Для этого приоритета действие недоступно.")
                        proc.nice(psutil.BELOW_NORMAL_PRIORITY_CLASS)
                        saved[key] = current
                except GONE as exc:
                    raise HTTPException(409,"Не удалось изменить приоритет.") from exc
                return {"message":"Приоритет восстановлен." if body.restore else "Приоритет снижен."}

        @app.post("/api/pick")
        def pick(body: Pick):
            if not self.window:
                raise HTTPException(409, "Окно недоступно.")
            kind = webview.FileDialog.FOLDER if body.kind == "folder" else webview.FileDialog.OPEN
            paths = self.window.create_file_dialog(kind, allow_multiple=False)
            return {"path": paths[0] if paths else None}

        return app

    def __enter__(self):
        self.thread.start()
        deadline = time.monotonic() + 20
        while not self.server.started:
            if not self.thread.is_alive() or time.monotonic() > deadline:
                self.server.should_exit = True
                self.sock.close()
                raise RuntimeError("Локальный сервер не запустился. Проверьте доступ к 127.0.0.1.")
            time.sleep(.03)
        return self

    def __exit__(self, *_):
        self.collector.stop.set()
        self.server.should_exit = True
        self.thread.join()
        self.sock.close()

    def bind_drop(self):
        def drop(event):
            paths = event.get("dataTransfer", {}).get("files", [])
            path = paths[0].get("pywebviewFullPath") if paths else None
            self.window.evaluate_js("window.acceptPath(" + json.dumps(path) + ")")

        self.window.dom.document.events.drop += DOMEventHandler(drop, True, True)
        self.ready.set()

    def open(self, smoke=False, measure=False):
        if smoke:
            import faulthandler
            if not getattr(sys,"frozen",False):
                faulthandler.dump_traceback_later(90)
            print("Server started", flush=True)
        self.window = webview.create_window("PC Reactor HUD", self.url + "/#" + self.token,
                                            width=1360, height=850, min_size=(980, 700),
                                            frameless=False, background_color="#060d17")
        self.window.events.loaded += self.bind_drop
        results = []

        def probe():
            try:
                print("Waiting for WebView2", flush=True)
                if not self.ready.wait(85):
                    print("No drop handler", self.window.run_js("document.readyState"), flush=True)
                    return
                print("Drop handler ready", flush=True)
                for _ in range(40):
                    time.sleep(.5)
                    report = self.window.evaluate_js("""(() => ({
                      processes: document.querySelectorAll('.proc').length,
                      live: document.getElementById('connection').classList.contains('live'),
                      canvas: !!document.querySelector('canvas'),
                      offline: document.getElementById('reason').textContent,
                      width: innerWidth, height: innerHeight,
                      overflow: document.documentElement.scrollWidth > innerWidth,
                      subtitle: document.getElementById('hint').textContent,
                      demo: document.getElementById('demoTag').textContent,
                      nav: Array.from(document.querySelectorAll('header button')).map(b=>b.textContent),
                      layout: document.querySelector('aside').firstElementChild.id==='forecast'
                          && document.querySelector('header').getBoundingClientRect().bottom <=
                             document.getElementById('forecast').getBoundingClientRect().top,
                      heat: document.querySelectorAll('#heatRows p').length,
                      incident: !document.getElementById('incident').hidden
                    }))()""")
                    if report["live"] and report["processes"] and (
                            report["canvas"] or "недоступ" in report["offline"]):
                        break
                print("WebView2:", report, flush=True)
                interactions = self.window.evaluate_js("""(() => {
                  document.querySelector('.proc').click();
                  const card = !document.getElementById('card').hidden;
                  document.getElementById('dismiss').click();
                  document.getElementById('hardware').click();
                  const future = !document.getElementById('xray').hidden;
                  document.getElementById('reactor').click();
                  document.getElementById('diagButton').click();
                  const diag = !document.getElementById('diagnostics').hidden &&
                      document.getElementById('dashboard').hidden && document.getElementById('xray').hidden;
                  document.getElementById('reactor').click();
                  return card && future && diag && !document.getElementById('dashboard').hidden;
                })()""")
                self.window.evaluate_js("document.getElementById('hardware').click()")
                for _ in range(120):
                    time.sleep(.5)
                    sections = self.window.evaluate_js("document.querySelectorAll('#inventory article').length")
                    if sections:
                        break
                report["sections"] = sections
                report["screen"] = self.window.evaluate_js("document.getElementById('today').textContent")
                self.window.evaluate_js("document.getElementById('reactor').click()")
                interactions = interactions and sections>=8 and report["screen"]!="—"
                interactions = interactions and report["layout"] and report["nav"] == [
                    "3D Реактор", "Железо (X-Ray)", "Диагностика"]
                print("Card, tabs and inventory:", interactions, report, flush=True)
                if getattr(sys,"frozen",False):
                    DATA.mkdir(parents=True,exist_ok=True)
                    (DATA/"smoke.log").write_text(str(report),encoding="utf8")
                demo_ok = not self.collector.demo or (report["demo"]=="ДЕМО" and report["incident"])
                results.append(demo_ok and report["heat"]==3 and interactions and report["live"] and report["processes"] > 0 and
                               not report["overflow"] and (report["canvas"] or "недоступ" in report["offline"])
                               and (not self.offline_test or not report["canvas"]))
            finally:
                if getattr(sys,"frozen",False):
                    faulthandler.dump_traceback_later(35,file=sys.stderr,repeat=True)
                self.window.destroy()

        def benchmark():
            if not self.ready.wait(100):
                self.window.destroy()
                return
            from benchmark import measure_load
            try:
                measure_load(DATA,self.collector.stop)
            finally:
                if not self.collector.stop.is_set():
                    self.window.destroy()

        # WebView2 can keep BrowserMetrics open after its window closes.
        # Use a dedicated profile rather than deleting a still-active temporary profile.
        webview.start(probe if smoke else benchmark if measure else None, gui="edgechromium", private_mode=False,
                      storage_path=str(DATA / "WebView2"))
        if smoke:
            if not getattr(sys,"frozen",False):
                faulthandler.cancel_dump_traceback_later()
            print("Window closed", flush=True)
        if smoke and not all(results or [False]):
            raise RuntimeError("Проверка окна не пройдена.")


if __name__ == "__main__":
    import sys
    import argparse
    # The WMI package creates a module-level COM constants object on first import.
    # Keep that object on the main thread until both collectors have stopped.
    import wmi
    parser = argparse.ArgumentParser()
    parser.add_argument("--recent-minutes",type=int,default=10,choices=range(1,121),metavar="1..120")
    for flag in ("--demo","--smoke-test","--smoke-offline","--measure"):
        parser.add_argument(flag,action="store_true")
    args = parser.parse_args()
    offline = args.smoke_offline
    if getattr(sys,"frozen",False) and (offline or args.smoke_test):
        DATA.mkdir(parents=True,exist_ok=True)
        sys.stderr = sys.stdout = (DATA/"validation.log").open("w",encoding="utf8",buffering=1)
    with Desktop(offline_test=offline) as desktop:
        desktop.collector.monitor.boot.minutes = args.recent_minutes
        desktop.collector.demo = args.demo
        desktop.open(offline or args.smoke_test, args.measure)
    # WMI 1.5.1 retains its discovery proxy until interpreter teardown otherwise.
    if hasattr(wmi,"obj"):
        del wmi.obj
    import gc
    gc.collect()
    if getattr(sys,"frozen",False):
        print("Window, telemetry and loopback server stopped.",flush=True)
        # Finalize the embedded CLR while the Python runtime is still available.
        import pythonnet
        pythonnet.unload()
        print("CLR stopped.",flush=True)
        if offline or args.smoke_test:
            import faulthandler
            faulthandler.cancel_dump_traceback_later()
