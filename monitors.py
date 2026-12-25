"""Read-only Windows observations and decision rules for the HUD."""
from collections import deque
from contextlib import suppress
from datetime import datetime
import http.client
import json
import math
import os
from pathlib import Path
import re
import statistics
import tempfile
import threading
import time
import xml.etree.ElementTree as ET

import psutil
import pythoncom
import win32api
import win32con
import win32evtlog as evt
import win32process

RULES = {
    "c0000005": ("Нарушение доступа к памяти", "Обновите приложение и проверьте его расширения."),
    "d3d11.dll": ("Сбой в области Direct3D 11", "Проверьте графические настройки и версию видеодрайвера."),
    "nvlddmkm": ("Возможен сбой драйвера NVIDIA", "Проверьте версию драйвера NVIDIA."),
    "amdkmdag": ("Возможен сбой драйвера AMD", "Проверьте версию драйвера AMD."),
    "vcruntime": ("Сбой в среде выполнения Visual C++", "Проверьте компоненты Visual C++ приложения."),
    "display": ("Windows сообщила о восстановлении видеодрайвера", "Проверьте обновления видеодрайвера."),
    "ram": ("Занято более 95% RAM", "Сохраните работу и освободите память."),
}


def number(value):
    try:
        return int(value, 0)
    except (TypeError, ValueError):
        return None


def parse_event(xml):
    root = ET.fromstring(xml)
    for node in root.iter():
        node.tag = node.tag.split("}")[-1]
    system = root.find("System")
    provider = system.find("Provider").get("Name", "").lower()
    eid = int(system.findtext("EventID"))
    when = datetime.fromisoformat(system.find("TimeCreated").get("SystemTime")).timestamp()
    fields = root.findall("EventData/Data")
    values = [e.text or "" for e in fields]
    named = {e.get("Name"): e.text or "" for e in fields}
    def get(name, index):
        return named.get(name, values[index] if len(values) > index else "")
    if eid == 1000 and provider == "application error":
        app, module, code = get("AppName", 0), get("ModuleName", 3), get("ExceptionCode", 6)
        pid = number(get("ProcessId", 8))
    elif eid == 1001 and provider == "windows error reporting":
        if named.get("EventName", get("EventName", 2)).upper() not in ("APPCRASH","BEX","BEX64","CLR20R3","MOAPPCRASH"):
            return None
        app, module, code = get("P1", 5), get("P4", 8), get("P7", 11)
        pid = number(named.get("ProcessId"))
    elif (provider == "display" and eid == 4101 or
          provider in ("nvlddmkm","amdkmdag") and system.findtext("Level") in ("1","2","3")):
        app, module, code, pid = "", provider, "", None
    else:
        return None
    return dict(name=Path(app).name, module=module, code=code, pid=pid,
                stamp=when, source=f"{provider} {eid}", driver=not app)


def events(channel, query, limit):
    result = evt.EvtQuery(channel, evt.EvtQueryChannelPath | evt.EvtQueryReverseDirection, query)
    count = 0
    while count < limit:
        batch = evt.EvtNext(result, min(16, limit-count))
        if not batch:
            return
        for entry in batch:
            count += 1
            yield evt.EvtRender(entry, evt.EvtRenderEventXml)


def diagnose(exit_info, matches, box):
    code = exit_info.get("exit")
    crashes = [e for e in matches if not e["driver"]]
    exceptional = code is not None and 0xC0000000 <= code <= 0xCFFFFFFF and code != 0xC000013A
    if not crashes and not exceptional and exit_info.get("name"):
        return None
    raw = [f'{e["source"]} {e["module"]} {e["code"]}' for e in matches]
    if code is not None:
        raw.insert(0, f"Exit 0x{code:08x}")
    text = " ".join(raw).lower()
    hits = [k for k in RULES if k != "ram" and k in text]
    known = bool(hits)
    if any(frame["ram"] > 95 for frame in box):
        hits.append("ram")
    causes = [RULES[k][0] for k in hits]
    if not known or (exceptional and code != 0xc0000005) or any(
            e["code"] and "c0000005" not in e["code"].lower() for e in crashes):
        causes.insert(0, "Код неизвестен, точная причина не установлена")
    strong = any(e["pid"] == exit_info.get("pid") and e["pid"] for e in crashes)
    confidence = "высокая" if known and strong else "средняя" if known else "низкая"
    return dict(name=exit_info.get("name") or "Видеодрайвер", stamp=exit_info["stamp"],
                what="Ошибка приложения" if crashes else "Необычный код выхода" if exceptional else "Событие драйвера",
                cause=". ".join(causes), confidence=confidence, raw=raw, box=box,
                advice=" ".join(RULES[k][1] for k in hits) or "Сверьте время с журналом Application.")


class Detective:
    def __init__(self):
        self.start = time.time()
        self.frames = deque()
        self.handles = {}
        self.pending = []
        self.latest = None
        self.seen = {}
        self.log = []
        self.poll_at = 0
        self.errors = []

    def close(self):
        for h, _ in self.handles.values():
            if h:
                h.Close()
        self.handles.clear()

    def poll(self, now):
        self.errors = []
        for channel, condition in (("Application", "(EventID=1000 or EventID=1001)"),
                                   ("System", "(EventID=4101 or Provider[@Name='nvlddmkm'] or Provider[@Name='amdkmdag'])")):
            try:
                query = f"*[System[{condition} and TimeCreated[timediff(@SystemTime) <= 30000]]]"
                for xml in events(channel, query, 200):
                    if xml in self.seen:
                        continue
                    self.seen[xml] = now
                    event = parse_event(xml)
                    if event and event["stamp"] >= self.start:
                        self.log.append(event)
            except (win32api.error, ValueError, ET.ParseError, AttributeError):
                self.errors.append(channel)
        self.seen = {x:t for x,t in self.seen.items() if now-t < 45}
        self.log = [e for e in self.log if now-e["stamp"] < 25]

    def step(self, now, rows, visible, cpu, ram, top):
        self.frames.append(dict(stamp=now,cpu=cpu,ram=ram,top=top[:5]))
        while self.frames and now-self.frames[0]["stamp"] > 10:
            self.frames.popleft()
        for key, row in rows.items():
            if key[0] not in visible or key in self.handles:
                continue
            handle = None
            try:
                handle = win32api.OpenProcess(0x1000, False, key[0])
                if abs(win32process.GetProcessTimes(handle)["CreationTime"].timestamp()-key[1]) > .002:
                    handle.Close()
                    handle = None
            except win32api.error:
                if handle:
                    handle.Close()
                handle = None
            self.handles[key] = (handle, row["name"])
        for key, (h,name) in list(self.handles.items()):
            if key in rows:
                continue
            code = None
            if h:
                with suppress(win32api.error):
                    code = win32process.GetExitCodeProcess(h) & 0xffffffff
                    if code == 259 and psutil.pid_exists(key[0]) and not any(k[0]==key[0] for k in rows):
                        continue
                h.Close()
            del self.handles[key]
            self.pending.append(dict(stamp=now,pid=key[0],name=name,exit=code,box=list(self.frames)))
        if now < self.poll_at:
            return self.latest
        self.poll_at = now+2
        self.poll(now)
        for item in self.pending:
            matched = []
            for e in self.log:
                if abs(e["stamp"]-item["stamp"]) > 8:
                    continue
                if e["driver"]:
                    matched.append(e)
                elif e["name"].casefold() == item["name"].casefold() and e["pid"] in (None,item["pid"]):
                    nearest = min((p for p in self.pending if p["name"].casefold()==e["name"].casefold()
                                   and e["pid"] in (None,p["pid"])),key=lambda p:abs(p["stamp"]-e["stamp"]))
                    if nearest is item:
                        matched.append(e)
            card = diagnose(item,matched,item["box"])
            if card and (not self.latest or card["stamp"]>=self.latest["stamp"]):
                self.latest = card
        self.pending = [p for p in self.pending if now-p["stamp"] < 14]
        for e in self.log:
            if e["driver"] and (not self.latest or e["stamp"] > self.latest["stamp"]+8):
                self.latest = diagnose(e,[e],list(self.frames))
        return self.latest


def temperature(value):
    match = re.search(r"-?\d+(?:[.,]\d+)?", str(value))
    if match:
        n = float(match[0].replace(",", "."))
        if 0 < n <= 130:
            return n
    return None


def startup():
    result = []
    for hive in (win32con.HKEY_CURRENT_USER, win32con.HKEY_LOCAL_MACHINE):
        for view in (win32con.KEY_WOW64_32KEY, win32con.KEY_WOW64_64KEY):
            with suppress(win32api.error):
                key = win32api.RegOpenKeyEx(hive, r"Software\Microsoft\Windows\CurrentVersion\Run",
                                           0, win32con.KEY_READ | view)
                try:
                    for i in range(win32api.RegQueryInfoKey(key)[1]):
                        result.append("Run · "+win32api.RegEnumValue(key,i)[0])
                finally:
                    key.Close()
    for base in ("APPDATA","ProgramData"):
        folder = Path(os.environ[base])/"Microsoft/Windows/Start Menu/Programs/Startup"
        with suppress(OSError):
            result.extend("Startup · "+p.name for p in folder.iterdir() if p.name.lower()!="desktop.ini")
    return sorted(set(result))


def boot_marker(now):
    boot = psutil.boot_time()
    try:
        query = ("*[System[(Provider[@Name='Microsoft-Windows-Kernel-Boot'] and EventID=27) or "
                 "(Provider[@Name='Microsoft-Windows-Kernel-General'] and EventID=12) or "
                 "(Provider[@Name='Microsoft-Windows-Power-Troubleshooter'] and EventID=1) or "
                 "(Provider[@Name='Microsoft-Windows-Kernel-Power'] and EventID=107)]]")
        for xml in events("System",query,12):
            root = ET.fromstring(xml)
            stamp = datetime.fromisoformat(root.find(".//{*}TimeCreated").get("SystemTime")).timestamp()
            if stamp < boot-120 or stamp > now+2:
                continue
            eid = root.findtext(".//{*}EventID")
            if eid in ("1","107"):
                return stamp,"Пробуждение · момент включения неясен",False
            hybrid = root.find(".//{*}Data[@Name='BootType']")
            if hybrid is not None and number(hybrid.text) == 1:
                return stamp,"Быстрый запуск",True
            return stamp,"Загрузка по журналу System",True
    except (win32api.error, ValueError, ET.ParseError, AttributeError):
        return boot,"System недоступен · момент включения неясен",False
    return boot,"По boot_time · момент включения неясен",False


class Sources:
    def __init__(self,stop):
        self.stop = stop
        self.values = {}
        self.updated = 0
        self.has_lhm = False
        self.gpu_sample = (0,None,{})
        self.need_graphics = True
        self.startup = []
        self.marker = None
        self.thread = threading.Thread(target=self.run,daemon=True,name="Windows sensors")

    def read(self, wmi):
        found = {}
        def add(path,value,source):
            path = path.lower()
            kind = "CPU" if "cpu" in path else "Диск" if any(
                x in path for x in ("hdd","ssd","storage","nvme","disk")) else None
            n = temperature(value)
            if kind and n and n > found.get(kind,(0,""))[0]:
                found[kind] = n,source
        if self.has_lhm:
            with suppress(Exception):
                for s in wmi.WMI(namespace=r"root\LibreHardwareMonitor").Sensor(SensorType="Temperature"):
                    add(s.Identifier,s.Value,"LHM WMI")
            if len(found)<2:
                con = http.client.HTTPConnection("127.0.0.1",8085,timeout=1)
                try:
                    con.request("GET","/data.json")
                    doc = json.loads(con.getresponse().read(2000000))
                    def walk(node,path=""):
                        path += "/"+str(node.get("ImageURL",""))+"/"+str(node.get("Text",""))
                        if "°C" in str(node.get("Value","")):
                            add(path+str(node.get("SensorId","")),node["Value"],"LHM HTTP")
                        for child in node.get("Children",[]):
                            walk(child,path)
                    walk(doc)
                except (ValueError,OSError,http.client.HTTPException,AttributeError,TypeError,RecursionError):
                    con.close()
                finally:
                    con.close()
        if "Диск" not in found:
            with suppress(Exception):
                storage = wmi.WMI(namespace=r"root\Microsoft\Windows\Storage")
                for drive in storage.MSFT_StorageReliabilityCounter():
                    add("disk",drive.Temperature,"Windows Storage")
        return found

    def run(self):
        pythoncom.CoInitialize()
        try:
            import wmi
            self.marker = boot_marker(time.time())
            self.startup = startup()
            while not self.stop.is_set():
                with suppress(Exception):
                    self.values = self.read(wmi)
                    self.updated = time.time()
                if self.need_graphics:
                    with suppress(Exception):
                        engines = wmi.WMI().query("SELECT Name, UtilizationPercentage FROM "
                                                  "Win32_PerfFormattedData_GPUPerformanceCounters_GPUEngine")
                        usage,totals = {},{}
                        for engine in engines:
                            match = re.match(r"pid_(\d+)_(.+)_engtype_(?:3D|Compute.*)$",engine.Name,re.I)
                            if not match:
                                continue
                            pid = int(match[1])
                            pct = max(0,min(100,int(engine.UtilizationPercentage)))
                            usage[pid] = max(usage.get(pid,0),pct)
                            totals[match[2]] = totals.get(match[2],0)+pct
                        if totals:
                            self.gpu_sample = time.time(),min(100,max(totals.values())),usage
                self.stop.wait(4)
        finally:
            pythoncom.CoUninitialize()


class LoadIndex:
    """Smoothed 38–88 scale for visualization only. It is not a sensor."""
    def __init__(self):
        self.at = None
        self.sustained = 0
        self.value = None

    def sample(self, now, load, ratio=1):
        dt = now-self.at if self.at is not None else 0
        self.at = now
        if not 0<=dt<=10:
            self.sustained,self.value,dt = 0,None,0
        factor = max(0,min(1,load/100))
        self.sustained += ((1 if factor>=.7 else 0)-self.sustained)*(1-math.exp(-dt/25))
        energy = factor*min(1.2,max(.5,ratio))**.5
        target = min(88,38+39*energy+11*self.sustained)
        if self.value is None:
            self.value = target
        self.value += (target-self.value)*(1-math.exp(-dt/5))
        return round(self.value,1)


class Heat:
    def __init__(self):
        self.samples = deque()
        self.warn = self.hardware = self.rising = False
        self.low = self.owner = self.since = None
        self.source = None

    def update(self,now,value,source,load=None,leader=None,estimated=False):
        if source != self.source or value is None or (self.samples and now-self.samples[-1][0]>6):
            self.__init__()
            self.source = source
        if value is None:
            return dict(temp=None,source="нет данных",warn=False,hardware=False,owner=None,slope=None)
        self.samples.append((now,value))
        while now-self.samples[0][0]>30:
            self.samples.popleft()
        slope = None
        if now-self.samples[0][0]>=10:
            slope = round(statistics.linear_regression(*zip(*self.samples)).slope*60,1)
            self.rising = slope >= (3 if self.rising else 6)
        self.warn = value >= (72 if self.warn else 75)
        if not estimated and value>80 and load is not None and load<25:
            self.low = now if self.low is None else self.low
            self.hardware |= now-self.low>30
        else:
            self.low = None
            if estimated or value<77 or load is None or load>=30:
                self.hardware = False
        if not (self.warn or self.rising) or load is None or load<25:
            leader = None
        if leader != self.owner:
            self.owner,self.since = leader,now
        culprit = leader if leader and now-self.since>=6 else None
        return dict(temp=value,source=source,load=load,warn=self.warn,hardware=self.hardware,
                    owner=culprit,slope=slope,estimated=estimated)


class Readiness:
    def __init__(self,path,minutes):
        self.path,self.minutes = path,minutes
        self.history = {}
        self.trend = deque()
        self.quiet = self.done = None
        self.error = ""
        try:
            data = json.loads(path.read_text(encoding="utf8"))
            if isinstance(data,dict):
                self.history = {k:v for k,v in data.items() if type(v) in (float,int) and 0<v<86400}
        except (OSError,ValueError,RecursionError):
            self.history = {}

    def update(self,now,marker,cpu,disk):
        if not marker:
            return dict(status="Уточняем время загрузки",recent=False,eta=None)
        start,label,certain = marker
        age = max(0,now-start)
        recent = age < self.minutes*60
        key = str(int(start))
        if self.trend and now-self.trend[-1][0]>2:
            self.quiet = None
            self.trend.clear()
        if cpu<25 and disk is not None and disk<20:
            self.quiet = now if self.quiet is None else self.quiet
        else:
            self.quiet = None
        self.trend.append((now,max(cpu/25,(disk or 0)/20)))
        while now-self.trend[0][0]>20:
            self.trend.popleft()
        calm = now-self.quiet if self.quiet is not None else 0
        if calm>=15 and not self.done:
            self.done = now
            if certain and recent and key not in self.history:
                self.history[key] = round(age,1)
                self.history = dict(list(self.history.items())[-30:])
                try:
                    self.path.parent.mkdir(parents=True,exist_ok=True)
                    with tempfile.NamedTemporaryFile("w",dir=self.path.parent,delete=False) as f:
                        json.dump(self.history,f)
                    os.replace(f.name,self.path)
                except OSError:
                    self.error = "История не записана"
        past = [v for k,v in self.history.items() if k!=key]
        eta = max(15,statistics.median(past)-age) if past and recent else 30
        if calm:
            eta = 15-calm
        elif now-self.trend[0][0]>=5:
            slope = statistics.linear_regression(*zip(*self.trend)).slope
            if slope < -.005:
                eta = .5*eta+.5*(15+min(300,max(0,(self.trend[-1][1]-1)/-slope)))
        status = "Готово" if self.done else "Нет активности диска в данных" if disk is None else (
            "Прогноз" if past and recent else "Калибровка")
        return dict(status=status,recent=recent,age=int(age),label=label,error=self.error,
                    eta=0 if self.done else math.ceil(eta) if disk is not None else None)


class Monitor:
    def __init__(self,data,stop):
        self.sources = Sources(stop)
        self.detector = Detective()
        self.boot = Readiness(data/"boot_history.json",10)
        self.heat = {k:Heat() for k in ("CPU","GPU","Диск")}
        self.indices = {"CPU":LoadIndex(),"GPU":LoadIndex()}
        self.stats = {}
        self.started = time.time()

    def rank(self,p,key,name):
        with suppress(psutil.Error,OSError):
            times = p.cpu_times()
            cpu = times.user+times.system
            io = p.io_counters()
            size = io.read_bytes+io.write_bytes
            if key not in self.stats:
                self.stats[key] = [cpu if key[1]<self.started else 0,
                                   size if key[1]<self.started else 0,None]
            base = self.stats[key]
            base[2] = dict(name=name,pid=p.pid,seconds=round(max(0,cpu-base[0]),2),
                           mb=round(max(0,size-base[1])/1048576,1))

    def update(self,rows,visible,cpu,ram,top,disk,gpu,gpu_load,usage):
        now = time.time()
        self.sources.has_lhm = any(r["name"].lower()=="librehardwaremonitor.exe" for r in rows.values())
        crash = self.detector.step(now,rows,visible,cpu,ram,top)
        measured = dict(self.sources.values) if now-self.sources.updated<10 else {}
        if temperature(gpu):
            measured["GPU"] = gpu,"NVML"
        self.sources.need_graphics = gpu_load is None
        sampled,graphics,by_pid = self.sources.gpu_sample
        if gpu_load is None and now-sampled<9:
            gpu_load,usage = graphics,by_pid
        ratio = 1
        with suppress(psutil.Error,OSError,NotImplementedError):
            frequency = psutil.cpu_freq()
            if frequency and frequency.max and frequency.current:
                ratio = frequency.current/frequency.max
        readings = {}
        for kind,rule in self.heat.items():
            value,source = measured.get(kind,(None,"нет данных"))
            load = {"CPU":cpu,"GPU":gpu_load}.get(kind)
            leader = None
            if load and rows:
                def share(key):
                    return rows[key]["cpu"] if kind=="CPU" else usage.get(key[0],0)
                best = max(rows,key=share)
                if share(best)>=load*.55:
                    leader = best
            estimated = value is None and kind in self.indices
            if estimated:
                # Absent GPU counters, show a labelled system proxy without attributing GPU usage.
                proxy = load is None
                source = "оценка по нагрузке системы" if proxy else "оценка по нагрузке"
                value = self.indices[kind].sample(now,cpu if proxy else load,
                                                  ratio if kind=="CPU" or proxy else 1)
            reading = rule.update(now,value,source,load,leader,estimated)
            reading["estimated"] = estimated
            owner = reading["owner"]
            if owner:
                row = rows[owner]
                reading["owner"] = {k:row[k] for k in ("pid","created","name","cpu","ram")}
            readings[kind] = reading
        ranking = sorted((x[2] for x in self.stats.values() if x[2]),
                         key=lambda r:r["seconds"]+r["mb"]/100,reverse=True)
        if len(self.stats)>2000:
            self.stats = {k:v for k,v in self.stats.items() if k in rows or v[2] in ranking[:50]}
        return dict(crash=crash,errors=self.detector.errors,heat=readings,
                    boot=self.boot.update(now,self.sources.marker,cpu,disk),
                    startup=self.sources.startup,ranking=ranking[:6])
