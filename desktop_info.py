"""Foreground time and hardware inventory, with no window titles or serials."""
from contextlib import suppress
from datetime import datetime, timedelta
import gc
import json
import math
import os
from pathlib import Path
import socket
import tempfile
import threading
import time

import psutil
import pythoncom
import win32api
import win32clipboard
import win32con
import win32gui
import win32process

NA = "нет данных"
MEMORY = {24:"DDR3", 26:"DDR4", 27:"LPDDR", 28:"LPDDR2", 29:"LPDDR3",
          30:"LPDDR4", 34:"DDR5", 35:"LPDDR5"}
ARCH = {0:"x86",5:"ARM",6:"IA64",9:"x64",12:"ARM64"}


class ScreenTime:
    def __init__(self, path):
        self.path = path
        self.lock = threading.RLock()
        self.saved = time.monotonic()
        self.session = 0
        self.previous = None
        self.days = {}
        self.error = ""
        try:
            data = json.loads(path.read_text(encoding="utf8"))
            if isinstance(data,dict):
                for day, apps in data.items():
                    if isinstance(apps,dict) and len(day)==10:
                        self.days[day] = {k:v for k,v in apps.items()
                                          if type(v) in (int,float) and 0<v<=90000}
        except (OSError,ValueError,RecursionError):
            self.days = {}

    def save(self):
        with self.lock:
            temp = None
            try:
                self.path.parent.mkdir(parents=True,exist_ok=True)
                with tempfile.NamedTemporaryFile("w",dir=self.path.parent,delete=False,encoding="utf8") as f:
                    temp = Path(f.name)
                    json.dump(self.days,f,ensure_ascii=False,allow_nan=False)
                    f.flush()
                    os.fsync(f.fileno())
                os.replace(temp,self.path)
                self.error = ""
            except (OSError,ValueError):
                self.error = "История не сохранена"
                if temp:
                    with suppress(OSError):
                        temp.unlink()
            self.saved = time.monotonic()

    def clear(self):
        with self.lock:
            self.days.clear()
            self.previous = None
            self.session = 0
            self.save()
            return not self.error

    def tick(self, stamp, app, idle):
        with self.lock:
            active = bool(app and idle<=120)
            if not active or not self.previous or not 0 < stamp-self.previous[0] <= 3:
                self.session = 0
            else:
                start, name = self.previous
                self.session += stamp-start
                while start < stamp:
                    date = datetime.fromtimestamp(start).date()
                    midnight = datetime.combine(date+timedelta(days=1),datetime.min.time()).timestamp()
                    end = min(midnight,stamp)
                    apps = self.days.setdefault(date.isoformat(),{})
                    apps[name] = apps.get(name,0)+end-start
                    start = end
            self.previous = (stamp,app) if active else None
            today = self.days.get(datetime.fromtimestamp(stamp).date().isoformat(),{})
            top = sorted(today.items(),key=lambda pair:-pair[1])[:5]
            return dict(today=int(sum(today.values())),session=int(self.session),top=top,
                        paused=not active,error=self.error)

    def sample(self,rows):
        name,idle = None,121
        try:
            last = win32api.GetLastInputInfo()
            idle = ((win32api.GetTickCount()-last)&0xffffffff)/1000
            window = win32gui.GetForegroundWindow()
            if window and idle<=120:
                pid = win32process.GetWindowThreadProcessId(window)[1]
                name = next((row["name"] for key,row in rows.items() if key[0]==pid),None)
                if name and name.lower() in ("lockapp.exe","logonui.exe","winlogon.exe"):
                    name = None
        except win32api.error:
            name = None
        state = self.tick(time.time(),name,idle)
        if time.monotonic()-self.saved>=45:
            self.save()
        return state


def clean(value):
    s = str(value or "").strip()
    return NA if s.lower() in ("","unknown","none","default string","to be filled by o.e.m.","not specified") else s


def unit(value,suffix,scale=1):
    try:
        n = float(value)/scale
        return f"{round(n,3):g} {suffix}" if math.isfinite(n) and n>0 else NA
    except (ValueError,TypeError,OverflowError):
        return NA


def date_text(value):
    with suppress(ValueError):
        return datetime.strptime(str(value)[:8],"%Y%m%d").strftime("%d.%m.%Y")
    return NA


def slots(modules, arrays):
    if not modules or any(getattr(m,"FormFactor",0) not in (8,12) or
                          MEMORY.get(m.SMBIOSMemoryType,"").startswith("LPDDR")
                          for m in modules):
        return []
    count = sum(int(a.MemoryDevices or 0) for a in arrays if a.Use in (3,None))
    if not len(modules)<=count<=128:
        return []
    return [unit(m.Capacity,"ГиБ",2**30) for m in modules]+["Свободно"]*(count-len(modules))


def displays():
    result = []
    for index in range(64):
        try:
            dev = win32api.EnumDisplayDevices(None,index)
        except win32api.error:
            break
        if not dev.StateFlags & 1:
            continue
        with suppress(win32api.error):
            mode = win32api.EnumDisplaySettings(dev.DeviceName,-1)
            name = dev.DeviceName
            with suppress(win32api.error):
                name = win32api.EnumDisplayDevices(dev.DeviceName,0).DeviceString
            hz = unit(mode.DisplayFrequency,"Гц") if mode.DisplayFrequency>1 else NA
            result.append({"Монитор":name,"Разрешение":f"{mode.PelsWidth} × {mode.PelsHeight}","Частота":hz})
    return result


def video_memory():
    sizes = {}
    with suppress(Exception):
        import pynvml as nv
        nv.nvmlInit()
        try:
            for i in range(nv.nvmlDeviceGetCount()):
                h = nv.nvmlDeviceGetHandleByIndex(i)
                sizes[str(nv.nvmlDeviceGetName(h)).lower()] = nv.nvmlDeviceGetMemoryInfo(h).total
        finally:
            nv.nvmlShutdown()
    root = r"SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}"
    for i in range(32):
        with suppress(win32api.error,TypeError,ValueError):
            key = win32api.RegOpenKeyEx(win32con.HKEY_LOCAL_MACHINE,root+f"\\{i:04d}",0,win32con.KEY_READ)
            try:
                name = win32api.RegQueryValueEx(key,"DriverDesc")[0]
                size = win32api.RegQueryValueEx(key,"HardwareInformation.qwMemorySize")[0]
                sizes.setdefault(name.lower(),int.from_bytes(size,"little") if isinstance(size,bytes) else int(size))
            finally:
                key.Close()
    return sizes


def nominal():
    with suppress(win32api.error):
        key = win32api.RegOpenKeyEx(win32con.HKEY_LOCAL_MACHINE,
                                    r"HARDWARE\DESCRIPTION\System\CentralProcessor\0",0,win32con.KEY_READ)
        try:
            return win32api.RegQueryValueEx(key,"~MHz")[0]
        finally:
            key.Close()
    return None


def inventory():
    import wmi
    groups = {}
    connections = {}
    def query(cls,namespace=r"root\cimv2"):
        try:
            if namespace not in connections:
                connections[namespace] = wmi.WMI(namespace=namespace)
            return list(getattr(connections[namespace],cls)())
        except Exception:
            return []

    def section(label, fn):
        try:
            groups[label] = fn() or [{"Статус":NA}]
        except Exception:
            groups[label] = [{"Статус":NA}]

    def processors():
        cache = {}
        for c in query("Win32_CacheMemory"):
            if c.Level in (3,4,5) and c.InstalledSize:
                cache[c.Level] = cache.get(c.Level,0)+int(c.InstalledSize)
        return [{"Модель":clean(p.Name),"Архитектура":ARCH.get(p.Architecture,NA),
                 "Сокет":clean(p.SocketDesignation),"Ядра":clean(p.NumberOfCores or psutil.cpu_count(False)),
                 "Потоки":clean(p.NumberOfLogicalProcessors or psutil.cpu_count()),
                 "Базовая (по ОС)":unit(nominal(),"МГц"),
                 "Максимум WMI":unit(p.MaxClockSpeed,"МГц"),
                 "L1":unit(cache.get(3),"КиБ"),"L2":unit(p.L2CacheSize or cache.get(4),"КиБ"),
                 "L3":unit(p.L3CacheSize or cache.get(5),"КиБ")} for p in query("Win32_Processor")]

    section("Процессор",processors)
    modules = query("Win32_PhysicalMemory")
    section("Оперативная память",lambda: [{"Всего":unit(psutil.virtual_memory().total,"ГиБ",2**30)}]+[
        {"Модуль":clean(m.DeviceLocator),"Объём":unit(m.Capacity,"ГиБ",2**30),
         "Тип":MEMORY.get(m.SMBIOSMemoryType,NA),"Частота":unit(m.ConfiguredClockSpeed or m.Speed,"МГц"),
         "Напряжение":unit(m.ConfiguredVoltage,"В",1000),"Производитель":clean(m.Manufacturer)}
        for m in modules])
    layout = []
    with suppress(Exception):
        layout = slots(modules,query("Win32_PhysicalMemoryArray"))
    sizes = video_memory()
    section("Видеокарты",lambda:[{"Модель":clean(v.Name),"VRAM":unit(sizes.get(clean(v.Name).lower()),"ГиБ",2**30),
                                 "Драйвер":clean(v.DriverVersion),"Дата":date_text(v.DriverDate)}
                                for v in query("Win32_VideoController")])
    section("Мониторы",displays)
    section("Системная плата",lambda:[{"Производитель":clean(m.Manufacturer),"Модель":clean(m.Product)}
                                      for m in query("Win32_BaseBoard")])
    section("BIOS",lambda:[{"Производитель":clean(b.Manufacturer),"Версия":clean(b.SMBIOSBIOSVersion),
                            "Дата":date_text(b.ReleaseDate)} for b in query("Win32_BIOS")])
    def disks():
        physical = query("MSFT_PhysicalDisk",r"root\Microsoft\Windows\Storage")
        if physical:
            return [{"Модель":clean(d.Model or d.FriendlyName),"Объём":unit(d.Size,"ГБ",10**9),
                     "Интерфейс":{17:"NVMe",11:"SATA",7:"USB",10:"SAS",8:"RAID"}.get(d.BusType,NA),
                     "Общий статус":{0:"Исправен",1:"Предупреждение",2:"Ошибка"}.get(d.HealthStatus,NA)}
                    for d in physical]
        return [{"Модель":clean(d.Model),"Объём":unit(d.Size,"ГБ",10**9),
                 "Интерфейс":clean(d.InterfaceType) if d.InterfaceType in ("USB","SATA","NVMe") else NA,
                 "Общий статус":clean(d.Status)} for d in query("Win32_DiskDrive")]
    section("Накопители",disks)
    def adapters():
        config = {a.Index:a for a in query("Win32_NetworkAdapterConfiguration")}
        result = []
        for dev in query("Win32_NetworkAdapter"):
            cfg = config.get(dev.Index)
            if not dev.PhysicalAdapter and not getattr(cfg,"IPEnabled",False):
                continue
            result.append({"Адаптер":clean(dev.Name),"Подключение":clean(dev.NetConnectionID),
                           "IP":", ".join(getattr(cfg,"IPAddress",None) or []) or NA,
                           "MAC":clean(dev.MACAddress),"Скорость":unit(dev.Speed,"Мбит/с",10**6)})
        return result
    section("Сеть",adapters)
    connections.clear()
    return dict(groups=groups,slots=layout)


def config_text(data,private=False):
    lines = ["PC Reactor HUD"]
    for title,items in data["groups"].items():
        lines.extend(["",title.upper()])
        for row in items:
            lines.append(" · ".join(f"{k}: {v}" for k,v in row.items() if private or k not in ("IP","MAC")))
        if title=="Оперативная память" and data["slots"]:
            lines.append("Слоты: "+", ".join(data["slots"]))
    return "\r\n".join(lines)


class Hardware:
    def __init__(self):
        self.static = None
        self.lock = threading.Lock()

    def get(self):
        with self.lock:
            if self.static is None:
                pythoncom.CoInitialize()
                try:
                    self.static = inventory()
                finally:
                    # Release cyclic WMI wrappers while their owning apartment is still live.
                    gc.collect()
                    pythoncom.CoUninitialize()
            groups = self.static["groups"].copy()
        with suppress(win32api.error):
            groups["Мониторы"] = displays() or [{"Статус":NA}]
        groups["Сеть"] = [r.copy() for r in groups["Сеть"]]
        with suppress(psutil.Error,OSError):
            addresses,stats = psutil.net_if_addrs(),psutil.net_if_stats()
            for row in groups["Сеть"]:
                name = row.get("Подключение")
                if name in stats:
                    row["Скорость"] = unit(stats[name].speed,"Мбит/с") if stats[name].isup else NA
                    row["IP"] = ", ".join(a.address for a in addresses.get(name,[]) if
                                           a.family in (socket.AF_INET,socket.AF_INET6)) or NA
        groups["Процессор"] = [r.copy() for r in groups["Процессор"]]
        with suppress(psutil.Error,OSError,NotImplementedError):
            freq = psutil.cpu_freq()
            if freq:
                for row in groups["Процессор"]:
                    row["Текущая"] = (unit(freq.current,"МГц")+" · возможно, только номинал"
                                       if freq.current==freq.max or not freq.max else unit(freq.current,"МГц"))
        return dict(groups=groups,slots=self.static["slots"])

    def copy(self,private):
        value = config_text(self.get(),private)
        win32clipboard.OpenClipboard()
        try:
            win32clipboard.EmptyClipboard()
            win32clipboard.SetClipboardText(value,win32con.CF_UNICODETEXT)
        finally:
            win32clipboard.CloseClipboard()
