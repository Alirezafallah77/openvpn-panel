"""Read-only host metrics and fresh collector observations (not stale sessions)."""
import json
from pathlib import Path
import time
from threading import Lock
import psutil


_cpu_lock = Lock()
_cpu_cache = {'value': None, 'at': None}


def cpu_usage():
    # A full second avoids the many empty 100 ms windows on lightly loaded VPSs.
    # Serialize/cache samples across the deployed Gunicorn worker's web threads.
    with _cpu_lock:
        now = time.monotonic()
        if _cpu_cache['at'] is None or now - _cpu_cache['at'] >= 3:
            try:
                value = psutil.cpu_percent(interval=1.0)
                if not 0 <= value <= 100:
                    value = None
            except (OSError, psutil.Error):
                value = None
            _cpu_cache.update(value=value, at=time.monotonic())
        return _cpu_cache['value']


def host_metrics():
    memory, swap = psutil.virtual_memory(), psutil.swap_memory()
    disk = psutil.disk_usage('/')
    return dict(cpu=cpu_usage(), ram=memory.percent,
                ram_used=memory.total-memory.available, ram_total=memory.total,
                swap=swap.percent, swap_used=swap.used, swap_total=swap.total,
                disk=disk.percent, disk_used=disk.used, disk_total=disk.total)


def online_users(path, now=None):
    now = time.time() if now is None else now
    try:
        data = json.loads(Path(path).read_text())
        if not 0 <= now - data['updated_at'] <= 15 or not isinstance(data['users'], list):
            return None
        if not all(isinstance(name, str) for name in data['users']):
            return None
        return set(data['users'])
    except (OSError, ValueError, KeyError, TypeError):
        return None


def summaries(users, online):
    # Expired and disabled are independent and may overlap.
    now = int(time.time())
    return dict(total=len(users), disabled=sum(not u.enabled for u in users),
                expired=sum(u.expires_at is not None and now >= u.expires_at for u in users),
                exhausted=sum(u.used_bytes >= u.limit_bytes for u in users),
                online=None if online is None else len({u.name for u in users} & online),
                traffic=sum(u.used_bytes for u in users))


def connection_transports(path,now=None):
    """Only advertise alternatives verified by the fresh collector snapshot."""
    now=time.time() if now is None else now
    try:
        data=json.loads(Path(path).read_text())
        if 0<=now-data['updated_at']<=15 and data.get('transports')==['udp','tcp']:
            return ['udp','tcp']
    except (OSError,ValueError,KeyError,TypeError): pass
    return []


def user_connections(path,name,now=None):
    """Read fresh, allowlisted connection metadata for an admin-only view."""
    import ipaddress
    now=time.time() if now is None else now
    try:
        data=json.loads(Path(path).read_text())
        if not 0<=now-data['updated_at']<=15 or not isinstance(data.get('connections'),list): return None
        result=[]
        for item in data['connections']:
            if not isinstance(item,dict) or item.get('name')!=name: continue
            ip=str(ipaddress.ip_address(item['ip']))
            port=item['port']
            if type(port) is not int or not 1<=port<=65535: continue
            transport=item.get('transport')
            if transport not in ('udp','tcp'): continue
            platform=item.get('platform')
            if platform not in ('android','ios','windows','macos','linux','freebsd'): platform=None
            at=item.get('connected_at')
            result.append(dict(ip=ip,port=port,transport=transport,platform=platform,
                               connected_at=at if type(at) is int and 0<at<=253402300799 else None))
        return dict(updated_at=data['updated_at'],connections=result)
    except (OSError,ValueError,KeyError,TypeError): return None
