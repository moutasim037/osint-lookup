"""Auto-lock: nothing decrypted or temporary is left behind.
Temp files and folders are registered here. They are shredded (overwritten, then deleted) and the
passphrase is wiped from memory when the program exits normally, crashes (uncaught exception), or gets
Ctrl+C / SIGTERM / SIGHUP. Child processes (Maigret) are stopped first so they cannot write more.
SIGKILL and power loss cannot be caught: the next start sweeps leftovers of dead runs (sweep_stale).
"""
import atexit, os, signal, sys, tempfile, threading
from pathlib import Path

_lock = threading.Lock()
_paths, _procs, _wipers = [], [], []
_shred = None
_done = False
PREFIXES = ("osint-work-", "osint-view-")


def install(shred, wipe=None):
    global _shred, _done
    _shred, _done = shred, False
    if wipe:
        _wipers.append(wipe)
    atexit.register(cleanup)
    prev = sys.excepthook

    def hook(et, ev, tb):
        cleanup()
        prev(et, ev, tb)
    sys.excepthook = hook
    threading.excepthook = lambda a: (cleanup(), sys.__excepthook__(a.exc_type, a.exc_value, a.exc_traceback))
    if threading.current_thread() is threading.main_thread():
        for name in ("SIGINT", "SIGTERM", "SIGHUP", "SIGQUIT"):
            sig = getattr(signal, name, None)
            if sig is not None:
                signal.signal(sig, _on_signal)


def mkdtemp(kind):
    """Private (0700) temp dir named so a later run can tell it is ours and its owner is dead."""
    d = tempfile.mkdtemp(prefix=f"{kind}-{os.getpid()}-")
    track(d)
    return Path(d)


def track(path):
    with _lock:
        _paths.append(str(path))
    return path


def untrack(path):
    with _lock:
        if str(path) in _paths:
            _paths.remove(str(path))


def track_proc(p):
    with _lock:
        _procs.append(p)
    return p


def cleanup():
    global _done
    with _lock:
        procs, paths = list(_procs), list(_paths)
        _procs.clear()
        _paths.clear()
    for p in procs:
        try:
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(3)
                except Exception:
                    p.kill()
        except Exception:
            pass
    for path in paths:
        try:
            if os.path.lexists(path):
                (_shred or _plain_delete)(path)
        except Exception:
            pass
    for w in _wipers:
        try:
            w()
        except Exception:
            pass


def _plain_delete(path):
    import shutil
    shutil.rmtree(path, ignore_errors=True)


def _on_signal(signum, frame):
    cleanup()
    signal.signal(signum, signal.SIG_DFL)
    sys.stderr.write("\nStopped. Temporary files were securely deleted.\n")
    os.kill(os.getpid(), signum)       # exit with the normal signal status (130 for Ctrl+C)


def _alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def sweep_stale(shred=None):
    """Remove temp dirs left by runs that were killed hard (SIGKILL, crash of the machine)."""
    n = 0
    tmp = Path(tempfile.gettempdir())
    uid = os.getuid() if hasattr(os, "getuid") else None
    try:
        entries = list(tmp.iterdir())
    except OSError:
        return 0
    for p in entries:
        name = p.name
        if not p.is_dir() or p.is_symlink() or not name.startswith(PREFIXES):
            continue
        try:
            if uid is not None and p.stat().st_uid != uid:
                continue
            parts = name.split("-")
            pid = int(parts[2]) if len(parts) > 3 and parts[2].isdigit() else None
            if pid is not None and _alive(pid):
                continue
            (shred or _shred or _plain_delete)(str(p))
            n += 1
        except Exception:
            pass
    return n
