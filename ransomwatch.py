import os, time, math, collections, random, string, psutil
from pathlib import Path
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

TARGETS = [str(Path.home()/ "Documents"), str(Path.home()/ "Downloads")]
CANARY_COUNT_PER_DIR = 2
WRITE_RATE_THRESHOLD = 25
ENTROPY_THRESHOLD = 6.5
ENTROPY_MIN_BYTES = 2048
DEBOUNCE_MS = 200
STATE_DIR = Path(".ransomwatch")
LOG_FILE = STATE_DIR / "alerts.log"

def log(msg):
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    line = f"{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())} | {msg}"
    print(line)
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(line + "\n")

def shannon_entropy(b):
    if not b: return 0.0
    freq = collections.Counter(b)
    n = len(b)
    return -sum((c/n) * math.log2(c/n) for c in freq.values())

def sample_entropy(path, max_bytes=4096):
    try:
        with open(path, "rb") as f:
            data = f.read(max_bytes)
        if len(data) < ENTROPY_MIN_BYTES: return 0.0
        return shannon_entropy(data)
    except Exception:
        return 0.0

def random_name():
    core = "".join(random.choices(string.ascii_letters + string.digits, k=8))
    return f"~$CANARY_{core}.txt"

def ensure_canaries():
    meta = []
    for d in TARGETS:
        p = Path(d)
        p.mkdir(parents=True, exist_ok=True)
        existing = [x for x in p.glob("~$CANARY_*.txt")]
        for _ in range(max(0, CANARY_COUNT_PER_DIR - len(existing))):
            name = random_name()
            path = p / name
            with open(path, "w", encoding="utf-8") as f:
                f.write("DO NOT TOUCH — RANSOMWATCH CANARY\n")
        for c in p.glob("~$CANARY_*.txt"):
            meta.append(str(c.resolve()))
    with open(STATE_DIR / "canaries.txt", "w", encoding="utf-8") as f:
        f.write("\n".join(meta))
    return set(meta)

def read_canaries():
    p = STATE_DIR / "canaries.txt"
    if not p.exists(): return ensure_canaries()
    return set(x for x in p.read_text(encoding="utf-8").splitlines() if x.strip())

def set_readonly(path: Path):
    try:
        if path.is_file():
            os.chmod(path, 0o444)
        else:
            for root, dirs, files in os.walk(path, topdown=False):
                for name in files:
                    try: os.chmod(os.path.join(root, name), 0o444)
                    except: pass
                for name in dirs:
                    try: os.chmod(os.path.join(root, name), 0o555)
                    except: pass
            os.chmod(path, 0o555)
    except: pass

def lockdown():
    log("ACTION: LOCKDOWN_STARTED")
    for d in TARGETS:
        set_readonly(Path(d))
    with open(STATE_DIR / "LOCKDOWN", "w") as f:
        f.write("LOCKED")
    log("ACTION: LOCKDOWN_COMPLETED")

class RansomHandler(FileSystemEventHandler):
    def __init__(self, canaries):
        super().__init__()
        self.canaries = canaries
        self.last_event_ts = 0
        self.bucket = collections.deque(maxlen=5)
        self.triggered = False

    def _debounced(self):
        now = time.time() * 1000
        if now - self.last_event_ts < DEBOUNCE_MS:
            return True
        self.last_event_ts = now
        return False

    def _inc_rate(self):
        t = int(time.time())
        if not self.bucket or self.bucket[-1][0] != t:
            self.bucket.append([t, 0])
        self.bucket[-1][1] += 1
        return sum(c for _, c in self.bucket)

    def _maybe_trigger(self, reason, path, extra=""):
        if self.triggered: return
        self.triggered = True
        log(f"ALERT: {reason} | path={path} {extra}")
        try:
            offenders = []
            for p in psutil.process_iter(["pid","name","username"]):
                try:
                    io = p.io_counters()
                    if io.write_bytes > 5_000_000:
                        offenders.append((io.write_bytes, p.info["pid"], p.info["name"]))
                except: pass
            offenders.sort(reverse=True)
            if offenders:
                top = ", ".join([f"{n}@{pid}:{wb}" for wb, pid, n in offenders[:5]])
                log(f"CONTEXT: top_writers={top}")
        except: pass
        lockdown()
        log("MONITOR_STOPPED")
        os._exit(1)

    def on_any_event(self, event):
        if self.triggered: return
        if self._debounced(): return
        path = getattr(event, "src_path", "")
        if not path: return
        rp = str(Path(path).resolve())
        rate = self._inc_rate()
        if rate >= WRITE_RATE_THRESHOLD:
            self._maybe_trigger("BURST_WRITE_RATE", rp, f"rate_5s={rate}")
            return
        if rp in self.canaries:
            self._maybe_trigger("CANARY_TOUCHED", rp)
            return
        if event.event_type in ("modified", "created") and Path(rp).is_file():
            ent = sample_entropy(rp)
            if ent >= ENTROPY_THRESHOLD:
                self._maybe_trigger("HIGH_ENTROPY_WRITE", rp, f"entropy={ent:.2f}")

def main():
    canaries = read_canaries()
    observer = Observer()
    handler = RansomHandler(canaries)
    for d in TARGETS:
        Path(d).mkdir(parents=True, exist_ok=True)
        observer.schedule(handler, d, recursive=True)
    observer.start()
    log("MONITOR_STARTED")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        observer.stop()
    observer.join()

if __name__ == "__main__":
    ensure_canaries()
    main()
