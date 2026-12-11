"""HoneyGuard orchestrator: initializes the database and runs all services.

Usage:
    python main.py                 # HTTP + SSH honeypots + SOC dashboard
    python main.py --no-dashboard  # honeypots only
    python main.py --reset-db      # wipe the SQLite database before starting
"""

import argparse
import os
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parent
# database.DB_NAME is a relative path, so every process must share this working directory.
os.chdir(PROJECT_DIR)
sys.path.insert(0, str(PROJECT_DIR))

import database  # noqa: E402
from database import init_db  # noqa: E402

IS_WINDOWS = os.name == "nt"
STARTUP_GRACE_SECONDS = 3.0
MONITOR_INTERVAL_SECONDS = 0.5
GRACEFUL_TIMEOUT_SECONDS = 5.0
FORCE_TIMEOUT_SECONDS = 3.0
DB_SIDE_SUFFIXES = ("", "-wal", "-shm", "-journal")


class Service:
    def __init__(self, name, command, port, address):
        self.name = name
        self.command = command
        self.port = port
        self.address = address
        self.process = None
        self.exit_reported = False

    def is_running(self):
        return self.process is not None and self.process.poll() is None


def build_services(include_dashboard):
    services = [
        Service("Web Honeypot (HTTP)", [sys.executable, "web_honeypot.py"],
                8080, "http://127.0.0.1:8080"),
        Service("SSH Honeypot", [sys.executable, "ssh_honeypot.py"],
                2222, "127.0.0.1:2222"),
    ]
    if include_dashboard:
        services.append(Service(
            "SOC Dashboard",
            [sys.executable, "-m", "streamlit", "run", "dashboard.py",
             "--server.port", "8501", "--server.headless", "true"],
            8501, "http://localhost:8501",
        ))
    return services


def log(level, message):
    print(f"[{time.strftime('%H:%M:%S')}] [{level}] {message}", flush=True)


# ---------------------------------------------------------------------------
# Windows Job Object: guarantees children die even if this process is killed
# ---------------------------------------------------------------------------

class WindowsJob:
    """Kill-on-close Job Object so no child can outlive the orchestrator."""

    JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS = 9
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000
    PROCESS_SET_QUOTA = 0x0100
    PROCESS_TERMINATE = 0x0001

    def __init__(self):
        self.handle = None
        self._kernel32 = None
        if not IS_WINDOWS:
            return
        try:
            self._create()
        except Exception as exc:  # noqa: BLE001
            log("WARN", f"Could not create Windows Job Object ({exc}); "
                        "relying on explicit shutdown only.")
            self.handle = None

    def _create(self):
        import ctypes
        from ctypes import wintypes

        class IoCounters(ctypes.Structure):
            _fields_ = [(name, ctypes.c_ulonglong) for name in (
                "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
                "ReadTransferCount", "WriteTransferCount", "OtherTransferCount",
            )]

        class BasicLimitInformation(ctypes.Structure):
            _fields_ = [
                ("PerProcessUserTimeLimit", ctypes.c_int64),
                ("PerJobUserTimeLimit", ctypes.c_int64),
                ("LimitFlags", wintypes.DWORD),
                ("MinimumWorkingSetSize", ctypes.c_size_t),
                ("MaximumWorkingSetSize", ctypes.c_size_t),
                ("ActiveProcessLimit", wintypes.DWORD),
                ("Affinity", ctypes.c_size_t),
                ("PriorityClass", wintypes.DWORD),
                ("SchedulingClass", wintypes.DWORD),
            ]

        class ExtendedLimitInformation(ctypes.Structure):
            _fields_ = [
                ("BasicLimitInformation", BasicLimitInformation),
                ("IoInfo", IoCounters),
                ("ProcessMemoryLimit", ctypes.c_size_t),
                ("JobMemoryLimit", ctypes.c_size_t),
                ("PeakProcessMemoryUsed", ctypes.c_size_t),
                ("PeakJobMemoryUsed", ctypes.c_size_t),
            ]

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CreateJobObjectW.restype = wintypes.HANDLE
        kernel32.CreateJobObjectW.argtypes = [wintypes.LPVOID, wintypes.LPCWSTR]
        kernel32.SetInformationJobObject.restype = wintypes.BOOL
        kernel32.SetInformationJobObject.argtypes = [
            wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.AssignProcessToJobObject.restype = wintypes.BOOL
        kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]

        handle = kernel32.CreateJobObjectW(None, None)
        if not handle:
            raise ctypes.WinError(ctypes.get_last_error())

        info = ExtendedLimitInformation()
        info.BasicLimitInformation.LimitFlags = self.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if not kernel32.SetInformationJobObject(
                handle, self.JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
                ctypes.byref(info), ctypes.sizeof(info)):
            error = ctypes.WinError(ctypes.get_last_error())
            kernel32.CloseHandle(handle)
            raise error

        self._kernel32 = kernel32
        self.handle = handle

    def assign(self, process):
        if self.handle is None:
            return
        import ctypes
        proc_handle = self._kernel32.OpenProcess(
            self.PROCESS_SET_QUOTA | self.PROCESS_TERMINATE, False, process.pid)
        if not proc_handle:
            log("WARN", f"OpenProcess failed for PID {process.pid}: "
                        f"{ctypes.WinError(ctypes.get_last_error())}")
            return
        try:
            if not self._kernel32.AssignProcessToJobObject(self.handle, proc_handle):
                log("WARN", f"Could not assign PID {process.pid} to Job Object: "
                            f"{ctypes.WinError(ctypes.get_last_error())}")
        finally:
            self._kernel32.CloseHandle(proc_handle)

    def close(self):
        # Closing the last handle kills any process still inside the job.
        if self.handle is not None:
            self._kernel32.CloseHandle(self.handle)
            self.handle = None


# ---------------------------------------------------------------------------
# Database
# ---------------------------------------------------------------------------

def reset_database():
    db_path = (PROJECT_DIR / database.DB_NAME).resolve()
    removed = []
    for suffix in DB_SIDE_SUFFIXES:
        target = Path(f"{db_path}{suffix}")
        if not target.exists():
            continue
        try:
            target.unlink()
        except PermissionError:
            log("ERROR", f"Cannot delete '{target.name}': it is locked by another process. "
                         "Stop any running honeypot/dashboard instance and retry.")
            sys.exit(1)
        removed.append(target.name)
    if removed:
        log("INFO", f"Database reset: removed {', '.join(removed)}")
    else:
        log("INFO", "Database reset: no existing database files found")


# ---------------------------------------------------------------------------
# Process management
# ---------------------------------------------------------------------------

def is_port_in_use(port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(0.5)
        return sock.connect_ex(("127.0.0.1", port)) == 0


def start_service(service, job):
    env = os.environ.copy()
    env["PYTHONUNBUFFERED"] = "1"
    kwargs = {"cwd": str(PROJECT_DIR), "env": env}
    if IS_WINDOWS:
        # Own process group: console Ctrl+C reaches only the orchestrator,
        # and CTRL_BREAK_EVENT can be targeted at a single service.
        kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
    else:
        kwargs["start_new_session"] = True

    try:
        service.process = subprocess.Popen(service.command, **kwargs)
    except OSError as exc:
        log("ERROR", f"Failed to launch {service.name}: {exc}")
        service.process = None
        return
    job.assign(service.process)
    log("INFO", f"Started {service.name} (PID {service.process.pid})")


def request_graceful_stop(process):
    try:
        if IS_WINDOWS:
            os.kill(process.pid, signal.CTRL_BREAK_EVENT)
        else:
            os.killpg(process.pid, signal.SIGTERM)
    except (OSError, ValueError):
        try:
            process.terminate()
        except OSError:
            pass


def force_kill(process):
    if IS_WINDOWS:
        # /T also kills grandchildren (e.g. anything Streamlit spawned).
        subprocess.run(
            ["taskkill", "/F", "/T", "/PID", str(process.pid)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False,
        )
        if process.poll() is None:
            try:
                process.terminate()
            except OSError:
                pass
    else:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except OSError:
            pass


def wait_all(processes, timeout):
    deadline = time.monotonic() + timeout
    for process in processes:
        remaining = max(0.0, deadline - time.monotonic())
        try:
            process.wait(timeout=remaining)
        except subprocess.TimeoutExpired:
            pass
    return [p for p in processes if p.poll() is None]


def stop_all(services):
    alive = [s for s in services if s.is_running()]
    if not alive:
        return

    log("INFO", "Stopping services...")
    for service in alive:
        request_graceful_stop(service.process)
    remaining = wait_all([s.process for s in alive], GRACEFUL_TIMEOUT_SECONDS)

    if remaining:
        for service in alive:
            if service.process in remaining:
                log("WARN", f"{service.name} did not stop gracefully; forcing termination")
                force_kill(service.process)
        remaining = wait_all(remaining, FORCE_TIMEOUT_SECONDS)

    for process in remaining:
        try:
            process.kill()
            process.wait(timeout=FORCE_TIMEOUT_SECONDS)
        except (OSError, subprocess.TimeoutExpired):
            pass

    for service in alive:
        if service.is_running():
            log("ERROR", f"{service.name} (PID {service.process.pid}) is still alive. "
                         f"Kill it manually: taskkill /F /T /PID {service.process.pid}")
        else:
            log("INFO", f"{service.name} stopped")


def print_banner(services, include_dashboard):
    width = 64
    line = "=" * width
    print()
    print(line)
    print("  HoneyGuard - Honeypot & Threat Intelligence Platform".center(width))
    print(line)
    for service in services:
        status = "RUNNING" if service.is_running() else "FAILED"
        print(f"  [{status:^7}]  {service.name:<22} {service.address}")
    if not include_dashboard:
        print(f"  [{'SKIPPED':^7}]  {'SOC Dashboard':<22} (--no-dashboard)")
    print("-" * width)
    print(f"  Database: {(PROJECT_DIR / database.DB_NAME).resolve()}")
    print("  Press Ctrl+C to stop all services.")
    print(line)
    print(flush=True)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

class ShutdownRequested(Exception):
    pass


def install_signal_handlers():
    def handler(signum, _frame):
        raise ShutdownRequested(signal.Signals(signum).name)

    signal.signal(signal.SIGTERM, handler)
    if IS_WINDOWS and hasattr(signal, "SIGBREAK"):
        signal.signal(signal.SIGBREAK, handler)


def ignore_further_signals():
    for name in ("SIGINT", "SIGTERM", "SIGBREAK"):
        sig = getattr(signal, name, None)
        if sig is not None:
            signal.signal(sig, signal.SIG_IGN)


def monitor(services):
    while True:
        time.sleep(MONITOR_INTERVAL_SECONDS)
        for service in services:
            if service.process is None or service.exit_reported:
                continue
            code = service.process.poll()
            if code is not None:
                service.exit_reported = True
                log("WARN", f"{service.name} exited unexpectedly (exit code {code}). "
                            f"Check its output above; port {service.port} may be in use.")
        if all(s.process is None or s.exit_reported for s in services):
            log("ERROR", "All services have stopped. Exiting.")
            return


def parse_args():
    parser = argparse.ArgumentParser(
        description="Run the HoneyGuard honeypots and SOC dashboard together.")
    parser.add_argument("--reset-db", action="store_true",
                        help="delete the SQLite database (and -wal/-shm files) before starting")
    parser.add_argument("--no-dashboard", action="store_true",
                        help="start only the HTTP and SSH honeypots, without Streamlit")
    return parser.parse_args()


def main():
    args = parse_args()
    include_dashboard = not args.no_dashboard

    if args.reset_db:
        reset_database()
    init_db()
    log("INFO", f"Database ready: {database.DB_NAME}")

    services = build_services(include_dashboard)
    for service in services:
        if is_port_in_use(service.port):
            log("WARN", f"Port {service.port} is already in use; {service.name} will "
                        f"probably fail. Find the owner with: netstat -ano | findstr :{service.port}")

    job = WindowsJob()
    install_signal_handlers()
    exit_code = 0
    try:
        for service in services:
            start_service(service, job)

        time.sleep(STARTUP_GRACE_SECONDS)
        print_banner(services, include_dashboard)
        for service in services:
            if service.process is not None and not service.is_running():
                service.exit_reported = True
                log("WARN", f"{service.name} failed to start "
                            f"(exit code {service.process.returncode}).")

        monitor(services)
        exit_code = 1
    except KeyboardInterrupt:
        print()
        log("INFO", "Ctrl+C received")
    except ShutdownRequested as exc:
        log("INFO", f"{exc} received")
    finally:
        ignore_further_signals()
        stop_all(services)
        job.close()

    for service in services:
        if is_port_in_use(service.port):
            log("WARN", f"Port {service.port} is still in use by another process.")
    log("INFO", "HoneyGuard shut down cleanly.")
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
