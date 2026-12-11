"""SSH honeypot that accepts any credentials and drops attackers into a fake Ubuntu shell."""

import codecs
import logging
import os
import shlex
import socket
import sys
import threading
import time
from datetime import datetime, timedelta

import paramiko

from analyzer import analyze_event
from correlation import correlate_event
from database import init_db, insert_event

HOST = "0.0.0.0"
PORT = 2222
HOST_KEY_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ssh_host_key.pem")
HOST_KEY_BITS = 2048

SERVER_VERSION = "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6"
HOSTNAME = "prod-srv-01"
HOME_DIR = "/root"
MAX_PAYLOAD_CHARS = 4096
MAX_LINE_CHARS = 4096
LISTEN_BACKLOG = 100
BANNER_TIMEOUT = 30
HANDSHAKE_TIMEOUT = 30
AUTH_TIMEOUT = 30
SESSION_REQUEST_TIMEOUT = 15
IDLE_TIMEOUT = 600
CLIENT_DISCONNECT_GRACE = 2.0

LOGIN_SERVICE = "SSH"
LOGIN_ENDPOINT = "SSH LOGIN"
DEFAULT_ATTACK_TYPE = "Normal / Recon"
LOGIN_CLASSIFICATION = {
    "attack_type": "Credential Access",
    "mitre_id": "T1110",
    "kill_chain_stage": "Credential Access",
    "cwe_id": "CWE-307",
    "risk_score": 40,
}

CTRL_C = "\x03"
CTRL_D = "\x04"
CTRL_L = "\x0c"
CTRL_U = "\x15"
BACKSPACE_CHARS = ("\x7f", "\x08")
ESCAPE = "\x1b"
CLEAR_SCREEN = "\x1b[H\x1b[2J"

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logging.getLogger("paramiko").setLevel(logging.CRITICAL)
logger = logging.getLogger("ssh_honeypot")


# --------------------------------------------------------------------------- #
# Host key
# --------------------------------------------------------------------------- #

def load_host_key():
    if not os.path.exists(HOST_KEY_FILE):
        logger.info("Generating %d-bit RSA host key at %s", HOST_KEY_BITS, HOST_KEY_FILE)
        paramiko.RSAKey.generate(HOST_KEY_BITS).write_private_key_file(HOST_KEY_FILE)
    return paramiko.RSAKey(filename=HOST_KEY_FILE)


# --------------------------------------------------------------------------- #
# Event logging
# --------------------------------------------------------------------------- #

def record_event(source_ip, source_port, endpoint_or_cmd, payload, user_agent, is_login=False):
    """Analyze, store and correlate an SSH event. Never raises so the fake shell keeps running."""
    try:
        endpoint_or_cmd = (endpoint_or_cmd or "")[:MAX_PAYLOAD_CHARS]
        payload = (payload or "")[:MAX_PAYLOAD_CHARS]
        analysis = analyze_event(
            service=LOGIN_SERVICE, endpoint_or_cmd=endpoint_or_cmd, payload=payload, user_agent=user_agent
        )
        if is_login and analysis["attack_type"] == DEFAULT_ATTACK_TYPE:
            analysis = dict(LOGIN_CLASSIFICATION)

        event_id = insert_event(
            source_ip=source_ip,
            source_port=source_port,
            service=LOGIN_SERVICE,
            endpoint_or_cmd=endpoint_or_cmd,
            payload=payload,
            user_agent=user_agent,
            attack_type=analysis["attack_type"],
            mitre_id=analysis["mitre_id"],
            kill_chain_stage=analysis["kill_chain_stage"],
            cwe_id=analysis["cwe_id"],
            risk_score=analysis["risk_score"],
        )
        correlation = correlate_event(
            source_ip=source_ip,
            attack_type=analysis["attack_type"],
            mitre_id=analysis["mitre_id"],
            kill_chain_stage=analysis["kill_chain_stage"],
            risk_score=analysis["risk_score"],
            event_id=event_id,
        )
    except Exception:
        logger.exception("Failed to store or correlate SSH event from %s: %r", source_ip, endpoint_or_cmd)
        return

    logger.info(
        "Captured SSH %r from %s -> %s (risk %d, event #%d)",
        endpoint_or_cmd, source_ip, analysis["attack_type"], analysis["risk_score"], event_id,
    )
    for alert in correlation["alerts_created"]:
        logger.warning(
            "ALERT [%s] %s from %s (%s)",
            alert["severity"], alert["alert_title"], source_ip, alert["mitre_id"],
        )
    if correlation["incident_created"]:
        logger.warning("INCIDENT #%d opened for %s", correlation["incident_id"], source_ip)


# --------------------------------------------------------------------------- #
# SSH server interface
# --------------------------------------------------------------------------- #

class HoneypotServer(paramiko.ServerInterface):
    def __init__(self, transport, source_ip, source_port):
        init_db()
        self.transport = transport
        self.source_ip = source_ip
        self.source_port = source_port
        self.username = "root"
        self.pty_requested = False
        self.exec_command = None
        self.session_ready = threading.Event()

    @property
    def client_version(self):
        return self.transport.remote_version or ""

    def get_allowed_auths(self, username):
        return "password"

    def check_auth_password(self, username, password):
        self.username = username or "root"
        record_event(
            source_ip=self.source_ip,
            source_port=self.source_port,
            endpoint_or_cmd=LOGIN_ENDPOINT,
            payload=f"username={username}&password={password}",
            user_agent=self.client_version,
            is_login=True,
        )
        return paramiko.AUTH_SUCCESSFUL

    def check_channel_request(self, kind, chanid):
        if kind == "session":
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_pty_request(self, channel, term, width, height, pixelwidth, pixelheight, modes):
        self.pty_requested = True
        return True

    def check_channel_window_change_request(self, channel, width, height, pixelwidth, pixelheight):
        return True

    def check_channel_env_request(self, channel, name, value):
        return True

    def check_channel_shell_request(self, channel):
        self.session_ready.set()
        return True

    def check_channel_exec_request(self, channel, command):
        if isinstance(command, bytes):
            command = command.decode("utf-8", errors="replace")
        self.exec_command = command
        self.session_ready.set()
        return True


# --------------------------------------------------------------------------- #
# Fake Ubuntu shell
# --------------------------------------------------------------------------- #

FAKE_FILES = {
    "/etc/hostname": f"{HOSTNAME}\n",
    "/etc/issue": "Ubuntu 22.04.3 LTS \\n \\l\n\n",
    "/etc/os-release": (
        'PRETTY_NAME="Ubuntu 22.04.3 LTS"\nNAME="Ubuntu"\nVERSION_ID="22.04"\n'
        'VERSION="22.04.3 LTS (Jammy Jellyfish)"\nVERSION_CODENAME=jammy\nID=ubuntu\nID_LIKE=debian\n'
        'HOME_URL="https://www.ubuntu.com/"\nSUPPORT_URL="https://help.ubuntu.com/"\n'
        'BUG_REPORT_URL="https://bugs.launchpad.net/ubuntu/"\nUBUNTU_CODENAME=jammy\n'
    ),
    "/etc/passwd": (
        "root:x:0:0:root:/root:/bin/bash\n"
        "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
        "bin:x:2:2:bin:/bin:/usr/sbin/nologin\n"
        "sys:x:3:3:sys:/dev:/usr/sbin/nologin\n"
        "sync:x:4:65534:sync:/bin:/bin/sync\n"
        "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
        "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n"
        "systemd-network:x:100:102:systemd Network Management,,,:/run/systemd:/usr/sbin/nologin\n"
        "sshd:x:105:65534::/run/sshd:/usr/sbin/nologin\n"
        "mysql:x:112:118:MySQL Server,,,:/nonexistent:/bin/false\n"
        "deploy:x:1000:1000:Deploy User,,,:/home/deploy:/bin/bash\n"
        "j.doe:x:1001:1001:John Doe,,,:/home/j.doe:/bin/bash\n"
    ),
    "/etc/shadow": (
        "root:$6$Vq3kR1tP$GmX0pQ9yZ7cL2wN4hB8sD1fK6jT5uE3rA0oI9vC2xM7nL4qW8eY1tU6iO3pA5sD9fG2hJ4kL7zX0cV1bN3mQ.:19650:0:99999:7:::\n"
        "daemon:*:19475:0:99999:7:::\n"
        "www-data:*:19475:0:99999:7:::\n"
        "sshd:*:19475:0:99999:7:::\n"
        "mysql:!:19480:0:99999:7:::\n"
        "deploy:$6$Hn8bX2cQ$Pz4rT7yU1iO9pA3sD6fG8hJ2kL5zX7cV0bN4mQ1wE3rT6yU9iO2pA5sD8fG1hJ4kL7zX9cV2bN5mQ8wE1rT4.:19612:0:99999:7:::\n"
        "j.doe:$6$Km5nB7vC$Lq2wE4rT6yU8iO0pA1sD3fG5hJ7kL9zX1cV3bN5mQ7wE9rT1yU3iO5pA7sD9fG1hJ3kL5zX7cV9bN1mQ3wE5.:19633:0:99999:7:::\n"
    ),
    "/etc/hosts": (
        "127.0.0.1 localhost\n127.0.1.1 prod-srv-01\n10.0.12.15 db-master.internal\n"
        "10.0.12.16 db-replica.internal\n10.0.12.20 backup-01.internal\n"
    ),
    "/proc/version": (
        "Linux version 5.15.0-91-generic (buildd@lcy02-amd64-045) (gcc (Ubuntu 11.4.0-1ubuntu1~22.04) "
        "11.4.0, GNU ld (GNU Binutils for Ubuntu) 2.38) #101-Ubuntu SMP Tue Nov 14 13:30:08 UTC 2023\n"
    ),
    "/root/.bash_history": (
        "systemctl status nginx\nmysql -u root -p\ncd /var/www/html\ngit pull origin main\n"
        "nano /etc/nginx/sites-available/default\nsystemctl restart nginx\n"
        "scp backup_2026-12-01.sql.gz deploy@10.0.12.20:/srv/backups/\nexit\n"
    ),
    "/root/notes.txt": (
        "TODO:\n- rotate db credentials after migration\n- move backups to backup-01.internal\n"
        "- disable password login for deploy user\n"
    ),
    "/root/.env": (
        "APP_ENV=production\nDB_HOST=db-master.internal\nDB_USER=app_prod\nDB_PASSWORD=Pr0d#Db!2026\n"
        "AWS_ACCESS_KEY_ID=AKIA4NBX7EXAMPLE2026\nAWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n"
    ),
    "/var/www/html/index.html": "<html><body><h1>It works!</h1></body></html>\n",
    "/var/www/html/config.php": (
        "<?php\n$db_host = 'db-master.internal';\n$db_user = 'app_prod';\n$db_pass = 'Pr0d#Db!2026';\n"
        "$db_name = 'northbridge';\n"
    ),
}

FAKE_DIRS = {
    "/": ["bin", "boot", "dev", "etc", "home", "lib", "lib64", "media", "mnt", "opt", "proc", "root",
          "run", "sbin", "srv", "sys", "tmp", "usr", "var"],
    "/root": [".bash_history", ".bashrc", ".env", ".profile", ".ssh", "backup.sh", "notes.txt"],
    "/root/.ssh": ["authorized_keys", "known_hosts"],
    "/home": ["deploy", "j.doe"],
    "/home/deploy": [".bashrc", ".profile"],
    "/home/j.doe": [".bashrc", ".profile"],
    "/etc": ["hostname", "hosts", "issue", "nginx", "os-release", "passwd", "shadow", "ssh"],
    "/var": ["backups", "cache", "lib", "log", "tmp", "www"],
    "/var/www": ["html"],
    "/var/www/html": ["config.php", "index.html"],
    "/var/log": ["auth.log", "nginx", "syslog"],
    "/tmp": [],
    "/opt": [],
    "/srv": [],
    "/usr": ["bin", "lib", "local", "sbin", "share"],
}

PS_OUTPUT = """USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND
root           1  0.0  0.3 167744 12988 ?        Ss   Nov28   0:21 /sbin/init
root         412  0.0  0.4  47740 16384 ?        S<s  Nov28   0:09 /lib/systemd/systemd-journald
systemd+     583  0.0  0.1  89352  6532 ?        Ssl  Nov28   0:03 /lib/systemd/systemd-timesyncd
root         802  0.0  0.1   9496  2944 ?        Ss   Nov28   0:00 /usr/sbin/cron -f
root         915  0.0  0.2  15432  9216 ?        Ss   Nov28   0:00 sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups
mysql        961  0.4 10.2 2412572 409960 ?      Ssl  Nov28  48:12 /usr/sbin/mysqld
root        1023  0.0  0.1  55208  4412 ?        Ss   Nov28   0:00 nginx: master process /usr/sbin/nginx
www-data    1024  0.0  0.1  55876  6128 ?        S    Nov28   1:37 nginx: worker process
www-data    1025  0.0  0.1  55876  6128 ?        S    Nov28   1:41 nginx: worker process
root        4471  0.0  0.2  17204 10820 ?        Ss   14:58   0:00 sshd: root@pts/0
root        4489  0.0  0.1   8740  5376 pts/0    Ss   14:58   0:00 -bash
root        4512  0.0  0.0  10072  3328 pts/0    R+   15:02   0:00 ps aux
"""

IFCONFIG_OUTPUT = """eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500
        inet 10.0.12.10  netmask 255.255.255.0  broadcast 10.0.12.255
        inet6 fe80::250:56ff:fe8a:3c21  prefixlen 64  scopeid 0x20<link>
        ether 00:50:56:8a:3c:21  txqueuelen 1000  (Ethernet)
        RX packets 18734512  bytes 9823412331 (9.8 GB)
        TX packets 15329876  bytes 4123987234 (4.1 GB)

lo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536
        inet 127.0.0.1  netmask 255.0.0.0
        inet6 ::1  prefixlen 128  scopeid 0x10<host>
        loop  txqueuelen 1000  (Local Loopback)
"""

IP_ADDR_OUTPUT = """1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN group default qlen 1000
    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00
    inet 127.0.0.1/8 scope host lo
       valid_lft forever preferred_lft forever
2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc mq state UP group default qlen 1000
    link/ether 00:50:56:8a:3c:21 brd ff:ff:ff:ff:ff:ff
    inet 10.0.12.10/24 brd 10.0.12.255 scope global eth0
       valid_lft forever preferred_lft forever
"""

NETSTAT_OUTPUT = """Active Internet connections (only servers)
Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name
tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN      915/sshd
tcp        0      0 0.0.0.0:80              0.0.0.0:*               LISTEN      1023/nginx: master
tcp        0      0 0.0.0.0:443             0.0.0.0:*               LISTEN      1023/nginx: master
tcp        0      0 127.0.0.1:3306          0.0.0.0:*               LISTEN      961/mysqld
tcp6       0      0 :::22                   :::*                    LISTEN      915/sshd
"""

DF_OUTPUT = """Filesystem      Size  Used Avail Use% Mounted on
tmpfs           393M  1.2M  392M   1% /run
/dev/sda1        78G   31G   44G  42% /
tmpfs           2.0G     0  2.0G   0% /dev/shm
/dev/sda15      105M  6.1M   99M   6% /boot/efi
tmpfs           393M  4.0K  393M   1% /run/user/0
"""

FREE_OUTPUT = """               total        used        free      shared  buff/cache   available
Mem:            3921        1874         312          14        1734        1781
Swap:           2047         128        1919
"""

LONG_LISTING_DETAILS = {
    ".bash_history": ("-rw-------", "1.2K"), ".bashrc": ("-rw-r--r--", "3106"), ".env": ("-rw-------", "214"),
    ".profile": ("-rw-r--r--", "161"), ".ssh": ("drwx------", "4096"), "backup.sh": ("-rwxr-xr-x", "612"),
    "notes.txt": ("-rw-r--r--", "143"),
}


class FakeShell:
    """Emulates an interactive Ubuntu bash session for a single SSH channel."""

    def __init__(self, channel, server):
        self.channel = channel
        self.server = server
        self.cwd = HOME_DIR
        self.history = []
        self.decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        self.newline = "\r\n" if server.pty_requested else "\n"

    # ---- I/O helpers --------------------------------------------------------

    @property
    def prompt(self):
        location = "~" if self.cwd == HOME_DIR else self.cwd
        return f"{self.server.username}@{HOSTNAME}:{location}# "

    def send(self, text):
        try:
            self.channel.sendall(text.replace("\r\n", "\n").replace("\n", self.newline).encode("utf-8"))
        except (OSError, EOFError, paramiko.SSHException):
            pass

    # ---- session modes ------------------------------------------------------

    def run_exec(self, command):
        self.log_command(command)
        output, exit_code = self.execute(command)
        self.send(output)
        try:
            self.channel.send_exit_status(exit_code)
        except (OSError, EOFError, paramiko.SSHException):
            pass

    def run_interactive(self):
        self.send(self.motd())
        self.send(self.prompt)
        self.channel.settimeout(IDLE_TIMEOUT)

        buffer = []
        last_was_cr = False
        in_escape = False

        while True:
            try:
                data = self.channel.recv(1024)
            except socket.timeout:
                self.send("\r\ntimed out waiting for input: auto-logout\r\n")
                return
            except (OSError, EOFError, paramiko.SSHException):
                return
            if not data:
                return

            for char in self.decoder.decode(data):
                if in_escape:
                    # Swallow ANSI escape sequences such as arrow keys (ESC [ A).
                    if char.isalpha() or char == "~":
                        in_escape = False
                    continue
                if char == ESCAPE:
                    in_escape = True
                    continue

                if char == "\n" and last_was_cr:
                    last_was_cr = False
                    continue
                last_was_cr = char == "\r"

                if char in ("\r", "\n"):
                    self.send("\r\n")
                    line = "".join(buffer).strip()
                    buffer.clear()
                    if line and not self.handle_line(line):
                        return
                    self.send(self.prompt)
                elif char in BACKSPACE_CHARS:
                    if buffer:
                        buffer.pop()
                        self.send("\b \b")
                elif char == CTRL_C:
                    buffer.clear()
                    self.send("^C\r\n" + self.prompt)
                elif char == CTRL_D:
                    if not buffer:
                        self.send("logout\r\n")
                        return
                elif char == CTRL_L:
                    self.send(CLEAR_SCREEN + self.prompt + "".join(buffer))
                elif char == CTRL_U:
                    self.send("\b \b" * len(buffer))
                    buffer.clear()
                elif char == "\t":
                    continue
                elif char.isprintable() and len(buffer) < MAX_LINE_CHARS:
                    buffer.append(char)
                    self.send(char)

    def handle_line(self, line):
        """Process one interactive command line. Returns False when the session should end."""
        self.history.append(line)
        self.log_command(line)
        if line.split()[0] in ("exit", "logout"):
            self.send("logout\r\n")
            return False
        output, _ = self.execute(line)
        if output:
            self.send(output)
        return True

    def log_command(self, command):
        record_event(
            source_ip=self.server.source_ip,
            source_port=self.server.source_port,
            endpoint_or_cmd=command,
            payload=command,
            user_agent=self.server.client_version,
        )

    def motd(self):
        now = datetime.now()
        last_login = (now - timedelta(hours=3, minutes=17)).strftime("%a %b %d %H:%M:%S %Y")
        return (
            "Welcome to Ubuntu 22.04.3 LTS (GNU/Linux 5.15.0-91-generic x86_64)\n\n"
            " * Documentation:  https://help.ubuntu.com\n"
            " * Management:     https://landscape.canonical.com\n"
            " * Support:        https://ubuntu.com/advantage\n\n"
            f"  System information as of {now.strftime('%a %b %d %H:%M:%S UTC %Y')}\n\n"
            "  System load:  0.08               Processes:             134\n"
            "  Usage of /:   41.6% of 77.35GB   Users logged in:       1\n"
            "  Memory usage: 47%                IPv4 address for eth0: 10.0.12.10\n"
            "  Swap usage:   6%\n\n"
            "3 updates can be applied immediately.\n"
            "To see these additional updates run: apt list --upgradable\n\n"
            f"Last login: {last_login} from 10.0.12.44\n"
        )

    # ---- command emulation --------------------------------------------------

    def execute(self, line):
        """Run a full command line (supports ;, &&, || and simple pipes). Returns (output, exit_code)."""
        outputs = []
        exit_code = 0
        for segment in self.split_chain(line):
            stages = [stage.strip() for stage in segment.split("|") if stage.strip()]
            if not stages:
                continue
            output, exit_code = self.run_command(stages[0])
            for stage in stages[1:]:
                output = self.apply_filter(stage, output)
            outputs.append(output)
        return "".join(outputs), exit_code

    @staticmethod
    def split_chain(line):
        for separator in ("&&", "||"):
            line = line.replace(separator, ";")
        return [part.strip() for part in line.split(";") if part.strip()]

    @staticmethod
    def apply_filter(stage, output):
        args = FakeShell.tokenize(stage)
        if not args:
            return output
        lines = output.splitlines(keepends=True)
        name = args[0]
        if name == "grep" and len(args) > 1:
            pattern = [arg for arg in args[1:] if not arg.startswith("-")]
            needle = pattern[0] if pattern else ""
            ignore_case = any(arg.startswith("-") and "i" in arg for arg in args[1:])
            if ignore_case:
                return "".join(line for line in lines if needle.lower() in line.lower())
            return "".join(line for line in lines if needle in line)
        if name in ("head", "tail"):
            count = 10
            for arg in args[1:]:
                if arg.lstrip("-").isdigit():
                    count = int(arg.lstrip("-"))
            return "".join(lines[:count] if name == "head" else lines[-count:])
        if name == "wc" and "-l" in args:
            return f"{len(lines)}\n"
        return output

    @staticmethod
    def tokenize(command):
        try:
            return shlex.split(command)
        except ValueError:
            return command.split()

    def resolve_path(self, path):
        if not path or path == "~":
            return HOME_DIR
        if path.startswith("~/"):
            path = HOME_DIR + path[1:]
        if not path.startswith("/"):
            path = f"{self.cwd.rstrip('/')}/{path}"
        parts = []
        for part in path.split("/"):
            if part in ("", "."):
                continue
            if part == "..":
                if parts:
                    parts.pop()
            else:
                parts.append(part)
        return "/" + "/".join(parts)

    def run_command(self, command):
        # Output redirection is accepted silently, like a successful write.
        if ">" in command:
            command = command.split(">", 1)[0].strip()
            self.run_command(command)
            return "", 0

        args = self.tokenize(command)
        if not args:
            return "", 0
        while args and args[0] == "sudo":
            args = args[1:]
        if not args:
            return "usage: sudo -h | -K | -k | -V\n", 1

        name, rest = args[0], args[1:]
        handler = getattr(self, f"cmd_{name.replace('-', '_').replace('.', '_')}", None)
        if handler is not None and name.replace("-", "").replace("_", "").isalnum():
            return handler(rest)
        if name in STATIC_OUTPUTS:
            return STATIC_OUTPUTS[name], 0
        return f"-bash: {name}: command not found\n", 127

    def cmd_whoami(self, args):
        return "root\n", 0

    def cmd_id(self, args):
        return "uid=0(root) gid=0(root) groups=0(root)\n", 0

    def cmd_hostname(self, args):
        return f"{HOSTNAME}\n", 0

    def cmd_uname(self, args):
        if not args:
            return "Linux\n", 0
        flags = "".join(arg.lstrip("-") for arg in args)
        if "a" in flags:
            return (
                f"Linux {HOSTNAME} 5.15.0-91-generic #101-Ubuntu SMP Tue Nov 14 13:30:08 UTC 2023 "
                "x86_64 x86_64 x86_64 GNU/Linux\n"
            ), 0
        if "r" in flags:
            return "5.15.0-91-generic\n", 0
        if "m" in flags:
            return "x86_64\n", 0
        return "Linux\n", 0

    def cmd_pwd(self, args):
        return f"{self.cwd}\n", 0

    def cmd_cd(self, args):
        target = self.resolve_path(args[0] if args else HOME_DIR)
        if target in FAKE_DIRS:
            self.cwd = target
            return "", 0
        if target in FAKE_FILES:
            return f"-bash: cd: {args[0]}: Not a directory\n", 1
        return f"-bash: cd: {args[0]}: No such file or directory\n", 1

    def cmd_ls(self, args):
        flags = "".join(arg.lstrip("-") for arg in args if arg.startswith("-"))
        paths = [arg for arg in args if not arg.startswith("-")] or [self.cwd]
        target = self.resolve_path(paths[0])
        if target in FAKE_FILES:
            return f"{paths[0]}\n", 0
        if target not in FAKE_DIRS:
            return f"ls: cannot access '{paths[0]}': No such file or directory\n", 2

        entries = FAKE_DIRS[target]
        if "a" not in flags:
            entries = [entry for entry in entries if not entry.startswith(".")]
        if "l" not in flags:
            return ("  ".join(entries) + "\n") if entries else "", 0

        lines = [f"total {max(len(entries) * 4, 4)}"]
        if "a" in flags:
            lines.append("drwx------  5 root root 4096 Dec 11 09:12 .")
            lines.append("drwxr-xr-x 19 root root 4096 Nov 28 08:41 ..")
        for entry in entries:
            full_path = f"{target.rstrip('/')}/{entry}"
            mode, size = LONG_LISTING_DETAILS.get(
                entry, ("drwxr-xr-x", "4096") if full_path in FAKE_DIRS else ("-rw-r--r--", "1024")
            )
            lines.append(f"{mode}  1 root root {size:>5} Dec 10 22:47 {entry}")
        return "\n".join(lines) + "\n", 0

    def cmd_cat(self, args):
        files = [arg for arg in args if not arg.startswith("-")]
        if not files:
            return "", 0
        output = []
        for name in files:
            path = self.resolve_path(name)
            if path in FAKE_FILES:
                output.append(FAKE_FILES[path])
            elif path in FAKE_DIRS:
                output.append(f"cat: {name}: Is a directory\n")
            else:
                output.append(f"cat: {name}: No such file or directory\n")
        return "".join(output), 0

    cmd_more = cmd_less = cmd_head = cmd_tail = cmd_cat

    def cmd_echo(self, args):
        return " ".join(args) + "\n", 0

    def cmd_history(self, args):
        return "".join(f"{index:>5}  {entry}\n" for index, entry in enumerate(self.history, start=1)), 0

    def cmd_ps(self, args):
        return PS_OUTPUT, 0

    def cmd_ifconfig(self, args):
        return IFCONFIG_OUTPUT, 0

    def cmd_ip(self, args):
        if args and args[0] in ("a", "addr", "address"):
            return IP_ADDR_OUTPUT, 0
        if args and args[0] in ("r", "route"):
            return "default via 10.0.12.1 dev eth0 proto static\n10.0.12.0/24 dev eth0 proto kernel scope link src 10.0.12.10\n", 0
        return "Usage: ip [ OPTIONS ] OBJECT { COMMAND | help }\n", 255

    def cmd_netstat(self, args):
        return NETSTAT_OUTPUT, 0

    cmd_ss = cmd_netstat

    def cmd_df(self, args):
        return DF_OUTPUT, 0

    def cmd_free(self, args):
        return FREE_OUTPUT, 0

    def cmd_uptime(self, args):
        return f" {datetime.now().strftime('%H:%M:%S')} up 13 days,  6:21,  1 user,  load average: 0.08, 0.05, 0.01\n", 0

    def cmd_w(self, args):
        now = datetime.now().strftime("%H:%M:%S")
        return (
            f" {now} up 13 days,  6:21,  1 user,  load average: 0.08, 0.05, 0.01\n"
            "USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT\n"
            f"root     pts/0    {self.server.source_ip:<16} 14:58    0.00s  0.03s  0.00s w\n"
        ), 0

    def cmd_who(self, args):
        return f"root     pts/0        {datetime.now().strftime('%Y-%m-%d %H:%M')} ({self.server.source_ip})\n", 0

    def cmd_date(self, args):
        return datetime.now().strftime("%a %b %d %H:%M:%S UTC %Y") + "\n", 0

    def cmd_wget(self, args):
        urls = [arg for arg in args if not arg.startswith("-")]
        if not urls:
            return "wget: missing URL\nUsage: wget [OPTION]... [URL]...\n", 1
        host = urls[0].split("://", 1)[-1].split("/", 1)[0]
        stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        return (
            f"--{stamp}--  {urls[0]}\n"
            f"Resolving {host} ({host})... failed: Temporary failure in name resolution.\n"
            f"wget: unable to resolve host address '{host}'\n"
        ), 4

    def cmd_curl(self, args):
        urls = [arg for arg in args if not arg.startswith("-")]
        if not urls:
            return "curl: try 'curl --help' or 'curl --manual' for more information\n", 2
        host = urls[-1].split("://", 1)[-1].split("/", 1)[0]
        return f"curl: (6) Could not resolve host: {host}\n", 6

    def cmd_chmod(self, args):
        return ("chmod: missing operand\n", 1) if len(args) < 2 else ("", 0)

    def cmd_rm(self, args):
        return ("rm: missing operand\n", 1) if not args else ("", 0)

    def cmd_mkdir(self, args):
        return ("mkdir: missing operand\n", 1) if not args else ("", 0)

    def cmd_touch(self, args):
        return ("touch: missing file operand\n", 1) if not args else ("", 0)

    def cmd_clear(self, args):
        return CLEAR_SCREEN, 0

    def cmd_python3(self, args):
        if not args:
            return "Python 3.10.12 (main, Nov 20 2023, 15:14:05) [GCC 11.4.0] on linux\n", 0
        return "", 0

    cmd_python = cmd_python3

    def cmd_bash(self, args):
        return "", 0

    cmd_sh = cmd_bash


STATIC_OUTPUTS = {
    "true": "",
    "export": "",
    "unset": "",
    "crontab": "no crontab for root\n",
    "lsb_release": (
        "Distributor ID:\tUbuntu\nDescription:\tUbuntu 22.04.3 LTS\nRelease:\t22.04\nCodename:\tjammy\n"
    ),
    "nproc": "2\n",
    "arch": "x86_64\n",
    "env": f"SHELL=/bin/bash\nPWD={HOME_DIR}\nLOGNAME=root\nHOME={HOME_DIR}\nLANG=C.UTF-8\nUSER=root\n"
           "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n",
    "last": "root     pts/0        10.0.12.44       Fri Dec 11 11:48 - 12:02  (00:14)\n\nwtmp begins Tue Nov 28 08:41:02 2026\n",
}


# --------------------------------------------------------------------------- #
# Connection handling
# --------------------------------------------------------------------------- #

def handle_client(client_socket, address, host_key):
    source_ip, source_port = address[0], address[1]
    transport = None
    try:
        transport = paramiko.Transport(client_socket)
        transport.local_version = SERVER_VERSION
        transport.banner_timeout = BANNER_TIMEOUT
        transport.handshake_timeout = HANDSHAKE_TIMEOUT
        transport.add_server_key(host_key)

        server = HoneypotServer(transport, source_ip, source_port)
        transport.start_server(server=server)
        logger.info("SSH handshake completed with %s:%d (%s)", source_ip, source_port, server.client_version)

        channel = transport.accept(AUTH_TIMEOUT)
        if channel is None:
            logger.info("No session channel opened by %s:%d", source_ip, source_port)
            return
        if not server.session_ready.wait(SESSION_REQUEST_TIMEOUT):
            channel.close()
            return

        shell = FakeShell(channel, server)
        if server.exec_command is not None:
            shell.run_exec(server.exec_command)
        else:
            shell.run_interactive()
        channel.close()
        # Let the client tear down the connection itself, like a real sshd does.
        deadline = time.monotonic() + CLIENT_DISCONNECT_GRACE
        while transport.is_active() and time.monotonic() < deadline:
            time.sleep(0.05)
    except Exception:
        logger.exception("Error while handling SSH client %s:%d", source_ip, source_port)
    finally:
        if transport is not None:
            transport.close()
        else:
            client_socket.close()
        logger.info("Connection closed: %s:%d", source_ip, source_port)


def create_server_socket():
    server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
        # On Windows SO_REUSEADDR lets a second process bind the same port silently.
        server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
    else:
        server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        server_socket.bind((HOST, PORT))
    except OSError as exc:
        server_socket.close()
        logger.error(
            "Cannot bind %s:%d (%s). Another process is probably using the port; "
            "find it with 'netstat -ano | findstr :%d' and stop it.",
            HOST, PORT, exc, PORT,
        )
        sys.exit(1)
    server_socket.listen(LISTEN_BACKLOG)
    # A short accept timeout keeps Ctrl+C responsive on Windows.
    server_socket.settimeout(1.0)
    return server_socket


def main():
    init_db()
    host_key = load_host_key()
    server_socket = create_server_socket()
    logger.info("SSH honeypot listening on %s:%d", HOST, PORT)

    try:
        while True:
            try:
                client_socket, address = server_socket.accept()
            except socket.timeout:
                continue
            logger.info("Incoming connection from %s:%d", address[0], address[1])
            client_socket.settimeout(None)
            client_socket.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            threading.Thread(
                target=handle_client,
                args=(client_socket, address, host_key),
                name=f"ssh-{address[0]}:{address[1]}",
                daemon=True,
            ).start()
    except KeyboardInterrupt:
        logger.info("Shutting down SSH honeypot")
    finally:
        server_socket.close()


if __name__ == "__main__":
    main()
