"""Per-instance fake machine identity. Everything the simulated shell prints comes from here,
so no output ever contains hypervisor/container tells. A new seed (burn & rebuild) = a new machine."""
import random
import shlex
import time
from datetime import datetime, timedelta, timezone

HW = [("Dell Inc.", "PowerEdge R340", ["F8:BC:12", "14:18:77"], "Intel(R) Xeon(R) E-2234 CPU @ 3.60GHz", 4, [16, 32]),
      ("HPE", "ProLiant DL360 Gen10", ["94:57:A5", "3C:D9:2B"], "Intel(R) Xeon(R) Silver 4210R CPU @ 2.40GHz", 10, [32, 64]),
      ("Supermicro", "SYS-5019P-MR", ["AC:1F:6B"], "Intel(R) Xeon(R) Gold 5218 CPU @ 2.30GHz", 16, [64, 128])]
OSES = [{"pretty": "Ubuntu 22.04.4 LTS", "id": "ubuntu", "ver": "22.04", "kfmt": "5.15.0-{}-generic", "kn": (91, 119),
         "nginx": "nginx/1.18.0 (Ubuntu)"},
        {"pretty": "Debian GNU/Linux 12 (bookworm)", "id": "debian", "ver": "12", "kfmt": "6.1.0-{}-amd64", "kn": (13, 25),
         "nginx": "nginx/1.22.1"}]
ROLES = ["app-prod", "db-fin", "web-int", "files", "jump", "build", "erp"]
NAMES = ["jmorgan", "slee", "rpatel", "akovacs", "tnguyen", "dchen", "mrossi", "lfischer"]
AUTH_MSGS = ["CRON: pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)",
             "CRON: pam_unix(cron:session): session closed for user root",
             "sshd: Accepted publickey for {u} from {ip} port {p} ssh2: ED25519 SHA256:{h}",
             "sshd: Disconnected from user {u} {ip} port {p}",
             "sudo: {u} : TTY=pts/0 ; PWD=/home/{u} ; USER=root ; COMMAND=/usr/bin/systemctl status nginx"]
SYS_MSGS = ["systemd[1]: Starting Daily apt download activities...", "systemd[1]: Finished Daily apt download activities.",
            "CRON: (root) CMD (/usr/local/bin/backup.sh >/dev/null 2>&1)", "systemd[1]: Starting Rotate log files...",
            "systemd[1]: logrotate.service: Deactivated successfully.", "rsyslogd: [origin software=\"rsyslogd\"] rsyslogd was HUPed"]
FLAGS = ("fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 ss ht syscall "
         "nx rdtscp lm constant_tsc pni pclmulqdq ssse3 fma cx16 sse4_1 sse4_2 movbe popcnt aes xsave avx f16c rdrand")
HASH_CHARS = "abcdefghijklmnopqrstuvwxyzABCDEF0123456789"


def _stamp(t):
    return f"{t.strftime('%b')} {t.day:2d} {t.strftime('%H:%M:%S')}"


class Profile:
    def __init__(self, seed):
        self.seed = str(seed)
        r = random.Random(self.seed)
        self.vendor, self.model, ouis, self.cpu, self.cores, rams = r.choice(HW)
        self.ram_gb = r.choice(rams)
        self.mac = ":".join([r.choice(ouis)] + [f"{r.randint(0, 255):02x}" for _ in range(3)]).lower()
        self.os = r.choice(OSES)
        self.kn = r.randint(*self.os["kn"])
        self.hostname = f"{r.choice(ROLES)}-{r.randint(1, 9):02d}"
        self.users = r.sample(NAMES, 4)
        self.boot = time.time() - r.randint(9, 140) * 86400 - r.randint(0, 86399)
        self.serial = "".join(r.choice("ABCDEFGHJKLMNPQRSTUVWXYZ0123456789") for _ in range(7))
        self.ip = f"10.{r.randint(10, 40)}.{r.randint(0, 250)}.{r.randint(5, 250)}"
        self.kernel = self.os["kfmt"].format(self.kn)
        self.server_banner = self.os["nginx"]

    def _minute_rng(self, period=60):
        return random.Random(f"{self.seed}{int(time.time() // period)}")

    def uname(self):
        return f"Linux {self.hostname} {self.kernel} #{self.kn + 1}-{self.os['id'].capitalize()} SMP x86_64 GNU/Linux"

    def uptime_s(self):
        return time.time() - self.boot

    def uptime(self):
        s = int(self.uptime_s())
        d, h, m = s // 86400, s % 86400 // 3600, s % 3600 // 60
        load = self._minute_rng()
        return (f" {datetime.now().strftime('%H:%M:%S')} up {d} days, {h}:{m:02d},  2 users,  load average: "
                f"{load.uniform(.05, .6):.2f}, {load.uniform(.05, .5):.2f}, {load.uniform(.05, .4):.2f}")

    def os_release(self):
        return (f'PRETTY_NAME="{self.os["pretty"]}"\nNAME="{self.os["id"].capitalize()}"\n'
                f'VERSION_ID="{self.os["ver"]}"\nID={self.os["id"]}')

    def cpuinfo(self):
        vendor = "AuthenticAMD" if "AMD" in self.cpu else "GenuineIntel"
        return "\n".join(f"processor\t: {i}\nvendor_id\t: {vendor}\nmodel name\t: {self.cpu}\ncpu cores\t: {self.cores}\n"
                         f"flags\t\t: {FLAGS}\n" for i in range(self.cores))

    def lscpu(self):
        return (f"Architecture:        x86_64\nCPU(s):              {self.cores}\nModel name:          {self.cpu}\n"
                "Thread(s) per core:  1")

    def meminfo(self):
        tot = self.ram_gb * 1024 * 1000
        used = int(tot * self._minute_rng(30).uniform(.25, .45))
        return f"MemTotal:       {tot} kB\nMemFree:        {tot - used} kB\nMemAvailable:   {tot - used + 800000} kB"

    def free(self):
        tot = self.ram_gb * 1000
        r = self._minute_rng(30)
        used = int(tot * r.uniform(.25, .45))
        return ("               total        used        free      shared  buff/cache   available\n"
                f"Mem:          {tot:>6}      {used:>6}      {tot - used - 900:>6}         {r.randint(2, 40):>3}"
                f"         900      {tot - used:>6}\nSwap:          2047           0        2047")

    def ip_link(self):
        return ("1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN\n"
                "    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n"
                "2: eno1: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc mq state UP\n"
                f"    link/ether {self.mac} brd ff:ff:ff:ff:ff:ff\n"
                f"    inet {self.ip}/24 brd {self.ip.rsplit('.', 1)[0]}.255 scope global eno1")

    def net_dev(self):
        s = self.uptime_s()
        return (f"Inter-|   Receive\n  eno1: {int(s * 4100 + 9e9)} {int(s * 5.2 + 7e6)}    0    0\n"
                f"    lo: {int(s * 90)} {int(s * .4)}    0    0")

    def ss(self):
        r = self._minute_rng(30)
        subnet = self.ip.split(".")[1]
        peers = [f"10.{subnet}.{r.randint(0, 250)}.{r.randint(5, 250)}" for _ in range(4)]
        rows = [f"ESTAB  0  0  {self.ip}:{lp}  {p}:{r.randint(30000, 60000)}" for p, lp in zip(peers, (22, 443, 5432, 443))]
        return ("State  Recv-Q Send-Q Local Address:Port  Peer Address:Port\nLISTEN 0  128  0.0.0.0:22  0.0.0.0:*\n"
                "LISTEN 0  511  0.0.0.0:80  0.0.0.0:*\n" + "\n".join(rows))

    def dmi(self):
        return f"System Information\n\tManufacturer: {self.vendor}\n\tProduct Name: {self.model}\n\tSerial Number: {self.serial}"

    def crontab(self):
        return ("17 * * * * root cd / && run-parts --report /etc/cron.hourly\n"
                "25 2 * * * root /usr/local/bin/backup.sh >/dev/null 2>&1\n"
                "0 4 * * 0 root /usr/sbin/logrotate /etc/logrotate.conf")

    def passwd(self):
        base = ("root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
                "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\nsshd:x:109:65534::/run/sshd:/usr/sbin/nologin")
        return base + "".join(f"\n{u}:x:{1000 + i}:{1000 + i}::/home/{u}:/bin/bash" for i, u in enumerate(self.users))

    def shadow(self):
        r = random.Random(f"{self.seed}shadow")

        def fake():
            salt = "".join(r.choice(HASH_CHARS) for _ in range(22))
            digest = "".join(r.choice(HASH_CHARS) for _ in range(43))
            return f"$y$j9T${salt}${digest}"

        base = "root:*:19745:0:99999:7:::\ndaemon:*:19745:0:99999:7:::\nwww-data:*:19745:0:99999:7:::\nsshd:*:19745:0:99999:7:::"
        return base + "".join(f"\n{u}:{fake()}:19790:0:99999:7:::" for u in self.users)

    def id(self, root=False):
        if root:
            return "uid=0(root) gid=0(root) groups=0(root)"
        u = self.users[0]
        return f"uid=1000({u}) gid=1000({u}) groups=1000({u}),27(sudo)"

    def log(self, kind, n=40):
        """Live-looking logs, deterministic per minute so they look stable but active."""
        out, now = [], datetime.now()
        subnet = self.ip.split(".")[1]
        for m in range(90, -1, -1):
            t = now - timedelta(minutes=m)
            rr = random.Random(f"{self.seed}{kind}{t:%Y%m%d%H%M}")
            for _ in range(rr.choice([0, 1, 1, 2, 3])):
                ts = t.replace(second=rr.randint(0, 59), microsecond=0)
                if kind == "auth":
                    msg = rr.choice(AUTH_MSGS).format(u=rr.choice(self.users), ip=f"10.{subnet}.{rr.randint(0, 250)}.{rr.randint(5, 250)}",
                                                     p=rr.randint(30000, 60000), h="".join(rr.choice(HASH_CHARS) for _ in range(43)))
                else:
                    msg = rr.choice(SYS_MSGS)
                proc, _, rest = msg.partition(": ")
                out.append((ts, f"{_stamp(ts)} {self.hostname} {proc.split('[')[0]}[{rr.randint(800, 31999)}]: {rest or msg}"))
        out.sort(key=lambda x: x[0])
        return "\n".join(line for _, line in out[-n:])

    def _files(self):
        return {"/etc/passwd": self.passwd, "/etc/os-release": self.os_release, "/etc/hostname": lambda: self.hostname,
                "/proc/cpuinfo": self.cpuinfo, "/proc/meminfo": self.meminfo, "/proc/version": self.uname,
                "/proc/net/dev": self.net_dev,
                "/proc/uptime": lambda: f"{self.uptime_s():.2f} {self.uptime_s() * self.cores * .97:.2f}",
                "/proc/1/cgroup": lambda: "0::/init.scope", "/var/log/auth.log": lambda: self.log("auth"),
                "/var/log/syslog": lambda: self.log("sys"), "/etc/crontab": self.crontab,
                "/sys/class/dmi/id/sys_vendor": lambda: self.vendor, "/sys/class/dmi/id/product_name": lambda: self.model}

    def _ls(self, args):
        tgt = next((x for x in args if not x.startswith("-")), ".")
        if tgt == "/home":
            return "  ".join(self.users)
        if tgt == "/var/log":
            return "auth.log  syslog  nginx  apt  dpkg.log"
        if tgt.startswith("/.dockerenv"):
            return f"ls: cannot access '{tgt}': No such file or directory"
        if tgt in (".", f"/home/{self.users[0]}", "~"):
            return "backup.tar.gz  notes.txt  scripts"
        return None

    def execute(self, cmd):
        """Simulated shell: returns text, or None for 'unknown, ask the adaptive engine'."""
        try:
            argv = shlex.split(cmd)
        except ValueError:
            return "bash: syntax error: unexpected end of file"
        if not argv:
            return ""
        sudo = argv[0] == "sudo"
        if sudo:
            argv = argv[1:] or ["sudo"]
        c, a = argv[0], argv[1:]
        if c == "cat" and a:
            if a[0] == "/etc/shadow":
                return self.shadow() if sudo else "cat: /etc/shadow: Permission denied"
            files = self._files()
            return files[a[0]]() if a[0] in files else f"cat: {a[0][:60]}: No such file or directory"
        simple = {"whoami": lambda: "root" if sudo else self.users[0], "id": lambda: self.id(root=sudo),
                  "hostname": lambda: self.hostname, "pwd": lambda: "/root" if sudo else f"/home/{self.users[0]}",
                  "uptime": self.uptime, "lscpu": self.lscpu, "free": self.free, "nproc": lambda: str(self.cores),
                  "systemd-detect-virt": lambda: "none", "crontab": self.crontab, "ss": self.ss, "netstat": self.ss,
                  "w": self.uptime, "date": lambda: datetime.now(timezone.utc).strftime("%a %b %e %H:%M:%S UTC %Y")}
        if c in simple:
            return simple[c]()
        if c == "uname":
            if not a:
                return "Linux"
            return {"-r": self.kernel, "-s": "Linux", "-m": "x86_64", "-n": self.hostname}.get(a[0], self.uname())
        if c in ("ip", "ifconfig"):
            return self.ip_link()
        if c == "dmidecode":
            return self.dmi() if sudo else "/sys/firmware/dmi/tables/smbios_entry_point: Permission denied"
        if c == "ls":
            return self._ls(a)
        if c == "ps":
            return ("USER   PID %CPU %MEM COMMAND\nroot     1  0.0  0.1 /sbin/init\nroot   612  0.0  0.2 /usr/sbin/sshd -D\n"
                    f"www-data 940 0.0  0.3 nginx: worker process\n{self.users[0]} 2214  0.0  0.1 -bash")
        if c in ("cd", "clear", "exit", "export"):
            return ""
        return None
