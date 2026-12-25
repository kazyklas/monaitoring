"""What the system log says about crashes: of the computer, of programs, of kernel and hardware.

Only the rules and the reading of single lines, no I/O. `detectors/crashes.py` uses them, and
the journal detector asks `is_reported_line`, so both leave out and report the same lines.

Each line is only believed from who really writes it: the kernel (`_TRANSPORT=kernel`),
process 1 (`_PID=1`) and systemd-coredump (`_SYSTEMD_UNIT`, which journald sets). The
`MESSAGE_ID`s are fixed numbers that any program can write, so they alone prove nothing.
"""

from __future__ import annotations

import re
import signal
from dataclasses import dataclass
from datetime import timedelta

from .models import Severity

# -- the computer -------------------------------------------------------------------------

JOURNAL_STOPPED = "d93fb3c9c24d451a97cea615ce59c00b"  # also at the start of every boot
SHUTDOWN_STARTED = "98268866d1d54a499c4e98921d93bc40"  # systemd-logind, not always written
SLEEP_STARTED = "6bbd95ee977941e497c48be27c254128"
SLEEP_ENDED = "8811e6df2a8e40f58a94cea26f8ebf14"
_SLEEP_UNITS = (
    "systemd-suspend.service",
    "systemd-hibernate.service",
    "systemd-hybrid-sleep.service",
    "systemd-suspend-then-hibernate.service",
)
BOOT_FIELDS = ("MESSAGE_ID", "_PID", "UNIT", "_TRANSPORT", "_SYSTEMD_UNIT")
RESTART_SUBJECT = "computer"
RESTART_KEY = f"crashes:{RESTART_SUBJECT}"


# Signs of a shutdown that may come long before the end of the log: asked for where the
# newest entries show none. Containers that take minutes to stop write thousands of lines.
SHUTDOWN_SIGNS = (
    "_PID=1", "UNIT=shutdown.target", "+",
    f"MESSAGE_ID={SHUTDOWN_STARTED}", "_SYSTEMD_UNIT=systemd-logind.service", "+",
    "_PID=1", "UNIT=multi-user.target", "JOB_TYPE=stop",
)  # fmt: skip
SIGN_AGE = timedelta(minutes=15)


def how_it_ended(entries: list[dict[str, str]]) -> str:
    """ "shutdown", "asleep" or "crash": from the newest entries of a boot, oldest first.
    One sign of a shutdown is enough, because a `/var` of its own is unmounted before the
    end, and the log on it stops early."""
    if not entries:
        return "crash"
    last = entries[-1]
    if last.get("MESSAGE_ID") == JOURNAL_STOPPED and last.get("_TRANSPORT") == "driver":
        return "shutdown"
    asleep = False
    for entry in entries:
        ident, unit = entry.get("MESSAGE_ID"), entry.get("_SYSTEMD_UNIT", "")
        if entry.get("_PID") == "1" and entry.get("UNIT") == "shutdown.target":
            return "shutdown"
        if ident == SHUTDOWN_STARTED and unit == "systemd-logind.service":
            return "shutdown"
        if ident == SLEEP_STARTED and unit in _SLEEP_UNITS:
            asleep = True
        elif ident == SLEEP_ENDED and unit in _SLEEP_UNITS:
            asleep = False
    return "asleep" if asleep else "crash"


# -- programs -----------------------------------------------------------------------------

UNIT_EXITED = "98e322203f7a4ed290d09fe03c09fe15"  # "Main process exited", by process 1
COREDUMP = "fc2e22bc6ee647b6b90729ab34a250b1"
PROGRAM_MATCHES = ("_PID=1", f"MESSAGE_ID={UNIT_EXITED}", "+", f"MESSAGE_ID={COREDUMP}")
# Never more: a core dump entry also holds the environment and the command line of the
# program, with passwords and tokens in them.
PROGRAM_FIELDS = (
    "MESSAGE_ID",
    "_PID",
    "_SYSTEMD_UNIT",
    "UNIT",
    "EXIT_CODE",
    "EXIT_STATUS",
    "COREDUMP_UNIT",
    "COREDUMP_USER_UNIT",
    "COREDUMP_COMM",
    "COREDUMP_SIGNAL_NAME",
    "COREDUMP_TIMESTAMP",
)
# ILL, TRAP, ABRT, BUS, FPE, SEGV, SYS: what a program gets for its own mistake.
CRASH_SIGNALS = frozenset({4, 5, 6, 7, 8, 11, 31})
_CONTAINER_SCOPE = re.compile(r"(?:libpod|docker|crio|cri-containerd)-([0-9a-f]{64})\.scope")
_USER_MANAGER = re.compile(r"user@(\d{1,10})\.service")
_SESSION = re.compile(r"session-.{1,64}\.scope")


@dataclass(frozen=True)
class Crash:
    source: str  # "dump" (systemd-coredump) or "exit" (process 1)
    at: int  # when the program crashed, microseconds
    signal: str  # "SIGSEGV"
    unit: str = ""  # the service of the system
    program: str = ""  # its name, "" if only the service is known
    user: str = ""  # a person's program: the user id, or "?"
    container: str = ""  # the id


def _signal_name(number: int) -> str:
    try:
        return signal.Signals(number).name
    except ValueError:
        return f"signal {number}"


def parse_crash(entry: dict[str, str]) -> Crash | None:
    ident = entry.get("MESSAGE_ID")
    written = _int(entry.get("ts", ""))
    if ident == UNIT_EXITED and entry.get("_PID") == "1":
        unit, code = entry.get("UNIT", ""), entry.get("EXIT_CODE")
        number = _int(entry.get("EXIT_STATUS", ""))
        if not unit.endswith(".service") or code not in ("dumped", "killed"):
            return None
        if code == "killed" and number not in CRASH_SIGNALS:
            return None
        return Crash("exit", written, _signal_name(number), unit=unit)
    if ident != COREDUMP or not entry.get("_SYSTEMD_UNIT", "").startswith("systemd-coredump@"):
        return None
    unit = entry.get("COREDUMP_UNIT", "")
    program = entry.get("COREDUMP_COMM", "") or "unknown program"
    name = entry.get("COREDUMP_SIGNAL_NAME", "") or "a signal"
    at = _int(entry.get("COREDUMP_TIMESTAMP", "")) or written
    manager = _USER_MANAGER.fullmatch(unit)
    # A rootless container is a scope of the user's service manager.
    scope = entry.get("COREDUMP_USER_UNIT", "") if manager else unit
    if found := _CONTAINER_SCOPE.fullmatch(scope):
        return Crash("dump", at, name, program=program, container=found[1])
    if manager or _SESSION.fullmatch(unit) or entry.get("COREDUMP_USER_UNIT"):
        return Crash("dump", at, name, program=program, user=manager[1] if manager else "?")
    service = unit if unit.endswith(".service") else ""
    return Crash("dump", at, name, unit=service, program=program)


def _int(text: str) -> int:
    return int(text) if text.isascii() and text.isdigit() and len(text) < 20 else 0


# -- kernel and hardware ------------------------------------------------------------------


@dataclass(frozen=True)
class Rule:
    name: str  # as in `detectors.crashes.ignore`
    patterns: tuple[re.Pattern[str], ...]  # group 1, if there is one, names the thing
    subject: str  # "{}" takes that name
    severity: Severity
    what: str
    advice: str


def _rule(
    name: str, subject: str, severity: Severity, what: str, advice: str, *patterns: str
) -> Rule:
    return Rule(name, tuple(map(re.compile, patterns)), subject, severity, what, advice)


# A drive, a partition of one, or what is built on it. Not a CD (sr0), a loop or a floppy
# device: a scratched disc is no dying drive.
_DISK = r"((?:s|v|xv|h)d[a-z]+\d*|(?:nvme\d+n|mmcblk)\d+(?:p\d+)?|dm-\d+|md\d+)"
# No pattern starts at the start of the line: the kernel puts "watchdog: ", "rcu: ",
# "{1}" and the like before it.
KERNEL_RULES = (
    _rule(
        "hung-task",
        "program {}",
        Severity.MINOR,
        "was blocked and did not react for a long time",
        "A slow or broken drive often does this: see journalctl -k.",
        r"INFO: task (.{1,64}?):\d+ blocked for more than \d+ seconds\.",
    ),
    _rule(
        "lockup",
        "processor",
        Severity.MAJOR,
        "was stuck for a while",
        "Sleep or a paused virtual machine also do this. If it repeats, see journalctl -k.",
        r"BUG: soft lockup - CPU#\d+ stuck for \d+s!",
        r"Watchdog detected hard LOCKUP on cpu \d+",
        r"INFO: \S+ self-detected stall on CPU",
        r"INFO: \S+ detected (?:expedited )?stalls on CPUs/tasks:",
    ),
    _rule(
        "oops",
        "kernel",
        Severity.MAJOR,
        "hit an internal error",
        "The computer may act oddly until it is restarted: see journalctl -k.",
        r"BUG: unable to handle ",
        r"kernel BUG at ",
        # "Oops: 0002 [#1]", "divide error: 0000 [#1]", ARM's "...: 00000000f2000800 [#1]".
        r": [0-9a-f]{4,16} \[#\d+\]",
        r"Unable to handle kernel ",
    ),
    _rule(
        "pcie",
        "PCIe device {}",
        Severity.MINOR,
        "had an error that could not be repaired",
        "Check that the card sits well, and see lspci.",
        r"(?<!\S)(\S{1,32}): (?:AER: )?PCIe Bus Error: severity=Uncorrect",
    ),
    _rule(
        "network-card",
        "network card {}",
        Severity.MINOR,
        "stopped sending and was reset",
        "If it repeats, check the cable, the driver and the firmware.",
        r"NETDEV WATCHDOG: (?<!\S)(\S{1,32}) \(\S+\): transmit queue \d+ timed out",
        r"(?<!\S)(\S{1,32}): NETDEV WATCHDOG: CPU: \d+: transmit queue \d+ timed out",
        r"(?<!\S)(\S{1,32}): Detected Hardware Unit Hang",
        r"(?<!\S)(\S{1,32}): Reset adapter",
    ),
    _rule(
        "drive-timeout",
        "drive {}",
        Severity.MINOR,
        "failed a command or did not answer in time",
        "Check its cable and its health with smartctl.",
        r"(ata\d+)(?:\.\d+)?: failed command: ",
        r"nvme (nvme\d+): I/O (?:tag )?\d+ .*timeout, ",
    ),
    _rule(
        "drive-io",
        "drive {}",
        Severity.MAJOR,
        "could not read or write a sector",
        "Check that your backup is current, and the health of the drive (smartctl -a /dev/{}).",
        rf"(?:I/O|critical medium) error, dev {_DISK},",
        rf"Buffer I/O error on dev(?:ice)? {_DISK},",
        rf"EXT4-fs (?:warning )?\((?:device )?{_DISK}\): .{{0,200}}?I/O error",
        rf"JBD2: (?:previous )?I/O error .{{0,80}}?for {_DISK}-\d",
        r"(nvme\d+n\d+): I/O Cmd\(.{0,100}?I/O Error",
    ),
    _rule(
        "power-supply",
        "power supply",
        Severity.MAJOR,
        "is too weak, the voltage fell too low",
        "This crashes a Raspberry Pi and breaks SD cards. Use its original power supply and a "
        "short cable.",
        r"\bhwmon\d+: Undervoltage detected!",
        r"Under-voltage detected! \(0x[0-9a-f]+\)",  # its own kernels up to 4.19
    ),
)
_HARDWARE = re.compile(r"\[Hardware Error\]: ")
HARDWARE_SUBJECT = "processor and memory"
# The kernel's own record of a machine check: the last word is the status register of the
# processor. Bit 61 says that the error was not repaired.
_MCE = re.compile(r"Machine Check(?: Exception)?: [0-9a-f]+ Bank \d+: ([0-9a-f]{1,16})")
_MCE_UNCORRECTED = 1 << 61
# AMD's decoder, and the lines the kernel writes when it takes memory away.
_NOT_REPAIRED = re.compile(
    r"_STATUS\[[^|\]]{0,20}\|UE\||Uncorrected, software|System Fatal error"
    r"|Uncorrected hardware memory error in user-access"
    r"|Memory failure: 0x[0-9a-f]+: (?:recovery action for|Sending SIGBUS)"
)
_REPAIRED = re.compile(
    r"_STATUS\[[^|\]]{0,20}\|CE\||Corrected error, no action required"
    r"|Deferred error, no action required"
)
_MEMORY_FAILURE = re.compile(r"Uncorrected hardware memory error in user-access|Memory failure: 0x")
# A report of the firmware (APEI): many lines that start with the same number.
_REPORT = re.compile(r"\{(\d{1,10})\}\[Hardware Error\]: ")
_REPORT_SEVERITY = re.compile(r"event severity: (\w+)")
_REPORT_SECTION = re.compile(r"section_type: (.{1,60})")
_REPORT_DEVICE = re.compile(r"device_id: ([0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7])")
# Lines about a normal program, which names itself: not about the kernel.
_PROGRAM = re.compile(
    r"^(?:traps: )?.{1,64}?\[\d+\]:? (?:segfault at|general protection|trap )"
    r"|Killed process \d+ \("
)
# Said on purpose by no rule: repaired PCIe errors (some boards write thousands) with the lines
# that go with them, the second line of a blocked task, devices that are no drive, and an NVMe
# drive that does not know a command, for example of smartctl.
_NOT_NEWS = re.compile(
    r"PCIe Bus Error: severity=Correct|  device \[[0-9a-f:]+\] error status/mask="
    r"|^\S+ [0-9a-f:.]+: +\[ ?\d+\] \w|Error of this Agent is reported first"
    r"|/proc/sys/kernel/hung_task_timeout_secs"
    r"|error, dev (?:sr|loop|fd|zram|ram)\d+,|I/O error on dev(?:ice)? (?:sr|loop|fd|zram|ram)\d+,"
    r"|nvme\d+: Admin Cmd\("
)
KERNEL_GREP = (
    r"blocked for more than|soft lockup|hard LOCKUP|self-detected stall|detected stalls on"
    r"|expedited stalls on"
    r"|BUG: unable to handle|kernel BUG at |: [0-9a-f]{4,16} \[#[0-9]+\]"
    r"|Unable to handle kernel |Hardware Error|PCIe Bus Error: severity=Uncorrect"
    r"|NETDEV WATCHDOG|Detected Hardware Unit Hang|Reset adapter|failed command: "
    r"|nvme nvme[0-9]+: I/O "
    r"|Uncorrected hardware memory error|Memory failure: 0x"
    r"|Under-?voltage detected!"
    r"|I/O error|critical medium error, dev |I/O Cmd\("
)
RULE_NAMES = ("restart", "coredump", "hardware", *(r.name for r in KERNEL_RULES))
DRIVE_RULES = ("drive-io", "drive-timeout")
# A drive, a partition, a port or an array, anywhere in a line: "ata3.00: ...", "XFS (sdc1): ...".
_DEVICE = re.compile(
    r"(?<![\w.-])(ata\d+|(?:s|v|xv|h)d[a-z]{1,3}\d*|nvme\d+(?:n\d+(?:p\d+)?)?"
    r"|mmcblk\d+(?:p\d+)?|dm-\d+|md\d+)(?![A-Za-z])"
)


@dataclass(frozen=True)
class KernelLine:
    rule: str
    subject: str
    severity: Severity
    what: str = ""
    advice: str = ""
    repaired: bool | None = None  # of `hardware`; None: the line does not say
    name: str = ""  # the bare name of the thing: "eth0"


def parse_kernel(message: str) -> KernelLine | None:
    """What a line of the kernel reports. The caller checks that the kernel wrote it."""
    message = message[:600]
    if _PROGRAM.search(message):
        return None
    if _HARDWARE.search(message) or _MEMORY_FAILURE.search(message):
        return _hardware(_repaired(message))
    for rule in KERNEL_RULES:
        for pattern in rule.patterns:
            if found := pattern.search(message):
                name = found[1].rstrip(":") if found.lastindex else ""
                subject = rule.subject.format(name)
                return KernelLine(
                    rule.name, subject, rule.severity, rule.what, rule.advice, name=name
                )
    return None


def _hardware(repaired: bool | None) -> KernelLine:
    severity = Severity.MAJOR if repaired is False else Severity.INFO
    return KernelLine("hardware", HARDWARE_SUBJECT, severity, repaired=repaired)


def _repaired(message: str) -> bool | None:
    if found := _MCE.search(message):
        return not int(found[1], 16) & _MCE_UNCORRECTED
    if _NOT_REPAIRED.search(message):
        return False
    return True if _REPAIRED.search(message) else None


def report_number(message: str) -> str:
    """The number of the firmware's report that a line belongs to, or ""."""
    found = _REPORT.search(message[:600])
    return found[1] if found else ""


def parse_report(messages: list[str]) -> KernelLine | None:
    """What one report of the firmware says, from all its lines. A report about PCIe devices
    only is one of the `pcie` rule, and a repaired one of those is nothing."""
    severity, device, sections = "", "", []
    for message in messages:
        message = message[:600]
        if found := _REPORT_SEVERITY.search(message):
            severity = found[1]
        if found := _REPORT_SECTION.search(message):
            sections.append(found[1])
        if found := _REPORT_DEVICE.search(message):
            device = device or found[1]
    bad = severity in ("recoverable", "fatal")
    if sections and all(s.startswith("PCIe") for s in sections):
        if severity == "corrected":
            return None
        if bad:
            rule = next(r for r in KERNEL_RULES if r.name == "pcie")
            name = device or "unknown"
            subject = rule.subject.format(name)
            return KernelLine("pcie", subject, rule.severity, rule.what, rule.advice, name=name)
    if bad:
        return _hardware(False)
    # Without a section, the rest of the report may still come.
    return _hardware(True if severity == "corrected" and sections else None)


def is_reported_line(entry: dict[str, str]) -> bool:
    """Whether the crashes detector looks after this line of `Journal.entries`."""
    if entry["transport"] == "kernel":
        message = entry["message"][:600]
        return _NOT_NEWS.search(message) is not None or parse_kernel(message) is not None
    return entry.get("message_id") == COREDUMP and entry["unit"].startswith("systemd-coredump@")


def failed_drive(entry: dict[str, str]) -> str:
    """The device in a line that says that a drive did not answer, read or write, or ""."""
    if entry["transport"] != "kernel":
        return ""
    found = parse_kernel(entry["message"])
    return found.name if found is not None and found.rule in DRIVE_RULES else ""


def devices_in(entry: dict[str, str]) -> set[str]:
    """The drives, partitions, ports and arrays that a line of the kernel names."""
    return set(_DEVICE.findall(entry["message"][:300])) if entry["transport"] == "kernel" else set()


def starts_report(entry: dict[str, str]) -> bool:
    """Whether the kernel may write more lines about what this one reports. Not a repaired PCIe
    error: some boards write those all day, and everything else would count as part of one."""
    if entry["transport"] != "kernel":
        return False
    found = parse_kernel(entry["message"])
    # A failed read is one line, again and again: what follows it is not part of it.
    return found is not None and found.rule != "drive-io"
