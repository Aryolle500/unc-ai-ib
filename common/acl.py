"""Разбор и вычисление расширенных списков управления доступом (ACL) в синтаксисе Cisco IOS.

Поддерживаемое подмножество (достаточное для учебной сети):
  interface <имя>                    ip address A.B.C.D M.M.M.M        ip access-group <ACL> in|out
  ip access-list extended <ACL>
    [<seq>] permit|deny ip|tcp|udp|icmp <src> [<порт>] <dst> [<порт>] [established] [log]
      <src>/<dst>: any | host A.B.C.D | A.B.C.D W.W.W.W (обратная маска)
      <порт>: eq P [P …] | neq P | lt P | gt P | range P1 P2; P – номер или имя (www, domain, ssh, smtp …)
      icmp: необязательный тип (echo, echo-reply …)
    remark <текст>
Семантика: первое совпадение; в конце ACL – неявный запрет; интерфейс без ACL пропускает трафик.
Поток (инициирующий): проверяются ACL «in» интерфейса сегмента источника и ACL «out» интерфейса сегмента назначения.
Правила с ключевым словом established инициирующим соединениям не соответствуют.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field

PORT_NAMES = {"www": 80, "http": 80, "https": 443, "domain": 53, "ssh": 22, "telnet": 23, "smtp": 25, "ftp": 21,
              "ftp-data": 20, "pop3": 110, "imap": 143, "ntp": 123, "snmp": 161, "snmptrap": 162, "bootps": 67,
              "bootpc": 68, "tftp": 69, "syslog": 514, "ldap": 389, "ldaps": 636, "kerberos": 88, "nntp": 119,
              "bgp": 179, "isakmp": 500, "netbios-ss": 139, "rdp": 3389, "microsoft-ds": 445}


class ParseError(ValueError):
    pass


@dataclass
class Addr:
    net: ipaddress.IPv4Network | None  # None = any

    def match(self, ip: ipaddress.IPv4Address) -> bool:
        return self.net is None or ip in self.net

    def __str__(self):
        return "any" if self.net is None else (f"host {self.net.network_address}" if self.net.prefixlen == 32 else str(self.net))


@dataclass
class PortSpec:
    op: str | None = None        # None = любой
    vals: tuple = ()

    def match(self, p: int | None) -> bool:
        if self.op is None:
            return True
        if p is None:
            return False
        if self.op == "eq":
            return p in self.vals
        if self.op == "neq":
            return p not in self.vals
        if self.op == "lt":
            return p < self.vals[0]
        if self.op == "gt":
            return p > self.vals[0]
        if self.op == "range":
            return self.vals[0] <= p <= self.vals[1]
        return False


@dataclass
class Rule:
    acl: str
    line_no: int
    text: str
    action: str
    proto: str
    src: Addr
    sport: PortSpec
    dst: Addr
    dport: PortSpec
    established: bool = False
    icmp_type: str | None = None

    def match(self, f: "Flow") -> bool:
        if self.established:
            return False  # инициирующие соединения не установлены
        if self.proto != "ip" and self.proto != f.proto:
            return False
        if not (self.src.match(f.src) and self.dst.match(f.dst)):
            return False
        if self.proto in ("tcp", "udp"):
            return self.sport.match(f.sport) and self.dport.match(f.dport)
        if self.proto == "icmp" and self.icmp_type:
            return f.dport == self.icmp_type
        return True


@dataclass
class Interface:
    name: str
    network: ipaddress.IPv4Network | None = None
    acl_in: str | None = None
    acl_out: str | None = None


@dataclass
class Config:
    interfaces: dict = field(default_factory=dict)
    acls: dict = field(default_factory=dict)       # имя -> [Rule]
    warnings: list = field(default_factory=list)


@dataclass(frozen=True)
class Flow:
    src: ipaddress.IPv4Address
    dst: ipaddress.IPv4Address
    proto: str              # tcp | udp | icmp
    dport: object           # номер порта или тип icmp
    sport: int = 49152

    def __str__(self):
        return f"{self.src} -> {self.dst} {self.proto}/{self.dport}"


def _port(tok: str) -> int:
    if tok.isdigit():
        return int(tok)
    if tok in PORT_NAMES:
        return PORT_NAMES[tok]
    raise ParseError(f"неизвестное имя порта: {tok}")


def _addr(toks: list[str], i: int) -> tuple[Addr, int]:
    t = toks[i]
    if t == "any":
        return Addr(None), i + 1
    if t == "host":
        return Addr(ipaddress.IPv4Network(f"{toks[i + 1]}/32")), i + 2
    if re.match(r"^\d+\.\d+\.\d+\.\d+$", t) and i + 1 < len(toks) and re.match(r"^\d+\.\d+\.\d+\.\d+$", toks[i + 1]):
        wc = ipaddress.IPv4Address(toks[i + 1])
        mask = ipaddress.IPv4Address(int(wc) ^ 0xFFFFFFFF)
        return Addr(ipaddress.IPv4Network(f"{t}/{mask}", strict=False)), i + 2
    if re.match(r"^\d+\.\d+\.\d+\.\d+/\d+$", t):
        return Addr(ipaddress.IPv4Network(t, strict=False)), i + 1
    raise ParseError(f"ожидался адрес, получено «{t}»")


def _ports(toks: list[str], i: int) -> tuple[PortSpec, int]:
    if i >= len(toks) or toks[i] not in ("eq", "neq", "lt", "gt", "range"):
        return PortSpec(), i
    op = toks[i]
    i += 1
    if op == "range":
        return PortSpec(op, (_port(toks[i]), _port(toks[i + 1]))), i + 2
    vals = []
    while i < len(toks) and toks[i] not in ("established", "log", "log-input") and not re.match(r"^\d+\.\d+\.\d+\.\d+", toks[i]) \
            and toks[i] not in ("any", "host"):
        vals.append(_port(toks[i]))
        i += 1
        if op != "eq":
            break
    return PortSpec(op, tuple(vals)), i


def parse_rule(acl: str, line_no: int, line: str) -> Rule | None:
    toks = line.split()
    if toks and toks[0].isdigit():
        toks = toks[1:]
    if not toks or toks[0] == "remark":
        return None
    if toks[0] not in ("permit", "deny"):
        raise ParseError(f"строка {line_no}: ожидалось permit/deny: {line.strip()}")
    action, proto = toks[0], toks[1]
    if proto not in ("ip", "tcp", "udp", "icmp"):
        raise ParseError(f"строка {line_no}: неподдерживаемый протокол {proto}")
    i = 2
    src, i = _addr(toks, i)
    sport, i = _ports(toks, i) if proto in ("tcp", "udp") else (PortSpec(), i)
    dst, i = _addr(toks, i)
    dport, i = _ports(toks, i) if proto in ("tcp", "udp") else (PortSpec(), i)
    icmp_type = None
    if proto == "icmp" and i < len(toks) and toks[i] not in ("log", "log-input"):
        icmp_type = toks[i]
        i += 1
    rest = toks[i:]
    established = "established" in rest
    unknown = [t for t in rest if t not in ("established", "log", "log-input")]
    if unknown:
        raise ParseError(f"строка {line_no}: нераспознанные элементы {unknown}: {line.strip()}")
    return Rule(acl, line_no, line.strip(), action, proto, src, sport, dst, dport, established, icmp_type)


def parse_config(text: str) -> Config:
    cfg = Config()
    cur_if, cur_acl = None, None
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.rstrip()
        s = line.strip()
        if not s or s.startswith("!"):
            continue
        indented = line[:1] in (" ", "\t")
        m = re.match(r"^interface\s+(\S+)", s)
        if m and not indented:
            cur_if, cur_acl = cfg.interfaces.setdefault(m.group(1), Interface(m.group(1))), None
            continue
        m = re.match(r"^ip access-list extended\s+(\S+)", s)
        if m and not indented:
            cur_acl, cur_if = m.group(1), None
            cfg.acls.setdefault(cur_acl, [])
            continue
        if not indented:
            cur_if, cur_acl = None, None
            if re.match(r"^access-list\s+\d+", s):
                cfg.warnings.append(f"строка {n}: нумерованные ACL не поддерживаются, используйте ip access-list extended")
            continue
        if cur_if is not None:
            m = re.match(r"^ip address\s+(\S+)\s+(\S+)", s)
            if m:
                cur_if.network = ipaddress.IPv4Network(f"{m.group(1)}/{m.group(2)}", strict=False)
            m = re.match(r"^ip access-group\s+(\S+)\s+(in|out)", s)
            if m:
                setattr(cur_if, "acl_in" if m.group(2) == "in" else "acl_out", m.group(1))
        elif cur_acl is not None:
            r = parse_rule(cur_acl, n, s)
            if r:
                cfg.acls[cur_acl].append(r)
    for i in cfg.interfaces.values():
        for a in (i.acl_in, i.acl_out):
            if a and a not in cfg.acls:
                cfg.warnings.append(f"интерфейс {i.name}: ACL {a} не определен (на устройстве весь трафик будет пропущен)")
    return cfg


def first_match(rules: list[Rule], f: Flow) -> Rule | None:
    for r in rules:
        if r.match(f):
            return r
    return None


def decide(cfg: Config, f: Flow, if_src: str, if_dst: str) -> tuple[bool, list[str]]:
    """Решение по потоку, входящему через if_src и выходящему через if_dst; возвращает (разрешено, трассу)."""
    trace = []
    for ifname, direction in ((if_src, "in"), (if_dst, "out")):
        itf = cfg.interfaces.get(ifname)
        acl = getattr(itf, "acl_in" if direction == "in" else "acl_out") if itf else None
        if not acl:
            trace.append(f"{ifname} {direction}: ACL нет – пропуск")
            continue
        r = first_match(cfg.acls.get(acl, []), f)
        if r is None:
            trace.append(f"{ifname} {direction}: {acl} – неявный запрет")
            return False, trace
        trace.append(f"{ifname} {direction}: {acl} строка {r.line_no}: {r.text}")
        if r.action == "deny":
            return False, trace
    return True, trace
