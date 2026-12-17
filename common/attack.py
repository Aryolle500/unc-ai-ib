"""Справочник MITRE ATT&CK Enterprise (STIX 2.1) фиксированной версии – проверка идентификаторов техник и тактик.

  ref = Attack()                       # data/open/attack/enterprise-attack-20.1.json
  ref.check("T1562")  -> {"status": "revoked", "name": "Impair Defenses", "replacement": "T1685", ...}
  ref.check_tag("attack.defense-evasion") -> статус тега правила Sigma

Статусы: active (действует), revoked (отозвана; указывается замена по связи revoked-by),
deprecated (признана устаревшей), absent (идентификатор отсутствует в версии).
"""
from __future__ import annotations

import json
import os
import pathlib
import re
from functools import lru_cache

ROOT = pathlib.Path(__file__).resolve().parents[1]
DEFAULT = pathlib.Path(os.environ.get("ATTACK_JSON", ROOT / "data/open/attack/enterprise-attack-20.1.json"))
TID = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")


def _ext_id(obj):
    for r in obj.get("external_references", []):
        if r.get("source_name") == "mitre-attack" and r.get("external_id"):
            return r["external_id"]
    return None


class Attack:
    def __init__(self, path=DEFAULT):
        b = json.loads(pathlib.Path(path).read_text(encoding="utf-8"))
        objs = b["objects"]
        self.version = next((o.get("x_mitre_version") for o in objs if o["type"] == "x-mitre-collection"), None)
        by_stix = {o["id"]: o for o in objs}
        revoked_by = {o["source_ref"]: o["target_ref"] for o in objs
                      if o["type"] == "relationship" and o.get("relationship_type") == "revoked-by"}
        self.tech, self.tactics, self.software, self.uses = {}, {}, {}, {}
        for o in objs:
            t, eid = o["type"], _ext_id(o)
            if t == "attack-pattern" and eid:
                rep = by_stix.get(revoked_by.get(o["id"], ""), {})
                rec = {"id": eid, "name": o.get("name"), "stix_id": o["id"],
                       "status": "revoked" if o.get("revoked") else "deprecated" if o.get("x_mitre_deprecated") else "active",
                       "replacement": _ext_id(rep) if rep else None,
                       "tactics": [p["phase_name"] for p in o.get("kill_chain_phases", [])]}
                # при совпадении идентификаторов предпочитается действующий объект
                if eid not in self.tech or self.tech[eid]["status"] != "active":
                    self.tech[eid] = rec
            elif t == "x-mitre-tactic" and eid and not o.get("revoked") and not o.get("x_mitre_deprecated"):
                self.tactics[o["x_mitre_shortname"]] = {"id": eid, "name": o["name"]}
            elif t in ("malware", "tool") and eid:
                self.software[eid] = o
        for o in objs:
            if o["type"] == "relationship" and o.get("relationship_type") == "uses" and not o.get("revoked") \
                    and not o.get("x_mitre_deprecated"):
                src, tgt = by_stix.get(o["source_ref"], {}), by_stix.get(o["target_ref"], {})
                if src.get("type") in ("malware", "tool") and tgt.get("type") == "attack-pattern":
                    self.uses.setdefault(_ext_id(src), []).append((_ext_id(tgt), o.get("description", "")))
        self.tactic_ids = {v["id"]: k for k, v in self.tactics.items()}

    def check(self, tid: str) -> dict:
        tid = tid.strip().upper()
        rec = self.tech.get(tid)
        if not rec:
            return {"id": tid, "status": "absent", "name": None, "replacement": None}
        return dict(rec)

    def check_tag(self, tag: str) -> dict:
        """Тег правила Sigma: attack.tNNNN[.NNN], attack.<тактика> (shortname), attack.taNNNN, attack.gNNNN, attack.sNNNN."""
        t = tag.lower().strip()
        if not t.startswith("attack."):
            return {"tag": tag, "status": "not-attack"}
        v = t[len("attack."):]
        if re.fullmatch(r"t\d{4}(\.\d{3})?", v):
            r = self.check(v.upper())
            return {"tag": tag, **r}
        if re.fullmatch(r"ta\d{4}", v):
            return {"tag": tag, "status": "active" if v.upper() in self.tactic_ids else "absent"}
        if re.fullmatch(r"[gs]\d{4}", v):
            return {"tag": tag, "status": "unchecked"}
        name = v.replace("_", "-")
        return {"tag": tag, "status": "active" if name in self.tactics else "absent",
                "name": self.tactics.get(name, {}).get("name")}

    @staticmethod
    def parent(tid: str) -> str:
        return tid.split(".")[0]


@lru_cache(maxsize=2)
def load(path: str = str(DEFAULT)) -> Attack:
    return Attack(path)
