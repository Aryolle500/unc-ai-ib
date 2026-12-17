"""Выполнение правил обнаружения на журналах событий в формате JSON (одно событие в строке) – разделы 5 и 8.

Модуль воспроизводит схему работы Zircolite (https://github.com/wagga40/Zircolite): журнал загружается
в таблицу SQLite «logs» (по столбцу на поле события, сравнение без учета регистра – COLLATE NOCASE),
правило Sigma преобразуется серверной частью pySigma для SQLite с конвейером обработки (sysmon,
windows-audit) и выполняется как SQL-запрос. Поддерживаются:
  * правила Sigma (*.yml) – преобразование pySigma на месте;
  * наборы правил Zircolite (*.json, поле «rule» – список SQL-запросов), например rules_windows_sysmon.json.
Каждой строке журнала присваивается номер записи row_id (с 1, в порядке строк файла) – он служит
ссылкой на событие в оповещениях, отчетах и хронологиях.

Командная строка (замена zircolite на стенде без него):
  python common/evtsql.py --events data/open/otrf/psh_lsass_memory_dump_comsvcs.json \
      --rules work/rules52/ --pipeline sysmon --out work/z_t1003.json
  python common/evtsql.py --events evidence/sec08/host.json --rules data/open/sigma/rules_windows_sysmon.json \
      --out work/s1_alerts.json
"""
from __future__ import annotations

import argparse
import json
import pathlib
import re
import sqlite3
import sys
from functools import lru_cache

USELESS = (None, "", "-")


def iter_events(path):
    """События журнала JSON lines; вложенные объекты разворачиваются (ключ – последний элемент пути)."""
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                ev = json.loads(line)
            except json.JSONDecodeError:
                continue
            yield _flatten(ev)


def _flatten(ev: dict, out: dict | None = None) -> dict:
    out = {} if out is None else out
    for k, v in ev.items():
        if isinstance(v, dict):
            _flatten(v, out)
        elif isinstance(v, list):
            out[k] = str(v)
        elif v is True or v is False:
            out[k] = "true" if v else "false"
        elif v not in USELESS:
            out[k] = v
    return out


@lru_cache(maxsize=512)
def _re(pattern: str):
    return re.compile(pattern)


def _regexp(pattern, value):
    if value is None:
        return 0
    try:
        return 1 if _re(pattern).search(str(value)) else 0
    except re.error:
        return 0


def load_db(paths, db: str = ":memory:") -> sqlite3.Connection:
    """Загрузка одного или нескольких журналов в таблицу logs; поле source_file – имя исходного файла."""
    rows, fields = [], {}
    for p in ([paths] if isinstance(paths, (str, pathlib.Path)) else paths):
        name = pathlib.Path(p).name
        for i, ev in enumerate(iter_events(p), 1):
            ev["source_file"], ev["record_no"] = name, i
            for k, v in ev.items():
                kl = k.lower()
                if kl not in fields:
                    fields[kl] = (k, "INTEGER" if isinstance(v, int) else "TEXT")
            rows.append(ev)
    conn = sqlite3.connect(db)
    conn.create_function("regexp", 2, _regexp, deterministic=True)
    conn.row_factory = sqlite3.Row
    cols = ", ".join(f'"{k}" {t} COLLATE NOCASE' for k, t in fields.values())
    conn.execute(f"CREATE TABLE logs (row_id INTEGER PRIMARY KEY AUTOINCREMENT, {cols})")
    canon = {kl: k for kl, (k, _) in fields.items()}
    names = [k for k, _ in fields.values()]
    ph = ", ".join("?" * len(names))
    conn.executemany(f'INSERT INTO logs ({", ".join(chr(34) + n + chr(34) for n in names)}) VALUES ({ph})',
                     ([_get_ci(ev, n, canon) for n in names] for ev in rows))
    conn.commit()
    return conn


def _get_ci(ev, name, canon):
    if name in ev:
        return ev[name]
    for k, v in ev.items():
        if canon.get(k.lower()) == name:
            return v
    return None


# ---------------------------------------------------------------- правила
def sigma_to_sql(rule_path, pipeline: str = "sysmon") -> list[dict]:
    """Преобразование правил Sigma (файл или каталог) в SQL серверной частью pySigma для SQLite."""
    from sigma.backends.sqlite import sqliteBackend
    from sigma.collection import SigmaCollection

    if pipeline == "sysmon":
        from sigma.pipelines.sysmon import sysmon_pipeline as pf
    elif pipeline in ("windows-audit", "windows_audit"):
        from sigma.pipelines.windows import windows_audit_pipeline as pf
    elif pipeline in ("windows-logsource", "windows"):
        from sigma.pipelines.windows import windows_logsource_pipeline as pf
    elif pipeline in ("none", ""):
        pf = None
    else:
        raise SystemExit(f"неизвестный конвейер: {pipeline}")
    p = pathlib.Path(rule_path)
    files = sorted(p.rglob("*.yml")) + sorted(p.rglob("*.yaml")) if p.is_dir() else [p]
    out = []
    for f in files:
        rec = {"file": str(f), "title": f.stem, "id": None, "level": None, "tags": [], "sql": [], "error": None}
        try:
            col = SigmaCollection.from_yaml(f.read_text(encoding="utf-8"))
            backend = sqliteBackend(pf()) if pf else sqliteBackend()
            rec["sql"] = backend.convert(col)
            r = col.rules[0]
            rec.update(title=r.title, id=str(r.id) if r.id else None,
                       level=str(r.level.name).lower() if r.level else None,
                       tags=[str(t) for t in r.tags])
        except Exception as e:  # ошибки преобразования – результат проверки правила
            rec["error"] = f"{type(e).__name__}: {e}"
        out.append(rec)
    return out


def ruleset_json(path) -> list[dict]:
    """Набор правил Zircolite (JSON)."""
    data = json.loads(pathlib.Path(path).read_text(encoding="utf-8"))
    return [{"file": r.get("filename"), "title": r.get("title"), "id": r.get("id"), "level": r.get("level"),
             "tags": r.get("tags", []), "sql": r.get("rule", []), "error": None} for r in data]


def load_rules(path, pipeline="sysmon") -> list[dict]:
    p = pathlib.Path(path)
    return ruleset_json(p) if p.suffix == ".json" else sigma_to_sql(p, pipeline)


def run(conn: sqlite3.Connection, rules: list[dict]) -> list[dict]:
    """Выполнение правил; результат – по правилу: перечень сработавших событий (row_id и поля)."""
    res = []
    for r in rules:
        hits, err = [], r.get("error")
        for q in r["sql"] if not err else []:
            for _ in range(50):
                try:
                    hits += [dict(x) for x in conn.execute(q)]
                    break
                except sqlite3.OperationalError as e:
                    m = re.search(r"no such column: (\S+)", str(e))
                    if not m:
                        err = f"OperationalError: {e}"
                        break
                    # поле отсутствует в журнале: столбец добавляется со значением NULL (как в Zircolite),
                    # чтобы условия NOT по отсутствующему полю вычислялись, а не прерывали правило
                    conn.execute(f'ALTER TABLE logs ADD COLUMN "{m.group(1).strip(chr(34))}" TEXT COLLATE NOCASE')
        seen, uniq = set(), []
        for h in hits:
            if h["row_id"] not in seen:
                seen.add(h["row_id"])
                uniq.append({k: v for k, v in h.items() if v is not None})
        res.append({**{k: r[k] for k in ("file", "title", "id", "level", "tags")}, "error": err,
                    "count": len(uniq), "matches": uniq})
    return res


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--events", "-e", nargs="+", required=True, help="журналы JSON lines")
    ap.add_argument("--rules", "-r", required=True, help="правило Sigma, каталог правил или набор Zircolite (.json)")
    ap.add_argument("--pipeline", "-p", default="sysmon")
    ap.add_argument("--out", "-o", required=True)
    a = ap.parse_args()
    conn = load_db(a.events)
    res = [r for r in run(conn, load_rules(a.rules, a.pipeline)) if r["count"] or r["error"]]
    pathlib.Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    pathlib.Path(a.out).write_text(json.dumps(res, ensure_ascii=False, indent=1), encoding="utf-8")
    n = sum(r["count"] for r in res)
    print(f"сработало правил: {sum(1 for r in res if r['count'])}; событий: {n}; ошибок: {sum(1 for r in res if r['error'])}"
          f" -> {a.out}", file=sys.stderr)


if __name__ == "__main__":
    main()
