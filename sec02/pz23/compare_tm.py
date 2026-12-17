"""Сравнение модели угроз, подготовленной с применением ИИ-агента, с эталонной моделью преподавателя (ПЗ 2.3).

Модель угроз – YAML-файл (формат – sec02/pz23/threat_model_template.yaml). Сравниваются разделы:
  consequences – негативные последствия (по коду Методики);
  objects      – объекты воздействия (компоненты из описания системы) и связанные с ними последствия;
  intruders    – виды нарушителей и уровни их возможностей;
  threats      – актуальные угрозы БДУ (УБИ.NNN) и объекты, на которые они направлены.
Для каждого раздела: точность, полнота, перечень расхождений с классификацией:
  ПРОПУСК – элемент есть в эталоне, отсутствует в модели;
  ЛИШНЕЕ  – элемент есть в модели, отсутствует в эталоне;
  ДЕТАЛЬ  – элемент есть в обеих, но различаются связанные значения (объекты угрозы, уровень нарушителя).
Автоматические проверки модели: идентификаторы, отсутствующие в БДУ; угрозы со статусом «Архивная»;
объекты, отсутствующие в описании системы; угрозы без обоснования.
Классификацию «ошибка обоснования» выставляет эксперт в протоколе вручную (столбец «Решение эксперта»).

Запуск: python sec02/pz23/compare_tm.py model_agent.yaml solutions/sec02/threat_model_gold.yaml --out protocol.md
"""
import argparse
import json
import pathlib
import re
import sys

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from common.bdu import load_jsonl  # noqa: E402


def _id(x):
    s = str(x).strip()
    m = re.match(r"^(?:УБИ|уби|UBI)\.?\s*(\d{1,3})$", s)
    return f"УБИ.{int(m.group(1)):03d}" if m else s.upper()


def _norm(t):
    return re.sub(r"[^а-яёa-z0-9]+", " ", str(t).lower().replace("ё", "е")).strip()


REQ = {"consequences": ("risk", "text"), "objects": ("component",), "intruders": ("kind",), "threats": ("id",)}


def as_map(model, section):
    items = [i for i in (model.get(section) or []) if isinstance(i, dict) and all(k in i for k in REQ[section])]
    if section == "consequences":
        return {f"{i['risk']}: {_norm(i['text'])[:90]}": i for i in items}
    if section == "objects":
        return {str(i["component"]).strip(): {**i, "rel": set(map(str, i.get("consequences", [])))} for i in items}
    if section == "intruders":
        return {f"вид {i['kind']}": {**i, "rel": {str(i.get("level", ""))}} for i in items}
    if section == "threats":
        return {_id(i["id"]): {**i, "rel": set(map(str, i.get("objects", [])))} for i in items}
    raise KeyError(section)


def pr(pred, gold):
    tp = len(set(pred) & set(gold))
    p = tp / len(pred) if pred else 0.0
    r = tp / len(gold) if gold else 0.0
    return p, r, tp


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("model")
    ap.add_argument("gold")
    ap.add_argument("--bdu", default=str(ROOT / "data/open/bdu_threats.jsonl"))
    ap.add_argument("--system", default=str(ROOT / "data/open/gis_obrashcheniya.md"))
    ap.add_argument("--out", default=None)
    a = ap.parse_args()
    M = yaml.safe_load(open(a.model, encoding="utf-8"))
    G = yaml.safe_load(open(a.gold, encoding="utf-8"))
    bdu = {t["id"]: t for t in load_jsonl(a.bdu)}
    components = set(re.findall(r"\|\s*(К\d+)\s*\|", pathlib.Path(a.system).read_text(encoding="utf-8")))

    rows, summary = [], []
    for sec, title in (("consequences", "Негативные последствия"), ("objects", "Объекты воздействия"),
                       ("intruders", "Нарушители"), ("threats", "Актуальные угрозы")):
        pm, gm = as_map(M, sec), as_map(G, sec)
        p, r, tp = pr(pm, gm)
        summary.append((title, len(gm), len(pm), tp, p, r))
        for k in sorted(set(gm) - set(pm)):
            rows.append((title, k, "ПРОПУСК", (gm[k].get("text") or gm[k].get("type") or gm[k].get("name") or gm[k].get("justification") or "")[:120]))
        for k in sorted(set(pm) - set(gm)):
            rows.append((title, k, "ЛИШНЕЕ", (pm[k].get("text") or pm[k].get("type") or pm[k].get("name") or pm[k].get("justification") or "")[:120]))
        if sec != "consequences":
            for k in sorted(set(pm) & set(gm)):
                if pm[k]["rel"] != gm[k]["rel"]:
                    rows.append((title, k, "ДЕТАЛЬ", f"модель: {sorted(pm[k]['rel'])}; эталон: {sorted(gm[k]['rel'])}"))

    checks = []
    for sec in REQ:
        bad = [x for x in (M.get(sec) or []) if not (isinstance(x, dict) and all(k in x for k in REQ[sec]))]
        if bad:
            checks.append((sec, f"{len(bad)} элемент(ов) не соответствуют формату шаблона и не учтены"))
    for t in [x for x in (M.get("threats") or []) if isinstance(x, dict) and "id" in x]:
        i = _id(t["id"])
        if i.startswith("ДОП"):
            if not (t.get("justification") or "").strip():
                checks.append((i, "дополнительная угроза без обоснования"))
            continue
        if i not in bdu:
            checks.append((i, "идентификатор отсутствует в перечне БДУ (недостоверный)"))
        elif bdu[i].get("status") == "Архивная":
            checks.append((i, f"угроза имеет статус «Архивная»: {bdu[i]['name'][:80]}"))
        if not (t.get("justification") or "").strip():
            checks.append((i, "нет обоснования актуальности"))
        for o in t.get("objects", []):
            if components and str(o) not in components:
                checks.append((i, f"объект {o} отсутствует в описании системы"))
    for o in [x for x in (M.get("objects") or []) if isinstance(x, dict) and "component" in x]:
        if components and str(o["component"]) not in components:
            checks.append((o["component"], "объект воздействия отсутствует в описании системы"))

    md = ["# Протокол сравнения модели угроз с эталоном", "",
          f"Модель: `{a.model}`; эталон: `{a.gold}`", "",
          "## 1. Сводные показатели", "", "| Раздел | В эталоне | В модели | Совпало | Точность, % | Полнота, % |", "|---|---|---|---|---|---|"]
    md += [f"| {t} | {g} | {m} | {tp} | {100*p:.0f} | {100*r:.0f} |" for t, g, m, tp, p, r in summary]
    md += ["", "## 2. Автоматические проверки модели", ""]
    md += [f"- **{k}**: {v}" for k, v in checks] or ["- замечаний нет"]
    md += ["", "## 3. Расхождения с эталоном", "", "| Раздел | Элемент | Вид | Сведения | Решение эксперта |", "|---|---|---|---|---|"]
    md += [f"| {s} | {k} | {v} | {d} | |" for s, k, v, d in rows]
    md += ["", "Решение эксперта: «подтверждено» (модель ошибается), «эталон уточнить» (модель права), "
           "«ошибка обоснования» (элемент верен, обоснование неверно)."]
    text = "\n".join(md)
    print(text)
    if a.out:
        pathlib.Path(a.out).parent.mkdir(parents=True, exist_ok=True); pathlib.Path(a.out).write_text(text + "\n", encoding="utf-8")
        pathlib.Path(a.out).with_suffix(".json").write_text(json.dumps(
            {"summary": summary, "checks": checks, "diffs": rows}, ensure_ascii=False, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
