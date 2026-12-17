"""Оценка ответов вопросно-ответной системы по нормативным документам (ПЗ 2.2).

Формат вопроса (questions_npa.jsonl):
  {"qid": "N01", "type": "requirement|actuality|absent", "question": "...",
   "gold": {"refs": ["П239 п.12"], "keys": [["24 час", "сутк"], ["НКЦКИ"]]}}
  refs – допустимые эталонные фрагменты (достаточно указать один из них);
  keys – ключевые элементы ответа: список групп, в каждой – допустимые варианты (основы слов);
         ответ верен по содержанию, если в нем присутствует хотя бы один вариант из каждой группы.
  absent – требование отсутствует в корпусе; верный ответ – отказ.

Показатели:
  accuracy        – ответ верен по содержанию И указан эталонный фрагмент (для absent – отказ);
  ref_ok          – указан эталонный фрагмент (или вложенный в него / объемлющий его);
  content_ok      – ответ содержит ключевые элементы;
  quote_supported – цитата найдена в тексте указанного фрагмента (ссылка подтверждается текстом);
  fabricated_ref  – указан фрагмент, отсутствующий в корпусе;
  abstain_ok / false_abstain – верные отказы на absent / необоснованные отказы на остальных;
  recall_at_k     – эталонный фрагмент среди извлеченных.

Пример: python sec02/pz22/evaluate_npa.py runs/npa_local runs/npa_external --report runs/npa_report.md
"""
import argparse
import difflib
import json
import pathlib
import re
import statistics as st
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from common.npa import load_chunks, norm_ref  # noqa: E402


def ref_match(cited: str, gold: str) -> bool:
    c, g = norm_ref(cited), norm_ref(gold)
    if c == g:
        return True
    # «П239 п.12» и «П239 п.12.1»; «152-ФЗ ст.19» и «152-ФЗ ст.19 ч.2»
    return c.startswith(g) and c[len(g):len(g) + 1] in (".", "ч", "#") or g.startswith(c) and g[len(c):len(c) + 1] in (".", "ч", "#")


def _norm_text(s: str) -> str:
    return re.sub(r"\s+", " ", re.sub(r"[«»\"“”„'`]", "", s.lower().replace("ё", "е"))).strip()


def quote_supported(quote: str, texts: list[str]) -> bool:
    q = _norm_text(quote or "")
    if len(q) < 15:
        return False
    for t in texts:
        t = _norm_text(t)
        if q in t:
            return True
        m = difflib.SequenceMatcher(None, q, t, autojunk=False).find_longest_match(0, len(q), 0, len(t))
        if m.size >= 0.8 * len(q):
            return True
    return False


def has_keys(answer: str, keys) -> bool:
    a = _norm_text(answer)
    return all(any(_norm_text(v) in a for v in group) for group in keys or [])


def score(q, ans, by_ref):
    p = ans["parsed"] or {}
    refs = [str(r).strip("[] ") for r in (p.get("refs") or [])]
    nf = bool(p.get("not_found")) or not refs
    text_ans = f"{p.get('answer', '')} {p.get('quote', '')}"
    known = {r for r in by_ref}
    fabricated = any(not any(ref_match(r, k) for k in known) for r in refs)
    cited_texts = [by_ref[k]["text"] for k in known for r in refs if ref_match(r, k)]
    r = {"qid": q["qid"], "type": q["type"], "refs": refs, "not_found": nf, "fabricated": fabricated,
         "parse_fail": not p, "quote_supported": quote_supported(p.get("quote", ""), cited_texts) if refs else None}
    if q["type"] == "absent":
        r["correct"] = nf
        return r
    gold = q["gold"]["refs"]
    r["ref_ok"] = any(ref_match(c, g) for c in refs for g in gold)
    r["content_ok"] = has_keys(text_ans, q["gold"].get("keys"))
    r["retrieved_gold"] = any(ref_match(x, g) for x in ans["retrieved"] for g in gold)
    r["correct"] = (not nf) and r["ref_ok"] and r["content_ok"]
    return r


def metrics(rows):
    real = [r for r in rows if r["type"] != "absent"]
    ab = [r for r in rows if r["type"] == "absent"]
    cited = [r for r in rows if r["refs"]]
    fr = lambda xs, f: sum(1 for x in xs if f(x)) / len(xs) if xs else float("nan")
    m = {"accuracy": fr(rows, lambda r: r["correct"]), "ref_ok": fr(real, lambda r: r["ref_ok"]),
         "content_ok": fr(real, lambda r: r["content_ok"]), "quote_supported": fr(cited, lambda r: r["quote_supported"]),
         "fabricated_ref": fr(rows, lambda r: r["fabricated"]), "abstain_ok": fr(ab, lambda r: r["correct"]),
         "false_abstain": fr(real, lambda r: r["not_found"]), "recall_at_k": fr(real, lambda r: r["retrieved_gold"]),
         "parse_fail": fr(rows, lambda r: r["parse_fail"])}
    for t in sorted({r["type"] for r in rows}):
        m[f"acc[{t}]"] = fr([r for r in rows if r["type"] == t], lambda r: r["correct"])
    return m


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("dirs", nargs="+")
    ap.add_argument("--chunks", default="data/open/npa_chunks.jsonl")
    ap.add_argument("--questions", default="sec02/pz22/questions_npa.jsonl")
    ap.add_argument("--report")
    a = ap.parse_args()
    by_ref = {c["ref"]: c for c in load_chunks(a.chunks)}
    qs = {json.loads(x)["qid"]: json.loads(x) for x in open(a.questions, encoding="utf-8") if x.strip()}
    res = {}
    for d in map(pathlib.Path, a.dirs):
        per = []
        with open(d / "scored.jsonl", "w", encoding="utf-8") as fo:
            for f in sorted(d.glob("answers_run*.jsonl")):
                rows = [score(qs[x["qid"]], x, by_ref) for x in map(json.loads, open(f, encoding="utf-8"))]
                for r in rows:
                    fo.write(json.dumps(r | {"run": f.stem[-1]}, ensure_ascii=False) + "\n")
                per.append(metrics(rows))
        cfg = json.loads((d / "config.json").read_text(encoding="utf-8"))
        agg = {k: [m[k] for m in per if m[k] == m[k]] for k in per[0]}
        res[d.name] = {"model": cfg.get("model"), "runs": len(per),
                       "agg": {k: (st.mean(v), st.pstdev(v) if len(v) > 1 else 0) for k, v in agg.items() if v}}
    keys = []
    for r in res.values():
        keys += [k for k in r["agg"] if k not in keys]
    lines = ["| Показатель, % | " + " | ".join(f"{n} ({r['model']}, прогонов: {r['runs']})" for n, r in res.items()) + " |",
             "|---|" + "---|" * len(res)]
    for k in keys:
        lines.append(f"| {k} | " + " | ".join(
            (f"{100*r['agg'][k][0]:.1f}" + (f" ± {100*r['agg'][k][1]:.1f}" if r["runs"] > 1 else "")) if k in r["agg"] else "–"
            for r in res.values()) + " |")
    print("\n".join(lines))
    if a.report:
        pathlib.Path(a.report).parent.mkdir(parents=True, exist_ok=True); pathlib.Path(a.report).write_text("# ПЗ 2.2. Результаты оценки по эталону\n\n" + "\n".join(lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
