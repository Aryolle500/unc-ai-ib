"""Проверка эталона ПЗ 2.2 по текстам корпуса.

Для каждого вопроса проверяется: эталонные фрагменты существуют в корпусе; каждая группа ключевых
элементов представлена в тексте хотя бы одного эталонного фрагмента (хотя бы одним вариантом);
для вопросов absent – ключевые слова вопроса не образуют совпадения с текстом документа-адресата
(выводятся кандидаты для ручной проверки отсутствия требования).

Запуск: python sec02/pz22/check_gold.py [--questions ...] [--chunks ...]
"""
import argparse
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from common.npa import BM25, load_chunks  # noqa: E402


def norm(s):
    return re.sub(r"\s+", " ", s.lower().replace("ё", "е"))


ap = argparse.ArgumentParser()
ap.add_argument("--questions", default=str(ROOT / "sec02/pz22/questions_npa.jsonl"))
ap.add_argument("--chunks", default=str(ROOT / "data/open/npa_chunks.jsonl"))
a = ap.parse_args()
chunks = load_chunks(a.chunks)
by = {c["ref"]: c for c in chunks}
qs = [json.loads(x) for x in open(a.questions, encoding="utf-8") if x.strip()]
idx = BM25(chunks)
errors = 0
for q in qs:
    if q["type"] == "absent":
        top = idx.search(q["question"], 3)
        print(f"{q['qid']} absent – ближайшие фрагменты (проверить вручную отсутствие требования): {[c['ref'] for c in top]}")
        continue
    refs = q["gold"]["refs"]
    miss = [r for r in refs if r not in by]
    if miss:
        print(f"{q['qid']} ОШИБКА: нет фрагментов {miss}"); errors += 1; continue
    text = norm(" ".join(by[r]["text"] for r in refs))
    for g in q["gold"].get("keys", []):
        if not any(norm(v) in text for v in g):
            print(f"{q['qid']} ОШИБКА: ни один вариант {g} не найден в {refs}"); errors += 1
print(f"вопросов: {len(qs)}; ошибок эталона: {errors}")
sys.exit(1 if errors else 0)
