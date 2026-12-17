"""Загрузка перечня угроз БДУ ФСТЭК России (файл thrlist.xlsx) и поиск по нему.

Источник: https://bdu.fstec.ru (раздел «Угрозы», «Скачать перечень угроз»).
Структура файла: строка заголовков содержит «Идентификатор УБИ», «Наименование УБИ»,
«Описание», «Источник угрозы», «Объект воздействия», «Нарушение конфиденциальности»,
«Нарушение целостности», «Нарушение доступности». Столбцы определяются по ключевым
словам, поэтому незначительные изменения формата файла допускаются.
"""
from __future__ import annotations

import json
import pathlib
import re

PROPS = ("конфиденциальность", "целостность", "доступность")

_COLS = {
    "id": ("идентификатор",),
    "name": ("наименование",),
    "description": ("описание",),
    "source": ("источник",),
    "objects": ("объект",),
    "c": ("конфиденциальн",),
    "i": ("целостност",),
    "a": ("доступност",),
    "status": ("статус",),
}
_OPTIONAL = {"status"}


def _norm_id(v) -> str:
    s = str(v).strip()
    m = re.search(r"(\d+)", s)
    return f"УБИ.{int(m.group(1)):03d}" if m else s


def _flag(v) -> bool:
    return str(v).strip().lower() in ("1", "1.0", "да", "true", "+")


def split_items(s: str) -> list[str]:
    items = re.split(r"[;\n]|,(?![^()]*\))", s or "")
    return [re.sub(r"\s+", " ", x).strip(" .").lower() for x in items if x.strip(" .")]


def load_xlsx(path: str | pathlib.Path) -> list[dict]:
    import openpyxl

    ws = openpyxl.load_workbook(path, read_only=True, data_only=True).active
    rows = list(ws.iter_rows(values_only=True))
    hdr_i = next(i for i, r in enumerate(rows[:10])
                 if any(c and "идентификатор" in str(c).lower() for c in r))
    hdr = [str(c or "").lower() for c in rows[hdr_i]]
    col = {}
    for key, kws in _COLS.items():
        for j, h in enumerate(hdr):
            if any(k in h for k in kws) and j not in col.values():
                col[key] = j
                break
    missing = set(_COLS) - set(col) - _OPTIONAL
    if missing:
        raise ValueError(f"Не найдены столбцы: {sorted(missing)}; заголовки: {hdr}")
    out = []
    for r in rows[hdr_i + 1:]:
        if not r or r[col["id"]] in (None, ""):
            continue
        def g(k):
            if k not in col or r[col[k]] is None:
                return ""
            return str(r[col[k]]).replace("_x000D_", " ").replace("\r", " ").strip()
        out.append({
            "id": _norm_id(r[col["id"]]),
            "name": re.sub(r"\s+", " ", g("name")),
            "description": re.sub(r"\s+", " ", g("description")),
            "source": g("source"),
            "objects": split_items(g("objects")),
            "violations": [p for p, k in zip(PROPS, "cia") if _flag(r[col[k]])],
            "status": g("status") or "Опубликована",
        })
    return out


def save_jsonl(recs: list[dict], path: str | pathlib.Path) -> None:
    pathlib.Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        for r in recs:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")


def load_jsonl(path: str | pathlib.Path) -> list[dict]:
    with open(path, encoding="utf-8") as f:
        return [json.loads(x) for x in f if x.strip()]


def doc_text(t: dict) -> str:
    """Текст фрагмента для индексирования: одна угроза — один фрагмент."""
    return (f"{t['id']}. {t['name']}\nОписание: {t['description']}\n"
            f"Источник угрозы: {t['source']}\nОбъекты воздействия: {'; '.join(t['objects'])}\n"
            f"Нарушаемые свойства: {', '.join(t['violations']) or 'не указаны'}")


_TOK = re.compile(r"[a-zа-яё0-9]+", re.I)


def tokenize(s: str) -> list[str]:
    # простейшая нормализация: нижний регистр, усечение до 6 символов (грубая замена стемминга)
    return [w[:6] for w in _TOK.findall(s.lower()) if len(w) > 2]


class BM25Index:
    def __init__(self, threats: list[dict]):
        from rank_bm25 import BM25Okapi

        self.threats = threats
        self.bm25 = BM25Okapi([tokenize(doc_text(t)) for t in threats])

    def search(self, query: str, k: int = 5) -> list[dict]:
        scores = self.bm25.get_scores(tokenize(query))
        idx = sorted(range(len(scores)), key=lambda i: -scores[i])[:k]
        return [self.threats[i] | {"score": round(float(scores[i]), 3)} for i in idx]
