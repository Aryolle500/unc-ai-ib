"""Подготовка корпуса нормативных документов (ПЗ 2.2).

Читает sec02/pz22/corpus.yaml, извлекает текст файлов data/open/npa/*, разбивает на фрагменты
(части статей, пункты) и записывает data/open/npa_chunks.jsonl. Выводит сводку по документам
для контроля качества разбиения.

Запуск: python sec02/pz22/prepare_corpus.py [--show П239 п.12]
"""
import argparse
import collections
import glob
import pathlib
import sys

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from common.npa import clean, read_text, save_chunks, split_law, split_order  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default=str(ROOT / "sec02/pz22/corpus.yaml"))
    ap.add_argument("--src", default=str(ROOT / "data/open/npa"))
    ap.add_argument("--out", default=str(ROOT / "data/open/npa_chunks.jsonl"))
    ap.add_argument("--show", default=None, help="вывести фрагмент с указанным ref")
    a = ap.parse_args()
    cfg = yaml.safe_load(open(a.config, encoding="utf-8"))
    chunks = []
    for d in cfg["documents"]:
        files = sorted(glob.glob(str(pathlib.Path(a.src) / d["file"])))
        if not files:
            print(f"{'(необязательный) ' if d.get('optional') else 'ОТСУТСТВУЕТ: '}{d['doc']} – файл {d['file']} не найден")
            continue
        text = clean(read_text(files[0]))
        if d["kind"] == "law":
            ch = split_law(d["doc"], d["title"], text)
        else:
            ch = split_order(d["doc"], d["title"], text, d.get("skip_until_annex", True),
                             start_at=d.get("start_at"), appendix_split=d.get("appendix_split", False),
                             extra_appendix_at=d.get("extra_appendix_at"),
                             measure_levels_label=d.get("measure_levels_label", "уровней"))
        lens = [len(c.text) for c in ch]
        print(f"{d['doc']:7s} {pathlib.Path(files[0]).name[:40]:40s} фрагментов: {len(ch):4d}; "
              f"длина: медиана {sorted(lens)[len(lens)//2] if lens else 0}, макс {max(lens) if lens else 0}")
        chunks += ch
    save_chunks(chunks, a.out)
    dup = [r for r, n in collections.Counter(c.ref for c in chunks).items() if n > 1]
    print(f"всего фрагментов: {len(chunks)} -> {a.out}" + (f"; повторяющиеся ref: {dup[:5]}" if dup else ""))
    if a.show:
        for c in chunks:
            if c.ref == a.show:
                print(f"\n[{c.ref}] {c.path}\n{c.text}")


if __name__ == "__main__":
    main()
