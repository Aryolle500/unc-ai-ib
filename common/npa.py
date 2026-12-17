"""Корпус нормативных правовых актов: извлечение текста и разбиение на пункты с реквизитами.

Поддерживаемые форматы: .docx, .pdf (с текстовым слоем), .rtf, .html/.htm, .txt.
Единица корпуса (фрагмент) – наименьшая самостоятельная структурная единица документа:
  * федеральный закон – часть статьи (или статья, если частей нет): «152-ФЗ, ст. 19, ч. 2»;
  * приказ, методический документ – пункт приложения (требований, методики): «Приказ № 239, п. 12».
Подпункты (1), 2), а), б)) включаются в текст своего пункта.

Каждый фрагмент имеет идентификатор `ref` (например «152-ФЗ ст.19 ч.2», «П239 п.12», «МОУ п.3.4») –
его модель обязана указывать в ответе, а программа оценки проверяет по тексту фрагмента.
"""
from __future__ import annotations

import json
import pathlib
import re
from dataclasses import asdict, dataclass

# ---------- извлечение текста

def read_text(path: str | pathlib.Path) -> str:
    p = pathlib.Path(path)
    ext = p.suffix.lower()
    if ext == ".docx":
        import docx

        d = docx.Document(str(p))

        def para_text(para):
            # надстрочный индекс номера (статья 13¹, часть 3¹) передается как «13.1», «3.1»
            out = []
            for r in para.runs:
                t = r.text
                if r.font.superscript and t.strip().isdigit():
                    t = "." + t.strip()
                out.append(t)
            return "".join(out) if para.runs else para.text

        lines = [para_text(para) for para in d.paragraphs]
        for t in d.tables:  # таблицы (например, перечни мер) – построчно
            for r in t.rows:
                cells = []
                for c in r.cells:
                    if c.text not in cells:
                        cells.append(c.text)
                lines.append(" | ".join(x.strip() for x in cells))
        return "\n".join(lines)
    if ext == ".odt":
        return _read_odt(p)
    if ext == ".pdf":
        from pypdf import PdfReader

        return "\n".join((pg.extract_text() or "") for pg in PdfReader(str(p)).pages)
    if ext == ".rtf":
        from striprtf.striprtf import rtf_to_text

        return rtf_to_text(p.read_text(encoding="cp1251", errors="ignore") if _is_cp1251(p) else p.read_text(errors="ignore"))
    if ext in (".html", ".htm"):
        from bs4 import BeautifulSoup

        raw = p.read_bytes()
        for enc in ("utf-8", "cp1251"):
            try:
                html = raw.decode(enc); break
            except UnicodeDecodeError:
                continue
        soup = BeautifulSoup(html, "html.parser")
        for s in soup(["script", "style", "nav", "header", "footer"]):
            s.decompose()
        return soup.get_text("\n")
    for enc in ("utf-8", "cp1251"):
        try:
            return p.read_text(encoding=enc)
        except UnicodeDecodeError:
            continue
    raise ValueError(f"не удалось прочитать {p}")


def _read_odt(p: pathlib.Path) -> str:
    """Текст документа OpenDocument (.odt): абзацы, заголовки, строки таблиц."""
    import zipfile
    from xml.etree import ElementTree as ET

    ns_text = "urn:oasis:names:tc:opendocument:xmlns:text:1.0"
    ns_table = "urn:oasis:names:tc:opendocument:xmlns:table:1.0"
    root = ET.fromstring(zipfile.ZipFile(p).read("content.xml"))

    def inline(el) -> str:
        out = [el.text or ""]
        for ch in el:
            tag = ch.tag.split("}")[1]
            if tag == "s":
                out.append(" " * int(ch.get(f"{{{ns_text}}}c", "1")))
            elif tag == "tab":
                out.append("\t")
            elif tag == "line-break":
                out.append(" ")
            elif tag in ("note", "annotation"):
                pass
            else:
                out.append(inline(ch))
            out.append(ch.tail or "")
        return "".join(out)

    lines = []

    def walk(el):
        for ch in el:
            tag = ch.tag.split("}")[1]
            if ch.tag in (f"{{{ns_text}}}p", f"{{{ns_text}}}h"):
                lines.append(inline(ch))
            elif ch.tag == f"{{{ns_table}}}table-row":
                cells = []
                for c in ch:
                    if not (c.tag.endswith("table-cell") or c.tag.endswith("covered-table-cell")):
                        continue
                    if c.tag.endswith("covered-table-cell"):
                        continue  # ячейка, перекрытая объединением
                    txt = " ".join(inline(pp) for pp in c.iter() if pp.tag in (f"{{{ns_text}}}p", f"{{{ns_text}}}h")).strip()
                    rep = min(int(c.get(f"{{{ns_table}}}number-columns-repeated", "1")), 8)
                    cells += [txt] * rep
                while cells and not cells[-1]:
                    cells.pop()
                if any(cells):
                    lines.append(" | ".join(cells))
            else:
                walk(ch)

    walk(root)
    return "\n".join(lines)


def _is_cp1251(p: pathlib.Path) -> bool:
    head = p.read_bytes()[:2000]
    return b"ansicpg1251" in head


def clean(text: str) -> str:
    text = text.replace("\xa0", " ").replace("​", "").replace("\r", "\n")
    text = re.sub(r"[ \t]+", " ", text)
    lines = [ln.strip() for ln in text.split("\n")]
    # служебные строки справочных систем
    junk = re.compile(r"^(КонсультантПлюс|www\.consultant\.ru|Документ предоставлен|Дата сохранения|ГАРАНТ|garant\.ru|"
                      r"Страница \d+ из \d+|надежная правовая поддержка)", re.I)
    lines = [ln for ln in lines if ln and not junk.search(ln)]
    return "\n".join(lines)


# ---------- разбиение

@dataclass
class Chunk:
    doc: str      # краткое обозначение документа: 152-ФЗ, П239, МОУ
    ref: str      # идентификатор фрагмента
    title: str    # полное наименование документа
    path: str     # структурный путь: «Статья 19. Меры по обеспечению безопасности…»
    text: str


RE_ART = re.compile(r"^Статья\s+(\d+(?:\.\d+)?)\.?\s*(.*)$")
RE_PART = re.compile(r"^(\d{1,2}(?:\.\d)?)\.\s+(\S.*)$")                    # часть статьи / пункт: «1. Текст»
RE_PUNKT = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){0,2})\.?\s+(\S.*)$")  # пункт приложения: «12.», «3.4.», «3.4.1»
RE_SECTION = re.compile(r"^([IVXLC]+)\.\s+(.+)$")                   # раздел: «II. Требования…»
RE_ANNEX = re.compile(r"^(УТВЕРЖДЕН[ЫА]?|Приложение(\s+№?\s*\d+)?)\b", re.I)


def split_law(doc: str, title: str, text: str) -> list[Chunk]:
    """Федеральный закон: статьи и части статей."""
    out, art, art_title, part, buf = [], None, "", None, []
    base = {"art": 0, "part": 0}

    def restore(kind: str, num: str) -> str:
        """Восстановление надстрочного индекса, утраченного при выгрузке: 131 после 13 → 13.1; 31 после 3 → 3.1."""
        if "." in num:
            base[kind] = int(num.split(".")[0])
            return num
        b, n = base[kind], int(num)
        if b and n > b + 1 and num.startswith(str(b)) and len(num) == len(str(b)) + 1:
            return f"{b}.{num[len(str(b)):]}"
        base[kind] = n
        return num

    def flush():
        if art and buf:
            body = " ".join(buf).strip()
            if len(body) > 20:
                ref = f"{doc} ст.{art}" + (f" ч.{part}" if part else "")
                out.append(Chunk(doc, ref, title, f"Статья {art}. {art_title}", body))

    for ln in text.split("\n"):
        m = RE_ART.match(ln)
        if m:
            flush(); buf = []
            art, art_title, part = restore("art", m.group(1)), m.group(2).strip(), None
            base["part"] = 0
            continue
        if art is None:
            continue
        m = RE_PART.match(ln)
        if m:
            flush(); buf = [m.group(2)]
            part = restore("part", m.group(1))
            continue
        buf.append(ln)
    flush()
    # служебные пометки о редакции, выделенные в отдельную «часть», присоединяются к предыдущему фрагменту
    merged: list[Chunk] = []
    for c in out:
        if merged and re.match(r"^\((Дополнение|В редакции|Утратил|Часть|Абзац)", c.text) and len(c.text) < 300:
            merged[-1].text += " " + c.text
        else:
            merged.append(c)
    return merged


RE_MEASURE = re.compile(r"^([А-Я]{3,4})\.(\d{1,2})\s*\|\s*(.+)$")
RE_LEVELS = re.compile(r"^\s*\d(\s*\|\s*\d){1,4}\s*$")
RE_APPX = re.compile(r"^Приложение\s+(?:№\s*)?(\d+)\s+к\s+", re.I)


def split_order(doc: str, title: str, text: str, skip_until_annex: bool = True, start_at: str | None = None,
                appendix_split: bool = False, appendix_chunk: int = 1500, extra_appendix_at: str | None = None,
                measure_levels_label: str = "уровней") -> list[Chunk]:
    """Приказ, методический документ: пункты приложения (требований, методики).

    start_at       – регулярное выражение строки, с которой начинается разбор (например, пропуск оглавления);
    appendix_split – приложения («Приложение N к …») разбиваются на фрагменты до appendix_chunk символов
                     с идентификаторами «<doc> прил.N.k».
    """
    lines = text.split("\n")
    start = 0
    if start_at:
        rx = re.compile(start_at)
        start = next((i for i, ln in enumerate(lines) if rx.search(ln)), 0)
    elif skip_until_annex:
        for i, ln in enumerate(lines):
            if RE_ANNEX.match(ln):
                start = i
                break
    out, section, num, buf = [], "", None, []

    def flush():
        if num and buf:
            body = " ".join(buf).strip()
            if len(body) > 20:
                out.append(Chunk(doc, f"{doc} п.{num}", title, section, body))

    last_top = 0
    app, app_k, app_buf, app_title = None, 0, [], ""

    def flush_app():
        nonlocal app_k, app_buf
        if app and app_buf:
            app_k += 1
            out.append(Chunk(doc, f"{doc} прил.{app}.{app_k}", title, app_title, " ".join(app_buf).strip()))
        app_buf = []

    levels: list[str] = []
    extra_rx = re.compile(extra_appendix_at) if extra_appendix_at else None
    for ln in lines[start:]:
        # таблица мер: «ИАФ.1 | содержание | + | + | |»
        if RE_LEVELS.match(ln):
            levels = [x.strip() for x in ln.split("|")]
            continue
        mm = RE_MEASURE.match(ln)
        if mm and levels:
            flush(); buf = []; num = None
            cells = [x.strip() for x in ln.split("|")]
            content, marks = cells[1], cells[2:2 + len(levels)]
            inc = [lv for lv, mk in zip(levels, marks) if "+" in mk]
            txt = f"Мера {mm.group(1)}.{mm.group(2)}. {content}. " + (
                f"Входит в базовый набор мер для {measure_levels_label}: {', '.join(inc)}." if inc
                else f"В базовый набор мер не входит (применяется при адаптации и уточнении набора мер).")
            out.append(Chunk(doc, f"{doc} мера {mm.group(1)}.{mm.group(2)}", title, section, txt))
            continue
        if extra_rx and extra_rx.search(ln) and app is None:
            flush(); buf = []; num = None
            app, app_k, app_title = "перечень", 0, "Перечень показателей критериев значимости"
            continue
        if appendix_split or extra_rx:
            m = RE_APPX.match(ln) if appendix_split else None
            if m:
                if app is None:
                    flush(); buf = []; num = None
                else:
                    flush_app()
                app, app_k, app_title = m.group(1), 0, f"Приложение {m.group(1)}"
                continue
            if app is not None:
                ms = RE_SECTION.match(ln)
                if ms and len(ln) < 200:
                    flush_app()
                    app_title = f"{app_title.split(' / ')[0]} / {ln.strip()}"
                    continue
                if len(app_title) < 20 and not app_buf:
                    app_title = f"Приложение {app}. {ln[:150]}"
                app_buf.append(ln)
                if sum(len(x) for x in app_buf) > appendix_chunk:
                    flush_app()
                continue
        m = RE_SECTION.match(ln)
        if m and len(ln) < 200:
            flush(); buf = []; num = None
            section = f"{m.group(1)}. {m.group(2)}"
            continue
        m = RE_PUNKT.match(ln)
        if m:
            n = m.group(1)
            top = int(n.split(".")[0])
            # защита от ложных срабатываний (годы, номера в тексте): пункт верхнего уровня растет монотонно
            if "." in n or top >= last_top:
                flush(); buf = [m.group(2)]
                num = n
                last_top = max(last_top, top)
                continue
        if num is not None:
            buf.append(ln)
    flush()
    flush_app()
    # повторяющиеся номера (например, пункты разных приложений) – уточняем порядковым суффиксом
    seen: dict[str, int] = {}
    for c in out:
        k = seen.get(c.ref, 0)
        seen[c.ref] = k + 1
        if k:
            c.ref = f"{c.ref}#{k + 1}"
    return out


def save_chunks(chunks: list[Chunk], path: str | pathlib.Path) -> None:
    pathlib.Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        for c in chunks:
            f.write(json.dumps(asdict(c), ensure_ascii=False) + "\n")


def load_chunks(path) -> list[dict]:
    with open(path, encoding="utf-8") as f:
        return [json.loads(x) for x in f if x.strip()]


def chunk_text(c: dict) -> str:
    return f"[{c['ref']}] {c['title']}. {c['path']}\n{c['text']}"


_TOK = re.compile(r"[a-zа-яё0-9]+", re.I)


def tokenize(s: str) -> list[str]:
    return [w[:6] for w in _TOK.findall(s.lower()) if len(w) > 1]


class BM25:
    def __init__(self, chunks):
        from rank_bm25 import BM25Okapi

        self.chunks = chunks
        self.bm = BM25Okapi([tokenize(chunk_text(c)) for c in chunks])

    def search(self, q, k=6):
        sc = self.bm.get_scores(tokenize(q))
        idx = sorted(range(len(sc)), key=lambda i: -sc[i])[:k]
        return [self.chunks[i] for i in idx]


def norm_ref(s: str) -> str:
    """Нормализация ссылки для сравнения: регистр, пробелы, «пункт» → «п.» и т. п."""
    s = s.lower().replace("ё", "е")
    s = re.sub(r"статья\s*", "ст.", s)
    s = re.sub(r"часть\s*", "ч.", s)
    s = re.sub(r"пункт\s*", "п.", s)
    s = re.sub(r"приказ\s*(фстэк\s*(россии)?)?\s*№?\s*(\d+)", r"п\3", s)
    s = re.sub(r"[\s,]+", "", s)
    s = s.rstrip(".")
    return s
