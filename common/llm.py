"""Единый клиент языковых моделей учебного стенда.

Доступ к моделям — через OpenAI-совместимый программный интерфейс:
  * профиль ``local``    — локальная модель (Ollama, vLLM, llama.cpp server и т. п.);
  * профиль ``external`` — внешняя модель (шлюз учебного стенда или провайдер).

Параметры задаются в файле .env (см. .env.example). Каждый вызов модели
протоколируется в journal/llm_calls.jsonl.

Ограничение на данные: сведения с классом ``restricted`` передаются только
локальной модели; попытка передать их внешней модели прерывается исключением.
"""
from __future__ import annotations

import hashlib
import json
import os
import pathlib
import time
from dataclasses import dataclass

ROOT = pathlib.Path(__file__).resolve().parents[1]
JOURNAL = pathlib.Path(os.environ.get("JOURNAL_DIR", ROOT / "journal"))


def load_env(path: pathlib.Path | None = None) -> None:
    """Загрузка переменных из .env без внешних зависимостей (существующие не перезаписываются)."""
    path = path or ROOT / ".env"
    if not path.exists():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


load_env()


@dataclass
class Profile:
    name: str
    base_url: str
    api_key: str
    model: str


def profile(name: str) -> Profile:
    p = name.upper()
    base = os.environ.get(f"{p}_BASE_URL")
    model = os.environ.get(f"{p}_MODEL")
    if not base or not model:
        raise RuntimeError(f"Профиль '{name}' не настроен: задайте {p}_BASE_URL и {p}_MODEL в .env")
    return Profile(name, base, os.environ.get(f"{p}_API_KEY", "not-needed"), model)


class DataPolicyError(RuntimeError):
    pass


class LLM:
    def __init__(self, profile_name: str = "local"):
        from openai import OpenAI  # импорт здесь, чтобы модуль загружался без пакета

        self.p = profile(profile_name)
        self.client = OpenAI(base_url=self.p.base_url, api_key=self.p.api_key, timeout=180)
        JOURNAL.mkdir(parents=True, exist_ok=True)

    def chat(self, messages: list[dict], *, temperature: float = 0.0, json_mode: bool = False,
             data_class: str = "open", tag: str = "", max_tokens: int = 800) -> str:
        if data_class != "open" and self.p.name != "local":
            raise DataPolicyError(
                f"Данные класса '{data_class}' запрещено передавать во внешний сервис (профиль '{self.p.name}')")
        kw = dict(model=self.p.model, messages=messages, temperature=temperature, max_tokens=max_tokens)
        if json_mode:
            kw["response_format"] = {"type": "json_object"}
        t0 = time.time()
        try:
            r = self.client.chat.completions.create(**kw)
        except Exception:
            if not json_mode:
                raise
            kw.pop("response_format")  # не все серверы поддерживают JSON-режим
            r = self.client.chat.completions.create(**kw)
        text = r.choices[0].message.content or ""
        usage = getattr(r, "usage", None)
        self._log({
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S"), "tag": tag, "profile": self.p.name,
            "model": self.p.model, "temperature": temperature, "data_class": data_class,
            "prompt_sha256": hashlib.sha256(json.dumps(messages, ensure_ascii=False).encode()).hexdigest()[:16],
            "latency_s": round(time.time() - t0, 3),
            "prompt_tokens": getattr(usage, "prompt_tokens", None),
            "completion_tokens": getattr(usage, "completion_tokens", None),
        })
        return text

    def embed(self, texts: list[str]) -> list[list[float]]:
        model = os.environ.get("EMBED_MODEL") or self.p.model
        r = self.client.embeddings.create(model=model, input=texts)
        return [d.embedding for d in r.data]

    @staticmethod
    def _log(rec: dict) -> None:
        with open(JOURNAL / "llm_calls.jsonl", "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")


def parse_json(text: str) -> dict:
    """Извлечение JSON-объекта из ответа модели (малые модели нередко добавляют текст вокруг)."""
    text = text.strip()
    if text.startswith("```"):
        text = text.strip("`")
        text = text[text.find("{"):] if "{" in text else text
    start, end = text.find("{"), text.rfind("}")
    if start < 0 or end <= start:
        return {}
    try:
        return json.loads(text[start:end + 1])
    except json.JSONDecodeError:
        return {}
