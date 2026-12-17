"""Загрузка журналов соединений Zeek (conn.log), в том числе размеченных журналов набора IoT-23 (conn.log.labeled).

В файлах IoT-23 последние поля «tunnel_parents label detailed-label» в ряде выгрузок разделены пробелами, а не
табуляцией; загрузчик обрабатывает оба варианта. Значение «-» – отсутствие значения.
"""
from __future__ import annotations

import pandas as pd

NUM = ["duration", "orig_bytes", "resp_bytes", "missed_bytes", "orig_pkts", "orig_ip_bytes", "resp_pkts", "resp_ip_bytes"]


def load_conn(path) -> pd.DataFrame:
    fields, rows = None, []
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.rstrip("\n")
            if line.startswith("#fields"):
                fields = line.split("\t")[1:]
                # в IoT-23 заголовок может содержать «tunnel_parents   label   detailed-label» одним полем
                fx = []
                for x in fields:
                    fx += x.split()
                fields = fx
                continue
            if line.startswith("#") or not line:
                continue
            parts = line.split("\t")
            if fields and len(parts) < len(fields):
                tail = parts[-1].split()
                parts = parts[:-1] + tail
            rows.append(parts[:len(fields)] if fields else parts)
    if not fields:
        raise ValueError("в файле нет строки #fields – это не журнал Zeek")
    df = pd.DataFrame(rows, columns=fields)
    df = df.replace("-", pd.NA)
    df["ts"] = pd.to_numeric(df["ts"], errors="coerce")
    for c in NUM + ["id.orig_p", "id.resp_p"]:
        if c in df:
            df[c] = pd.to_numeric(df[c], errors="coerce")
    if "label" in df:
        df["y"] = (df["label"].astype(str).str.lower() == "malicious").astype(int)
    return df.sort_values("ts").reset_index(drop=True)
