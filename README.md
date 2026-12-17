# Учебный стенд программы «Искусственный интеллект для специалистов по информационной безопасности»


## Состав

```
common/            клиент моделей (OpenAI-совместимый интерфейс, журнал вызовов, ограничение на данные), работа с БДУ
sec01/pz12/        ПЗ 1.2 «Рабочая среда учебного стенда»: проверка стенда, конфигурация OpenCode
sec01/mcp/         сервер MCP «bdu» – доступ агента к локальной копии перечня угроз БДУ ФСТЭК России
sec01/pz13/        ПЗ 1.3 «RAG по БДУ и оценка по эталону»: подготовка данных, эталон, ответы, оценка
sec01/srs14/       СРС 1.4: расширение набора вопросов, проверка эталона
sec01/tests/       синтетическая выборка в формате БДУ, имитатор OpenAI-совместимого сервера
sec02/pz22/        ПЗ 2.2 «Вопросно-ответная система по корпусу НПА»: корпус, эталон (40 вопросов), ответы, оценка
sec02/pz23/        ПЗ 2.3 «Модель угроз учебного объекта»: шаблон, контрольный список, черновик с ИИ, сравнение с эталоном
sec03/pz32/        ПЗ 3.2 «Формирование и формальная проверка правил фильтрации»: модель политики, проверка ACL,
                   анализ конфигурации моделью, цикл «генерация – проверка – исправление», сценарий Batfish
sec03/pz33/        ПЗ 3.3 «Обнаружение аномалий сетевого трафика»: синтетический журнал Zeek, проверка утечки, оценка
sec04/pz42/        ПЗ 4.2 «Классификация предупреждений статических анализаторов»: правила Semgrep, сканирование,
                   оценка классификации TP/FP и доли «галлюцинаций»
sec04/pz43/        ПЗ 4.3 «Генерация обвязки для фаззинг-тестирования»: эталонная обвязка cJSON_Minify (libFuzzer,
                   AddressSanitizer), сборка, запуск, классификация аварий, сравнение обвязок
sec04/srs44/       СРС 4.4 «Анализ зависимостей кода ИИ»: SBOM (Syft), уязвимости (Trivy), существование пакетов (PyPI)
sec05/             раздел 5: prepare_data.py – распаковка журналов OTRF; pz52/ – ПЗ 5.2 «Формирование и проверка
                   правил обнаружения» (описания техник, варианты техник variants/, выполнение правил, показатели);
                   pz53/ – ПЗ 5.3 «Первичная обработка оповещений» (выборка оповещений и выборка с внедрением,
                   руководства, закрытые оповещения, схема ответа, check_facts.py, score_verdicts.py, задания агенту);
                   mcp/events_server.py – сервер MCP events; pz54/ – ПЗ 5.4 «Анализ отчетов об угрозах» (корпус
                   reports/, задание агенту, проверка идентификаторов ATT&CK и цитат, score_ate.py)
sec06/             раздел 6: prepare_evidence.py – рабочие копии доказательств и SHA256SUMS; common/runlog.py –
                   обвязка протоколирования команд агента; common/check_report.py – проверка отчета (СРС 6.4);
                   mcp/timeline_server.py – сервер MCP timeline; pz62/ – ПЗ 6.2 (otrf2ts.py – формат импорта
                   Timesketch, check_refs.py, score_timeline.py, задание агенту); pz63/ – ПЗ 6.3 (verify_claims.py,
                   score_findings.py, задание агенту); srs64/incident_form.md – учебная форма сведений об инциденте
sec07/             раздел 7: pz72/ – проверка признаков описаний функций, сравнение имен с символами;
                   pz73/ – проверка правил YARA (обучающие образцы, чистая выборка, отложенные образцы)
sec08/             раздел 8: pz82/stage.py – журнал комплексного практикума, pz82/score_practicum.py – сводка; srs83/ – шаблоны лабораторной работы,
                   контрольный список, протоколы
common/evtsql.py   выполнение правил Sigma и наборов Zircolite на журналах JSON (SQLite); common/attack.py – ATT&CK 20.1
evidence/          рабочие копии доказательств разделов 6–8 (формируются prepare_evidence.py и сценариями
                   сборки преподавателя; в контейнер агента подключаются только на чтение)
solutions/         материалы преподавателя (эталоны) – слушателям НЕ выдаются
data/open/         открытые данные: thrlist.xlsx (bdu.fstec.ru); npa/ – тексты НПА; gis_obrashcheniya.md – учебная система;
                   net/ – учебная сеть «Филиал» (топология, политика, конфигурация); zeek/ – синтетический журнал;
                   code/ – реальные открытые программы с известными уязвимостями (cJSON 1.7.10, cookiecutter 2.1.0);
                   otrf/ – наборы OTRF Security-Datasets (разделы 5, 6, 8); attack/ – MITRE ATT&CK 20.1 (STIX 2.1);
                   sigma/ – набор правил SigmaHQ в формате Zircolite (rules_windows_sysmon.json)
data/restricted/   данные ограниченного доступа (только локальная модель)
journal/           журналы вызовов моделей и сервера MCP
AGENTS.md          регламент работы ИИ-агента
```

## Доступ к моделям

Используется любой сервер с OpenAI-совместимым программным интерфейсом: Ollama, vLLM, llama.cpp server,
шлюз учебного стенда или внешний провайдер. Параметры – в `.env` (образец – `.env.example`):
профиль `local` (локальная модель) и профиль `external` (внешняя модель). Данные класса `restricted`
программно не передаются профилю `external` (`common/llm.py`, исключение `DataPolicyError`).

## Подготовка стенда (преподаватель)

1. Скачать перечень угроз: https://bdu.fstec.ru → «Угрозы» → «Скачать перечень угроз» (thrlist.xlsx) → `data/open/`.
2. `cp .env.example .env`, указать адреса и модели; выдать слушателям индивидуальные ключи.
3. `docker compose up -d --build`
4. Загрузить модели в Ollama (стенд без GPU – модели 3–4 млрд параметров):
   `docker compose exec ollama ollama pull qwen2.5:3b` и `docker compose exec ollama ollama pull bge-m3`
5. `docker compose exec workspace bash`, далее:
   ```
   python sec01/pz13/prepare_data.py data/open/thrlist.xlsx
   python sec01/pz13/make_questions.py data/open/bdu_threats.jsonl --n 30 --seed 1
   python sec01/pz12/check_env.py
   ```

Инструменты раздела 4 устанавливаются при сборке образа (Dockerfile): Semgrep, clang со средой компилятора
(libFuzzer, AddressSanitizer), Syft и Trivy. Проверка: `semgrep --version`, `clang --version`, `syft version`,
`trivy --version`.

## Проверка без языковой модели

```
python sec01/tests/mock_openai_server.py 8099 &          # имитатор, НЕ модель
# в .env: LOCAL_BASE_URL=http://127.0.0.1:8099/v1  LOCAL_MODEL=mock  EMBED_MODEL=mock-embed
python sec01/pz13/rag_answer.py --retriever bm25 --runs 3 --temperature 0.7 --out runs/mock_bm25
python sec01/pz13/evaluate.py runs/mock_bm25
```

## ПЗ 1.3: основной сценарий

```
for R in none bm25 vector; do
  python sec01/pz13/rag_answer.py --profile local    --retriever $R --runs 5 --temperature 0.7 --out runs/local_$R
done
python sec01/pz13/rag_answer.py --profile external --retriever bm25 --runs 5 --temperature 0.7 --out runs/external_bm25
python sec01/pz13/evaluate.py runs/local_none runs/local_bm25 runs/local_vector runs/external_bm25 --report runs/report.md
```

## Раздел 2

```
python sec02/pz22/prepare_corpus.py          # корпус data/open/npa_chunks.jsonl
python sec02/pz22/check_gold.py              # проверка эталона по текстам
python sec02/pz22/rag_npa.py --profile local --runs 3 --temperature 0.7 --out runs/npa_local
python sec02/pz22/evaluate_npa.py runs/npa_local --report runs/npa_report.md
python sec02/pz23/draft_tm.py --profile local --out work/tm_draft.yaml
python sec02/pz23/compare_tm.py work/tm_draft.yaml <эталон преподавателя> --out work/protocol.md
```

## Раздел 3

```
python sec03/pz32/acl_check.py data/open/net/r1_legacy.cfg --lint --out work/legacy_report.md
python sec03/pz32/analyze_cfg.py data/open/net/r1_legacy.cfg --profile local --runs 3 --out work/analysis_local.json
python sec03/pz32/gen_fix_loop.py --profile local --max-iter 4 --out work/gen_local
python sec03/pz32/batfish_check.py work/gen_local/config_final.cfg --host batfish   # нужен сервер Batfish
python sec03/pz33/make_synth_zeek.py                # журнал data/open/zeek/conn.log.labeled (seed 3)
python sec03/pz33/leak_check.py --code work/detector.py --train-uids work/agent_time/train_uids.txt --pred work/agent_time/pred_gboost.csv
python sec03/pz33/evaluate_detector.py work/agent_*/pred_*.csv --report work/det_report.md
```

Сервер Batfish (ПЗ 3.2) запускается отдельно: `docker compose --profile batfish up -d batfish`
(рекомендуется не менее 4 ГБ ОЗУ). Без сервера занятие выполняется с проверкой `acl_check.py`; сценарий
`batfish_check.py` при подготовке материалов проверен на совместимость с клиентом pybatfish, но с сервером не
выполнялся – преподаватель выполняет его до занятия.

Имитатор модели для разделов 3 использует ответы из каталога `MOCK_DIR` (у преподавателя – `solutions/sec03/mock`).

## Раздел 4

Учебный проект – реальные открытые программы, зафиксированные на версиях с известными уязвимостями
(каталог `data/open/code`, провенанс – в файлах `PROVENANCE.txt`). Синтетические дефекты не используются.

```
# ПЗ 4.2 — классификация предупреждений статического анализатора
python sec04/pz42/scan.py --out work/warnings.json               # 22 предупреждения (Semgrep, локальные правила)
python sec04/pz42/score_triage.py work/triage.json --report work/triage_report.md

# ПЗ 4.3 — обвязка фаззинг-тестирования cJSON_Minify (libFuzzer + AddressSanitizer)
sec04/pz43/build.sh sec04/pz43/harness_reference.c work/fuzz_ref
sec04/pz43/run_fuzz.sh work/fuzz_ref 60
python sec04/pz43/classify_crashes.py work/fuzz_ref/crashes --replay work/fuzz_ref/replay --out work/fuzz_ref/crash_report.md
python sec04/pz43/score_harness.py --run эталон=work/fuzz_ref/crash_report.json --report work/harness_compare.md

# СРС 4.4 — анализ зависимостей кода, сформированного ИИ
python sec04/srs44/check_deps.py sec04/srs44/ai_generated_example --out work/deps_report.md
```

Известные дефекты учебного проекта: cJSON 1.7.10 – CVE-2019-11834 и CVE-2019-11835 (cJSON_Minify, исправлены
в 1.7.11); cookiecutter 2.1.0 – CVE-2022-24065 (vcs.py, исправлено в 2.1.1). Эталонная разметка ПЗ 4.2 привязана
к коммитам-исправлениям. libFuzzer требует clang со средой компилятора; на стенде без неё сборка `build.sh`
недоступна – используйте автономный драйвер (`standalone_main.c`) для воспроизведения и классификации аварий.

## Раздел 5

```
python sec05/prepare_data.py                     # распаковка 7 наборов OTRF, сверка с таблицей 1 МУ
python sec05/pz52/run_rules.py --check-variants  # проверка формата вариантов техник
python sec05/pz52/run_rules.py --rules work/rules52 --out work/rules52_run
python sec05/pz52/score_rules.py work/rules52_run --report work/rules52_report.md [--review work/rules52_review.yaml]
# замена zircolite: выполнение правила или набора правил на журнале
python common/evtsql.py -e data/open/otrf/psh_lsass_memory_dump_comsvcs.json -r work/rules52/t1003_001.yml -p sysmon -o work/z_t1003.json
# ПЗ 5.3: сервер MCP events (stdio; EVENTS_CONTEXT=1 – с контекстом; EVENTS_ALERTS – выборка с внедрением)
python sec05/mcp/events_server.py --selftest A001
python sec05/pz53/check_facts.py work/verdicts_ctx.jsonl --alerts sec05/pz53/alerts.jsonl
# преподаватель: python sec05/pz53/score_verdicts.py work/verdicts_noctx.jsonl work/verdicts_ctx.jsonl --report work/verdicts_report.md
# ПЗ 5.4
python sec05/pz54/check_ids.py work/ate --attack data/open/attack/enterprise-attack-20.1.json --out work/ate_ids
python sec05/pz54/check_quotes.py work/ate_ids --reports sec05/pz54/reports --out work/ate_checked
# преподаватель: python sec05/pz54/score_ate.py work/ate work/ate_checked --report work/ate_report.md
```
Zircolite, Chainsaw и MISP в образ стенда не входят: правила выполняет `common/evtsql.py` (та же схема – таблица
SQLite, правила pySigma или набор Zircolite JSON); MISP для п. 7 ПЗ 5.4 разворачивается отдельно
(https://www.misp-project.org, официальный docker-образ) – без него пакет STIX проверяется stix2_validator.

## Раздел 6

```
python sec06/prepare_evidence.py                 # evidence/sec06, evidence/sec08 и SHA256SUMS
sha256sum -c evidence/sec06/LSASS_campaign_01/SHA256SUMS
python sec06/pz62/otrf2ts.py evidence/sec06/LSASS_campaign_01 --out work/ts
python sec06/common/runlog.py --session s62a --hypothesis "…" -- <команда>   # протоколирование команд агента
python sec06/common/runlog.py --session s62a --verify
python sec06/mcp/timeline_server.py --selftest              # сервер MCP timeline (stdio, TS_DIR=work/ts)
python sec06/pz62/check_refs.py work/timeline_agent.jsonl --timeline work/ts --report work/check_refs.md
python sec06/pz63/verify_claims.py work/findings.jsonl --journal journal/sec06/s63.jsonl --json work/verify_claims.json
python sec06/common/check_report.py work/report.md --timeline work/ts --out work/out --manifest evidence/sec06/SHA256SUMS
# преподаватель: sec06/pz62/score_timeline.py, sec06/pz63/score_findings.py (эталоны – solutions/sec06)
```
Timesketch, Plaso, Volatility 3 (с таблицами символов Windows) и Zeek устанавливаются отдельно (см. Dockerfile);
образ памяти `evidence/sec06/memlab` размещает преподаватель (собственная съемка сценария или открытый кейс
DFIR Madness Case 001 «The Stolen Szechuan Sauce», https://dfirmadness.com/the-stolen-szechuan-sauce/):
`python sec06/prepare_evidence.py --memlab <образ|zip> <трафик|zip> --source "<происхождение>"`;
без образа ПЗ 6.3 выполняется по резервному варианту (sec06/pz63/agent_task.md).

## Раздел 7

```
# преподаватель: solutions/sec07/pz72/build_target.sh; solutions/sec07/pz73/build_families.sh; python sec07/pz73/make_clean_list.py
python sec07/pz72/check_evidence.py work/functions.jsonl --binary evidence/sec07/pz72/target.str
python sec07/pz73/eval_clean.py work/rules73.yar --train evidence/sec07/pz73/train --clean evidence/sec07/pz73/clean.lst --report work/rules73_report.md
# преподаватель: score_names.py (символы), score_rules.py (отложенные образцы)
```

## Раздел 8

```
python sec08/pz82/stage.py start 1 --component own
python common/evtsql.py -e evidence/sec08/host.json -r data/open/sigma/rules_windows_sysmon.json -o work/s1_alerts.json
python sec08/pz82/stage.py done 1 --result work/s1_alerts.json
python sec08/pz82/stage.py summary
# преподаватель: сводка по группе (каталоги слушателей group/<фамилия>/work/)
python sec08/pz82/score_practicum.py group/ --report work/practicum_group.md
```

## Источники данных

- Банк данных угроз безопасности информации ФСТЭК России: https://bdu.fstec.ru (перечень угроз, открытые данные).
- Тексты нормативных правовых актов и Методики оценки угроз 2021 г. – официальные публикации (fstec.ru, pravo.gov.ru) и справочные правовые системы; редакции указаны в `sec02/pz22/corpus.yaml` и заметках преподавателя.
- ГИС «Обращение-Р», учебная сеть «Филиал» и журнал Zeek раздела 3 – синтетические данные.
- Формат журнала – по набору IoT-23 (Stratosphere Laboratory, 2020; https://www.stratosphereips.org/datasets-iot23, DOI 10.5281/zenodo.4743746); `common/zeek.py` читает и реальные файлы набора.
- Синтетическая выборка `sec01/tests/make_synthetic_bdu.py` – только для проверки программ.
-

## Быстрая проверка преподавателем

См. [ПРОВЕРКА.md](ПРОВЕРКА.md) — команды проверки, способ запуска и ограничения комплектации.
