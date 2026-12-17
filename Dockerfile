FROM python:3.12-slim

RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        git curl ca-certificates nodejs npm \
        build-essential clang llvm \
        yara binutils tshark file xxd \
    && rm -rf /var/lib/apt/lists/*
# clang + llvm: сборка обвязок фаззинг-тестирования с libFuzzer и AddressSanitizer (раздел 4, ПЗ 4.3).
# ИИ-агент OpenCode (https://opencode.ai)
RUN npm install -g opencode-ai && npm cache clean --force

# Syft и Trivy — анализ состава ПО и известных уязвимостей зависимостей (раздел 4, СРС 4.4).
# Версии зафиксируйте на стенде; установка требует доступа в сеть при сборке образа.
RUN curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sh -s -- -b /usr/local/bin \
    && curl -sSfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sh -s -- -b /usr/local/bin

# Раздел 5: Zircolite (необязательно; без него используется common/evtsql.py с тем же результатом).
# Раздел 6: Volatility 3 (pip volatility3; таблицы символов Windows загрузить заранее – в изолированном сегменте
#   сервер символов недоступен), Zeek (отдельный пакет, по документации zeek.org), Timesketch и Plaso – отдельные
#   контейнеры по официальным инструкциям (https://timesketch.org, https://plaso.readthedocs.io).
# Раздел 7: Ghidra 12.1.4 (JDK 21) и GhidraMCP – по инструкции https://github.com/LaurieWired/GhidraMCP.
# Версии всех средств зафиксируйте на стенде.

COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt

RUN useradd -m -u 1000 student
USER student
WORKDIR /work
