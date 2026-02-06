# LocalRecv - LocalSend Protocol Server

LocalRecv is a Python server implementing the LocalSend protocol for automatic file reception over the local network.

## Features

- Receive files from LocalSend clients (Android, iOS, Windows, macOS, Linux)
- Support for all LocalSend API versions (v1, v2, v3)
- Unique device name generation

## Requirements

- Python 3.8 or higher
- Access to local network

## Installation

1. Clone or download the repository:
```bash
git clone https://github.com/byjk/localrecv.git
cd localrecv
```

2. Install dependencies:
```bash
pip install -r requirements.txt
```

## Installation with uv (Recommended)

[uv](https://github.com/astral-sh/uv) is an extremely fast Python package installer and resolver, written in Rust. It's 10-100x faster than pip and can significantly speed up your development workflow.

### Install uv

```bash
# On Linux/macOS
curl -LsSf https://astral.sh/uv/install.sh | sh

# On Windows
powershell -c "irm https://astral.sh/uv/install.ps1 | iex"

# Or using pip
pip install uv
```

### Run the project

```bash
uv run localrecv.py
```

## Running

### Basic run
```bash
uv run localrecv.py
```

### Run with device name
```bash
uv run localrecv.py --name "My Server"
```

### Run with verbose logging
```bash
uv run localrecv.py --name "My Server" --verbose
```

## Command Line Arguments

| Parameter | Short format | Description | Default |
|-----------|--------------|-------------|---------|
| `--name` | - | Device name to display on the network | Random name (e.g., "Crimson Flametrix") |
| `--verbose` | `-v` | Enable verbose logging (INFO level) | Disabled |

## Usage

1. Start the server:
```bash
python localrecv.py --name "My Computer" --verbose
```

2. The server will automatically:
   - Generate cryptographic keys
   - Create a self-signed certificate
   - Start sending announcements to the network
   - Wait for incoming files

3. Open the LocalSend app on another device (phone, tablet, another computer)

4. The device named "My Computer" will appear in the list of available devices

5. Select files to send — they will be saved in the current directory

## Stopping the Server

Press `Ctrl+C` in the terminal where the server is running.

## Logging

By default, the server only outputs warnings and errors. To view detailed information, use the `--verbose` flag:

```bash
python localrecv.py --verbose
```

Example output:
```
2026-01-29 16:00:00 - INFO - Generating cryptographic keys...
2026-01-29 16:00:00 - INFO - Fingerprint: sha256.abc123...
2026-01-29 16:00:00 - INFO - Local IPs: 192.168.1.100
2026-01-29 16:00:00 - INFO - Self-signed certificate generated
2026-01-29 16:00:01 - INFO - HTTPS server started on 0.0.0.0:53317
2026-01-29 16:00:01 - INFO - Sending multicast announcements...
2026-01-29 16:00:01 - INFO - Announcement sent (delay: 0.1s)
```

## File Saving

Files are saved in the current working directory (where the script is running). File names are automatically sanitized from dangerous characters.

## Links

- [LocalSend Official Website](https://localsend.org/)
- [LocalSend GitHub](https://github.com/localsend/localsend)

---

# LocalRecv - Сервер протокола LocalSend

LocalRecv — это сервер на Python, реализующий протокол LocalSend для автоматического приёма файлов по локальной сети.

## Возможности

- Приём файлов от клиентов LocalSend (Android, iOS, Windows, macOS, Linux)
- Поддержка всех версий API LocalSend (v1, v2, v3)
- Генерация уникального имени устройства

## Требования

- Python 3.8 или выше
- Доступ к локальной сети

## Установка

1. Клонируйте или скачайте репозиторий:
```bash
git clone https://github.com/byjk/localrecv.git
cd localrecv
```

2. Установите зависимости:
```bash
pip install -r requirements.txt
```

## Установка с помощью uv (Рекомендуется)

[uv](https://github.com/astral-sh/uv) — это чрезвычайно быстрый установщик пакетов и резолвер зависимостей для Python, написанный на Rust. Он в 10-100 раз быстрее pip и может значительно ускорить ваш рабочий процесс разработки.

### Установка uv

```bash
# На Linux/macOS
curl -LsSf https://astral.sh/uv/install.sh | sh

# На Windows
powershell -c "irm https://astral.sh/uv/install.ps1 | iex"

# Или используя pip
pip install uv
```


### Запуск проекта

```bash
uv run localrecv.py
```

## Запуск

### Базовый запуск
```bash
python localrecv.py
```

### Запуск с именем устройства
```bash
python localrecv.py --name "Мой Сервер"
```

### Запуск с подробным логированием
```bash
python localrecv.py --name "Мой Сервер" --verbose
```

## Параметры командной строки

| Параметр | Короткий формат | Описание | По умолчанию |
|----------|----------------|----------|--------------|
| `--name` | - | Имя устройства, которое будет отображаться в сети | Случайное имя (например, "Crimson Flametrix") |
| `--verbose` | `-v` | Включить подробный вывод логов (INFO уровень) | Отключено |

## Использование

1. Запустите сервер:
```bash
python localrecv.py --name "Мой Компьютер" --verbose
```

2. Сервер автоматически:
   - Сгенерирует криптографические ключи
   - Создаст самоподписанный сертификат
   - Начнёт отправлять объявления в сеть
   - Ожидать входящие файлы

3. Откройте приложение LocalSend на другом устройстве (телефон, планшет, другой компьютер)

4. Устройство с именем "Мой Компьютер" появится в списке доступных устройств

5. Выберите файлы для отправки — они будут сохранены в текущей директории

## Остановка сервера

Нажмите `Ctrl+C` в терминале, где запущен сервер.

## Логирование

По умолчанию сервер выводит только предупреждения и ошибки. Для просмотра подробной информации используйте флаг `--verbose`:

```bash
python localrecv.py --verbose
```

Пример вывода:
```
2026-01-29 16:00:00 - INFO - Generating cryptographic keys...
2026-01-29 16:00:00 - INFO - Fingerprint: sha256.abc123...
2026-01-29 16:00:00 - INFO - Local IPs: 192.168.1.100
2026-01-29 16:00:00 - INFO - Self-signed certificate generated
2026-01-29 16:00:01 - INFO - HTTPS server started on 0.0.0.0:53317
2026-01-29 16:00:01 - INFO - Sending multicast announcements...
2026-01-29 16:00:01 - INFO - Announcement sent (delay: 0.1s)
```

## Сохранение файлов

Файлы сохраняются в текущую рабочую директорию (там, где запущен скрипт). Имена файлов автоматически очищаются от опасных символов.

## Ссылки

- [LocalSend Official Website](https://localsend.org/)
- [LocalSend GitHub](https://github.com/localsend/localsend)
