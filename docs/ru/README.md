# RPscan — руководство на русском

**Know Your Attack Surface. Validate Your Findings.**  
**Знай свою поверхность атаки. Подтверждай находки.**

RPscan — пассивный **сканер безопасности и инструмент оценки уязвимостей WordPress** с ограничением scope для **авторизованного пентеста и Bug Bounty**. Инструмент написан на Go и создаёт JSON-отчёт, основанный на свидетельствах. RPscan не эксплуатирует цели.

> Изображения в этом руководстве — реальный рендер вывода терминала RPscan, а не постановочные скриншоты рабочего стола.

## Содержание

1. [Безопасность и авторизация](#1-безопасность-и-авторизация)
2. [Требования](#2-требования)
3. [Сборка и установка](#3-сборка-и-установка)
4. [Быстрый старт](#4-быстрый-старт)
5. [Пассивное удалённое сканирование](#5-пассивное-удалённое-сканирование)
6. [Локальный аудит](#6-локальный-аудит)
7. [Меню](#7-меню)
8. [Справочник Scope](#8-справочник-scope)
9. [Источники данных](#9-источники-данных)
10. [Отчёт и свидетельства](#10-отчёт-и-свидетельства)
11. [Интерпретация находок](#11-интерпретация-находок)
12. [Устранение неполадок](#12-устранение-неполадок)
13. [Ограничения](#13-ограничения)
14. [FAQ](#14-faq)
15. [Тестирование и проверка](#15-тестирование-и-проверка)
16. [Участие в разработке](#16-участие-в-разработке)
17. [Ответственное использование и раскрытие](#17-ответственное-использование-и-раскрытие)
18. [Руководство WordPress Connector](connector.md)

## 1. Безопасность и авторизация

RPscan предназначен только для систем, которыми вы владеете или на тестирование которых у вас есть явное разрешение. Файл `scope.yaml` содержит внутреннюю ссылку на авторизацию, но не заменяет письменное разрешение. Перед сканированием:

- Подтвердите цель, временное окно, разрешённые проверки и требования к отчёту.
- Сделайте scope максимально узким.
- Не сканируйте сторонние домены, общие сервисы и внутренние metadata endpoints.
- Не используйте RPscan для эксплуатации, brute force, DoS, credential-атак или изменения данных.
- Остановитесь, если цель, redirect или DNS-ответ выходит за разрешённый scope.

По умолчанию отправляются только `GET` и `HEAD`. Изменяющие состояние запросы не отправляются.

## 2. Требования

- Go **1.26.8** или совместимый новый toolchain
- Поддерживаемая ОС (release target — Linux amd64)
- Опционально: Semgrep CLI для локального статического анализа
- Docker, PostgreSQL, Git runtime и платный API key для базового сценария не требуются

RPscan никогда не устанавливает Semgrep автоматически и не скачивает правила во время скана.

## 3. Сборка и установка

```bash
git clone https://github.com/hunt0x110/RPscan.git
cd RPscan
go build -trimpath -o rpscan ./cmd/rpscan
./rpscan version
```

Если Git не используется, скачайте source archive и выполните ту же команду сборки.

```bash
go build -trimpath \
  -ldflags "-s -w -X github.com/hunt0x110/rpscan/internal/buildinfo.Commit=<commit>" \
  -o rpscan ./cmd/rpscan
```

### Установка из GitHub Release

Когда опубликован Release с тегом, скачайте linux amd64 archive и файл `.sha256` со [страницы Releases](https://github.com/hunt0x110/RPscan/releases/tag/v0.3.2), проверьте checksum, распакуйте архив и поместите `rpscan` в `PATH`. Проверьте checksum скачанного файла перед запуском; непроверенный сторонний бинарник не считается официальным.

## 4. Быстрый старт

### 4.1 Scope

```bash
./rpscan scope --example > scope.yaml
```

Отредактируйте файл. Не сканируйте пример `staging.example.test`.

```yaml
version: 1
engagement:
  name: "authorized-staging-audit"
  authorization_reference: "ticket-SEC-1042"
  expires_at: "2027-01-31T23:59:59Z"
  lab_mode: false
targets:
  - base_url: "https://staging.example.test/"
    allowed_hosts:
      - "staging.example.test"
    allowed_path_prefixes:
      - "/"
    max_requests: 24
    max_response_bytes: 2097152
    allow_passive_scan: true
    allow_local_audit: false
policy:
  allow_redirects_same_host: true
  max_redirects: 3
  allow_external_asset_fetch: false
  allow_state_changing_methods: false
  allow_private_targets: false
```

Проверка до сетевых запросов:

```bash
./rpscan scope validate --scope scope.yaml
```

![Проверка scope](../images/ru/scope.png)

### 4.2 Запуск

```bash
./rpscan scan \
  --url https://staging.example.test/ \
  --scope scope.yaml \
  --out rpscan-report.json
```

### 4.3 Проверка отчёта

```bash
./rpscan validate-report --input rpscan-report.json
```

## 5. Пассивное удалённое сканирование

![Быстрый пассивный скан](../images/ru/quick-scan.png)

Скан выполняет ограниченный запрос корня, опциональный same-origin запрос REST index, пассивный разбор, inventory компонентов, наблюдения HTTP/TLS и lookup advisory для наблюдаемых компонентов.

Разрешены только методы:

```text
GET, HEAD
```

Каждый запрос обязан соответствовать:

- схема `http` или `https`
- host в `allowed_hosts`
- path внутри разрешённого prefix
- port соответствует base URL
- нет userinfo, control characters, encoded separators и dot-segment escape
- все resolved IP публичные, кроме lab mode и двух явных private opt-in
- лимиты request/byte/time/redirect/concurrency

Основные флаги:

| Флаг | По умолчанию | Примечание |
|---|---:|---|
| `--mode` | `passive` | Другие режимы отклоняются |
| `--max-requests` | scope | Можно только уменьшить лимит scope |
| `--max-response-bytes` | scope | Можно только уменьшить лимит scope |
| `--timeout` | `10s` | Не более 30s |
| `--total-timeout` | `120s` | Не более 10m |
| `--concurrency` | `4` | 1..8 |
| `--offline` | false | Не вызывать advisory providers |
| `--allow-private-targets` | false | Нужны lab mode и policy opt-in |
| `--db` | user data path | `none` отключает историю |

![Inventory компонентов](../images/ru/inventory.png)

## 6. Локальный аудит

![Локальный статический анализ](../images/ru/local-analysis.png)

```bash
./rpscan audit-local --path /path/to/wordpress --out rpscan-local-report.json
```

Локальный аудит:

- читает версию core из `wp-includes/version.php`
- читает имя/версию плагина из главного PHP header
- читает имя/версию темы из `style.css`
- не переходит по symlink за пределы root
- запускает встроенный Semgrep rule bundle, если Semgrep установлен
- при отсутствии Semgrep сообщает `not_available`, а не executed

Semgrep-правила покрывают четыре семейства кандидатов:

- tainted input в output (XSS candidate)
- tainted input в SQL sink (SQLi candidate)
- tainted input в исполнение команды
- tainted input в `unserialize()`

Все static-результаты остаются `potentially_vulnerable`.

```text
--no-semgrep               отключить static analysis
--rules FILE               использовать явный Semgrep rule file
--allow-provider-network   включить сравнение checksum core
--db none                  отключить локальную историю
```

Различие checksum — подозрительное наблюдение, не доказательство malware. Symlink-родитель вне root отклоняется.

## 7. Меню

![Главное меню](../images/ru/menu.png)

```bash
./rpscan menu
# или запуск rpscan в интерактивном TTY
```

Консоль использует рамку Cyber Operations Terminal, реальные OS/schema/scope/source states, сгруппированные операции с тегами, текстовые статусы (не только цвет), границу безопасности и итоговую Summary Card из реальных метрик. На узком терминале показывается компактный баннер; `--json` и перенаправленный машинный вывод не получают баннер. Заглушек нет.

Язык: `--lang en|fa|ru` или `RPSCAN_LANG`. `RPSCAN_NO_MENU=1` отключает автоматический запуск меню.

[Открыть галерею из 22 реальных скриншотов](screenshots.md).

## 8. Справочник Scope

| Поле | Значение |
|---|---|
| `engagement.name` | Название engagement |
| `engagement.authorization_reference` | Ссылка на ticket/contract; не само разрешение |
| `engagement.expires_at` | RFC3339 expiry; обязательно |
| `engagement.lab_mode` | Режим lab для private targets |
| `targets[].base_url` | Авторизованный root URL |
| `targets[].allowed_hosts` | Точный host allowlist |
| `targets[].allowed_path_prefixes` | Path prefixes с границей сегмента |
| `targets[].max_requests` | 1..100 |
| `targets[].max_response_bytes` | 1 KiB..8 MiB |
| `targets[].allow_passive_scan` | Нужно для remote scan |
| `targets[].allow_local_audit` | Зарезервировано для local policy |
| `policy.allow_redirects_same_host` | Только проверенные same-host redirects |
| `policy.max_redirects` | 0..5; каждый hop расходует request budget |
| `policy.allow_state_changing_methods` | Должно быть false |
| `policy.allow_private_targets` | Требует `lab_mode: true` |

Private target принимается только при всех трёх условиях:

1. `engagement.lab_mode: true`
2. `policy.allow_private_targets: true`
3. CLI `--allow-private-targets`

## 9. Источники данных

| Источник | Роль | Ключ |
|---|---|---|
| WPVulnerability | Основной advisory provider | Нет |
| WordPress.org Plugin Information API | Только metadata плагина | Нет |
| Semgrep CLI | Опциональный локальный анализ | Нет |
| WPScan/Patchstack/NVD | Не включены в 0.1 | — |

Endpoint mapping проверен по OpenAPI snapshot в `docs/vendor/`. Ошибки provider, schema drift, 403/503 и timeout являются ошибками, а не «уязвимостей нет». Cache свежий 24 часа и может использоваться stale до 7 дней с видимым ограничением.

![Сопоставление advisory в fixture lab](../images/ru/advisories.png)

Изображение advisory создано на локальном fixture lab и не означает доступность публичного provider во время генерации документации.

## 10. Отчёт и свидетельства

![Проверка отчёта](../images/ru/report.png)

Отчёты используют schema version `1.0.0`, проверяются до записи и пишутся атомарно с mode `0600`.

Основные поля:

- `scan`: id, timestamps, mode, status, authorization reference, target label
- `tool`: `rpscan`, version, optional build commit
- `coverage`: статус каждого engine
- `components`: наблюдаемые компоненты и confidence
- `evidence`: очищенное наблюдение с source/time/method/limitations
- `findings`: status, severity, confidence, evidence IDs, remediation и limitations
- `errors`: recoverable/nonrecoverable run errors

Coverage statuses: `executed`, `skipped`, `not_available`, `failed`, `inconclusive`. `partial` означает, что хотя бы один engine не завершился; это не чистый результат.

### Свидетельства и redaction

Evidence может содержать короткий очищенный excerpt или hash и не сохраняет полный body. Authorization, Cookie, API keys, tokens, nonces, passwords и email очищаются. Не добавляйте raw secrets в metadata, rules или issue attachments.

## 11. Интерпретация находок

![Статус и ограничения находки](../images/ru/finding.png)

| Статус | Значение |
|---|---|
| `affected_version_match` | Версия входит в диапазон provider; exploitability не доказана |
| `potentially_vulnerable` | Static/weak indicator, требуется review |
| `likely_vulnerable` | Более сильные свидетельства, но не доказательство поведения |
| `inconclusive` | Недостаточные/противоречивые/неподдерживаемые данные |
| `blocked_by_control` | WAF/ACL/error помешали выводу |
| `not_detected` | Проверка выполнена, индикатор не найден; это не гарантия безопасности |
| `not_tested` | Проверка не выполнялась |
| `not_applicable` | Нет предусловий |
| `confirmed_behavior` | Только для независимо подтверждённого поведения; в 0.1 из passive/static не заявляется |

Не объединяйте severity, confidence, exploitability и site risk в одно число. Отчёт хранит их отдельно с limitations.

## 12. Устранение неполадок

### «scope violation» или exit 3

Цель/redirect не разрешены. Проверьте host, path, port, base URL, expiry и opt-in для private target. Не ослабляйте allowlist ради прохождения скана.

### Provider failed и exit 5

Скан цели может быть валидным, но provider завершился ошибкой. Проверьте сеть и `sources status --check`. Ошибка provider не означает «уязвимостей нет».

### Semgrep `not_available`

Установите Semgrep самостоятельно или используйте `--no-semgrep`. RPscan не устанавливает его. Отсутствующий engine никогда не становится PASS.

### TLS certificate error

Сертификат цели недействителен или не доверен. RPscan не имеет insecure TLS switch. Исправьте сертификат или используйте авторизованный lab с доверенным сертификатом.

### Permission denied для истории

Выберите private path через `--db`/`RPSCAN_DB`; default находится в `$XDG_DATA_HOME` или `~/.local/share/rpscan`.

### Отчёт не записывается

Каталог вывода должен быть writable. RPscan не пишет schema-invalid отчёт; exit code `4`.

## 13. Ограничения

- Passive/static analysis не может доказать все уязвимости.
- Asset `?ver=` может быть cache-buster; confidence версии низкий.
- WordPress metadata и generator tags можно подделать или удалить.
- CDN/WAF может скрывать или изменять свидетельства.
- Покрытие advisory зависит от provider и качества identity/version.
- Backports и custom patches делают range matching неточным.
- Semgrep покрывает только четыре bundled rule family.
- В 0.1 нет authenticated или state-changing testing.
- Нет HTML/SARIF отчёта и telemetry.
- Доступность публичного provider — внешняя зависимость.

## 14. FAQ

**RPscan находит все уязвимости?** Нет. Он повышает покрытие и качество evidence на ограниченной поверхности. Это не exploit и не полная гарантия.

**«Нет находок» означает безопасность?** Нет. `not_detected` не доказывает безопасность.

**Можно сканировать private lab?** Да, с lab mode, private-target policy и CLI opt-in. Не используйте это для произвольных внутренних сервисов.

**Нужен API key?** Нет для WPVulnerability/WordPress.org metadata и Semgrep. WPScan/Patchstack в 0.1 не включены.

**Отправляет ли POST?** Нет. Target methods ограничены GET/HEAD, state-changing policy должна оставаться false.

**Отчёт безопасно публиковать?** Он очищается, но target URLs, inventory и security posture чувствительны. Проверьте перед публикацией.

## 15. Тестирование и проверка

![Test suite](../images/ru/tests.png)

```bash
gofmt -l .
go test ./...
go vet ./...
go build ./...
go test -race ./...
```

Все четыре Semgrep rules имеют positive/negative fixtures. Запускайте `bash scripts/test_semgrep_rules.sh`: скрипт вызывает Semgrep test harness для каждого fixture отдельно, поскольку Semgrep 1.184.0/Python 3.14 падает в upstream при комбинации file config + directory target. Go harness также запускает все четыре fixture напрямую. Сводка тестов текущего релиза, команды воспроизведения и ограничения доступны в [`../testing.md`](../testing.md).

Финальный интерфейс и все 22 снимка перечислены в [галерее скриншотов](screenshots.md). Все изображения получены запуском финального бинарника под pseudo-TTY на локальном lab; текст вывода не рисовался вручную.

## 16. Участие в разработке

Прочитайте `CONTRIBUTING.md`. Для изменения поведения сначала добавьте failing test. Unit tests должны быть offline и non-destructive. Не ослабляйте scope, redaction или evidence controls.

## 17. Ответственное использование и раскрытие

Используйте RPscan только с авторизацией. Соблюдайте правила программы, rate limits, privacy и disclosure timeline. Об уязвимостях самого RPscan сообщайте через GitHub Security Advisories; см. `SECURITY.md`.

## 18. Версия 0.2.0 — AI, коннектор и ограниченные задачи

Пассивный скан, локальный аудит, Semgrep и сопоставление advisory не изменились. 0.2.0 добавляет три **опциональных** модуля. Все они выключены по умолчанию и не нужны для обычного сканирования.

### 18.1 AI-помощник (выключен по умолчанию)

```bash
./rpscan ai status
./rpscan ai configure --mode assisted --provider ollama-local --model qwen2.5:7b
./rpscan ai status --check
./rpscan ai triage --input report.json --out report.ai.json
```

- Текст помощника сохраняется в блоке `ai_assistance`. Поля `status`, `severity` и `confidence` копируются из сканера и не могут быть изменены моделью.
- В prompt попадают только metadata скана, поля находок и отредактированные по длине фрагменты evidence. Фрагменты кода статического анализа не отправляются без `--allow-source-code`.
- `max_requests`, `max_input_bytes`, `timeout_seconds` и `max_output_tokens` проверяются по жёстким лимитам при загрузке конфигурации.
- Локальная модель Ollama не создаёт внешнего трафика. RPscan никогда не скачивает модель: если её нет, выводится понятное сообщение, а ручной путь остаётся доступным.
- Удалённые endpoint обязаны использовать HTTPS, кроме loopback. API-ключ читается из указанного файла, а не из конфигурации или аргумента командной строки.

### 18.2 Плагин-коннектор WordPress (опционально, read-only)

Плагин в `wordpress-plugin/rezhunting-security-evidence-connector` предоставляет `ping`, `inventory` и `checks` через три аутентифицированных `GET`-маршрута.

```bash
bash scripts/build_wordpress_plugin.sh          # dist/rpscan-connector-0.2.0.zip
./rpscan connector pair --site https://your-authorized-site.example
./rpscan connector inventory --site https://your-authorized-site.example
./rpscan connector forget --site https://your-authorized-site.example
```

Токен печатается один раз, локально хранится с правами `0600`, а в WordPress — только как HMAC с ключом сайта. Запросы требуют HTTPS, ограничены 60 в минуту на клиента и аудируются. В плагине нет маршрута записи, shell и доступа к файлам.

Инвентарь коннектора — это evidence от самого сайта, а не замена анализа исходников: для статического анализа запустите `rpscan audit-local --path` на копии кода.

### 18.3 Ограниченные автономные задачи (опционально)

```bash
cp jobs.example.yaml jobs.yaml && $EDITOR jobs.yaml
./rpscan jobs run --spec jobs.yaml
```

Spec объявляет одну цель, один scope-файл, интервал, `max_runs` и `max_duration_seconds`. RPscan заново проверяет scope на каждом запуске, останавливается по любому бюджету и после двух подряд ошибок, а каждое действие пишет в JSONL audit log (`RPSCAN_AUDIT_LOG`, по умолчанию `~/.local/state/rpscan/audit.jsonl`). Задача не может добавить цели или расширить scope; автономный режим не означает неограниченные полномочия.

### 18.4 Покрытие OWASP Top 10:2025

```bash
./rpscan owasp coverage
./rpscan owasp coverage --category A05 --json
```

Матрица помечает каждую проверку как `implemented`, `partial`, `human_review_required` или `not_implemented`, указывает режим, rule IDs и то, чего проверка не видит. Ни одна категория не объявляется полностью покрытой.

### 18.5 Статус проверки релиза

Сводка проверки текущего релиза приведена в [`../testing.md`](../testing.md). Коннектор запускался в loopback-лаборатории WordPress, а совместимый hosted AI-provider проходил тест подключения. Проверки HTTPS/TLS и нагрузка на внешнем сетевом периметре для оценки DoS остаются `NOT_RUN`. В репозитории нет опубликованного workflow GitHub Actions, поэтому проверки нужно запускать локально.

## 19. Лаборатория безопасности (0.2.1)

Реальная лаборатория WordPress 7.1.5 только на loopback (PHP 8.5 + SQLite drop-in) находится в
[`tests/security-lab/`](../../tests/security-lab/README.md) вместе с уязвимым плагином, его безопасным
аналогом и измеренными результатами. Полные доказательства:
[`../testing.md`](../testing.md).

Измерено в лаборатории:

- прямой скан определил версию WordPress, публичный REST и отсутствие заголовков, но **не обнаружил ни одной** из шести внедрённых уязвимостей кода;
- коннектор вернул полный инвентарь плагинов/тем и четыре проверки конфигурации; pairing, отзыв токена, rate limit и audit работают;
- статический анализ 0.2.2 отмечает 6 из 6 дефектов в правильной категории (включая path traversal и отсутствие проверки capability) и даёт **ноль** находок на безопасном аналоге;
- моделирование sanitizer-функций WordPress сократило кандидатов на чистом дереве WordPress с 200 до 36 и убрало оба ложных срабатывания на безопасном плагине.

Лаборатория также выявила три реальных дефекта, исправленных в 0.2.1: отсутствие модели sanitizer-функций в правилах, расхождение встроенного набора правил и проверка коннектора, которая обращалась к сайту по HTTP и всегда давала `unknown`.

## 20. Версия 0.3.0 — удалённые проверки экспозиции и ZIP-аудит

- Пассивный удалённый скан теперь проверяет (только если цель уже похожа на WordPress): `/wp-json/wp/v2/users`, `/readme.html`, `/xmlrpc.php` и `/wp-content/debug.log`. Каждая проверка — один ограниченный запрос в том же scope; тело ответа не сохраняется.
- `rpscan audit-local --zip bundle.zip` проверяет архив плагина/темы/сайта без установки. Распаковка отклоняет абсолютные пути, `..`, symlink и слишком большие архивы; чистый бандл плагина/темы описывается по header-метаданным.
- Статические правила моделируют больше sanitizer-функций WordPress: кандидаты на чистом дереве сократились с 44 до 36, а lab-фикстуры остаются 6/6 без ложных срабатываний.
