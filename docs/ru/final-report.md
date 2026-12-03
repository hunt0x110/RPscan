# Итоговый отчёт RPscan 0.1.0

> **Обновление (0.2.0):** этот файл описывает релиз 0.1.0 и сохранён как история аудита.
> Текущий отчёт: [`artifacts/final-report-0.2.0-en.md`](../../artifacts/final-report-0.2.0-en.md).


**Дата:** 2026-12-03 UTC  
**Итоговый статус:** `READY_WITH_LIMITATIONS`  
**Repository:** <https://github.com/hunt0x110/RPscan>  
**Commit релиза:** `bc289820158fb06f3eab1dfb220f6713f88247b82cf826ce5887020b14891180`  
**Tag:** `v0.1.0`  
**Release:** <https://github.com/hunt0x110/RPscan/releases/tag/v0.1.0>

## Результат

RPscan 0.1.0 опубликован как evidence-first сканер безопасности WordPress с интерфейсом **CYBER OPERATIONS TERMINAL**, документацией на трёх языках, 57 реальными изображениями терминала и загружаемым Linux-бинарником. Бинарник был скачан с GitHub, SHA-256 совпал с опубликованным checksum, запуск `version` подтвердил версию 0.1.0 и commit `bc2898…`.

## Ссылки

- Repository: <https://github.com/hunt0x110/RPscan>
- Release: <https://github.com/hunt0x110/RPscan/releases/tag/v0.1.0>
- Binary: <https://github.com/hunt0x110/RPscan/releases/download/v0.1.0/rpscan_0.1.0_linux_amd64>
- Binary `.sha256`: <https://github.com/hunt0x110/RPscan/releases/download/v0.1.0/rpscan_0.1.0_linux_amd64.sha256>
- Archive: <https://github.com/hunt0x110/RPscan/releases/download/v0.1.0/rpscan_0.1.0_linux_amd64.tar.gz>
- Archive `.sha256`: <https://github.com/hunt0x110/RPscan/releases/download/v0.1.0/rpscan_0.1.0_linux_amd64.tar.gz.sha256>

```text
binary  ff2be9d4ef36edcb1c96d8063b7f3d0e5d35eea3b675b7df6805fa77965805e1
archive ef9578b3de3253c370511aaa5f1b14dbb61580173dca6071311552a5aab696a3
```

## Возможности и UI

- Рамка Cyber Operations Terminal, реальные version/schema/OS/mode/scope/source states.
- Группированное меню реальных операций с тегами.
- Summary Card с duration, requests, components, findings, evidence, coverage и limitations.
- Компактный режим для узкого терминала; `--no-color`, `--quiet`, `--json` корректны.
- Пассивный GET/HEAD scan, Scope Guard, fingerprint/inventory, WPVulnerability, WordPress.org metadata, Semgrep, checksum, JSON и SQLite.

## Проверки

Время: `2026-12-03T01:07Z`  
Окружение: Ubuntu Linux, Go `1.26.8`, Semgrep `1.184.0`.

| Проверка | Результат |
|---|---|
| `gofmt -l .` | PASS |
| `go test -count=1 ./...` | PASS, 120 test events / 25 packages |
| `go test -count=1 -race ./...` | PASS |
| `go vet ./...` | PASS |
| `go build` | PASS |
| Semgrep fixtures | PASS, 4 × `1/1` |
| Remote fixture E2E | PASS |
| SQLite/redaction/schema | PASS |
| 124 relative links | PASS, 0 missing |
| 57 PNG images | PASS, 19 на язык |
| Release download/checksum | PASS |
| Downloaded binary execution | PASS |

## Публикация

- Source commit: `88937975db931ed4a7d3f94a95393ec703357e9d008efa8e3eb2398e16b008ce`
- Docs commit: `7888a06e6573f53625b4d98163b8bd57a6491ddcd80e6daf7103aa1370fb1add`
- Финальный docs commit: `67e510108c9c7979ad9cec6a575ef812f083f0994d4ace52949406548b4d8e78`
- Images/HEAD перед tag: `bc289820158fb06f3eab1dfb220f6713f88247b82cf826ce5887020b14891180`
- Tag `v0.1.0` указывает на `bc2898…`.
- Remote tree: 187 blobs, 57 изображений.
- README, код, galleries и menu image совпали с локальными байт-в-байт.

Документация: `README.md`, `README-FA.md`, `docs/en/README.md`, `docs/fa/README.md`, `docs/ru/README.md`. Галереи: `docs/{en,fa,ru}/screenshots.md`. Изображения: `docs/images/{en,fa,ru}/`.

## Ограничения

- **CI/GitHub Actions:** workflow files подготовлены локально, но GitHub отклонил их tree из-за отсутствия действующего разрешения `Workflows`; workflow отсутствуют в Remote, Actions `NOT_RUN`, Release создан напрямую через API.
- **Live WPVulnerability:** `NOT_RUN`; adapter проверен fixture-тестами.
- **Live WordPress target:** `NOT_RUN`; использован loopback fixture lab.
- Version/static match не доказывает exploitability.
- Ранее раскрытые в чате токены следует отозвать/заменить.
- Платные API keys для базового пути не требуются.

## Итог

**`READY_WITH_LIMITATIONS`** — продукт, код, документация, изображения и проверенный Release готовы; ограничения CI и live-тестов явно зафиксированы.
