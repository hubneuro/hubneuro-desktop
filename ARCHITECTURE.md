# Архитектура HubNeuro Desktop (`hubneuro-desktop`)

Нативное кроссплатформенное приложение (Rust + GPUI) и консольный клиент `hub` (**Windows x64** — основная платформа пользователей, **Linux x86_64** — разработка и CI, **macOS arm64** — сборка на тегах/вручную).

## 1. Продуктовые принципы

1. **Простая поставка:** два нативных бинарника (`hubneuro-app` и `hub`, на Windows — `hubneuro-app.exe` и `hub.exe`) плюс `LICENSE` и `THIRD_PARTY_NOTICES`, без обязательного Node.js, Python или WSL у конечного пользователя.
2. **Безопасность новичка по умолчанию:** работа с файлами ограничена выбранной папкой (`WorkspaceJail`), правки и команды требуют подтверждения, а откат (`CheckpointManager`) работает даже без Git с проверкой SHA-256 конфликта при ручных изменениях.
3. **Понятные режимы:** интерфейс показывает **Авто** (по умолчанию), **Код**, **Эконом** и **Веб** — без внутреннего жаргона.
4. **Чистота и приватность:** встроенные скиллы и исходный код не содержат личных данных, приватных адресов и секретов (проверяется `scripts/check-skills-privacy.sh` и `gitleaks`).

## 2. Стек и фактическая структура workspace

Стек: **Rust (edition 2024)**, **GPUI (`gpui = "=0.3.0"`, `gpui-component = "1.1.0"`)**, **SQLite (`rusqlite` bundled, `SCHEMA_VERSION = 9`, WAL)**, **HTTP/SSE (`reqwest` + `rustls`)**.

```text
hubneuro-desktop/
├── Cargo.toml / Cargo.lock
├── LICENSE / THIRD_PARTY_NOTICES
├── README.md / ARCHITECTURE.md / SECURITY.md / CONTRIBUTING.md / CODE_SIGNING_POLICY.md
├── skills/                     # 15 встроенных чистых скиллов (<id>/SKILL.md)
├── scripts/                    # check-skills-privacy.sh, generate-sbom.sh
├── packaging/windows/          # hubneuro-desktop.iss, smoke-win11.ps1, tests/
└── crates/
    ├── hubneuro-core/          # Ядро БЕЗ зависимости от GPUI (`#![forbid(unsafe_code)]`)
    │   ├── config.rs           # Конфиг, дефолтный endpoint, OS-пути
    │   ├── gateway.rs          # HTTPS/loopback-HTTP SSE клиент (/v1/chat/completions, /v1/models)
    │   ├── gateway_proxy.rs    # Локальный 127.0.0.1:0 прокси с CSPRNG-токеном для внешних движков
    │   ├── quota.rs            # Чтение /site/config, /api/status, /v1/usage и заголовков квот
    │   ├── governor.rs         # QuotaGovernor (Green/Yellow/Red/HardStop/Unknown)
    │   ├── ledger.rs           # Типизированный учёт Tokens / MicroCredits / MicroUsd
    │   ├── router.rs           # Детерминированный выбор режима с учётом ручного выбора пользователя
    │   ├── profiles.rs         # Системные профили Code / Eco / Web (prompt-cache layout)
    │   ├── agent.rs            # Цикл агента, события, бюджеты, динамический хвост
    │   ├── tools.rs            # 10 локальных инструментов (read_file, apply_patch, write_file, analyze_csv, web_fetch, run_command и др.)
    │   ├── verify.rs / prewalk.rs / task_state.rs / project_map.rs / memory.rs / microagent.rs
    │   ├── security/           # WorkspaceJail, policy denylist, WriteLease, CheckpointManager
    │   ├── storage.rs          # SQLite v9 (WAL): сессии, сообщения, квитанции, память, согласия, медиа
    │   ├── secrets.rs          # OS Keychain + явное согласие для fallback
    │   ├── media/              # Фото, озвучка, раскадровки, опциональный FFmpeg, экспорт, BYOK-профили
    │   └── external_runtime/   # Манифесты, SHA-256 согласие, CLI/ACP адаптеры (opt-in)
    ├── hubneuro-skills/        # Встроенный реестр 15 скиллов и строгий загрузчик loader.rs
    ├── hubneuro-app/           # Нативное GPUI-окно (main.rs, theme.rs, markdown.rs, media_view.rs, diff_view.rs, receipts.rs и др.)
    └── hubneuro-cli/           # Консольный клиент `hub` (src/main.rs)
```

**Инвариант слоёв:** `hubneuro-core` и `hubneuro-skills` не зависят от `gpui` и тестируются через `cargo test --workspace --locked` без графического окружения.

## 3. Режимы работы и фактические границы

| Режим | Назначение | Фактическое поведение в текущей версии |
|---|---|---|
| `code` («Код») | Работа с файлами папки, правки, скрипты, отладка | Набор инструментов зависит от `ToolPack` маршрута (`read_file`, `list_dir`, `project_map`, `glob`, `search_text`, `analyze_csv`, `apply_patch`, `write_file`, `run_command`). Инструкции плана задаются промптом (автоматическая пауза до подтверждения обеспечивается политикой конкретных операций записи/команд, а не самим текстом плана). |
| `eco` («Эконом») | Быстрые вопросы, тексты, компактный контекст | Короткий стабильный системный префикс для лучшего попадания в prompt cache (фактическая скидка и кэш зависят от выбранного API-сервера), компактный бюджет скиллов и сжатие старых выводов инструментов. |
| `web` («Веб») | Разбор веб-страниц по ссылкам | Опирается на `web_fetch` (HTML → текст, SSRF-защита от loopback/LAN и приватных диапазонов). Встроенный браузер/CDP в текущей версии не поставляется. |

Выбор режима в `router.rs` пересчитывается для каждого запроса с учётом явного ручного выбора пользователя и состояния квоты.

## 4. Совместимость со шлюзом и сетевая граница

- **Протокол:** `POST /v1/chat/completions` (`stream: true`) и `GET /v1/models`. HTTPS обязателен для удалённых адресов; `http://` разрешён только для loopback.
- **Штатные метаданные HubNeuro:** при дефолтном адресе HubNeuro запрашиваются `/site/config`, `/api/status` и опционально `/v1/usage` (Bearer) для отображения статуса и лимитов.
- **Ошибки и лимиты:** классифицируются `401`, `403`, `429` (`Retry-After` + коды шлюза) и сетевые/5xx сбои; универсальные бесконечные ретраи запрещены.
- **Скиллы и внешние инструкции:** в `0.1.x` в запрос попадают только встроенные скиллы; внешний `SkillCatalog` в `hubneuro-skills` выполняет валидацию и SHA-256 проверку согласий, но его подключение в контекст модели вынесено в отдельный этап с карантином и изоляцией от `system`.

## 5. Кроссплатформенные инварианты и границы безопасности

1. **Windows-совместимость:** нативный поиск/патчинг без обязательных Unix-утилит, сохранение CRLF/LF, проверка зарезервированных имён Windows (`CON`, `NUL`, `COM1` и др.), `dunce` для путей с пробелами и кириллицей, запуск команд на Windows через PowerShell с UTF-8 выводом.
2. **Ограничения shell и внешних движков:** `WorkspaceJail` и `cwd` ограничивают файловые инструменты, но **не являются OS-песочницей** для произвольных shell-команд или внешних CLI/ACP-бинарников — они остаются привилегированными операциями с явным подтверждением.
3. **Хранение ключа:** OS Keychain по умолчанию; запасной файловый режим блокируется до явного согласия пользователя (права `0600` применяются на Unix; на Windows ACL не перенастраиваются автоматически).
4. **Диагностика запуска:** на Windows логи старта пишутся в `%LOCALAPPDATA%\HubNeuro\logs\app.log` (фиксируется целевой бэкенд `dx11` и маркер `gpu_window_initialized` после открытия окна); фактические характеристики GPU-адаптера отдельно не запрашиваются.

## 6. Текущий статус и дорожная карта (после `0.1.0-beta`)

- **Поставлено (Phase 0–11, SQLite `v9`):** десктопное окно GPUI, CLI `hub`, ядро с 10 инструментами и откатами без Git, 15 встроенных скиллов, Медиа-студия (фото/озвучка/раскадровки/экспорт без FFmpeg), локальная память папки, `doctor` и базовая Windows-упаковка (unsigned).
- **В работе (Phase 12 P0, без смены схемы `v9`):** укрепление релизного/SignPath конвейера, `ACP Write Guard`, единый резолвер и наблюдаемость скиллов, единая машина попыток/preflight/verify и UX/целостность GPUI + Медиа-студии.
- **Отложенные этапы (P1–P2, только после закрытия P0 и отдельных допусков):** `RuntimeEngine` + строгий ledger, непривилегированный `ContextInventory` для внешних скиллов/правил, потоковый `run_command` с процессным деревом, `hub eval`, реальный выбор BYOK-профиля в Студии, подпись релизов (SignPath Foundation) и отдельный пилот Image-to-Video (`SQLite v10`).
