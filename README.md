<img width="914" height="630" alt="Screenshot_1" src="https://github.com/user-attachments/assets/a5dddc8d-b9f0-4a94-bead-6a8435d440bb" />
<img width="915" height="628" alt="Screenshot_2" src="https://github.com/user-attachments/assets/6df1478b-f0a6-4734-84ff-2513304b75eb" />
<img width="915" height="629" alt="Screenshot_3" src="https://github.com/user-attachments/assets/5609b78c-8897-49e0-a6f0-630c23ef58eb" />

# Zapret 2 GUI для Linux

Нативный графический клиент на **Rust + Dioxus Desktop** для управления **Zapret 2** (`nfqws2`) и пресетами **Flowseal 2.0.0** на Linux (CachyOS / Arch и другие дистрибутивы с systemd, nftables и polkit). Приложение использует ресурсы Flowseal (`bin/`, `lists/`, `lua/`, `utils/` и стратегии `general*.bat`), автоматически загружает недостающие `nfqws2` Linux x86_64 и ресурсы Flowseal 2.0.0 в `/var/cache/zapret2`, но избавляет от ручного запуска `.bat`-скриптов.

## Возможности

**Совместимость с `service.bat`** — GUI понимает те же placeholder-ы (`%BIN%`, `%LISTS%`, `%LUA%`, `%GameFilter%`, `%YoutubeWSOptions%` и т. д.) и синхронизирует флаги `utils/game_filter.enabled` и `utils/youtube_ws.enabled`. Оригинальные скрипты и пользовательские списки остаются рабочими.
- **Управление службой `zapret2`** — systemd-юнит `/etc/systemd/system/zapret2.service`, правила nftables (таблица `inet zapret`, очередь NFQUEUE 200) и контроль состояния. Привилегированные операции выполняются через `pkexec`. Переустановка автоматически применяет выбранную стратегию, настройки Game Filter, портов и YouTube WS.
- **Game Filter** — режимы `Выключен`, `TCP + UDP`, `TCP`, `UDP` с редактируемыми диапазонами портов (по умолчанию `1024-65535`).
- **YouTube WS** — профили `disabled`, `ws-fake`, `ws-disorder`, `ws-disorder2`; параметры формируются так же, как в `service.bat`.
- **IPSet** — режимы `Загруженный список` (`lists/ipset-all.txt`), `Выключен` и `Все адреса`.
- **Активные фейки** — замена `bin/ACTIVE_DISCORD_UDP.bin` и `bin/ACTIVE_GAME_UDP.bin` файлами из папки `bin/` прямо из интерфейса.
- **Сворачивание в трей** — окно можно закрывать в системный трей; меню иконки позволяет открыть окно, запустить/остановить службу или выйти.
- **Тесты и диагностика** — автоматический перебор стратегий по `utils/targets.txt`, DPI-тест, проверка nftables, TCP timestamps, системного прокси и конфликтующих служб, обновление списков и `/etc/hosts`, очистка кэша Discord.

## Установка

### Требования

- Linux x86_64 с systemd, nftables (`nft`), polkit (`pkexec`), `curl`, `ping` и `xdg-open`.
- Для GUI: GTK 3, WebKit2GTK 4.1 и AppIndicator (`libappindicator`).
- Ресурсы Flowseal 2.0.0 и `nfqws2` v1.0.8 (Linux x86_64) загружаются автоматически при первом запуске в `/var/cache/zapret2`, если отсутствуют.

### Сборка из исходников

```bash
cargo build --release
```

Готовый бинарник:

```text
target/release/zapret2-gui
```

Запуск:

```bash
./target/release/zapret2-gui
```

Каталог установки можно переопределить переменными `ZAPRET2_ROOT` или `ZAPRET2_CACHE_DIR` (по умолчанию `/var/cache/zapret2`). Приложение работает от имени пользователя, а `pkexec` запрашивает пароль для создания каталога ресурсов при первом запуске, установки/управления systemd-службой, применения правил nftables, обновления `/etc/hosts`, изменения `sysctl` и временного запуска `nfqws2` в автотестере/DPI Checker.

## Совместимость с `service.bat`

GUI не заменяет и не изменяет оригинальные `.bat`-файлы:

- стратегии читаются из `general*.bat` в корне дистрибутива или из необязательной папки `strategies/`;
- параметры Game Filter, YouTube WS и IPSet передаются в `nfqws2` через те же placeholder-ы, что использует `service.bat`; Windows-флаги WinDivert (`--wf-*`) отфильтровываются, добавляются `--uid=0:0`, `--fwmark=0x40000000`, `--qnum=200` и `--chdir` (чтобы `blobs.lua` находил payload-файлы в `bin/`);
- выбранные режимы сохраняются в `gui_data/settings.json` и дублируются в `utils/game_filter.enabled` / `utils/youtube_ws.enabled`;
- служба устанавливается под именем `zapret2` (`/etc/systemd/system/zapret2.service`), правила nftables — в таблицу `inet zapret`;
- пользовательские файлы `*-user.txt` и остальные списки не перезаписываются без необходимости.

Не запускайте GUI и `service.bat` одновременно для одной и той же службы — используйте что-то одно.

## Структура проекта

```text
src/
  core/          работа со службой, стратегиями, настройками, списками и тестами
  ui/            интерфейс Dioxus, стили и интеграция с системным треем
  main.rs        точка входа
build.rs         служебный скрипт сборки
Cargo.toml       зависимости и профиль release-сборки
```

## Примечания

- Настройки и результаты тестов хранятся в `/var/cache/zapret2/gui_data/` и имеют права чтения для `nfqws2` после сброса привилегий.
- Если стратегия не работает, попробуйте другую из списка: работоспособность зависит от провайдера и региона. Оригинальные инструкции Flowseal по диагностике и добавлению доменов/IP остаются актуальными.

## Лицензия

Проект распространяется под лицензией [MIT](./LICENSE.txt). Zapret 2 и дистрибутив Flowseal имеют собственных авторов и собственную документацию:

- [bol-van/zapret2](https://github.com/bol-van/zapret2)
- [Flowseal/zapret-discord-youtube](https://github.com/Flowseal/zapret-discord-youtube)
