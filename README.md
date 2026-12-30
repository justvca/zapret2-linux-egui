# Zapret 2 GUI для Linux

<p align="center">
  <img src="https://github.com/user-attachments/assets/21242e01-cd28-4fd0-83ad-6e3b3e280e68" alt="Главное окно Zapret 2 GUI" width="820">
</p>

<details>
<summary>Ещё скриншоты (Настройки и Тесты и диагностика)</summary>
<br>
<table>
  <tr>
    <td align="center"><strong>Настройки</strong></td>
    <td align="center"><strong>Тесты и диагностика</strong></td>
  </tr>
  <tr>
    <td><img src="https://github.com/user-attachments/assets/54fe53d3-27a4-4722-95d2-1c1e4b7f7bb0" alt="Настройки Zapret 2 GUI"></td>
    <td><img src="https://github.com/user-attachments/assets/e322e7c1-d347-4774-98d1-069ef2ed7584" alt="Тесты и диагностика Zapret 2 GUI"></td>
  </tr>
</table>
</details>

Нативный графический клиент на **Rust + egui/eframe** для управления **Zapret 2** (`nfqws2`) и пресетами **Flowseal 2.0.0** в Linux. Приложение работает поверх ресурсов Flowseal (`bin/`, `lists/`, `lua/`, `utils/` и стратегий `general*.bat`), автоматически подтягивает нужные компоненты и избавляет от ручной настройки скриптов и правил фаервола (`nftables` / `iptables`).

## Установка

### Требования

- Linux x86_64 (CachyOS, Arch Linux, Ubuntu, Debian, Fedora и другие дистрибутивы с `systemd`, `nft` или `iptables`, `pkexec`, `curl`, `ping`, `xdg-open`).
- Права администратора через `polkit` для управления службой и правилами фаервола.

### Порядок действий

1. Скачайте архив `zapret2-gui-linux-x86_64.tar.gz` из раздела **Releases**.
2. Распакуйте его в удобную папку и выдайте права на запуск:
   ```bash
   chmod +x zapret2-gui
   ```
3. Запустите приложение:
   ```bash
   ./zapret2-gui
   ```
4. Установите службу `zapret2.service` через приложение — правило Polkit для `pkexec` настраивается автоматически при установке службы `systemd`.

## Возможности

- **Управление службой и стратегиями** — установка, обновление и удаление юнита `zapret2.service` в `systemd`, отображение статуса `nfqws2`, выбор стратегии из официальных `.bat`-файлов Flowseal и просмотр журнала событий.
- **Гибкая фильтрация** — настройка игрового фильтра (`Выкл`, `TCP + UDP`, `TCP`, `UDP`), режимов IPSet (`Список`, `Выкл`, `Все IP`), параметров YouTube WS и замена активных фейк-пакетов (`ACTIVE_DISCORD_UDP.bin`, `ACTIVE_GAME_UDP.bin`).
- **Поддержка фаерволов и системная интеграция** — работа с `nftables` (`inet zapret`, NFQUEUE 200) и `iptables`, повышение прав по запросу через `polkit` (`pkexec`) только для системных операций (`systemctl`, правила фаервола, `/etc/hosts`, `sysctl`), при этом сам GUI работает от обычного пользователя.
- **Тесты и диагностика** — обновление списков и `/etc/hosts`, проверка правил фаервола, меток TCP (`sysctl`), системного прокси и конфликтующих служб, очистка кэша Discord, а также параллельный автотест стратегий (HTTP + ICMP) и DPI Checker.
- **Нативный интерфейс** — компактное окно на `egui/eframe` без зависимости от браузерных движков и WebKitGTK.

### Настройки

- **Сетевой интерфейс** — `any` или конкретный сетевой адаптер.
- **Бэкенд фаервола** — `nftables` или `iptables`.

## Как это работает и примечания

- **Автозагрузка ресурсов** — при первом запуске приложение само скачивает `nfqws2` (linux-x86_64) и ресурсы Flowseal 2.0.0 в `/var/cache/zapret2`, если они отсутствуют. Каталоги создаются доступными для чтения, чтобы `nfqws2` мог читать списки, Lua-скрипты и бинарные фейки после сброса привилегий.
- **Переменные для разработки** — корневую директорию или путь кэша можно переопределить через переменные окружения `ZAPRET2_ROOT` и `ZAPRET2_CACHE_DIR`.
- **Хранение настроек** — параметры интерфейса сохраняются в `gui_data/settings.json` внутри директории кэша, а флаги Game Filter и YouTube WS синхронизируются с `utils/game_filter.enabled` и `utils/youtube_ws.enabled`.
- **Парсинг стратегий** — программа читает команды `winws2.exe` из `general*.bat`, убирает специфичные для Windows флаги WinDivert (`--wf-*`), подставляет заголовок очереди Linux (`--uid=0:0 --fwmark=0x40000000 --qnum=200 --chdir`), генерирует правила `nftables` или `iptables` из списков портов `--wf-tcp-out` / `--wf-udp-out` и раскрывает placeholder-ы (`%BIN%`, `%LISTS%`, `%LUA%`, `%GameFilter%`, `%YoutubeWSOptions%` и др.).

## Сборка из исходников

### Что понадобится

- Rust 1.83 или новее (`rustup` / `cargo`).
- Системные библиотеки для графики и окон в Linux (`libxkbcommon`, `Wayland` / `X11`, OpenGL/Mesa).

### Сборка

```bash
cargo build --release
```

Готовый бинарник появится по пути:

```text
target/release/zapret2-gui
```

## Структура проекта

- `src/core/` — работа с `systemd`, `nftables` / `iptables`, парсинг стратегий, настройки и тесты.
- `src/ui/` — интерфейс на `egui/eframe`, тема, шрифты и виджеты.
- `src/main.rs` — точка входа приложения.
- `build.rs` — сборка ресурсов и метаданных.
- `Cargo.toml` — зависимости и настройки release-профиля.

## Лицензия

Проект распространяется под лицензией MIT. Оригинальные инструменты Zapret 2 и дистрибутив Flowseal развиваются их авторами в репозиториях [bol-van/zapret2](https://github.com/bol-van/zapret2) и [Flowseal/zapret-discord-youtube](https://github.com/Flowseal/zapret-discord-youtube). Windows-версия проекта доступна в репозитории [justvca/zapret2-gui](https://github.com/justvca/zapret2-gui).
