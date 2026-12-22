# 🤖 SynoBot v2.4 — Telegram-бот для управления Synology / Xpenology

Легкий и автономный Telegram-бот для мониторинга, администрирования и аварийного восстановления NAS (Synology DSM / Xpenology) напрямую из чата. Работает нативно на `bash`, использует официальные утилиты DSM и не требует тяжелых зависимостей (`jq` скачивается автоматически при первом запуске).

---

## 🚀 Возможности

- **Мониторинг в реальном времени:** системные события DSM, ошибки дисков, статус пакетов, входы по SSH/Web, старт/падение и `unhealthy` Docker-контейнеров, переход UPS на батарею, перегрев дисков (`>= 50°C`), заполнение томов (`>= 90%`), истечение SSL (`<= 14 дн.`), Ping Watchdog, смена WAN IP и радар изменений папок. Каждую категорию можно отключить отдельно.
- **Система и бэкапы:** сводка ресурсов (CPU, RAM, диски, RAID, UPS), нагрузка и память, отчеты S.M.A.R.T. (SATA/NVMe), топ тяжелых папок (`/du`), очистка корзин `#recycle`, экспорт конфигурации DSM (`.dss`) вручную и по расписанию, запуск задач Hyper Backup и Планировщика DSM, безопасная перезагрузка по 4-значному коду.
- **Безопасность:** список активных сессий SSH/SMB/Web с возможностью сбросить сессию или забанить IP, безопасный разбан AutoBlock, кнопка SSH Toggle, сброс 2FA (Secure SignIn), создание экстренного админа `rr_admin`, отключение Firewall.
- **Docker, Compose и пакеты:** управление контейнерами, просмотр логов и статистики CPU/RAM, очистка образов, фоновое обновление Docker Compose проектов (`pull && up -d`), управление пакетами Synology.
- **AmneziaWG (Docker host):** автоматическая сборка и установка `amneziawg-go` + `awg-quick` без сторонних модулей ядра, загрузка `.conf` прямо в чат, управление статическими маршрутами и NAT (`MASQUERADE`) с автовосстановлением после перезагрузки.
- **Загрузки, WoL и тюнинг:** Download Station (`magnet`, URL, `.torrent` прямо в чат + управление очередью), Wake-on-LAN, ускорение системного RAID `md0` (`write_mostly`), настройка `swappiness` и ZRAM, патч дедупликации (`007revad`), встроенный терминал `/cmd` и самообновление с GitHub.

---

## ⚙️ Быстрая установка

Перед установкой подготовьте:
1. **Токен бота** — создайте бота через `@BotFather` в Telegram.
2. **Ваш Telegram ID** — узнайте числовой ID через `@getmyid_bot`.
3. **Логин и пароль администратора DSM** — нужны для работы с Download Station.
4. **Папку для загрузок** — путь к общей папке DSM (например, `downloads` или `Xboot/downloads`).

### Шаг 1. Вход по SSH и получение прав Root
```bash
ssh ваш_пользователь@IP_вашего_NAS
sudo -i
```

### Шаг 2. Загрузка скрипта
```bash
wget -qO /root/synobot.sh [https://raw.githubusercontent.com/LocalHost-hub/syno_bot/main/syno_bot.sh](https://raw.githubusercontent.com/LocalHost-hub/syno_bot/main/syno_bot.sh) && chmod +x /root/synobot.sh
```

### Шаг 3. Первый запуск и настройка
```bash
/root/synobot.sh
```
Скрипт запросит `TOKEN`, `ADMIN_ID`, логин/пароль администратора NAS и папку загрузок. Настройки сохранятся в `/etc/synobot.conf` (права `600`), бот запустится и пришлет приветственное сообщение в Telegram. После проверки нажмите `Ctrl + C` и настройте автозапуск.

---

## 🔄 Настройка автозапуска (Планировщик задач DSM)

1. Откройте DSM → **Панель управления** → **Планировщик задач (Task Scheduler)**.
2. Нажмите **Создать** → **Запущенная задача (Triggered Task)** → **Скрипт пользователя (User-defined script)**.
3. Вкладка **Общие**:
   - **Задача:** `SynoBot Autostart`
   - **Пользователь:** `root` *(обязательно)*
   - **Событие:** `Загрузка (Boot-up)`
4. Вкладка **Настройки задачи** → поле скрипта:
   ```bash
   nohup /root/synobot.sh </dev/null >/dev/null 2>&1 &
   ```
5. Нажмите **OK**, выберите задачу в списке и нажмите **Запустить**.

---

## 🧭 Быстрый старт с AmneziaWG

1. В Telegram откройте **⚙️ Apps → 🛡 AmneziaWG** и нажмите `/awg_install` (первая сборка образа займет 2–4 минуты).
2. Отправьте ваш `.conf` файл AmneziaWG в чат с ботом — он сохранится в `awg0.conf` и поднимет туннель.
   > Если нужно пускать в туннель только выбранные подсети, добавьте `Table = off` в секцию `[Interface]` конфига, пропишите подсети через `/awg_route_add 192.168.10.0/24` и при необходимости включите `/awg_nat_on`.
3. Проверьте статус командой `/awg_status`.

---

## 📋 Основные команды бота

| Раздел | Команды |
| --- | --- |
| **Меню и система** | `/start`, `/menu`, `/status`, `/ip`, `/smart_<диск>`, `/ssl`, `/dsm_backup`, `/du [путь]`, `/recycle`, `/recycle_clean` |
| **Ping и Радар** | `/ping`, `/ping_add <IP> [Имя]`, `/ping_del <IP>`, `/watch <путь>`, `/watch_stop` |
| **Уведомления** | `/mute_sys`, `/mute_pkg`, `/mute_docker`, `/mute_ssh`, `/mute_web`, `/mute_health`, `/mute_wan` |
| **Docker и Compose** | `/docker`, `/docker_stats`, `/docker_prune`, `/start_<имя>`, `/stop_<имя>`, `/restart_<имя>`, `/logs_<имя>`, `/compose`, `/cup_<N>`, `/cup_all` |
| **AmneziaWG** | `/awg`, `/awg_install`, `/awg_start`, `/awg_stop`, `/awg_restart`, `/awg_status`, `/awg_setdir <путь>`, `/awg_route_add <CIDR>`, `/awg_route_del <CIDR>`, `/awg_nat_on`, `/awg_nat_off` |
| **Пакеты и бэкапы** | `/apps`, `/pkgstart_<имя>`, `/pkgrestart_<имя>`, `/hb`, `/hb_run_<ID>`, `/sched`, `/sched_run_<ID>` |
| **Download Station** | `/ds`, `/ds_pause_<N>`, `/ds_resume_<N>`, `/ds_del_<N>` *(+ отправка ссылок, `magnet:` и `.torrent`)* |
| **Безопасность и тюнинг** | `/wol <MAC>`, `/reset2fa_<логин>`, `/kick_<PID\|pts_N>`, `/kickweb_<ID>`, `/ban_<IP>`, `/firewall_off`, `/wmauto`, `/swap_<N>`, `/memcomp_on`, `/memcomp_off`, `/dedupe_max`, `/dedupe_tiny` |
| **Управление ботом** | `/cmd <команда>`, `/autodss_on`, `/autodss_off`, `/set_repo <URL>`, `/bot_update`, `/bot_restart` |

---

## ⬆️ Обновление бота

### Из Telegram
Один раз укажите ссылку на скрипт:
```text
/set_repo [https://raw.githubusercontent.com/LocalHost-hub/syno_bot/main/syno_bot.sh](https://raw.githubusercontent.com/LocalHost-hub/syno_bot/main/syno_bot.sh)
```
Далее обновляйте бота одной командой `/bot_update`.

### Через SSH (вручную)
```bash
wget -qO /root/synobot.sh [https://raw.githubusercontent.com/LocalHost-hub/syno_bot/main/syno_bot.sh](https://raw.githubusercontent.com/LocalHost-hub/syno_bot/main/syno_bot.sh) && \
sed -i 's/\r$//' /root/synobot.sh && \
chmod +x /root/synobot.sh && \
bash -n /root/synobot.sh && \
nohup /root/synobot.sh </dev/null >/dev/null 2>&1 &
```

---

## ⏹ Остановка бота

Под пользователем `root` (`sudo -i`):
```bash
[ -f /var/run/synobot.pid ] && kill "$(cat /var/run/synobot.pid)" 2>/dev/null
pkill -f "/root/synobot.sh" 2>/dev/null
```

---

## 🗑 Полное удаление

Под пользователем `root` (`sudo -i`):
```bash
[ -f /var/run/synobot.pid ] && kill "$(cat /var/run/synobot.pid)" 2>/dev/null
pkill -f "/root/synobot.sh" 2>/dev/null
rm -rf /root/synobot.sh /etc/synobot* /var/run/synobot.pid /tmp/syno_alerts
```

Если устанавливался контейнер AmneziaWG и он больше не нужен:
```bash
docker rm -f amneziawg && docker rmi synobot-amneziawg:latest
```

*Не забудьте удалить задачу `SynoBot Autostart` в Планировщике задач DSM.*
