# CSSD-CyberSecurity-Check

[English](README.md) · **Русский**

Локальный Docker-стек для проверки безопасности веб-проекта одной командой:

```bash
seccheck ~/projects/my-site
```

| Сканер | Что ищет |
|---|---|
| **ClamAV** | вредоносные файлы: веб-шеллы, трояны, заражённые документы и архивы |
| **Semgrep** | уязвимый код: SQL-инъекции, XSS, секреты в коде, небезопасные настройки (правила OWASP Top 10) |
| **SonarQube** | уязвимости, баги и code smells, Quality Gate |
| **Trivy** | зависимости с известными уязвимостями (CVE) из `composer.lock`, `package-lock.json`, `yarn.lock`…; ошибки в Dockerfile / compose; уязвимые пакеты в Docker-образах |
| **Отчёт о стеке** | на чём работает проект: ОС, веб-сервер, PHP, фреймворк, база данных, фронтенд — точные версии, сроки поддержки, доступные обновления |
| **DefectDojo** | единый учёт находок всех сканеров: история, дедупликация, отметки «ложное срабатывание» |

Всё работает в Docker. На компьютер ставятся только две команды-обёртки: `seccheck` и `avscan`.
Веб-интерфейсы слушают **только 127.0.0.1**, из сети стек не виден.

Поддерживаемые платформы: **Linux** и **Windows 10/11 через WSL2**. Вывод команд на английском.

---

## Требования

| | |
|---|---|
| ОС | Linux (x86-64) или Windows 10/11 с WSL2 |
| Docker | Docker Engine с плагином `docker compose` v2 или Docker Desktop |
| Память для Docker | **минимум 8 ГБ**, для больших проектов рекомендуется 12 ГБ (замер: ~5 ГБ в простое, ~7,2 ГБ на пике проверки — см. [Потребление памяти](#потребление-памяти)) |
| Диск | ~5 ГБ под образы, ~1 ГБ под базу сигнатур ClamAV |
| Утилиты | `git`, `curl`, `openssl`, `python3` (в большинстве дистрибутивов уже есть) |
| Настройка ядра | `vm.max_map_count ≥ 262144` (нужно Elasticsearch внутри SonarQube) |

## Установка в Linux

**1. Установите Docker** (если `docker compose version` уже работает, пропустите).
Официальная инструкция для вашего дистрибутива: <https://docs.docker.com/engine/install/>. Затем разрешите своему
пользователю запускать Docker без `sudo`:

```bash
sudo usermod -aG docker $USER     # после этого выйдите из системы и зайдите снова
```

**2. Настройте `vm.max_map_count`** для SonarQube (с Docker Desktop не нужно, там это уже сделано):

```bash
sudo sysctl -w vm.max_map_count=524288
echo 'vm.max_map_count=524288' | sudo tee /etc/sysctl.d/99-sonarqube.conf   # чтобы сохранилось после перезагрузки
```

**3. Скачайте и установите:**

```bash
git clone https://github.com/s-webs/CSSD-CyberSecurity-Check.git ~/CSSD-CyberSecurity-Check
cd ~/CSSD-CyberSecurity-Check
./install.sh --add-to-path --up
```

Установщик проверит требования, сделает ссылки `seccheck` и `avscan` в `~/.local/bin`, сгенерирует `.env` со
случайными паролями и ключами (у каждого свои, в git не попадают), добавит `~/.local/bin` в `PATH` и запустит стек.
Первый запуск скачивает ~4 ГБ образов и инициализирует базы: 5–10 минут.

**4. Логины и пароли:**

```bash
seccheck creds
```

| Интерфейс | Адрес | Логин |
|---|---|---|
| DefectDojo | <http://127.0.0.1:8081> | `admin` |
| SonarQube | <http://127.0.0.1:9000> | `admin` |

## Установка в Windows (WSL2)

Стек работает внутри WSL2 (настоящий Linux, встроенный в Windows). Команды запускаются в терминале Ubuntu,
а веб-интерфейсы открываются в обычном браузере Windows.

**1. Установите WSL2 с Ubuntu.** В **PowerShell от имени администратора**:

```powershell
wsl --install -d Ubuntu
```

Перезагрузитесь, когда попросит, откройте **Ubuntu** из меню «Пуск» и создайте пользователя Linux.

**2. Установите Docker Desktop для Windows**: <https://www.docker.com/products/docker-desktop/>

- *Settings → General*: включено **Use the WSL 2 based engine**.
- *Settings → Resources → WSL integration*: включите **Ubuntu**.
- Проверьте в терминале Ubuntu: `docker compose version`.

**3. Дайте WSL2 достаточно памяти.** По умолчанию WSL2 (а с ним и Docker Desktop) получает половину оперативной
памяти. Чтобы задать явно, создайте файл `C:\Users\<вы>\.wslconfig`:

```ini
[wsl2]
memory=8GB      # минимум; 12GB для больших проектов
# только если install.sh предупредит про vm.max_map_count:
kernelCommandLine = "sysctl.vm.max_map_count=524288"
```

затем перезапустите WSL в PowerShell: `wsl --shutdown` и снова запустите Docker Desktop.

**4. Установите стек в терминале Ubuntu.** Клонируйте в домашнюю папку Linux, а не в `/mnt/c/…`
(диски Windows из WSL работают намного медленнее):

```bash
sudo apt update && sudo apt install -y git curl openssl python3
git clone https://github.com/s-webs/CSSD-CyberSecurity-Check.git ~/CSSD-CyberSecurity-Check
cd ~/CSSD-CyberSecurity-Check
./install.sh --add-to-path --up
seccheck creds
```

**5. Где держать проекты.** Лучше внутри WSL (например, `~/projects`): так быстрее, а ClamAV видит только папку
из `SCAN_ROOT` (по умолчанию домашняя папка Linux). Чтобы проверять проекты на диске Windows, укажите её
в `~/CSSD-CyberSecurity-Check/.env`:

```bash
SCAN_ROOT=/mnt/c/Users/<вы>/projects
```

и один раз выполните `avscan stop`, чтобы контейнер ClamAV пересоздался с новой папкой. Semgrep и SonarQube
проверяют любую папку, `SCAN_ROOT` ограничивает только ClamAV.

`seccheck open` открывает интерфейс в браузере Windows (через `wslview`, если установлен, иначе `explorer.exe`).

## Добавление команд в PATH

`install.sh` кладёт `seccheck` и `avscan` в **`~/.local/bin`** (ссылками на скрипты в скачанной папке).
В большинстве дистрибутивов эта папка уже есть в `PATH`. Если пишет «command not found»:

- выполните `./install.sh --add-to-path`: он допишет строку ниже в `~/.bashrc` (или `~/.zshrc` для zsh);
- или добавьте её сами в `~/.bashrc` / `~/.zshrc`:

  ```bash
  export PATH="$HOME/.local/bin:$PATH"
  ```

Затем откройте новый терминал или выполните `source ~/.bashrc`. Проверка: `which seccheck`.

Без `PATH` скрипты всегда можно запускать напрямую: `~/CSSD-CyberSecurity-Check/bin/seccheck`.

## Использование

```bash
seccheck [опции] [папка]         # проверить папку (по умолчанию текущую) всеми сканерами
  --quick                        # ClamAV пропускает node_modules, vendor, .git, .cache, .direnv
  --only stack,av,semgrep,sonar,trivy  # только выбранные шаги
  --no-dojo                      # не отправлять результаты в DefectDojo

seccheck stack [папка]           # только стек проекта (версии, сроки поддержки, обновления)
seccheck image [--all] [--project ИМЯ] <образ>   # проверить Docker-образ на уязвимые пакеты
seccheck up | down               # запустить / остановить весь стек
seccheck status                  # контейнеры и последние отчёты
seccheck open [sonar]            # открыть DefectDojo (или SonarQube) в браузере
seccheck creds                   # логины и пароли

avscan [--quick] [путь]          # только антивирусная проверка
avscan start | stop | update     # управление демоном ClamAV, обновление сигнатур
avscan status | logs
```

**Стек проекта** (`seccheck stack`, а также первый шаг каждой проверки) — для отчётов об обновлении и аудитов.
Читает `Dockerfile`, compose-файлы, `composer.lock`, `package-lock.json`, `.nvmrc` и *имена драйверов* из `.env`
(`DB_CONNECTION`, `CACHE_STORE`…; другие значения не читаются). Если Docker-образ проекта собран, точные версии
берутся изнутри него (PHP, Apache/Nginx, ОС, расширения PHP), образ запускается без сети. Сроки поддержки — с
[endoflife.date](https://endoflife.date), последние версии — с endoflife.date, Packagist и npm (отправляются только
названия продуктов и пакетов). Результат сохраняется в `stack.md` / `stack.json` и показывается в DefectDojo на
странице проекта — готово для скриншота:

- **Описание** — таблица: компонент, версия, последняя версия, поддержка до, статус (✅ / ⚠️ / ❌);
- **Technologies** — каждый компонент с версией;
- **Custom Fields** — ОС, расширения PHP, драйверы, дата проверки (поля, начинающиеся со `Stack`, ведёт seccheck).

**Docker-образы:** `seccheck image my-app:latest` (локальный образ или из реестра). По умолчанию показываются
только уязвимости, **для которых есть исправление**: обычно они лечатся пересборкой образа с обновлёнными
пакетами. В базовых образах (Debian, Alpine…) сотни CVE, для которых исправлений ещё нет; `--all` покажет и их.
Образ, собранный Docker Compose, сопоставляется с проектом по метке compose (compose превращает `my.site`
в `my-site`), и его результаты добавляются в продукт этого проекта в DefectDojo тестом `Trivy image <сервис>:<тег>`.
Выбрать продукт вручную: `--project ИМЯ`; остальные образы получают продукт `image_<имя>`.

**Код выхода:** `0` — замечаний нет, `1` — есть находки или не пройден Quality Gate, `2` — ошибка.
Поэтому `seccheck` можно использовать в скриптах и CI.

Имя проекта (в SonarQube и DefectDojo) — имя папки. Для общих имён вроде `source_code`, `src`, `app`, `httpdocs`
берётся имя родительской папки. Задать вручную: `SECCHECK_NAME=my-site`.

## Где смотреть результаты

- **DefectDojo** — основное место. Каждый проект становится *продуктом*, каждый сканер — *тестом* в нём.
  Повторная проверка обновляет те же тесты: новые находки добавляются, исправленные закрываются сами.
  Ложные срабатывания отмечайте кнопкой **False Positive**, и они больше не всплывут.
- **SonarQube** — подробности по коду с подсветкой строк.
- **Файлы отчётов:** `~/.local/share/seccheck/reports/<проект>/<дата-время>/`
  (`summary.txt`, `stack.md`, `clamav.log`, `semgrep.json`, `semgrep.sarif`, `sonar-scanner.log`, `trivy.txt`, `trivy.json`).

## Что исключается из анализа

Чтобы находки были про *ваш* код, а не про зависимости и сборки, Semgrep и SonarQube пропускают:

- зависимости и кеши: `vendor`, `node_modules`, `.git`, `.cache`, `.direnv`, `storage`, `bootstrap/cache`, `dist`, `build`, `public/build`, `coverage`;
- папки IDE и ИИ-ассистентов: `.idea`, `.vscode`, `.claude`, `.cursor`, `.skills`;
- минифицированные файлы `*.min.js`, `*.min.mjs`, `*.min.css`, `*.map`;
- собранные бандлы: любые `.js` / `.mjs` / `.css` больше 1 МБ и файлы из `public/mix-manifest.json` (Laravel Mix);
- заглушки `index.html` меньше 200 байт без скриптов и ссылок (защита от просмотра списка файлов в папках загрузок).

Свои исключения — файл **`.seccheckignore`** в корне проекта:

```
# сторонние библиотеки, лежащие прямо в проекте
public/pdfjs-viewer
public/vendor-js/*.js
```

или разово: `SECCHECK_EXCLUDE="public/pdfjs-viewer,legacy/**" seccheck`.

ClamAV проверяет **всё** (кроме того, что пропускает `--quick`): вредоносный файл может лежать где угодно.

Trivy читает **lock-файлы** (включая dev-зависимости: фронтенд-библиотеки часто попадают в бандл), поэтому
`vendor` и `node_modules` пропускаются — держите lock-файлы в репозитории. Чтобы принять известную находку,
впишите её ID (например, `CVE-2026-12345` или `DS-0026`) в файл `.trivyignore` в корне проекта или отметьте её в DefectDojo.

## Настройки

Переменные окружения:

| Переменная | По умолчанию | Назначение |
|---|---|---|
| `SECCHECK_THREADS` | `10` | потоков для ClamAV и Semgrep |
| `SECCHECK_NAME` | имя папки | имя проекта в SonarQube / DefectDojo |
| `SECCHECK_EXCLUDE` | — | доп. исключения через запятую |
| `SECCHECK_SEMGREP_CONFIGS` | `p/default p/secrets p/owasp-top-ten` | наборы правил Semgrep |
| `SECCHECK_SONAR_TYPES` | `BUG,VULNERABILITY,CODE_SMELL` | что из SonarQube отдавать в DefectDojo |
| `SECCHECK_TRIVY_IMAGE` | закреплённый `aquasec/trivy:0.76.2@sha256:…` | образ Trivy (меняйте только на другой проверенный digest) |
| `SECCHECK_DEFECTDOJO` | `1` | `0` — не отправлять в DefectDojo |
| `AVSCAN_THREADS` | `10` | потоков для отдельного запуска `avscan` |

В `.env` (создаёт `install.sh`): `SCAN_ROOT` — единственная папка, которую видит ClamAV (по умолчанию домашняя);
`DD_VERSION` — закреплённая версия DefectDojo; и сгенерированные секреты.

## Безопасность

- **Проекты подключаются только для чтения**, сканеры их не меняют.
- **У ClamAV нет сети** (`network_mode: none`), он работает от вашего пользователя. Доступ в интернет есть только
  у разового контейнера `freshclam`, который скачивает сигнатуры.
- **Все порты привязаны к 127.0.0.1.**
- **Секреты** (пароли баз, ключи DefectDojo, пароли администраторов) генерируются при установке и хранятся в `.env`
  (права `600`) и `~/.config/seccheck/`. Общеизвестные ключи из примера DefectDojo не используются.
- **Образы DefectDojo скачиваются с Docker Hub** (`DD_IMAGE_REGISTRY=docker.io`), а не с `registry.defectdojo.com`,
  который записывает IP каждого скачивания.
- **Trivy закреплён по digest**, его подпись проверена cosign по пайплайну релизов `aquasecurity/trivy`.
  В марте 2026 злоумышленники опубликовали вредоносные релизы Trivy (0.69.4–0.69.6,
  [GHSA-69fq-xp46-6x23](https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23)),
  поэтому плавающие теги вроде `latest` не используются. Телеметрия и проверка версий Trivy отключены;
  базу уязвимостей он скачивает с `mirror.gcr.io` / `ghcr.io`.
- Semgrep запускается с `--metrics=off`, телеметрия SonarQube выключена. Semgrep скачивает правила с semgrep.dev,
  ваш код никуда не отправляется.

## Как это устроено

```
CSSD-CyberSecurity-Check/
├── compose.yaml        все сервисы стека
├── install.sh          установщик
├── bin/
│   ├── seccheck        общая проверка + загрузка в DefectDojo
│   ├── avscan          ClamAV с параллельными потоками проверки
│   ├── lib.sh          общие функции, генерация .env
│   └── lib.py          работа с файлами (разбиение на потоки, поиск бандлов)
├── clamav/clamd.conf   генерируется avscan
└── .env                секреты, генерируется, не в git
```

Объекты Docker называются с префиксом `web-cybersecurity` (проект compose, сеть, контейнеры, тома).

**Зачем ClamAV делит работу:** `clamdscan` со списком файлов проверяет их строго по одному, даже с `--multiscan`,
и работает одно ядро. `avscan` раскладывает файлы на `AVSCAN_THREADS` списков примерно равного объёма и запускает
столько же параллельных `clamdscan`, поэтому нагрузка распределяется по ядрам.

Контейнеры **не стартуют при загрузке** (`restart: "no"`). Их поднимает первый `seccheck` / `avscan` или
`seccheck up`, поэтому стек не занимает память, пока не нужен.

## Потребление памяти

Замер на полной проверке Laravel-проекта на ~5 тыс. строк (1168 файлов, 10 потоков):

| Компонент | Пик | Когда |
|---|---|---|
| Сервер SonarQube | 3,0 ГБ | всегда, пока стек запущен |
| sonar-scanner | 2,0 ГБ | только на этапе Sonar (~1 мин) |
| Демон ClamAV | 1,0 ГБ | всегда: сигнатуры держатся в памяти |
| Semgrep | 0,7 ГБ | только на этапе Semgrep |
| Trivy | ~0,2 ГБ | только на этапе Trivy |
| DefectDojo (6 контейнеров) | 1,2 ГБ | всегда, пока стек запущен |
| **Стек в простое** | **~5,1 ГБ** | |
| **Пик во время проверки** | **~7,2 ГБ** | сканеры работают по очереди |

Если памяти мало: `--no-dojo` с остановленными контейнерами `dd-*` экономит ~1,2 ГБ; `--only av,semgrep`
обходится ~2 ГБ (без SonarQube).

## Обслуживание и удаление

```bash
avscan update                                   # обновить сигнатуры (и само, если им больше суток)
cd ~/CSSD-CyberSecurity-Check && git pull       # обновить скрипты
docker compose pull && seccheck down && seccheck up   # обновить образы (в папке стека)
```

**Удаление со всеми данными:**

```bash
cd ~/CSSD-CyberSecurity-Check
docker compose --profile tools down -v
docker volume rm web-cybersecurity-scanner-cache web-cybersecurity-trivy-cache
rm -f ~/.local/bin/seccheck ~/.local/bin/avscan
rm -rf ~/.config/seccheck ~/.local/share/seccheck ~/.local/share/avscan
```

## Проблемы

| Проблема | Решение |
|---|---|
| `seccheck: command not found` | см. [Добавление команд в PATH](#добавление-команд-в-path) |
| `permission denied … docker.sock` | добавьте пользователя в группу `docker` (Linux) или включите WSL integration в Docker Desktop (Windows), затем перезайдите |
| SonarQube не стартует | `docker logs web-cybersecurity-sonarqube`; обычно мало памяти Docker или `vm.max_map_count` |
| DefectDojo: «Ошибка проверки CSRF» при входе | обновите страницу входа без кеша (Ctrl+Shift+R) или откройте <http://localhost:8081>: другое приложение на 127.0.0.1 могло оставить старую cookie |
| `avscan: path must be inside SCAN_ROOT` | ClamAV видит только `SCAN_ROOT`; поменяйте его в `.env` и выполните `avscan stop` |
| Сменили пароль admin в SonarQube через интерфейс | запишите новый в `~/.config/seccheck/sonar-admin.pass` |
| Медленно в Windows | держите проекты и стек внутри WSL (`~/…`), а не на `/mnt/c` |

## Сторонние программы и лицензии

В репозитории только скрипты-обёртки, compose-файл и документация; они распространяются по лицензии
[MIT](LICENSE). Сами сканеры в репозиторий **не входят**: их официальные образы скачиваются у авторов при запуске
стека, и у каждого своя лицензия:

| Программа | Лицензия |
|---|---|
| [ClamAV](https://www.clamav.net/) | GPL-2.0 |
| [Semgrep Community Edition](https://github.com/semgrep/semgrep) | LGPL-2.1; правила из реестра: [Semgrep Rules License](https://semgrep.dev/legal/rules-license) |
| [SonarQube Community Build](https://www.sonarsource.com/open-source-editions/) | LGPL-3.0 |
| [SonarScanner CLI](https://github.com/SonarSource/sonar-scanner-cli) | LGPL-3.0 |
| [Trivy](https://github.com/aquasecurity/trivy) | Apache-2.0 |
| [DefectDojo](https://github.com/DefectDojo/django-DefectDojo) | BSD-3-Clause |
| [PostgreSQL](https://www.postgresql.org/) | PostgreSQL License |
| [Valkey](https://valkey.io/) | BSD-3-Clause |

Названия продуктов и товарные знаки принадлежат их владельцам. Проект с ними не связан.
