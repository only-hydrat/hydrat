<p align="center">
  <strong>Русский</strong> · <a href="docs/en/README.md">English</a> · <a href="docs/zh-CN/README.md">简体中文</a>
</p>

<p align="center">
  <img src="assets/logo.png" alt="Hydrat" width="440" />
</p>
<p align="center">
  <a href="https://github.com/only-hydrat/hydrat/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/only-hydrat/hydrat/ci.yml?branch=main&label=CI&style=flat-square" alt="CI" /></a>
  <a href="https://github.com/only-hydrat/hydrat/releases/latest"><img src="https://img.shields.io/github/v/release/only-hydrat/hydrat?filter=v%2A&amp;label=Gateway&amp;style=flat-square" alt="Версия шлюза" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg?style=flat-square" alt="Лицензия MIT" /></a>
</p>

# Hydrat

Hydrat проверяет VLESS-подписки и Tor-мосты, выбирает маршрут и переключается на резерв при сбое.

- **[Hydrat App](#приложения)** запускает VPN прямо на устройстве. Подходит для Android, Windows и Linux.
- **[Шлюз Hydrat](#быстрый-запуск)** работает на вашем Linux-сервере. Телефоны, компьютеры и роутеры подключаются к нему обычным клиентом WireGuard.

<p align="center">
  <a href="#приложения">Приложения</a> · <a href="#возможности">Возможности шлюза</a> · <a href="#быстрый-запуск">Установка шлюза</a> · <a href="#интерфейс">Скриншоты</a> · <a href="#документация">Документация</a>
</p>

## Приложения

Установите Hydrat, добавьте источники в разделе «Подключения» и нажмите «Подключить». Для каждой HTTPS-подписки можно указать свой HWID.

| Платформа | Скачать | Установка |
| --- | --- | --- |
| Android 10+ · arm64 | [APK](https://github.com/only-hydrat/hydrat/releases/download/app-v0.1.4/Hydrat-android-arm64-0.1.4.apk) | [Инструкция](app/android/README.md) |
| Windows 10/11 · x64 | [MSI](https://github.com/only-hydrat/hydrat/releases/download/app-v0.1.3/Hydrat-windows-x64-0.1.3.msi) · [ZIP](https://github.com/only-hydrat/hydrat/releases/download/app-v0.1.3/Hydrat-windows-x64-0.1.3.zip) | [Инструкция](app/native/cmd/windows/README.md) |
| Debian и Ubuntu · amd64 | [DEB](https://github.com/only-hydrat/hydrat/releases/download/app-v0.1.3/hydrat-app_0.1.3_amd64.deb) | [Инструкция](app/linux/README.md) |

На Android VPN можно включать из шторки, на Windows и Debian — через значок рядом с часами. Язык выбирается в настройках приложения. Доступны русский, английский и упрощённый китайский.

Откройте **Настройки → Обновления**, чтобы проверить версию. Если доступно обновление, Hydrat предложит установщик для вашей системы. Установка выполняется вручную.

[Android 0.1.4 и контрольная сумма](https://github.com/only-hydrat/hydrat/releases/tag/app-v0.1.4) · [Windows / Linux 0.1.3](https://github.com/only-hydrat/hydrat/releases/tag/app-v0.1.3)

## Возможности

- **Автоматический выбор и замена маршрутов.** Hydrat проверяет доступность узлов, задержку, скорость и работу сервисов со стороны шлюза. Поддерживает резерв и учитывает общие серверы у разных конфигов, чтобы не считать их независимыми альтернативами.
- **VLESS и Tor в одном пуле.** Обычно для TCP выбирается VLESS; прогретые Tor-профили могут служить резервом. UDP проверяется отдельно и передаётся только через подходящий VLESS-маршрут.
- **Проверки без перезапуска клиентского Xray.** Фоновые тесты работают в отдельных процессах. Сбой сервиса сравнивается с результатом через другой маршрут, а смена маршрута требует подтверждения, чтобы избежать лишних пересадок.
- **Управление устройствами в браузере.** Создание WireGuard-конфигов и QR-кодов, статус клиентов, назначенные маршруты, подписки и результаты проверок — в одной панели, доступной и с телефона.
- **Прямые и проксируемые маршруты.** Правила по доменам, GeoIP и GeoSite позволяют выбирать, какой трафик идёт напрямую. При отсутствии рабочего прокси трафик, предназначенный для него, блокируется, а не уходит напрямую.
- **Сайты .onion через VPN.** Доступ включается отдельно для каждого клиента. Hydrat проверяет Tor-профили для onion-сайтов и выбирает основной и резервный маршруты; инструкции для браузеров есть в панели.
- **Необязательный доступ к I2P.** Отдельная служба без ретрансляции чужого трафика, сон после простоя и ручной прогрев. Адресная книга содержит встроенные имена и поддерживает добавление сайтов, импорт и подписки `hosts.txt`.

## Быстрый запуск

Нужны Linux, Docker Engine с Compose v2, доступ к `/dev/net/tun` и открытый UDP-порт `51820`. Сервер должен быть доступен вашим устройствам по WireGuard. Готовые образы публикуются для **amd64 и arm64**; собирать проект на VPS не требуется. Расход памяти и CPU зависит от размера пула, числа клиентов и включённых Tor/I2P-профилей.

### 1. Скачайте проект

```sh
git clone https://github.com/only-hydrat/hydrat.git
cd hydrat
cp .env.example .env
```

### 2. Заполните `.env`

Укажите публичный IP или домен сервера и придумайте пароль администратора:

```dotenv
WIREGUARD_ENDPOINT=203.0.113.10:51820
HYDRAT_ADMIN_PASSWORD=replace-with-a-long-random-password
PORTAL_BIND_ADDRESS=127.0.0.1
PORTAL_PORT=8088
```

Если меняете внешний UDP-порт, задайте его и в `WIREGUARD_PORT`, и в `WIREGUARD_ENDPOINT`. Если подписка требует Happ HWID, заполните `HYDRAT_HWID`.

### 3. Запустите сервис

```sh
docker compose up -d
```

Compose загрузит `ghcr.io/only-hydrat/hydrat:1.2.2`. Другую версию можно выбрать через `HYDRAT_IMAGE` в `.env`.

### 4. Откройте панель

Для первого входа выполните **на своём компьютере**, подставив пользователя и адрес сервера:

```sh
ssh -N -L 8088:127.0.0.1:8088 user@203.0.113.10
```

Если SSH работает на другом порту, добавьте `-p PORT`. Оставьте туннель открытым и перейдите на [http://127.0.0.1:8088/](http://127.0.0.1:8088/). Войдите с паролем из `.env`.

Панель по умолчанию доступна на хосте только через localhost. Для внешнего доступа используйте SSH-туннель, сам VPN или HTTPS reverse proxy. Не открывайте HTTP-порт `8088` всему интернету.

### 5. Добавьте источник и устройство

В **«Источниках»** импортируйте подписку и дождитесь появления проверенных маршрутов. В **«Клиентах»** создайте устройство, скачайте конфиг или отсканируйте QR-код приложением WireGuard.

После подключения панель доступна внутри VPN по адресу [http://10.44.0.1/](http://10.44.0.1/).

## Настройка

Основные параметры находятся в [config/config.yml](config/config.yml), переменные запуска — в [.env.example](.env.example). Правила прямой маршрутизации также доступны в панели. По умолчанию среди прямых направлений есть `.ru`, `.su` и `.рф`; проверьте правила под свои задачи. Адреса проверяемых сервисов и собственные проверки задаются в `probes.gate_endpoints` и `probes.custom_gates`.

**.onion:** включите доступ у нужного клиента и откройте инструкцию в разделе «Система». [Руководство по Tor](docs/onion.md).

**I2P:** запустите дополнительную службу, затем разрешите доступ клиенту в панели:

```sh
docker compose -f docker-compose.yml -f docker-compose.i2p.yml up -d
```

При следующих обновлениях используйте ту же пару Compose-файлов. В «Системе» доступны адресная книга, подписки, статус и прогрев. [Руководство по I2P](docs/i2p.md).

## Что важно учитывать для шлюза

- **WireGuard должен доходить до шлюза.** Hydrat не маскирует этот участок соединения. Если провайдер блокирует WireGuard или IP сервера, смена выходного прокси не поможет.
- **Переключение сохраняет туннель, но не каждую сессию.** При отказе маршрута или смене выходного IP приложениям может потребоваться переподключить TCP/QUIC-соединения. TCP и UDP могут использовать разные маршруты.
- **Проверки выполняются со шлюза.** Они не измеряют качество сети между телефоном и сервером и не гарантируют доступность каждого сайта.
- **Tor и I2P по умолчанию выключены.** Для их сайтов нужен DNS шлюза; браузерный DNS через HTTPS может его обходить. Первое соединение при прогреве или смене профиля может занять время. Обычный браузер сохраняет cookies и отпечаток, а отсутствие ретрансляции не скрывает использование Tor/I2P от сети.

## Обновление шлюза и диагностика

Перед обновлением сохраните `.env`, свою конфигурацию и данные. Порядок согласованного резервного копирования SQLite и ключей описан в [руководстве по эксплуатации](docs/operations.md).

В разделе «Система» можно установить новый релиз Hydrat, если подключена [служба обновлений](updates/README.md). Образ включает Xray и Tor.

При ручном обновлении возьмите Compose-файлы и скрипты из [выбранного релиза](https://github.com/only-hydrat/hydrat/releases). Сверьте изменения конфигурации и сохраните свои `.env`, overrides и пути данных. Укажите версию из того же релиза в `HYDRAT_IMAGE`, а при использовании I2P также в `HYDRAT_I2P_IMAGE`.

```sh
docker compose pull
./scripts/deploy.sh
```

Проверить сервис и готовность маршрутов можно на сервере:

```sh
curl -i http://127.0.0.1:8088/api/health
curl -i http://127.0.0.1:8088/api/ready
```

`health` показывает доступность сервиса, `ready` — готовность маршрутов и резервов. Ответ `503` у `ready` может означать нехватку резерва, даже если текущие соединения работают. Для разбора причины смотрите панель и журналы:

```sh
sudo tail -n 100 "${DATA_DIR:-./data}/logs/gateway/gateway-current.log" \
  "${DATA_DIR:-./data}/logs/controller/controller-current.log"
```

Сервисы gateway и controller используют изолированные каталоги журналов. Для чтения сохранённых журналов требуются права root или sudo. Чтобы следить за новыми записями:

```sh
sudo tail -F "${DATA_DIR:-./data}/logs/gateway/gateway-current.log" \
  "${DATA_DIR:-./data}/logs/controller/controller-current.log"
```

## Интерфейс

Скриншоты используют демонстрационные имена клиентов, подписки и маршруты.

<p align="center">
  <img src="assets/dashboard.png" alt="Обзор подключений и маршрутов" width="900" />
</p>

<details>
<summary>Клиенты, источники, результаты проверок и мобильная панель</summary>

<p align="center"><img src="assets/clients.png" alt="Клиенты WireGuard" width="900" /></p>
<p align="center"><img src="assets/sources.png" alt="Источники маршрутов" width="900" /></p>
<p align="center"><img src="assets/candidates.png" alt="Результаты проверок кандидатов" width="900" /></p>
<p align="center"><img src="assets/system.png" alt="Настройки системы" width="900" /></p>
<p align="center"><img src="assets/mobile.png" alt="Панель на телефоне" width="320" /></p>

</details>

## Документация

- [Архитектура и выбор маршрутов](docs/architecture.md)
- [Эксплуатация, API, резервное копирование](docs/operations.md)
- [Доступ к .onion](docs/onion.md) · [Доступ к I2P](docs/i2p.md)
- [Безопасность и сообщение об уязвимости](SECURITY.md)
- [Релизы и история изменений](https://github.com/only-hydrat/hydrat/releases)

## Разработка

Для сборки из исходников выполните из корня проекта:

```sh
docker compose -f docker-compose.yml -f docker-compose.dev.yml up -d --build
```

Вариант сборки с I2P описан в [его руководстве](docs/i2p.md). Основные проверки:

```sh
go test ./...
node --test internal/portal/web_app_test.mjs
```

Нашли ошибку или хотите предложить изменение — [откройте issue](https://github.com/only-hydrat/hydrat/issues). Перед PR прочитайте [правила участия](CONTRIBUTING.md) и [кодекс поведения](CODE_OF_CONDUCT.md).

## Лицензия

[MIT](LICENSE).
