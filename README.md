# tg-native

Локальный обход троттлинга Telegram в РФ. Один бинарник (Go). Поднимает локальный
MTProxy, заворачивает MTProto в WebSocket к незаторможенному веб-шлюзу Telegram
(`kws{dc}.web.telegram.org/apiws` через whitelisted-IP `149.154.167.220`) и маскирует
TLS-рукопожатие под точный отпечаток твоего браузера. Плюс WinDivert-десинк для звонков.

```
Telegram --MTProxy(dd/ee)--> tg-native --wss /apiws (uTLS browser FP)--> шлюз --> DC
```

Медиа режут по IP, а не по DPI — поэтому zapret тут не помогает, а чистый шлюз помогает.

## Сборка / запуск

```
go build -o tg-native.exe .
tg-native.exe -capture 2444     # один раз: открой https://localhost:2444 в браузере
tg-native.exe                   # дальше — ссылку из баннера в Telegram → MTProto-прокси
```

## Файлы

```
main.go          CLI, листенер, мультисекрет, обработчик, мосты, TCP-фолбэк
obfs.go          MTProto obfuscated2: разбор клиента, relay_init, ре-шифрование
splitter.go      нарезка потока на MTProto-пакеты (по WS-кадру каждый)
ws.go            uTLS-рукопожатие (отпечаток браузера) + WS-апгрейд
faketls.go       fake-TLS (ee-секрет) со стороны клиента
capture.go       захват отпечатка браузера + clientSpec/coverSpec
cover.go         h2-cover-трафик к web.telegram.org
h2ws.go          HTTP/2-клиент (фреймы + HPACK), WS-over-h2 + cover
pool.go          пул прогретых WS-соединений на DC
windivert_*.go   WinDivert UDP/STUN-десинк звонков (Windows)
capture/         (в %APPDATA%\tg-native) secrets.txt, fingerprint.bin, лог
testclient/      тест-клиент: req_pq → resPQ (dd и ee)
ja4tool/         калькулятор/проверка JA4
```

## Флаги

```
-host            интерфейс (0.0.0.0 для удалённых клиентов; по умолчанию 127.0.0.1)
-port            порт (по умолчанию 2443)
-secret          явный секрет (32 hex), можно несколько
-gen N           сгенерировать минимум N секретов
-secrets-file    файл секретов (по умолчанию %APPDATA%\tg-native\secrets.txt)
-pool N          прогретых WS на DC (по умолчанию 2)
-fake-tls-domain домен маскировки для ee-ссылок
-capture PORT    захватить отпечаток браузера на этом порту и выйти
-cover           браузероподобный h2-трафик к web.telegram.org
-cover-interval  интервал cover, сек (по умолчанию 60)
-calls           WinDivert-десинк звонков (нужен админ + WinDivert.dll рядом)
-calls-ttl       TTL фейков (4)
-calls-repeats   фейков на пакет (2)
-log PATH        дублировать лог в файл
-v               подробный лог
```

Хелперы: `run.bat`, `stop.bat`, `install-autostart.bat` / `uninstall-autostart.bat`.

## Что умеет

Мультиюзер (несколько секретов/клиентов) · dd + ee (fake-TLS) на одном порту · камуфляж
под точный JA4 браузера + per-user захват · h2-cover · пулинг · автозапуск · TCP-фолбэк ·
десинк звонков.

Работает только из РФ (whitelisted-IP чистый лишь из-под ТСПУ). Это про **устойчивость и
медиа**, не про скорость; звонки — best-effort; хард-блок регионов лечится только VPN.
