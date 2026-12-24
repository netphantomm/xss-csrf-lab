# День 2 — Reflected XSS через /search?q= + проверка через collector

## Цель

Добавить учебный эндпоинт с отражённой XSS (`/search?q=`) и collector-эндпоинт
(`/collect`) для подтверждения того, что клиентский скрипт реально выполнился.
Продемонстрировать три учебных момента:

1. Reflected XSS срабатывает при переходе по специально сформированному URL.
2. Скрипт, выполняющийся внутри `target.lab`, может делать same-origin POST-запросы,
   которые несут сессионную cookie — тот же самый POST с `evil.lab` на Дне 1 был
   заблокирован `SameSite=Lax`.
3. `HttpOnly` не даёт JS прочитать сессионную cookie, но не мешает same-origin
   действиям через `fetch`.

## Что добавлено

- `target/app.py` — маршрут `/search` (публичный, без обращений к БД).
- `target/templates/search.html` — выводит `q` через `|safe` (намеренно).
- `target/templates/base.html` — ссылка "Search" в навигации.
- `attacker/server.py` — эндпоинт `/collect` (GET/POST), пишет в `/tmp/attacker.log`.
- `attacker/payloads/xss-basic.html`
- `attacker/payloads/xss-same-origin-fetch.html`
- `attacker/payloads/xss-verify-collector.html`
- `attacker/payloads/xss-httponly-negative.html`

## Предварительные условия

- `/etc/hosts` на хосте: `127.0.0.1 target.lab evil.lab`
- `docker compose up -d --build`
- Войти как `user/user123` на `http://target.lab`

## Тест A — Базовая reflected XSS

1. Открыть `http://evil.lab/p/xss-basic.html`.
2. Нажать "Open crafted search URL".
3. Ожидается: в `alert` отображается `target.lab`.

## Тест B — Same-origin fetch обходит SameSite

Напоминание с Дня 1: открытие `http://evil.lab/p/csrf-post.html` из-под
залогиненного пользователя НЕ изменило `bio` (`SameSite=Lax` блокирует
cross-site POST).

Теперь:

1. Открыть `http://evil.lab/p/xss-same-origin-fetch.html`.
2. Нажать "Open crafted search URL".
3. XSS-скрипт выполняется внутри `target.lab` (same-origin) и вызывает
   `fetch('/profile', {method:'POST', credentials:'include', ...})`.
4. Перейти на `http://target.lab/profile` — `bio` теперь равно `XSS-POST`.

Почему это работает: вызов `fetch` идёт same-origin (`target.lab` → `target.lab`).
`SameSite=Lax` блокирует cookie только на cross-site запросах — same-origin
запросы не затрагиваются.

## Тест C — Проверка выполнения скрипта через collector

1. Открыть `http://evil.lab/p/xss-verify-collector.html`.
2. Нажать "Open crafted search URL".
3. Открыть `http://evil.lab/log`.
4. Ожидается: GET-запрос на `/collect?d=<текущий URL target.lab>`.

## Тест D — Отрицательный тест по HttpOnly

1. Открыть `http://evil.lab/p/xss-httponly-negative.html`.
2. Нажать "Open crafted search URL".
3. Открыть `http://evil.lab/log`.
4. Ожидается: параметр `c=` НЕ содержит сессионную cookie.
   `document.cookie` недоступен из JS благодаря `HttpOnly`.

Учебный момент: `HttpOnly` защищает значение cookie от JS, но браузер всё равно
прикладывает её к same-origin запросам. XSS внутри origin не блокируется
`HttpOnly`.

## Почему это важно

XSS внутри origin целевого приложения делает бессмысленными все CSRF-защиты,
основанные на origin:

- `SameSite=Lax` / `Strict` — same-origin запросы не затрагиваются.
- Проверки `Origin` / `Referer` — same-origin запросы проходят.
- CSRF-токены — XSS может прочитать их из DOM (День 5 это продемонстрирует).

Что реально помогает против XSS внутри origin:

- Строгий CSP (`script-src 'self'`, без `'unsafe-inline'`, без широких whitelist'ов) — День 4.
- Санитизация (DOMPurify / серверная) — День 6.
- Чтение CSRF-токенов из отдельного эндпоинта (не даёт полной защиты, если XSS
  уже есть — День 5 это покажет).

## Ссылки на OWASP

- A03:2021 — Injection (XSS)
- CWE-79 — Cross-site Scripting
- Тот же паттерн, что в OWASP WebGoat (урок по XSS) и DVWA `xss_r.php`.
