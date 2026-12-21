# XSS + CSRF Isolated Lab

Учебная изолированная лаба для тренировки CSRF и (в следующих итерациях) комбинации XSS + CSRF.

## Архитектура

| Сервис | Домены (через nginx по Host) | Назначение |
|---|---|---|
| `target` | http://target.lab | Уязвимое приложение (Flask + SQLite) |
| `attacker` | http://evil.lab | Хостинг payload'ов и приёмник эксфильтрации |
| `nginx` | 127.0.0.1:80 | Маршрутизация по `Host` |

Оба домена резолвятся в 127.0.0.1 через `/etc/hosts`. Стенд изолирован в Docker-сети `xlab`.

## Быстрый старт

~~~bash
# 1. /etc/hosts
echo "127.0.0.1 target.lab evil.lab" | sudo tee -a /etc/hosts

# 2. сборка и запуск
docker compose build
docker compose up -d
docker compose ps

# 3. проверка
curl -s -H "Host: target.lab" http://127.0.0.1/ | head -20
curl -s -H "Host: evil.lab"   http://127.0.0.1/
~~~

## Тестовые аккаунты

- `user / user123` — обычный пользователь
- `admin / admin123` — администратор (в `inbox` лежит флаг `FLAG{xss_csrf_chain_ok}`)

## День 1 — базовый CSRF

**TL;DR:**
- `http://evil.lab/p/csrf-get.html` → клик по ссылке → CSRF через top-level GET **работает** (SameSite=Lax пропускает cookie).
- `http://evil.lab/p/csrf-post.html` → авто-POST → CSRF **не работает** (SameSite=Lax не пустил cookie, сервер редиректит на `/login`).

### Стенд запущен
![docker compose ps](screenshots/01-lab-running.png)

### Страница логина target.lab
![login](screenshots/02-login.png)

### Профиль user после логина — Bio пустое
![profile empty](screenshots/03-profile-empty.png)

### Сценарий A — Cross-site GET работает

1. Залогинься: `http://target.lab/login` → `user / user123`.
2. Открой `http://evil.lab/p/csrf-get.html`.
3. Кликни **Click me** → переход на `target.lab/profile?bio=PWNED-VIA-GET`.
4. В `/profile` видно `Bio: PWNED-VIA-GET`.

![CSRF GET works 1](screenshots/04a-csrf-get-works.png)
![CSRF GET works 2](screenshots/04b-csrf-get-works.png)

В DevTools → Network на `GET /profile?bio=PWNED-VIA-GET` в **Request Headers → Cookie** присутствует `session=...`:

![Cookie sent on top-level GET](screenshots/05-csrf-get-network.png)

### Сценарий B — Cross-site POST блокируется

1. На `/profile` очисти Bio (Save с пустым полем).
2. Открой `http://evil.lab/p/csrf-post.html` — форма отправится автоматически.
3. Тебя перекинет на `target.lab/login` — сервер **не узнал сессию**.
4. После логина проверь `/profile` → `Bio` остаётся пустым.

![SameSite=Lax blocks cross-site POST](screenshots/06-csrf-post-blocked.png)

В DevTools → Network на `POST /profile` **в Request Headers → Cookie отсутствует `session`** — вот почему запрос не аутентифицирован.

### Лог attacker

`http://evil.lab/log` — JSON-записи с method, path, query, headers, cookies.

![attacker log](screenshots/07-attacker-log.png)

### Итог Дня 1

| Сценарий | Результат | Причина |
|---|---|---|
| Cross-site GET (top-level навигация) | bio изменён | SameSite=Lax пропускает cookie при top-level GET + эндпоинт меняет состояние через GET (ошибка дизайна) |
| Cross-site POST (авто-форма) | bio **не** изменён, редирект на `/login` | SameSite=Lax не отправил cookie при cross-site POST |

`SameSite=Lax` — не серебряная пуля, а полумера. Если приложение меняет состояние через GET или XSS исполняется **внутри origin'а** — защита не спасает. Это мостик к Дню 3.

## Намеренные уязвимости

- `GET /profile?bio=...` — state-changing через GET (ошибка дизайна).
- `bio` рендерится через `|safe` в `profile.html` и `admin.html` — задел под stored XSS (День 3).
- Нет CSRF-токенов.

## Дорожная карта

- [x] День 1 — базовый CSRF, SameSite=Lax в действии
- [ ] День 2 — reflected XSS через `?q=`, логи эксфильтрации
- [ ] День 3 — admin-bot (Playwright), stored XSS в bio → /admin
- [ ] День 4 — HTTPS, SameSite=Strict, CSP
- [ ] День 5 — обходы: srcdoc, HTML-entity, CSTI, чтение CSRF-токена из DOM
