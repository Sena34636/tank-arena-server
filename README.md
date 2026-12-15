# Tank Arena — сервер аккаунтов

Сервер предоставляет регистрацию, вход и облачное сохранение прогресса.

## Файлы
- `server.js` — API регистрации, входа и сохранений.
- `package.json` — зависимости и команда запуска.

## Локальный запуск
Нужен Node.js 20 или новее.

```bash
npm install
```

Создай переменную окружения `JWT_SECRET` (случайная длинная строка не короче 32 символов), затем:

```bash
npm start
```

Проверка: открой `http://localhost:3000/api/health`.

## Развёртывание на Render
Создай **Web Service** из этого GitHub-репозитория:
- Runtime: Node
- Build Command: `npm install`
- Start Command: `npm start`

Добавь переменные окружения:
- `JWT_SECRET` — случайная секретная строка длиной не менее 32 символов.
- `DB_PATH` — `/var/data/tank-arena.sqlite`

Для сохранения базы между перезапусками подключи Persistent Disk с Mount Path `/var/data`.

## API
- `GET /api/health` — проверка работы.
- `POST /api/register` — JSON `{ "username": "Pilot_01", "password": "пароль" }`.
- `POST /api/login` — тот же формат.
- `GET /api/me` — проверить токен.
- `GET /api/load` — получить облачное сохранение.
- `PUT /api/save` — JSON `{ "save": { ...данные игры... } }`.

Для `/api/me`, `/api/load` и `/api/save` передавай заголовок:
`Authorization: Bearer <token>`

Пароли хранятся только в виде bcrypt-хэшей. Не добавляй секрет `JWT_SECRET` в GitHub и никому его не отправляй.
