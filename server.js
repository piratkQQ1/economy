require('dotenv').config();

const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');

const pool = require('./db');
const auth = require('./auth');

const app = express();

app.use(cors());
app.use(express.json());

// Проверка работы сервера
app.get('/api', (req, res) => {
    res.json({
        message: 'API экономики Санкт-Петербурга работает'
    });
});

// Регистрация
app.post('/api/register', async (req, res) => {
    try {
        const { name, email, password } = req.body;

        if (!name || !email || !password) {
            return res.status(400).json({
                message: 'Заполните все поля'
            });
        }

        if (password.length < 6) {
            return res.status(400).json({
                message: 'Пароль должен содержать минимум 6 символов'
            });
        }

        const existing = await pool.query(
            'SELECT id FROM users WHERE email = $1',
            [email]
        );

        if (existing.rows.length > 0) {
            return res.status(409).json({
                message: 'Пользователь уже существует'
            });
        }

        const hash = await bcrypt.hash(password, 10);

        const result = await pool.query(
            `INSERT INTO users (name, email, password)
             VALUES ($1, $2, $3)
             RETURNING id, name, email`,
            [name, email, hash]
        );

        const user = result.rows[0];

        const token = jwt.sign(
            { id: user.id, email: user.email },
            process.env.JWT_SECRET,
            { expiresIn: '24h' }
        );

        res.status(201).json({
            message: 'Регистрация успешна',
            token,
            user
        });

    } catch (error) {
        console.error(error);

        res.status(500).json({
            message: 'Ошибка регистрации'
        });
    }
});

// Авторизация
app.post('/api/login', async (req, res) => {
    try {
        const { email, password } = req.body;

        if (!email || !password) {
            return res.status(400).json({
                message: 'Введите почту и пароль'
            });
        }

        const result = await pool.query(
            'SELECT * FROM users WHERE email = $1',
            [email]
        );

        if (result.rows.length === 0) {
            return res.status(401).json({
                message: 'Неверная почта или пароль'
            });
        }

        const user = result.rows[0];

        const valid = await bcrypt.compare(
            password,
            user.password
        );

        if (!valid) {
            return res.status(401).json({
                message: 'Неверная почта или пароль'
            });
        }

        const token = jwt.sign(
            { id: user.id, email: user.email },
            process.env.JWT_SECRET,
            { expiresIn: '24h' }
        );

        res.json({
            message: 'Вход выполнен',
            token,
            user: {
                id: user.id,
                name: user.name,
                email: user.email
            }
        });

    } catch (error) {
        console.error(error);

        res.status(500).json({
            message: 'Ошибка авторизации'
        });
    }
});

// Получение информации о пользователе
app.get('/api/me', auth, async (req, res) => {
    try {
        const result = await pool.query(
            'SELECT id, name, email FROM users WHERE id = $1',
            [req.user.id]
        );

        if (result.rows.length === 0) {
            return res.status(404).json({
                message: 'Пользователь не найден'
            });
        }

        res.json(result.rows[0]);

    } catch (error) {
        res.status(500).json({
            message: 'Ошибка получения профиля'
        });
    }
});

// Получение всех отраслей
app.get('/api/sectors', async (req, res) => {
    try {
        const result = await pool.query(
            'SELECT * FROM sectors ORDER BY name'
        );

        res.json(result.rows);

    } catch (error) {
        res.status(500).json({
            message: 'Ошибка получения отраслей'
        });
    }
});

// Получение предприятий
app.get('/api/companies', async (req, res) => {
    try {
        const result = await pool.query(`
            SELECT
                companies.id,
                companies.name,
                companies.description,
                companies.address,
                companies.sector_id,
                sectors.name AS sector
            FROM companies
            JOIN sectors ON companies.sector_id = sectors.id
            ORDER BY companies.name
        `);

        res.json(result.rows);

    } catch (error) {
        res.status(500).json({
            message: 'Ошибка получения предприятий'
        });
    }
});

// Добавление предприятия
app.post('/api/companies', auth, async (req, res) => {
    try {
        const { name, description, address, sector_id } = req.body;

        if (!name || !description || !address || !sector_id) {
            return res.status(400).json({
                message: 'Заполните все поля'
            });
        }

        const result = await pool.query(
            `INSERT INTO companies
            (name, description, address, sector_id)
            VALUES ($1, $2, $3, $4)
            RETURNING *`,
            [name, description, address, sector_id]
        );

        res.status(201).json(result.rows[0]);

    } catch (error) {
        console.error(error);

        res.status(500).json({
            message: 'Ошибка добавления предприятия'
        });
    }
});

// Редактирование предприятия
app.put('/api/companies/:id', auth, async (req, res) => {
    try {
        const { name, description, address, sector_id } = req.body;
        const id = Number(req.params.id);

        if (!Number.isInteger(id) || id < 1) {
            return res.status(400).json({
                message: 'Некорректный ID'
            });
        }

        if (!name || !description || !address || !sector_id) {
            return res.status(400).json({
                message: 'Заполните все поля'
            });
        }

        const result = await pool.query(
            `UPDATE companies
             SET name = $1,
                 description = $2,
                 address = $3,
                 sector_id = $4
             WHERE id = $5
             RETURNING *`,
            [name, description, address, sector_id, id]
        );

        if (result.rows.length === 0) {
            return res.status(404).json({
                message: 'Предприятие не найдено'
            });
        }

        res.json(result.rows[0]);

    } catch (error) {
        console.error(error);

        res.status(500).json({
            message: 'Ошибка редактирования'
        });
    }
});

// Удаление предприятия
app.delete('/api/companies/:id', auth, async (req, res) => {
    try {
        const id = Number(req.params.id);

        if (!Number.isInteger(id) || id < 1) {
            return res.status(400).json({
                message: 'Некорректный ID'
            });
        }

        const result = await pool.query(
            'DELETE FROM companies WHERE id = $1 RETURNING id',
            [id]
        );

        if (result.rows.length === 0) {
            return res.status(404).json({
                message: 'Предприятие не найдено'
            });
        }

        res.json({
            message: 'Предприятие удалено'
        });

    } catch (error) {
        res.status(500).json({
            message: 'Ошибка удаления'
        });
    }
});

// Запуск сервера
const PORT = process.env.PORT || 3000;

app.listen(PORT, () => {
    console.log(`Сервер запущен: http://localhost:${PORT}`);
});