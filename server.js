const express = require("express");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const { Pool } = require("pg");
const path = require("path");

const app = express();

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL?.includes("supabase")
    ? { rejectUnauthorized: false }
    : undefined
});

const SECRET = process.env.JWT_SECRET || "CHANGE_ME";

app.use(express.json());
app.use(express.static(__dirname));

function monthsBetween(a, b) {
  if (!a || !b) return null;

  const x = new Date(a);
  const y = new Date(b);

  let months =
    (y.getFullYear() - x.getFullYear()) * 12 +
    (y.getMonth() - x.getMonth());

  if (y.getDate() < x.getDate()) {
    months--;
  }

  return months;
}

function checkVacation(e) {
  if (!e.d2025 || !e.d2026 || !e.d2027) {
    return {
      state: "incomplete",
      reason: "Заполните все даты"
    };
  }

  const a = new Date(e.d2025);
  const b = new Date(e.d2026);
  const c = new Date(e.d2027);

  const m2025 = monthsBetween(e.d2025, e.d2027);
  const m2026 = monthsBetween(e.d2026, e.d2027);

  const errors = [];

  if (m2025 < 10) {
    errors.push("между 2025 и 2027 менее 10 месяцев");
  }

  if (m2026 < 10) {
    errors.push("между 2026 и 2027 менее 10 месяцев");
  }

  if (a.getMonth() === c.getMonth()) {
    errors.push("2027 совпадает с месяцем 2025");
  }

  if (b.getMonth() === c.getMonth()) {
    errors.push("2027 совпадает с месяцем 2026");
  }

  return {
    state: errors.length ? "bad" : "ok",
    m2025,
    m2026,
    reason: errors.length
      ? errors.join("; ")
      : "Условия соблюдены"
  };
}

function auth(req, res, next) {
  try {
    const header = req.headers.authorization || "";
    const token = header.replace("Bearer ", "");

    req.user = jwt.verify(token, SECRET);

    next();
  } catch (e) {
    res.status(401).json({
      error: "Требуется вход"
    });
  }
}

function admin(req, res, next) {
  if (req.user.role !== "admin") {
    return res.status(403).json({
      error: "Только администратор"
    });
  }

  next();
}

app.post("/api/login", async (req, res) => {
  try {
    const username = req.body.username || "";
    const password = req.body.password || "";

    const q = await pool.query(
      "SELECT * FROM users WHERE username=$1",
      [username]
    );

    const user = q.rows[0];

    if (
      !user ||
      !bcrypt.compareSync(password, user.password_hash)
    ) {
      return res.status(401).json({
        error: "Неверный логин или пароль"
      });
    }

    const token = jwt.sign(
      {
        id: user.id,
        username: user.username,
        role: user.role
      },
      SECRET,
      {
        expiresIn: "12h"
      }
    );

    res.json({ token });

  } catch (error) {
    res.status(500).json({
      error: "Ошибка сервера"
    });
  }
});

app.get("/api/me", auth, (req, res) => {
  res.json(req.user);
});

app.get("/api/employees", auth, async (req, res) => {
  try {

    const q = await pool.query(
      "SELECT * FROM employees ORDER BY name"
    );

    res.json(
      q.rows.map(employee => ({
        ...employee,
        check: checkVacation(employee)
      }))
    );

  } catch (error) {

    res.status(500).json({
      error: "Не удалось загрузить сотрудников"
    });

  }
});

app.post(
  "/api/employees",
  auth,
  admin,
  async (req, res) => {

    try {

      const {
        name,
        d2025,
        d2026,
        d2027
      } = req.body;

      if (!name?.trim()) {
        return res.status(400).json({
          error: "Введите ФИО"
        });
      }

      await pool.query(
        `INSERT INTO employees
        (name,d2025,d2026,d2027)
        VALUES($1,$2,$3,$4)`,
        [
          name.trim(),
          d2025 || null,
          d2026 || null,
          d2027 || null
        ]
      );

      res.json({ ok: true });

    } catch (error) {

      res.status(500).json({
        error: "Не удалось добавить сотрудника"
      });

    }
  }
);

app.put(
  "/api/employees/:id",
  auth,
  admin,
  async (req, res) => {

    try {

      const {
        name,
        d2025,
        d2026,
        d2027
      } = req.body;

      await pool.query(
        `UPDATE employees
         SET name=$1,
             d2025=$2,
             d2026=$3,
             d2027=$4,
             updated_at=now()
         WHERE id=$5`,
        [
          name,
          d2025 || null,
          d2026 || null,
          d2027 || null,
          req.params.id
        ]
      );

      res.json({ ok: true });

    } catch (error) {

      res.status(500).json({
        error: "Не удалось сохранить изменения"
      });

    }
  }
);

app.delete(
  "/api/employees/:id",
  auth,
  admin,
  async (req, res) => {

    try {

      await pool.query(
        "DELETE FROM employees WHERE id=$1",
        [req.params.id]
      );

      res.json({ ok: true });

    } catch (error) {

      res.status(500).json({
        error: "Не удалось удалить сотрудника"
      });

    }
  }
);

app.get("*", (req, res) => {
  res.sendFile(
    path.join(__dirname, "index.html")
  );
});

async function init() {

  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id BIGSERIAL PRIMARY KEY,
      username TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'user',
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS employees (
      id BIGSERIAL PRIMARY KEY,
      name TEXT NOT NULL,
      d2025 DATE,
      d2026 DATE,
      d2027 DATE,
      created_at TIMESTAMPTZ DEFAULT NOW(),
      updated_at TIMESTAMPTZ DEFAULT NOW()
    );
  `);

  const q = await pool.query(
    "SELECT id FROM users WHERE username='admin'"
  );

  if (!q.rowCount) {

    await pool.query(
      `INSERT INTO users
       (username,password_hash,role)
       VALUES($1,$2,'admin')`,
      [
        "admin",
        bcrypt.hashSync("admin123", 10)
      ]
    );

  }
}

init()
  .then(() => {

    app.listen(
      process.env.PORT || 3000,
      () => {
        console.log("Server started");
      }
    );

  })
  .catch(console.error);
