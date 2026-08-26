-- Supabase/PostgreSQL tables are created automatically by server.js.
-- Optional: run this file manually if you want to create the tables first.
CREATE TABLE IF NOT EXISTS users(id bigserial primary key,username text unique not null,password_hash text not null,role text not null default 'user');
CREATE TABLE IF NOT EXISTS employees(id bigserial primary key,name text not null,d2025 date,d2026 date,d2027 date,created_at timestamptz default now(),updated_at timestamptz default now());
