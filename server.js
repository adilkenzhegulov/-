const express=require("express");
const bcrypt=require("bcryptjs");
const jwt=require("jsonwebtoken");
const {Pool}=require("pg");
const path=require("path");
const app=express();
const pool=new Pool({connectionString:process.env.DATABASE_URL,ssl:process.env.DATABASE_URL?.includes("supabase")?{rejectUnauthorized:false}:undefined});
const SECRET=process.env.JWT_SECRET||"CHANGE_ME";
app.use(express.json());app.use(express.static(path.join(__dirname,"../public")));
async function init(){await pool.query(`CREATE TABLE IF NOT EXISTS users(id bigserial primary key,username text unique not null,password_hash text not null,role text not null default 'user',created_at timestamptz default now());CREATE TABLE IF NOT EXISTS employees(id bigserial primary key,name text not null,d2025 date,d2026 date,d2027 date,created_at timestamptz default now(),updated_at timestamptz default now());`);let q=await pool.query("select id from users where username='admin'");if(!q.rowCount)await pool.query("insert into users(username,password_hash,role) values($1,$2,'admin')",["admin",bcrypt.hashSync("admin123",10)])}
function auth(req,res,next){try{req.user=jwt.verify((req.headers.authorization||"").replace("Bearer ",""),SECRET);next()}catch(e){res.status(401).json({error:"Требуется вход"})}}
function admin(req,res,next){if(req.user.role!=="admin")return res.status(403).json({error:"Только администратор"});next()}
function months(a,b){if(!a||!b)return null;let x=new Date(a),y=new Date(b),m=(y.getFullYear()-x.getFullYear())*12+y.getMonth()-x.getMonth();if(y.getDate()<x.getDate())m--;return m}
function check(e){if(!e.d2025||!e.d2026||!e.d2027)return{state:"incomplete",m1:null,m2:null,reason:"Заполните все даты"};let a=new Date(e.d2025),b=new Date(e.d2026),c=new Date(e.d2027),m1=months(e.d2025,e.d2027),m2=months(e.d2026,e.d2027),r=[];if(m1<10)r.push("2025 < 10 мес.");if(m2<10)r.push("2026 < 10 мес.");if(a.getMonth()==c.getMonth())r.push("тот же месяц, что 2025");if(b.getMonth()==c.getMonth())r.push("тот же месяц, что 2026");return{state:r.length?"bad":"ok",m1,m2,reason:r.join("; ")||"Условия соблюдены"}}
app.post("/api/login",async(req,res)=>{let q=await pool.query("select * from users where username=$1",[req.body.username||""]);let u=q.rows[0];if(!u||!bcrypt.compareSync(req.body.password||"",u.password_hash))return res.status(401).json({error:"Неверный логин или пароль"});res.json({token:jwt.sign({id:u.id,username:u.username,role:u.role},SECRET,{expiresIn:"12h"})})});
app.get("/api/me",auth,(req,res)=>res.json(req.user));
app.get("/api/employees",auth,async(req,res)=>{let q=await pool.query("select * from employees order by name");res.json(q.rows.map(e=>({...e,check:check(e)})))});
app.post("/api/employees",auth,admin,async(req,res)=>{let {name,d2025,d2026,d2027}=req.body;if(!name?.trim())return res.status(400).json({error:"Введите ФИО"});await pool.query("insert into employees(name,d2025,d2026,d2027) values($1,$2,$3,$4)",[name.trim(),d2025||null,d2026||null,d2027||null]);res.json({ok:true})});
app.put("/api/employees/:id",auth,admin,async(req,res)=>{let {name,d2025,d2026,d2027}=req.body;await pool.query("update employees set name=$1,d2025=$2,d2026=$3,d2027=$4,updated_at=now() where id=$5",[name,d2025||null,d2026||null,d2027||null,req.params.id]);res.json({ok:true})});
app.delete("/api/employees/:id",auth,admin,async(req,res)=>{await pool.query("delete from employees where id=$1",[req.params.id]);res.json({ok:true})});
app.get("*",(req,res)=>res.sendFile(path.join(__dirname,"../public/index.html")));
init().then(()=>app.listen(process.env.PORT||3000)).catch(console.error);
