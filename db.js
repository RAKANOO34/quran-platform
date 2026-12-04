let impl;
async function init(){
  if(process.env.DATABASE_URL){
    const {Pool}=require('pg');
    const pool=new Pool({connectionString:process.env.DATABASE_URL,ssl:{rejectUnauthorized:false},max:5});
    impl=async(t,p)=>(await pool.query(t,p)).rows;
  } else {
    const {PGlite}=require('@electric-sql/pglite');
    const d=new PGlite();
    impl=async(t,p)=>(await d.query(t,p)).rows;
  }
  await q(`CREATE TABLE IF NOT EXISTS users(id SERIAL PRIMARY KEY,name TEXT NOT NULL,email TEXT UNIQUE NOT NULL,pass TEXT NOT NULL,role TEXT NOT NULL DEFAULT 'student',active BOOLEAN DEFAULT TRUE,created_at TIMESTAMPTZ DEFAULT now())`);
  await q(`CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY,user_id INT REFERENCES users(id) ON DELETE CASCADE,created_at TIMESTAMPTZ DEFAULT now())`);
  await q(`CREATE TABLE IF NOT EXISTS pairs(id SERIAL PRIMARY KEY,teacher_id INT REFERENCES users(id) ON DELETE CASCADE,student_id INT REFERENCES users(id) ON DELETE CASCADE,UNIQUE(teacher_id,student_id))`);
  await q(`CREATE TABLE IF NOT EXISTS messages(id SERIAL PRIMARY KEY,pair_id INT REFERENCES pairs(id) ON DELETE CASCADE,sender_id INT REFERENCES users(id),body TEXT NOT NULL,created_at TIMESTAMPTZ DEFAULT now())`);
  await q(`CREATE TABLE IF NOT EXISTS courses(id SERIAL PRIMARY KEY,title TEXT NOT NULL,description TEXT DEFAULT '',teacher_id INT REFERENCES users(id) ON DELETE CASCADE,published BOOLEAN DEFAULT FALSE,created_at TIMESTAMPTZ DEFAULT now())`);
  await q(`CREATE TABLE IF NOT EXISTS lessons(id SERIAL PRIMARY KEY,course_id INT REFERENCES courses(id) ON DELETE CASCADE,title TEXT NOT NULL,video_url TEXT DEFAULT '',body TEXT DEFAULT '',position INT DEFAULT 0,created_at TIMESTAMPTZ DEFAULT now())`);
  await q(`CREATE TABLE IF NOT EXISTS progress(user_id INT REFERENCES users(id) ON DELETE CASCADE,lesson_id INT REFERENCES lessons(id) ON DELETE CASCADE,done_at TIMESTAMPTZ DEFAULT now(),PRIMARY KEY(user_id,lesson_id))`);
}
const q=(t,p=[])=>impl(t,p);
module.exports={init,q};
