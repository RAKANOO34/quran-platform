const express=require('express'),crypto=require('crypto'),path=require('path');
const db=require('./db');
const app=express();app.use(express.json({limit:'100kb'}));
app.get('/',(q,r)=>r.type('html').send(require('fs').readFileSync(path.join(__dirname,'index.html'),'utf8')));
const hash=(pw,salt=crypto.randomBytes(16).toString('hex'))=>salt+':'+crypto.scryptSync(pw,salt,64).toString('hex');
const check=(pw,h)=>{const [s,x]=String(h).split(':');if(!x)return false;const y=crypto.scryptSync(pw,s,64).toString('hex');return crypto.timingSafeEqual(Buffer.from(x),Buffer.from(y))};
const wrap=f=>(a,b,c)=>f(a,b,c).catch(e=>{console.error(e);b.status(500).json({error:'خطأ في الخادم'})});
const auth=wrap(async(req,res,next)=>{
  const t=(req.headers.authorization||'').replace('Bearer ','');
  const r=t&&await db.q('SELECT u.id,u.name,u.email,u.role FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token=$1 AND u.active',[t]);
  if(!r||!r[0])return res.status(401).json({error:'سجل الدخول'});req.user=r[0];req.token=t;next();
});
const need=(...roles)=>(req,res,next)=>roles.includes(req.user.role)?next():res.status(403).json({error:'غير مسموح'});
const login=async uid=>{const t=crypto.randomBytes(24).toString('hex');await db.q('INSERT INTO sessions(token,user_id) VALUES($1,$2)',[t,uid]);return t};
app.get('/health',(q,r)=>r.json({ok:true}));
app.post('/api/register',wrap(async(req,res)=>{
  const {name,email,password}=req.body||{};
  if(!name||!email||!password||password.length<6)return res.status(400).json({error:'املأ كل الحقول (كلمة المرور ٦ أحرف على الأقل)'});
  const e=String(email).trim().toLowerCase();
  if((await db.q('SELECT 1 FROM users WHERE email=$1',[e])).length)return res.status(409).json({error:'البريد مستخدم'});
  const u=(await db.q("INSERT INTO users(name,email,pass,role) VALUES($1,$2,$3,'student') RETURNING id,name,email,role",[String(name).trim(),e,hash(password)]))[0];
  res.json({token:await login(u.id),user:u});
}));
app.post('/api/login',wrap(async(req,res)=>{
  const {email,password}=req.body||{};
  const r=await db.q('SELECT * FROM users WHERE email=$1 AND active',[String(email||'').trim().toLowerCase()]);
  if(!r[0]||!check(String(password||''),r[0].pass))return res.status(401).json({error:'البريد أو كلمة المرور غير صحيحة'});
  const u=r[0];res.json({token:await login(u.id),user:{id:u.id,name:u.name,email:u.email,role:u.role}});
}));
app.post('/api/logout',auth,wrap(async(req,res)=>{await db.q('DELETE FROM sessions WHERE token=$1',[req.token]);res.json({ok:true})}));
const open=async()=>(await db.q("SELECT 1 FROM users WHERE role='supervisor' AND pass='UNCLAIMED' AND NOT COALESCE(claimed,false)")).length>0;
app.get('/api/setup',wrap(async(req,res)=>res.json({open:await open()})));
app.post('/api/claim',wrap(async(req,res)=>{
  if(!await open())return res.status(403).json({error:'تم إعداد الحساب'});
  const {name,email,password}=req.body||{};
  if(!name||!email||!password||password.length<8)return res.status(400).json({error:'كلمة المرور ٨ أحرف على الأقل'});
  const e=String(email).trim().toLowerCase();
  const u=(await db.q("UPDATE users SET name=$1,email=$2,pass=$3,claimed=true WHERE role='supervisor' AND pass='UNCLAIMED' RETURNING id,name,email,role",[name.trim(),e,hash(password)]))[0];
  res.json({token:await login(u.id),user:u});
}));
app.post('/api/password',auth,wrap(async(req,res)=>{
  const {current,password}=req.body||{};
  if(!password||password.length<8)return res.status(400).json({error:'كلمة المرور الجديدة ٨ أحرف على الأقل'});
  const r=await db.q('SELECT pass FROM users WHERE id=$1',[req.user.id]);
  if(!check(String(current||''),r[0].pass))return res.status(400).json({error:'كلمة المرور الحالية غير صحيحة'});
  await db.q('UPDATE users SET pass=$1 WHERE id=$2',[hash(password),req.user.id]);
  await db.q('DELETE FROM sessions WHERE user_id=$1 AND token<>$2',[req.user.id,req.token]);
  res.json({ok:true});
}));
app.get('/api/me',auth,(req,res)=>res.json(req.user));
// supervisor: users and pairing
app.get('/api/users',auth,need('supervisor'),wrap(async(req,res)=>res.json(await db.q('SELECT id,name,email,role,active FROM users ORDER BY id'))));
app.post('/api/users',auth,need('supervisor'),wrap(async(req,res)=>{
  const {name,email,password,role}=req.body||{};
  if(!['teacher','student','supervisor'].includes(role)||!name||!email||!password||password.length<6)return res.status(400).json({error:'بيانات ناقصة'});
  const e=String(email).trim().toLowerCase();
  if((await db.q('SELECT 1 FROM users WHERE email=$1',[e])).length)return res.status(409).json({error:'البريد مستخدم'});
  res.json((await db.q('INSERT INTO users(name,email,pass,role) VALUES($1,$2,$3,$4) RETURNING id,name,email,role',[name.trim(),e,hash(password),role]))[0]);
}));
app.post('/api/pairs',auth,need('supervisor'),wrap(async(req,res)=>{
  const {teacher_id,student_id}=req.body||{};
  const t=await db.q("SELECT 1 FROM users WHERE id=$1 AND role='teacher'",[teacher_id]),s=await db.q("SELECT 1 FROM users WHERE id=$1 AND role='student'",[student_id]);
  if(!t.length||!s.length)return res.status(400).json({error:'اختر معلمًا وطالبًا'});
  await db.q('INSERT INTO pairs(teacher_id,student_id) VALUES($1,$2) ON CONFLICT DO NOTHING',[teacher_id,student_id]);res.json({ok:true});
}));
// chat
const pairsFor=async u=>u.role==='supervisor'
  ?db.q('SELECT p.id,t.name teacher,s.name student FROM pairs p JOIN users t ON t.id=p.teacher_id JOIN users s ON s.id=p.student_id ORDER BY p.id')
  :db.q(`SELECT p.id,t.name teacher,s.name student FROM pairs p JOIN users t ON t.id=p.teacher_id JOIN users s ON s.id=p.student_id WHERE p.${u.role==='teacher'?'teacher_id':'student_id'}=$1 ORDER BY p.id`,[u.id]);
app.get('/api/chats',auth,wrap(async(req,res)=>res.json(await pairsFor(req.user))));
const allowed=async(u,pid)=>(await pairsFor(u)).some(p=>p.id==pid);
app.get('/api/chats/:id/messages',auth,wrap(async(req,res)=>{
  if(!await allowed(req.user,req.params.id))return res.status(403).json({error:'غير مسموح'});
  res.json(await db.q('SELECT m.id,m.sender_id,u.name sender,m.body,m.created_at FROM messages m JOIN users u ON u.id=m.sender_id WHERE m.pair_id=$1 ORDER BY m.id',[req.params.id]));
}));
app.post('/api/chats/:id/messages',auth,need('teacher','student'),wrap(async(req,res)=>{
  const b=String((req.body||{}).body||'').trim().slice(0,2000);
  if(!b)return res.status(400).json({error:'اكتب رسالة'});
  if(!await allowed(req.user,req.params.id))return res.status(403).json({error:'غير مسموح'});
  res.json((await db.q('INSERT INTO messages(pair_id,sender_id,body) VALUES($1,$2,$3) RETURNING id',[req.params.id,req.user.id,b]))[0]);
}));
const ready=(async()=>{
  await db.init();
  await db.q('ALTER TABLE users ADD COLUMN IF NOT EXISTS claimed BOOLEAN DEFAULT FALSE');
  const sup=await db.q("SELECT id,claimed FROM users WHERE role='supervisor' ORDER BY id LIMIT 1");
  if(!sup.length)await db.q("INSERT INTO users(name,email,pass,role) VALUES('المشرف','admin@quran-platform.app','UNCLAIMED','supervisor')");
  else if(!sup[0].claimed)await db.q("UPDATE users SET pass='UNCLAIMED' WHERE id=$1",[sup[0].id]);
})();
module.exports={app,ready};
if(require.main===module)ready.then(()=>app.listen(process.env.PORT||3000,()=>console.log('up')));
