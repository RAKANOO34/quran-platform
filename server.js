const express=require('express'),crypto=require('crypto'),path=require('path');
const db=require('./db');
const app=express();app.use(express.json({limit:'1mb'}));
const ASSETS=require('./assets');
app.get('/img/:n.jpg',(q,r)=>{const b=ASSETS[q.params.n];if(!b)return r.status(404).end();r.set('Cache-Control','public,max-age=604800').type('jpeg').send(Buffer.from(b,'base64'))});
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
app.post('/api/register-teacher',wrap(async(req,res)=>{
  const {name,email,password}=req.body||{};
  if(!name||!email||!password||password.length<6)return res.status(400).json({error:'املأ كل الحقول (كلمة المرور ٦ أحرف على الأقل)'});
  const e=String(email).trim().toLowerCase();
  if((await db.q('SELECT 1 FROM users WHERE email=$1',[e])).length)return res.status(409).json({error:'البريد مستخدم'});
  await db.q("INSERT INTO users(name,email,pass,role,active,pending) VALUES($1,$2,$3,'teacher',false,true)",[String(name).trim(),e,hash(password)]);
  res.json({pending:true});
}));
app.post('/api/login',wrap(async(req,res)=>{
  const {email,password}=req.body||{};
  const r=await db.q('SELECT * FROM users WHERE email=$1',[String(email||'').trim().toLowerCase()]);
  if(!r[0]||!check(String(password||''),r[0].pass))return res.status(401).json({error:'البريد أو كلمة المرور غير صحيحة'});
  const u=r[0];
  if(!u.active)return res.status(403).json({error:u.pending?'حسابك بانتظار موافقة المشرف':'الحساب موقوف'});
  res.json({token:await login(u.id),user:{id:u.id,name:u.name,email:u.email,role:u.role}});
}));
app.post('/api/logout',auth,wrap(async(req,res)=>{await db.q('DELETE FROM sessions WHERE token=$1',[req.token]);res.json({ok:true})}));
const open=async()=>(await db.q("SELECT 1 FROM users WHERE role='supervisor' AND pass='UNCLAIMED' AND NOT COALESCE(claimed,false)")).length>0;
const codeOk=async c=>{
  await db.q('CREATE TABLE IF NOT EXISTS setup_codes(code_hash TEXT PRIMARY KEY,expires_at TIMESTAMPTZ NOT NULL,used BOOLEAN DEFAULT FALSE)');
  const h=crypto.createHash('sha256').update(String(c||'').trim()).digest('hex');
  return (await db.q('SELECT 1 FROM setup_codes WHERE code_hash=$1 AND NOT used AND expires_at>now()',[h])).length>0;
};
app.get('/api/setup',wrap(async(req,res)=>res.json({open:await open()})));
app.post('/api/claim',wrap(async(req,res)=>{
  if(!await open())return res.status(403).json({error:'تم إعداد الحساب'});
  const {name,email,password,code}=req.body||{};
  if(!await codeOk(code))return res.status(403).json({error:'رمز الإعداد غير صحيح أو منتهي'});
  if(!name||!email||!password||password.length<8)return res.status(400).json({error:'كلمة المرور ٨ أحرف على الأقل'});
  const e=String(email).trim().toLowerCase();
  const u=(await db.q("UPDATE users SET name=$1,email=$2,pass=$3,claimed=true WHERE role='supervisor' AND pass='UNCLAIMED' RETURNING id,name,email,role",[name.trim(),e,hash(password)]))[0];
  await db.q('UPDATE setup_codes SET used=true');
  res.json({token:await login(u.id),user:u});
}));
const resetTbl=()=>db.q('CREATE TABLE IF NOT EXISTS reset_codes(code_hash TEXT PRIMARY KEY,user_id INT,expires_at TIMESTAMPTZ NOT NULL,used BOOLEAN DEFAULT FALSE)');
app.post('/api/reset',wrap(async(req,res)=>{
  await resetTbl();
  const {email,password,code}=req.body||{};
  if(!password||password.length<8)return res.status(400).json({error:'كلمة المرور ٨ أحرف على الأقل'});
  const h=crypto.createHash('sha256').update(String(code||'').trim()).digest('hex');
  const u=await db.q("SELECT u.id,u.name,u.email,u.role FROM users u JOIN reset_codes r ON r.user_id=u.id WHERE r.code_hash=$1 AND NOT r.used AND r.expires_at>now() AND u.email=$2",[h,String(email||'').trim().toLowerCase()]);
  if(!u.length)return res.status(403).json({error:'الرمز غير صحيح أو منتهي'});
  await db.q('UPDATE users SET pass=$1 WHERE id=$2',[hash(password),u[0].id]);
  await db.q('UPDATE reset_codes SET used=true WHERE user_id=$1',[u[0].id]);
  await db.q('DELETE FROM sessions WHERE user_id=$1',[u[0].id]);
  res.json({token:await login(u[0].id),user:u[0]});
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
app.get('/api/users',auth,need('supervisor'),wrap(async(req,res)=>res.json(await db.q('SELECT id,name,email,role,active,COALESCE(pending,false) pending,created_at FROM users ORDER BY id'))));
app.post('/api/users',auth,need('supervisor'),wrap(async(req,res)=>{
  const {name,email,password,role}=req.body||{};
  if(!['teacher','student','supervisor'].includes(role)||!name||!email||!password||password.length<6)return res.status(400).json({error:'بيانات ناقصة'});
  const e=String(email).trim().toLowerCase();
  if((await db.q('SELECT 1 FROM users WHERE email=$1',[e])).length)return res.status(409).json({error:'البريد مستخدم'});
  res.json((await db.q('INSERT INTO users(name,email,pass,role) VALUES($1,$2,$3,$4) RETURNING id,name,email,role',[name.trim(),e,hash(password),role]))[0]);
}));
app.post('/api/users/:id/password',auth,need('supervisor'),wrap(async(req,res)=>{
  const p=String((req.body||{}).password||'');
  if(p.length<8)return res.status(400).json({error:'كلمة المرور ٨ أحرف على الأقل'});
  const u=await db.q("SELECT id FROM users WHERE id=$1 AND role IN ('teacher','student')",[req.params.id]);
  if(!u.length)return res.status(404).json({error:'غير موجود'});
  await db.q('UPDATE users SET pass=$1 WHERE id=$2',[hash(p),u[0].id]);
  await db.q('DELETE FROM sessions WHERE user_id=$1',[u[0].id]);
  res.json({ok:true});
}));
app.post('/api/users/:id/approve',auth,need('supervisor'),wrap(async(req,res)=>{
  const r=await db.q("UPDATE users SET active=true,pending=false WHERE id=$1 AND pending RETURNING id",[req.params.id]);
  if(!r.length)return res.status(404).json({error:'لا يوجد طلب'});res.json({ok:true});
}));
app.post('/api/users/:id/reject',auth,need('supervisor'),wrap(async(req,res)=>{
  const r=await db.q("DELETE FROM users WHERE id=$1 AND pending RETURNING id",[req.params.id]);
  if(!r.length)return res.status(404).json({error:'لا يوجد طلب'});res.json({ok:true});
}));
app.get('/api/overview',auth,need('supervisor'),wrap(async(req,res)=>{
  const n=async sql=>(await db.q(sql))[0].n;
  const totals={teachers:await n("SELECT count(*)::int n FROM users WHERE role='teacher' AND active"),students:await n("SELECT count(*)::int n FROM users WHERE role='student' AND active"),pending:await n("SELECT count(*)::int n FROM users WHERE pending"),courses:await n('SELECT count(*)::int n FROM courses'),messages7:await n("SELECT count(*)::int n FROM messages WHERE created_at>now()-interval '7 days'"),toReview:await n("SELECT count(*)::int n FROM assignments WHERE status='submitted'"),certs:await n('SELECT count(*)::int n FROM certificates')};
  const teachers=await db.q(`SELECT u.id,u.name,
    (SELECT count(*) FROM pairs p WHERE p.teacher_id=u.id)::int students,
    (SELECT count(*) FROM courses c WHERE c.teacher_id=u.id)::int courses,
    (SELECT count(*) FROM assignments a JOIN pairs p ON p.id=a.pair_id WHERE p.teacher_id=u.id)::int assigned,
    (SELECT count(*) FROM assignments a JOIN pairs p ON p.id=a.pair_id WHERE p.teacher_id=u.id AND a.status='submitted')::int to_review,
    (SELECT count(*) FROM messages m JOIN pairs p ON p.id=m.pair_id WHERE m.sender_id=u.id AND m.created_at>now()-interval '7 days')::int msgs7,
    (SELECT max(m.created_at) FROM messages m WHERE m.sender_id=u.id) last_active
    FROM users u WHERE u.role='teacher' AND u.active ORDER BY u.id`);
  const students=await db.q(`SELECT u.id,u.name,
    (SELECT string_agg(t.name,'، ') FROM pairs p JOIN users t ON t.id=p.teacher_id WHERE p.student_id=u.id) teacher,
    (SELECT count(*) FROM progress pr WHERE pr.user_id=u.id)::int lessons_done,
    COALESCE((SELECT sum(to_ayah-from_ayah+1) FROM hifz h WHERE h.user_id=u.id),0)::int ayahs,
    (SELECT count(*) FROM assignments a JOIN pairs p ON p.id=a.pair_id WHERE p.student_id=u.id AND a.status='reviewed')::int reviewed,
    (SELECT count(*) FROM certificates c WHERE c.user_id=u.id)::int certs,
    (SELECT max(m.created_at) FROM messages m WHERE m.sender_id=u.id) last_active
    FROM users u WHERE u.role='student' AND u.active ORDER BY u.id`);
  const recent=await db.q(`SELECT m.created_at,s.name sender,t.name teacher,st.name student,left(m.body,80) body FROM messages m JOIN users s ON s.id=m.sender_id JOIN pairs p ON p.id=m.pair_id JOIN users t ON t.id=p.teacher_id JOIN users st ON st.id=p.student_id ORDER BY m.id DESC LIMIT 10`);
  const pending=await db.q("SELECT id,name,email,created_at FROM users WHERE pending ORDER BY id");
  res.json({totals,teachers,students,recent,pending});
}));
app.delete('/api/users/:id',auth,need('supervisor'),wrap(async(req,res)=>{
  if(!(await db.q("SELECT 1 FROM users WHERE id=$1 AND role IN ('teacher','student')",[req.params.id])).length)return res.status(404).json({error:'لا يمكن حذف هذا الحساب'});
  await db.q('DELETE FROM messages WHERE sender_id=$1 OR pair_id IN (SELECT id FROM pairs WHERE teacher_id=$1 OR student_id=$1)',[req.params.id]);
  await db.q('DELETE FROM users WHERE id=$1',[req.params.id]);res.json({ok:true});
}));
// support chats: a student/teacher <-> the owner/supervisor
app.get('/api/support',auth,need('student','teacher'),wrap(async(req,res)=>res.json(await db.q('SELECT m.id,m.sender_id,u.name sender,m.body,m.created_at FROM support_msgs m JOIN users u ON u.id=m.sender_id WHERE m.user_id=$1 ORDER BY m.id',[req.user.id]))));
app.post('/api/support',auth,need('student','teacher'),wrap(async(req,res)=>{
  const b=String((req.body||{}).body||'').trim().slice(0,2000);
  if(!b)return res.status(400).json({error:'اكتب رسالة'});
  res.json((await db.q('INSERT INTO support_msgs(user_id,sender_id,body) VALUES($1,$1,$2) RETURNING id',[req.user.id,b]))[0]);
}));
app.get('/api/support/threads',auth,need('supervisor'),wrap(async(req,res)=>res.json(await db.q(`SELECT u.id user_id,u.name,u.role,count(*)::int n,
  (SELECT body FROM support_msgs x WHERE x.user_id=u.id ORDER BY x.id DESC LIMIT 1) last_body,
  (SELECT created_at FROM support_msgs x WHERE x.user_id=u.id ORDER BY x.id DESC LIMIT 1) last_at,
  (SELECT sender_id=x.user_id FROM support_msgs x WHERE x.user_id=u.id ORDER BY x.id DESC LIMIT 1) waiting
  FROM support_msgs m JOIN users u ON u.id=m.user_id GROUP BY u.id ORDER BY waiting DESC,last_at DESC`))));
app.get('/api/support/:uid',auth,need('supervisor'),wrap(async(req,res)=>res.json(await db.q('SELECT m.id,m.sender_id,u.name sender,m.body,m.created_at FROM support_msgs m JOIN users u ON u.id=m.sender_id WHERE m.user_id=$1 ORDER BY m.id',[req.params.uid]))));
app.post('/api/support/:uid',auth,need('supervisor'),wrap(async(req,res)=>{
  const b=String((req.body||{}).body||'').trim().slice(0,2000);
  if(!b)return res.status(400).json({error:'اكتب رسالة'});
  if(!(await db.q("SELECT 1 FROM users WHERE id=$1 AND role IN ('student','teacher')",[req.params.uid])).length)return res.status(404).json({error:'غير موجود'});
  res.json((await db.q('INSERT INTO support_msgs(user_id,sender_id,body) VALUES($1,$2,$3) RETURNING id',[req.params.uid,req.user.id,b]))[0]);
}));
app.post('/api/pairs',auth,need('supervisor'),wrap(async(req,res)=>{
  const {teacher_id,student_id}=req.body||{};
  const t=await db.q("SELECT 1 FROM users WHERE id=$1 AND role='teacher'",[teacher_id]),s=await db.q("SELECT 1 FROM users WHERE id=$1 AND role='student'",[student_id]);
  if(!t.length||!s.length)return res.status(400).json({error:'اختر معلمًا وطالبًا'});
  await db.q('INSERT INTO pairs(teacher_id,student_id) VALUES($1,$2) ON CONFLICT DO NOTHING',[teacher_id,student_id]);res.json({ok:true});
}));
// chat
const pairsFor=async u=>u.role==='supervisor'
  ?db.q('SELECT p.id,p.room,t.name teacher,s.name student FROM pairs p JOIN users t ON t.id=p.teacher_id JOIN users s ON s.id=p.student_id ORDER BY p.id')
  :db.q(`SELECT p.id,p.room,t.name teacher,s.name student FROM pairs p JOIN users t ON t.id=p.teacher_id JOIN users s ON s.id=p.student_id WHERE p.${u.role==='teacher'?'teacher_id':'student_id'}=$1 ORDER BY p.id`,[u.id]);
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

// courses & lessons
const canEdit=async(u,cid)=>{const r=await db.q('SELECT teacher_id FROM courses WHERE id=$1',[cid]);return r.length&&(u.role==='supervisor'||r[0].teacher_id===u.id)};
app.get('/api/courses',auth,wrap(async(req,res)=>{
  const mine=req.user.role==='student';
  res.json(await db.q(`SELECT c.id,c.title,c.description,c.published,u.name teacher,
    (SELECT count(*) FROM lessons l WHERE l.course_id=c.id)::int lessons,
    (SELECT count(*) FROM progress p JOIN lessons l ON l.id=p.lesson_id WHERE l.course_id=c.id AND p.user_id=$1)::int done
    FROM courses c JOIN users u ON u.id=c.teacher_id WHERE ($2::boolean=false OR c.published) ORDER BY c.id DESC`,[req.user.id,mine]));
}));
app.post('/api/courses',auth,need('teacher','supervisor'),wrap(async(req,res)=>{
  const {title,description}=req.body||{};
  if(!title||!String(title).trim())return res.status(400).json({error:'اكتب عنوان الدورة'});
  res.json((await db.q('INSERT INTO courses(title,description,teacher_id) VALUES($1,$2,$3) RETURNING id',[String(title).trim().slice(0,150),String(description||'').slice(0,1000),req.user.id]))[0]);
}));
app.get('/api/courses/:id',auth,wrap(async(req,res)=>{
  const c=(await db.q('SELECT c.id,c.title,c.description,c.published,c.teacher_id,u.name teacher FROM courses c JOIN users u ON u.id=c.teacher_id WHERE c.id=$1',[req.params.id]))[0];
  if(!c||(req.user.role==='student'&&!c.published))return res.status(404).json({error:'غير موجود'});
  c.can_edit=await canEdit(req.user,c.id)?true:false;
  c.lessons=await db.q('SELECT l.id,l.title,l.video_url,l.body,l.position,(p.user_id IS NOT NULL) done FROM lessons l LEFT JOIN progress p ON p.lesson_id=l.id AND p.user_id=$2 WHERE l.course_id=$1 ORDER BY l.position,l.id',[c.id,req.user.id]);
  res.json(c);
}));
app.post('/api/courses/:id/lessons',auth,need('teacher','supervisor'),wrap(async(req,res)=>{
  if(!await canEdit(req.user,req.params.id))return res.status(403).json({error:'غير مسموح'});
  const {title,video_url,body}=req.body||{};
  if(!title||!String(title).trim())return res.status(400).json({error:'اكتب عنوان الدرس'});
  const v=String(video_url||'').trim();
  if(v&&!/^https:\/\//i.test(v))return res.status(400).json({error:'رابط الفيديو يجب أن يبدأ بـ https://'});
  const pos=(await db.q('SELECT COALESCE(max(position),0)+1 n FROM lessons WHERE course_id=$1',[req.params.id]))[0].n;
  res.json((await db.q('INSERT INTO lessons(course_id,title,video_url,body,position) VALUES($1,$2,$3,$4,$5) RETURNING id',[req.params.id,String(title).trim().slice(0,150),v.slice(0,500),String(body||'').slice(0,5000),pos]))[0]);
}));
app.post('/api/courses/:id/publish',auth,need('teacher','supervisor'),wrap(async(req,res)=>{
  if(!await canEdit(req.user,req.params.id))return res.status(403).json({error:'غير مسموح'});
  const p=!!(req.body||{}).published;
  if(p&&!(await db.q('SELECT 1 FROM lessons WHERE course_id=$1',[req.params.id])).length)return res.status(400).json({error:'أضف درسًا واحدًا على الأقل قبل النشر'});
  await db.q('UPDATE courses SET published=$1 WHERE id=$2',[p,req.params.id]);res.json({ok:true,published:p});
}));
app.post('/api/lessons/:id/complete',auth,need('student'),wrap(async(req,res)=>{
  const l=await db.q('SELECT 1 FROM lessons l JOIN courses c ON c.id=l.course_id WHERE l.id=$1 AND c.published',[req.params.id]);
  if(!l.length)return res.status(404).json({error:'غير موجود'});
  await db.q('INSERT INTO progress(user_id,lesson_id) VALUES($1,$2) ON CONFLICT DO NOTHING',[req.user.id,req.params.id]);res.json({ok:true});
}));

// hifz & assignments
const SUR=require('./surahs.json');
const rng=(b)=>{const s=+b.surah,f=+b.from_ayah,t=+b.to_ayah;if(!(s>=1&&s<=114)||!Number.isInteger(f)||!Number.isInteger(t)||f<1||t<f||t>SUR[s-1][1])return null;return [s,f,t]};
app.get('/api/surahs',(q,r)=>r.json(SUR));
const mayView=async(u,sid)=>{if(u.id==sid)return true;if(u.role==='supervisor')return true;if(u.role==='teacher')return (await db.q('SELECT 1 FROM pairs WHERE teacher_id=$1 AND student_id=$2',[u.id,sid])).length>0;return false};
app.get('/api/hifz',auth,wrap(async(req,res)=>{
  const sid=req.query.student_id||req.user.id;
  if(!await mayView(req.user,sid))return res.status(403).json({error:'غير مسموح'});
  const rows=await db.q('SELECT id,surah,from_ayah,to_ayah,created_at FROM hifz WHERE user_id=$1 ORDER BY id DESC',[sid]);
  const set=new Set();rows.forEach(r=>{for(let a=r.from_ayah;a<=r.to_ayah;a++)set.add(r.surah+':'+a)});
  res.json({rows,total:set.size,of:6236});
}));
app.post('/api/hifz',auth,need('student'),wrap(async(req,res)=>{
  const r=rng(req.body||{});if(!r)return res.status(400).json({error:'تحقق من السورة وأرقام الآيات'});
  res.json((await db.q('INSERT INTO hifz(user_id,surah,from_ayah,to_ayah) VALUES($1,$2,$3,$4) RETURNING id',[req.user.id,...r]))[0]);
}));
app.delete('/api/hifz/:id',auth,need('student'),wrap(async(req,res)=>{await db.q('DELETE FROM hifz WHERE id=$1 AND user_id=$2',[req.params.id,req.user.id]);res.json({ok:true})}));
app.get('/api/assignments',auth,wrap(async(req,res)=>{
  const u=req.user,w=u.role==='student'?'p.student_id=$1':u.role==='teacher'?'p.teacher_id=$1':'$1::int IS NOT NULL';
  res.json(await db.q(`SELECT a.id,a.pair_id,a.surah,a.from_ayah,a.to_ayah,a.kind,a.note,a.due,a.status,a.student_note,a.feedback,a.grade,(a.audio IS NOT NULL) has_audio,t.name teacher,s.name student,p.student_id FROM assignments a JOIN pairs p ON p.id=a.pair_id JOIN users t ON t.id=p.teacher_id JOIN users s ON s.id=p.student_id WHERE ${w} ORDER BY a.id DESC`,[u.id]));
}));
app.post('/api/assignments',auth,need('teacher'),wrap(async(req,res)=>{
  const b=req.body||{},r=rng(b);if(!r)return res.status(400).json({error:'تحقق من السورة وأرقام الآيات'});
  if(!(await db.q('SELECT 1 FROM pairs WHERE id=$1 AND teacher_id=$2',[b.pair_id,req.user.id])).length)return res.status(403).json({error:'اختر أحد طلابك'});
  const kind=['حفظ','مراجعة','تلاوة'].includes(b.kind)?b.kind:'حفظ';
  const due=/^\d{4}-\d{2}-\d{2}$/.test(b.due||'')?b.due:null;
  res.json((await db.q('INSERT INTO assignments(pair_id,surah,from_ayah,to_ayah,kind,note,due) VALUES($1,$2,$3,$4,$5,$6,$7) RETURNING id',[b.pair_id,...r,kind,String(b.note||'').slice(0,500),due]))[0]);
}));
app.post('/api/assignments/:id/submit',auth,need('student'),wrap(async(req,res)=>{
  let au=(req.body||{}).audio;
  if(au!==undefined&&au!==null&&au!==''){if(typeof au!=='string'||au.length>700000||!/^data:audio\/(webm|ogg|mp4|mpeg|wav|x-m4a|aac)[;,]/.test(au))return res.status(400).json({error:'التسجيل غير صالح أو طويل'})}else au=null;
  const r=await db.q("UPDATE assignments a SET status='submitted',student_note=$2,audio=COALESCE($4,a.audio) FROM pairs p WHERE a.id=$1 AND p.id=a.pair_id AND p.student_id=$3 AND a.status<>'reviewed' RETURNING a.id",[req.params.id,String((req.body||{}).note||'').slice(0,500),req.user.id,au]);
  if(!r.length)return res.status(404).json({error:'غير موجود'});res.json({ok:true});
}));
app.get('/api/assignments/:id/audio',auth,wrap(async(req,res)=>{
  const r=await db.q('SELECT a.audio,p.teacher_id,p.student_id FROM assignments a JOIN pairs p ON p.id=a.pair_id WHERE a.id=$1',[req.params.id]);
  const u=req.user;
  if(!r.length||!r[0].audio||!(u.role==='supervisor'||r[0].teacher_id===u.id||r[0].student_id===u.id))return res.status(404).json({error:'لا يوجد تسجيل'});
  res.json({audio:r[0].audio});
}));
app.post('/api/assignments/:id/review',auth,need('teacher'),wrap(async(req,res)=>{
  const b=req.body||{},grade=['ممتاز','جيد','يحتاج مراجعة'].includes(b.grade)?b.grade:'';
  if(!grade)return res.status(400).json({error:'اختر التقدير'});
  const r=await db.q("UPDATE assignments a SET status='reviewed',feedback=$2,grade=$3 FROM pairs p WHERE a.id=$1 AND p.id=a.pair_id AND p.teacher_id=$4 AND a.status='submitted' RETURNING a.id,a.kind,a.surah,a.from_ayah,a.to_ayah,p.student_id",[req.params.id,String(b.feedback||'').slice(0,500),grade,req.user.id]);
  if(!r.length)return res.status(404).json({error:'لا يوجد تسليم لمراجعته'});
  if(grade!=='يحتاج مراجعة'&&r[0].kind==='حفظ')await db.q('INSERT INTO hifz(user_id,surah,from_ayah,to_ayah) VALUES($1,$2,$3,$4)',[r[0].student_id,r[0].surah,r[0].from_ayah,r[0].to_ayah]);
  res.json({ok:true});
}));

// quizzes & certificates
const PASS=70;
app.post('/api/courses/:id/questions',auth,need('teacher','supervisor'),wrap(async(req,res)=>{
  if(!await canEdit(req.user,req.params.id))return res.status(403).json({error:'غير مسموح'});
  const b=req.body||{},opts=(Array.isArray(b.options)?b.options:[]).map(o=>String(o).trim()).filter(Boolean).slice(0,5);
  if(!b.q||!String(b.q).trim()||opts.length<2||!Number.isInteger(b.correct)||b.correct<0||b.correct>=opts.length)return res.status(400).json({error:'اكتب السؤال وخيارين على الأقل وحدد الإجابة الصحيحة'});
  const pos=(await db.q('SELECT COALESCE(max(position),0)+1 n FROM quiz_questions WHERE course_id=$1',[req.params.id]))[0].n;
  res.json((await db.q('INSERT INTO quiz_questions(course_id,q,options,correct,explain,position) VALUES($1,$2,$3,$4,$5,$6) RETURNING id',[req.params.id,String(b.q).trim().slice(0,500),JSON.stringify(opts),b.correct,String(b.explain||'').slice(0,500),pos]))[0]);
}));
app.get('/api/courses/:id/quiz',auth,wrap(async(req,res)=>{
  const c=(await db.q('SELECT published FROM courses WHERE id=$1',[req.params.id]))[0];
  if(!c||(req.user.role==='student'&&!c.published))return res.status(404).json({error:'غير موجود'});
  const edit=await canEdit(req.user,req.params.id);
  const qs=(await db.q('SELECT id,q,options,correct,explain FROM quiz_questions WHERE course_id=$1 ORDER BY position,id',[req.params.id])).map(r=>({id:r.id,q:r.q,options:JSON.parse(r.options),...(edit?{correct:r.correct,explain:r.explain}:{})}));
  const best=(await db.q('SELECT max(round(100.0*score/total))::int b FROM quiz_attempts WHERE user_id=$1 AND course_id=$2',[req.user.id,req.params.id]))[0].b;
  res.json({questions:qs,best,pass:PASS});
}));
app.post('/api/courses/:id/quiz',auth,need('student'),wrap(async(req,res)=>{
  const c=(await db.q('SELECT published FROM courses WHERE id=$1',[req.params.id]))[0];
  if(!c||!c.published)return res.status(404).json({error:'غير موجود'});
  const qs=await db.q('SELECT id,options,correct,explain FROM quiz_questions WHERE course_id=$1 ORDER BY position,id',[req.params.id]);
  if(!qs.length)return res.status(400).json({error:'لا يوجد اختبار'});
  const ans=(req.body||{}).answers||{};let score=0;
  const results=qs.map(r=>{const a=Number.isInteger(ans[r.id])?ans[r.id]:-1,ok=a===r.correct;if(ok)score++;return {id:r.id,chosen:a,correct:r.correct,ok,explain:r.explain}});
  await db.q('INSERT INTO quiz_attempts(user_id,course_id,score,total) VALUES($1,$2,$3,$4)',[req.user.id,req.params.id,score,qs.length]);
  const pct=Math.round(100*score/qs.length);
  res.json({score,total:qs.length,pct,passed:pct>=PASS,results});
}));
const eligibility=async(uid,cid)=>{
  const L=(await db.q('SELECT count(*)::int n FROM lessons WHERE course_id=$1',[cid]))[0].n;
  const D=(await db.q('SELECT count(*)::int n FROM progress p JOIN lessons l ON l.id=p.lesson_id WHERE l.course_id=$1 AND p.user_id=$2',[cid,uid]))[0].n;
  const Q=(await db.q('SELECT count(*)::int n FROM quiz_questions WHERE course_id=$1',[cid]))[0].n;
  const best=(await db.q('SELECT max(round(100.0*score/total))::int b FROM quiz_attempts WHERE user_id=$1 AND course_id=$2',[uid,cid]))[0].b;
  const cert=(await db.q('SELECT code FROM certificates WHERE user_id=$1 AND course_id=$2',[uid,cid]))[0];
  return {lessons:L,done:D,has_quiz:Q>0,best,pass:PASS,eligible:L>0&&D>=L&&(Q===0||(best!==null&&best>=PASS)),code:cert&&cert.code};
};
app.get('/api/courses/:id/certificate',auth,need('student'),wrap(async(req,res)=>res.json(await eligibility(req.user.id,req.params.id))));
app.post('/api/courses/:id/certificate',auth,need('student'),wrap(async(req,res)=>{
  const e=await eligibility(req.user.id,req.params.id);
  if(e.code)return res.json({code:e.code});
  if(!e.eligible)return res.status(400).json({error:'أكمل كل الدروس واجتز الاختبار أولًا'});
  const code=crypto.randomBytes(7).toString('hex').toUpperCase();
  await db.q('INSERT INTO certificates(code,user_id,course_id) VALUES($1,$2,$3) ON CONFLICT DO NOTHING',[code,req.user.id,req.params.id]);
  res.json({code:(await db.q('SELECT code FROM certificates WHERE user_id=$1 AND course_id=$2',[req.user.id,req.params.id]))[0].code});
}));
app.get('/api/certificates',auth,wrap(async(req,res)=>res.json(await db.q('SELECT ce.code,c.title,ce.issued_at FROM certificates ce JOIN courses c ON c.id=ce.course_id WHERE ce.user_id=$1 ORDER BY ce.issued_at DESC',[req.user.id]))));
const escH=s=>String(s).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
app.get('/verify/:code',wrap(async(req,res)=>{
  const en=req.query.lang==='en',tt=(a,b)=>en?b:a;
  const r=(await db.q('SELECT ce.code,ce.issued_at,u.name,c.title,t.name teacher FROM certificates ce JOIN users u ON u.id=ce.user_id JOIN courses c ON c.id=ce.course_id JOIN users t ON t.id=c.teacher_id WHERE ce.code=$1',[String(req.params.code).toUpperCase()]))[0];
  const head='<!doctype html><html lang="'+(en?'en':'ar')+'" dir="'+(en?'ltr':'rtl')+'"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>'+tt('شهادة','Certificate')+'</title><link href="https://fonts.googleapis.com/css2?family=Amiri:wght@400;700&family=Cairo:wght@400;600&display=swap" rel="stylesheet"><style>body{margin:0;background:#f6f3ea;font-family:Cairo,sans-serif;color:#1c2b25;display:flex;min-height:100vh;align-items:center;justify-content:center;padding:14px;box-sizing:border-box}.c{background:#fff;border:3px double #c9a24b;outline:8px solid #0b3d2e;outline-offset:-14px;max-width:560px;width:100%;padding:34px 22px;text-align:center;border-radius:6px}h1{font:700 30px Amiri,serif;color:#0b3d2e;margin:6px 0}h2{font:700 32px Amiri,serif;color:#9a7a2a;margin:14px 0}.s{color:#4b6358}.ok{display:inline-block;background:#145c44;color:#fff;border-radius:20px;padding:3px 14px;font-size:13px;margin-top:16px}code{direction:ltr;display:block;margin-top:10px;color:#6b7c73}@media print{.np{display:none}}</style></head><body>';
  if(!r)return res.status(404).type('html').send(head+'<div class="c"><h1>'+tt('شهادة غير موجودة','Certificate not found')+'</h1><p class="s">'+tt('تحقق من الرمز وأعد المحاولة.','Check the code and try again.')+'</p></div></body></html>');
  const dt=new Date(r.issued_at).toLocaleDateString(en?'en-GB':'ar-EG',{year:'numeric',month:'long',day:'numeric',timeZone:'Africa/Cairo'});
  const other=`<a href="?lang=${en?'ar':'en'}" style="color:#145c44;margin-inline-end:14px">${en?'عربي':'English'}</a>`;
  res.type('html').send(head+`<div class="c"><div class="s">﷽</div><h1>${tt('شهادة إتمام','Certificate of Completion')}</h1><p class="s">${tt('تشهد نور أكاديمي بأن','Noor Academy certifies that')}</p><h2>${escH(r.name)}</h2><p class="s">${tt('أتم بنجاح دورة','has successfully completed the course')}</p><h1>${escH(r.title)}</h1><p class="s">${tt('على يد','taught by')} ${escH(r.teacher)}<br>${dt}</p><span class="ok">${tt('✓ شهادة موثّقة','✓ Verified certificate')}</span><code>${escH(r.code)}</code><p class="np">${other}<a href="#" onclick="print();return false" style="color:#145c44">${tt('طباعة','Print')}</a></p></div></body></html>`);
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
