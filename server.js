const express = require('express');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const app = express();
const PORT = process.env.PORT || 3000;
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || 'ChangeMe-2026!';
const SECRET = process.env.APP_SECRET || 'change-this-secret-before-deployment-please';
const DATA_DIR = path.join(__dirname, 'data');
const DB_FILE = path.join(DATA_DIR, 'store.json');

if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, {recursive:true});
if (!fs.existsSync(DB_FILE)) fs.writeFileSync(DB_FILE, JSON.stringify({exams:[], attempts:[]}, null, 2));

function readDB(){ try { return JSON.parse(fs.readFileSync(DB_FILE,'utf8')); } catch(e){ return {exams:[],attempts:[]}; } }
function writeDB(db){ const tmp=DB_FILE+'.tmp'; fs.writeFileSync(tmp,JSON.stringify(db,null,2)); fs.renameSync(tmp,DB_FILE); }
function id(){ return crypto.randomBytes(16).toString('hex'); }
function sign(value){ return crypto.createHmac('sha256',SECRET).update(value).digest('hex'); }
function safeEqual(a,b){ const x=Buffer.from(String(a)); const y=Buffer.from(String(b)); return x.length===y.length && crypto.timingSafeEqual(x,y); }
function cookie(req,name){ const raw=(req.headers.cookie||'').split(';').map(x=>x.trim()); const p=raw.find(x=>x.startsWith(name+'=')); return p ? decodeURIComponent(p.slice(name.length+1)) : ''; }
function setAdminCookie(res){
  const payload=Buffer.from(JSON.stringify({role:'admin',exp:Date.now()+8*60*60*1000})).toString('base64url');
  res.setHeader('Set-Cookie',`au_admin=${payload}.${sign(payload)}; HttpOnly; SameSite=Strict; Path=/; Max-Age=28800`);
}
function isAdmin(req){
  const v=cookie(req,'au_admin').split('.');
  if(v.length!==2 || !safeEqual(sign(v[0]),v[1])) return false;
  try { const p=JSON.parse(Buffer.from(v[0],'base64url').toString()); return p.role==='admin' && p.exp>Date.now(); } catch(e){ return false; }
}
function admin(req,res,next){ if(!isAdmin(req)) return res.status(401).json({error:'د ادارې د ننوتلو اجازه نشته.'}); next(); }
function attemptByToken(db,token){ return db.attempts.find(a=>safeEqual(a.tokenHash,crypto.createHash('sha256').update(token||'').digest('hex'))); }
function publicExam(e){ return {id:e.id,title:e.title,subject:e.subject,active:e.active,questionCount:e.questions.length,startAt:e.startAt||null,endAt:e.endAt||null}; }
function grade(percent){ if(percent>=90)return 'A+'; if(percent>=80)return 'A'; if(percent>=70)return 'B'; if(percent>=60)return 'C'; if(percent>=50)return 'D'; return 'F'; }
function finishAttempt(db,a,status='completed'){
  if(a.status!=='in_progress') return;
  a.status=status; a.finishedAt=Date.now();
  const exam=db.exams.find(e=>e.id===a.examId);
  const total=exam?exam.questions.length:0;
  const correct=a.answers.filter(x=>x.correct).length;
  a.marks=status==='completed'?correct:0;
  a.percent=total?Math.round((a.marks/total)*100):0;
  a.grade=status==='completed'?grade(a.percent):'محروم';
}
app.use(express.json({limit:'200kb'}));
app.use(express.static(path.join(__dirname,'public')));

app.get('/api/exams',(req,res)=>{
  const db=readDB();
  res.json(db.exams.filter(e=>e.active && e.questions.length).map(publicExam));
});
app.post('/api/admin/login',(req,res)=>{
  if(!safeEqual(req.body.password||'',ADMIN_PASSWORD)) return res.status(401).json({error:'پټنوم ناسم دی.'});
  setAdminCookie(res); res.json({ok:true});
});
app.post('/api/admin/logout',(req,res)=>{res.setHeader('Set-Cookie','au_admin=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0');res.json({ok:true});});
app.get('/api/admin/me',admin,(req,res)=>res.json({ok:true}));
app.get('/api/admin/exams',admin,(req,res)=>res.json(readDB().exams.map(publicExam)));
app.post('/api/admin/exams',admin,(req,res)=>{
  const title=String(req.body.title||'').trim(), subject=String(req.body.subject||'').trim();
  const startAt=Date.parse(req.body.startAt||''), endAt=Date.parse(req.body.endAt||'');
  if(!title||!subject) return res.status(400).json({error:'د ازموینې نوم او مضمون ولیکئ.'});
  if(!Number.isFinite(startAt)||!Number.isFinite(endAt)||endAt<=startAt) return res.status(400).json({error:'د پیل او پای نېټه/وخت سم وټاکئ.'});
  const db=readDB(), e={id:id(),title,subject,startAt,endAt,active:false,createdAt:Date.now(),questions:[]};
  db.exams.push(e); writeDB(db); res.json(publicExam(e));
});
app.post('/api/admin/exams/:id/questions',admin,(req,res)=>{
  const db=readDB(), e=db.exams.find(x=>x.id===req.params.id);
  if(!e) return res.status(404).json({error:'ازموینه ونه موندل شوه.'});
  const q=String(req.body.question||'').trim(), options=(req.body.options||[]).map(x=>String(x).trim());
  const correct=Number(req.body.correct);
  if(!q||options.length!==4||options.some(x=>!x)||![0,1,2,3].includes(correct)) return res.status(400).json({error:'پوښتنه، څلور انتخابونه او سم ځواب بشپړ کړئ.'});
  e.questions.push({id:id(),question:q,options,correct}); writeDB(db); res.json({ok:true,count:e.questions.length});
});
app.post('/api/admin/exams/:id/toggle',admin,(req,res)=>{
  const db=readDB(), e=db.exams.find(x=>x.id===req.params.id);
  if(!e) return res.status(404).json({error:'ازموینه ونه موندل شوه.'});
  if(!e.questions.length) return res.status(400).json({error:'تر فعالولو مخکې لږ تر لږه یوه پوښتنه اضافه کړئ.'});
  e.active=!!req.body.active; writeDB(db); res.json(publicExam(e));
});
app.delete('/api/admin/exams/:id',admin,(req,res)=>{
  const db=readDB(); db.exams=db.exams.filter(e=>e.id!==req.params.id); writeDB(db); res.json({ok:true});
});
app.get('/api/admin/results',admin,(req,res)=>{
  const db=readDB();
  const rows=db.attempts.map(a=>({name:a.name,father:a.father,studentId:a.studentId||'',faculty:a.faculty||'',department:a.department||'',subject:(db.exams.find(e=>e.id===a.examId)||{}).subject||'—',marks:a.marks??0,grade:a.grade||'—',status:a.status,finishedAt:a.finishedAt||null}));
  res.json(rows);
});
app.post('/api/attempts/start',(req,res)=>{
  const name=String(req.body.name||'').trim(), father=String(req.body.father||'').trim(), studentId=String(req.body.studentId||'').trim(), faculty=String(req.body.faculty||'').trim(), department=String(req.body.department||'').trim(), examId=String(req.body.examId||'');
  if(!name||!father||!studentId||!faculty||!department||!examId) return res.status(400).json({error:'ټول معلومات بشپړ کړئ.'});
  const db=readDB(), exam=db.exams.find(e=>e.id===examId&&e.active);
  if(!exam) return res.status(404).json({error:'دا ازموینه فعاله نه ده.'});
  if(Date.now() < exam.startAt) return res.status(403).json({error:'د ازموینې وخت لا نه دی پیل شوی.'});
  if(Date.now() > exam.endAt) return res.status(403).json({error:'د ازموینې د ګډون وخت پای ته رسېدلی دی.'});
  const prior=db.attempts.find(a=>a.examId===examId&&a.studentId.toLowerCase()===studentId.toLowerCase());
  if(prior) return res.status(409).json({error:'د همدې نوم او پلار نوم له مخې د دې ازموینې هڅه مخکې ثبت شوې ده.'});
  const token=crypto.randomBytes(32).toString('hex');
  const order=exam.questions.map((q,i)=>i).sort(()=>Math.random()-.5);
  const a={id:id(),tokenHash:crypto.createHash('sha256').update(token).digest('hex'),examId,name,father,studentId,faculty,department,status:'in_progress',order,index:0,answers:[],questionStartedAt:Date.now(),createdAt:Date.now()};
  db.attempts.push(a); writeDB(db);
  const q=exam.questions[order[0]];
  res.json({token,exam:{title:exam.title,subject:exam.subject,total:order.length},question:{text:q.question,options:q.options},index:1,total:order.length,seconds:20});
});
app.get('/api/attempts/question',(req,res)=>{
  const db=readDB(), a=attemptByToken(db,req.headers.authorization?.replace(/^Bearer /,''));
  if(!a||a.status!=='in_progress') return res.status(410).json({error:'ازموینه پای ته رسېدلې یا اعتبار نه لري.'});
  if(Date.now()-a.questionStartedAt>=20000){
    a.answers.push({correct:false}); a.index++; a.questionStartedAt=Date.now();
    if(a.index>=a.order.length) finishAttempt(db,a); writeDB(db);
    if(a.status!=='in_progress') return res.json({finished:true,result:{marks:a.marks,grade:a.grade,status:a.status}});
  }
  const e=db.exams.find(x=>x.id===a.examId), q=e.questions[a.order[a.index]];
  res.json({question:{text:q.question,options:q.options},index:a.index+1,total:a.order.length,seconds:Math.max(1,Math.ceil((20000-(Date.now()-a.questionStartedAt))/1000))});
});
app.post('/api/attempts/answer',(req,res)=>{
  const db=readDB(), a=attemptByToken(db,req.headers.authorization?.replace(/^Bearer /,''));
  if(!a||a.status!=='in_progress') return res.status(410).json({error:'ازموینه پای ته رسېدلې ده.'});
  if(Date.now()-a.questionStartedAt>=20000){ a.answers.push({correct:false}); }
  else {
    const e=db.exams.find(x=>x.id===a.examId), q=e.questions[a.order[a.index]], choice=Number(req.body.choice);
    a.answers.push({correct:Number.isInteger(choice)&&choice===q.correct});
  }
  a.index++; a.questionStartedAt=Date.now();
  if(a.index>=a.order.length) finishAttempt(db,a);
  writeDB(db);
  if(a.status!=='in_progress') return res.json({finished:true,result:{marks:a.marks,grade:a.grade,status:a.status}});
  const e=db.exams.find(x=>x.id===a.examId), q=e.questions[a.order[a.index]];
  res.json({finished:false,question:{text:q.question,options:q.options},index:a.index+1,total:a.order.length,seconds:20});
});
app.post('/api/attempts/disqualify',(req,res)=>{
  const db=readDB(), a=attemptByToken(db,req.headers.authorization?.replace(/^Bearer /,''));
  if(!a||a.status!=='in_progress') return res.json({ok:true});
  finishAttempt(db,a,'disqualified'); writeDB(db); res.json({ok:true});
});
app.get('/api/health',(req,res)=>res.json({ok:true}));
app.listen(PORT,()=>console.log(`Arakozia Exam System running on ${PORT}`));
