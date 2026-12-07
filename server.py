import json, sqlite3, hashlib, secrets, os, hmac, re, logging, time, shutil, ipaddress, base64, sys
from http.server import ThreadingHTTPServer, SimpleHTTPRequestHandler
from pathlib import Path
from urllib.parse import urlparse
from datetime import date, datetime, timedelta, timezone

ROOT = Path(__file__).parent
DATABASE_URL = os.environ.get('DATABASE_URL', '').strip()
IS_POSTGRES = bool(DATABASE_URL)
DB = Path(os.environ.get('DATABASE_PATH', str(ROOT / 'workshop.db'))).expanduser().resolve()
CLIENT_MODE = (ROOT / 'client_mode.flag').exists()
APP_ENV = os.environ.get('APP_ENV', 'local').lower()
PLATFORM_PUBLIC_INGRESS = os.environ.get('PLATFORM_PUBLIC_INGRESS', '').strip() == '1'
HOST = os.environ.get('HOST', '0.0.0.0' if PLATFORM_PUBLIC_INGRESS else '127.0.0.1')
PORT = int(os.environ.get('PORT', '8000'))
SESSION_HOURS = int(os.environ.get('SESSION_HOURS', '12'))
REMEMBER_DAYS = int(os.environ.get('REMEMBER_DAYS', '30'))
MAX_BODY = 2 * 1024 * 1024
LOG_PATH = Path(os.environ.get('LOG_PATH', str(ROOT / 'server.log'))).expanduser()
LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
if APP_ENV=='production':
 logging.basicConfig(stream=sys.stderr, level=logging.INFO, format='%(asctime)s %(levelname)s %(message)s')
else:
 logging.basicConfig(filename=LOG_PATH, level=logging.INFO,
                     format='%(asctime)s %(levelname)s %(message)s', encoding='utf-8')
TABLES = {
 'clients':['name','phone','email','notes'], 'employees':['name','role','phone','specialty'],
 'repair_orders':['number','client','watch','problem','received','due','master','price','status'],
 'spare_parts':['name','category','sku','qty','minimum','supplier','price','watch_brand','watch_model','watch_year','watch_image'],
 'services':['name','description','price','duration'],
 'notifications':['title','message','date','read'],
 'watches':['client','brand','model','serial'], 'repairs':['order_id','description','master','date','duration'],
 'part_usage':['order_id','part_id','quantity'], 'payments':['order_id','amount','date','method']}

try:
 import psycopg
 from psycopg.rows import dict_row
 POSTGRES_INTEGRITY_ERRORS = (psycopg.IntegrityError,)
except ImportError:
 psycopg = None
 dict_row = None
 POSTGRES_INTEGRITY_ERRORS = ()
INTEGRITY_ERRORS = (sqlite3.IntegrityError,) + POSTGRES_INTEGRITY_ERRORS

class ClosingConnection(sqlite3.Connection):
 def __exit__(self, exc_type, exc_value, traceback):
  try: return super().__exit__(exc_type,exc_value,traceback)
  finally: self.close()

def connect():
 if IS_POSTGRES:
  if psycopg is None: raise RuntimeError('Для DATABASE_URL установите зависимости из requirements.txt (psycopg).')
  return PostgresConnection(DATABASE_URL)
 c=sqlite3.connect(DB, timeout=15, factory=ClosingConnection); c.row_factory=sqlite3.Row
 c.execute('PRAGMA foreign_keys=ON'); c.execute('PRAGMA journal_mode=WAL'); return c

class PostgresConnection:
 def __init__(self, url): self.raw=psycopg.connect(url, row_factory=dict_row, sslmode='require', connect_timeout=10)
 def __enter__(self): return self
 def __exit__(self, exc_type, exc_value, traceback):
  try:
   if exc_type is None: self.raw.commit()
   else: self.raw.rollback()
  finally: self.raw.close()
  return False
 def execute(self, sql, params=()):
  return self.raw.execute(postgres_sql(sql), params or ())

def postgres_sql(sql):
 if sql.strip().upper()=='BEGIN IMMEDIATE': return 'BEGIN'
 return sql.replace('?', '%s')

def insert_id(connection, sql, params=()):
 if IS_POSTGRES:
  row=connection.execute(sql.rstrip().rstrip(';')+' RETURNING id',params).fetchone()
  if not row: raise RuntimeError('База не вернула идентификатор новой записи')
  return row['id']
 return connection.execute(sql,params).lastrowid

def ensure_bootstrap_admin(connection, username, password):
 if not username and not password: return False
 if not username or not password: raise RuntimeError('Для начального администратора задайте обе переменные BOOTSTRAP_ADMIN_USERNAME и BOOTSTRAP_ADMIN_PASSWORD')
 if connection.execute("SELECT 1 FROM users WHERE role='Администратор' LIMIT 1").fetchone(): return False
 username=username.strip().lower()
 if not re.fullmatch(r'[a-zа-яё0-9_.-]{3,32}',username,re.IGNORECASE): raise RuntimeError('BOOTSTRAP_ADMIN_USERNAME должен содержать от 3 до 32 разрешённых символов')
 if not 12<=len(password)<=128: raise RuntimeError('BOOTSTRAP_ADMIN_PASSWORD должен содержать от 12 до 128 символов')
 user_id=insert_id(connection,'INSERT INTO users(username,password_hash,role,full_name) VALUES(?,?,?,?)',(username,hash_password(password),'Администратор','Главный администратор'))
 log_action(connection,{'id':user_id,'username':username},'Создан первоначальный администратор','users',user_id)
 return True
def hash_password(password):
 salt=secrets.token_bytes(16); rounds=310000
 digest=hashlib.pbkdf2_hmac('sha256',password.encode('utf-8'),salt,rounds).hex()
 return f'pbkdf2_sha256${rounds}${salt.hex()}${digest}'
def verify_password(stored,password):
 if stored.startswith('pbkdf2_sha256$'):
  try:
   _,rounds,salt,digest=stored.split('$',3)
   check=hashlib.pbkdf2_hmac('sha256',password.encode('utf-8'),bytes.fromhex(salt),int(rounds)).hex()
   return hmac.compare_digest(check,digest),False
  except (ValueError,TypeError): return False,False
 legacy=hashlib.sha256(password.encode('utf-8')).hexdigest()
 valid=hmac.compare_digest(stored,legacy)
 return valid,valid

def validate_profile_image(value):
 if value in (None,''): return ''
 if not isinstance(value,str) or len(value)>1_500_000: raise ValueError('Фотография слишком большая или имеет неверный формат')
 match=re.fullmatch(r'data:image/(png|jpeg|webp);base64,([A-Za-z0-9+/]+={0,2})',value)
 if not match: raise ValueError('Выберите фотографию PNG, JPG или WEBP')
 try: raw=base64.b64decode(match.group(2),validate=True)
 except (ValueError,base64.binascii.Error): raise ValueError('Файл фотографии повреждён')
 if not raw or len(raw)>1_000_000: raise ValueError('Размер фотографии не должен превышать 1 МБ')
 mime=match.group(1)
 valid=(mime=='png' and raw.startswith(b'\x89PNG\r\n\x1a\n')) or (mime=='jpeg' and raw.startswith(b'\xff\xd8\xff')) or (mime=='webp' and raw.startswith(b'RIFF') and raw[8:12]==b'WEBP')
 if not valid: raise ValueError('Содержимое файла не соответствует формату изображения')
 return value

def notification_preferences(value, fallback=None):
 defaults={'new_orders':True,'repair_updates':True}
 if value is None: value=fallback
 if isinstance(value,str):
  try: value=json.loads(value or '{}')
  except json.JSONDecodeError: value={}
 if not isinstance(value,dict): raise ValueError('Проверьте настройки уведомлений')
 return {key:bool(value.get(key,default)) for key,default in defaults.items()}
def init():
 if IS_POSTGRES:
  init_postgres()
  return
 with connect() as c:
  c.execute("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT UNIQUE, password_hash TEXT, role TEXT, client_id INTEGER REFERENCES clients(id) ON DELETE SET NULL, employee_id INTEGER REFERENCES employees(id) ON DELETE SET NULL, full_name TEXT NOT NULL DEFAULT '', email TEXT NOT NULL DEFAULT '', phone TEXT NOT NULL DEFAULT '', profile_image TEXT NOT NULL DEFAULT '', notification_preferences TEXT NOT NULL DEFAULT '{}')")
  user_columns={row['name'] for row in c.execute('PRAGMA table_info(users)')}
  if 'client_id' not in user_columns: c.execute('ALTER TABLE users ADD COLUMN client_id INTEGER REFERENCES clients(id) ON DELETE SET NULL')
  for table,fields in TABLES.items():
   refs={'watches':{'client_id':'INTEGER REFERENCES clients(id) ON DELETE SET NULL'},'repair_orders':{'client_id':'INTEGER REFERENCES clients(id) ON DELETE SET NULL','watch_id':'INTEGER REFERENCES watches(id) ON DELETE SET NULL','employee_id':'INTEGER REFERENCES employees(id) ON DELETE SET NULL'},'repairs':{'order_id':'TEXT REFERENCES repair_orders(id) ON DELETE CASCADE','master_id':'INTEGER REFERENCES employees(id) ON DELETE SET NULL'},'part_usage':{'order_id':'TEXT REFERENCES repair_orders(id) ON DELETE CASCADE','part_id':'TEXT REFERENCES spare_parts(id) ON DELETE SET NULL'},'payments':{'order_id':'TEXT REFERENCES repair_orders(id) ON DELETE CASCADE'},'notifications':{'user_id':'INTEGER REFERENCES users(id) ON DELETE CASCADE'}}.get(table,{})
   cols=', '.join(f'{f} {refs.get(f,"TEXT")}' for f in fields)
   extra=', '.join(f'{f} {definition}' for f,definition in refs.items() if f not in fields)
   c.execute(f"CREATE TABLE IF NOT EXISTS {table} (id INTEGER PRIMARY KEY AUTOINCREMENT, {cols}{', ' + extra if extra else ''})")
   if table=='spare_parts':
    existing={row['name'] for row in c.execute('PRAGMA table_info(spare_parts)')}
    for field in ('watch_brand','watch_model','watch_year','watch_image'):
     if field not in existing: c.execute(f'ALTER TABLE spare_parts ADD COLUMN {field} TEXT NOT NULL DEFAULT ""')
  session_columns={row['name'] for row in c.execute('PRAGMA table_info(sessions)')} if c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='sessions'").fetchone() else set()
  if not session_columns:
   c.execute('CREATE TABLE sessions (token TEXT PRIMARY KEY, user_id INTEGER REFERENCES users(id) ON DELETE CASCADE, remember INTEGER NOT NULL DEFAULT 0, expires_at TEXT)')
  else:
   if 'expires_at' not in session_columns: c.execute('ALTER TABLE sessions ADD COLUMN expires_at TEXT')
   if 'user_id' in session_columns: c.execute('CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id)')
  c.execute('CREATE TABLE IF NOT EXISTS login_attempts (key TEXT PRIMARY KEY, attempts INTEGER NOT NULL DEFAULT 0, blocked_until INTEGER NOT NULL DEFAULT 0)')
  c.execute('CREATE TABLE IF NOT EXISTS request_limits (key TEXT PRIMARY KEY, attempts INTEGER NOT NULL DEFAULT 0, window_started INTEGER NOT NULL, blocked_until INTEGER NOT NULL DEFAULT 0)')
  c.execute('CREATE TABLE IF NOT EXISTS audit_log (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, username TEXT, action TEXT NOT NULL, entity TEXT, entity_id TEXT, created_at TEXT NOT NULL)')
  user_columns={row['name'] for row in c.execute('PRAGMA table_info(users)')}
  if 'employee_id' not in user_columns: c.execute('ALTER TABLE users ADD COLUMN employee_id INTEGER REFERENCES employees(id) ON DELETE SET NULL')
  for field in ('full_name','email','phone','profile_image','notification_preferences'):
   if field not in user_columns: c.execute(f"ALTER TABLE users ADD COLUMN {field} TEXT NOT NULL DEFAULT '{'{}' if field=='notification_preferences' else ''}'")
  c.execute("UPDATE users SET full_name=COALESCE(NULLIF(full_name,''),(SELECT name FROM clients WHERE clients.id=users.client_id),(SELECT name FROM employees WHERE employees.id=users.employee_id),username) WHERE full_name=''")
  c.execute("UPDATE users SET phone=COALESCE(NULLIF(phone,''),(SELECT phone FROM clients WHERE clients.id=users.client_id),(SELECT phone FROM employees WHERE employees.id=users.employee_id),'') WHERE phone=''")
  c.execute("UPDATE users SET email=COALESCE(NULLIF(email,''),(SELECT email FROM clients WHERE clients.id=users.client_id),'') WHERE email=''")
  c.execute("UPDATE users SET notification_preferences='{}' WHERE notification_preferences='' OR notification_preferences IS NULL")
  c.execute('CREATE INDEX IF NOT EXISTS idx_orders_client ON repair_orders(client_id)')
  c.execute('CREATE INDEX IF NOT EXISTS idx_watches_client ON watches(client_id)')

def init_postgres():
 schema=(
  "CREATE TABLE IF NOT EXISTS clients (id BIGSERIAL PRIMARY KEY, name TEXT, phone TEXT, email TEXT, notes TEXT)",
  "CREATE TABLE IF NOT EXISTS employees (id BIGSERIAL PRIMARY KEY, name TEXT, role TEXT, phone TEXT, specialty TEXT)",
  "CREATE TABLE IF NOT EXISTS spare_parts (id BIGSERIAL PRIMARY KEY, name TEXT, category TEXT, sku TEXT, qty TEXT, minimum TEXT, supplier TEXT, price TEXT, watch_brand TEXT NOT NULL DEFAULT '', watch_model TEXT NOT NULL DEFAULT '', watch_year TEXT NOT NULL DEFAULT '', watch_image TEXT NOT NULL DEFAULT '')",
  "CREATE TABLE IF NOT EXISTS services (id BIGSERIAL PRIMARY KEY, name TEXT, description TEXT, price TEXT, duration TEXT)",
  "CREATE TABLE IF NOT EXISTS watches (id BIGSERIAL PRIMARY KEY, client TEXT, brand TEXT, model TEXT, serial TEXT, client_id BIGINT)",
  "CREATE TABLE IF NOT EXISTS repair_orders (id BIGSERIAL PRIMARY KEY, number TEXT, client TEXT, watch TEXT, problem TEXT, received TEXT, due TEXT, master TEXT, price TEXT, status TEXT, client_id BIGINT, watch_id BIGINT, employee_id BIGINT)",
  "CREATE TABLE IF NOT EXISTS repairs (id BIGSERIAL PRIMARY KEY, order_id TEXT, description TEXT, master TEXT, date TEXT, duration TEXT, master_id BIGINT)",
  "CREATE TABLE IF NOT EXISTS part_usage (id BIGSERIAL PRIMARY KEY, order_id TEXT, part_id TEXT, quantity TEXT)",
  "CREATE TABLE IF NOT EXISTS payments (id BIGSERIAL PRIMARY KEY, order_id TEXT, amount TEXT, date TEXT, method TEXT)",
  "CREATE TABLE IF NOT EXISTS users (id BIGSERIAL PRIMARY KEY, username TEXT UNIQUE, password_hash TEXT, role TEXT, client_id BIGINT, employee_id BIGINT, full_name TEXT NOT NULL DEFAULT '', email TEXT NOT NULL DEFAULT '', phone TEXT NOT NULL DEFAULT '', profile_image TEXT NOT NULL DEFAULT '', notification_preferences TEXT NOT NULL DEFAULT '{}')",
  "CREATE TABLE IF NOT EXISTS notifications (id BIGSERIAL PRIMARY KEY, title TEXT, message TEXT, date TEXT, read TEXT, user_id BIGINT)",
  "CREATE TABLE IF NOT EXISTS sessions (token TEXT PRIMARY KEY, user_id BIGINT, remember INTEGER NOT NULL DEFAULT 0, expires_at TEXT)",
  "CREATE TABLE IF NOT EXISTS login_attempts (key TEXT PRIMARY KEY, attempts INTEGER NOT NULL DEFAULT 0, blocked_until BIGINT NOT NULL DEFAULT 0)",
  "CREATE TABLE IF NOT EXISTS request_limits (key TEXT PRIMARY KEY, attempts INTEGER NOT NULL DEFAULT 0, window_started BIGINT NOT NULL, blocked_until BIGINT NOT NULL DEFAULT 0)",
  "CREATE TABLE IF NOT EXISTS audit_log (id BIGSERIAL PRIMARY KEY, user_id BIGINT, username TEXT, action TEXT NOT NULL, entity TEXT, entity_id TEXT, created_at TEXT NOT NULL)",
  "CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id)",
  "CREATE INDEX IF NOT EXISTS idx_orders_client ON repair_orders(client_id)",
  "CREATE INDEX IF NOT EXISTS idx_watches_client ON watches(client_id)"
 )
 with connect() as c:
  for statement in schema: c.execute(statement)
  for field in ('full_name','email','phone','profile_image','notification_preferences'):
   default="'{}'" if field=='notification_preferences' else "''"
   c.execute(f"ALTER TABLE users ADD COLUMN IF NOT EXISTS {field} TEXT NOT NULL DEFAULT {default}")
  for field in ('watch_brand','watch_model','watch_year','watch_image'):
   c.execute(f"ALTER TABLE spare_parts ADD COLUMN IF NOT EXISTS {field} TEXT NOT NULL DEFAULT ''")
  c.execute("UPDATE users SET full_name=COALESCE(NULLIF(full_name,''),(SELECT name FROM clients WHERE clients.id=users.client_id),(SELECT name FROM employees WHERE employees.id=users.employee_id),username) WHERE full_name=''")
  c.execute("UPDATE users SET phone=COALESCE(NULLIF(phone,''),(SELECT phone FROM clients WHERE clients.id=users.client_id),(SELECT phone FROM employees WHERE employees.id=users.employee_id),'') WHERE phone=''")
  c.execute("UPDATE users SET email=COALESCE(NULLIF(email,''),(SELECT email FROM clients WHERE clients.id=users.client_id),'') WHERE email=''")
  c.execute("UPDATE users SET notification_preferences='{}' WHERE notification_preferences='' OR notification_preferences IS NULL")
  ensure_bootstrap_admin(c,os.environ.get('BOOTSTRAP_ADMIN_USERNAME',''),os.environ.get('BOOTSTRAP_ADMIN_PASSWORD',''))

def create_session(c, user_id, remember=False):
 now=datetime.now(timezone.utc)
 expires=now+timedelta(days=REMEMBER_DAYS) if remember else now+timedelta(hours=SESSION_HOURS)
 token=secrets.token_urlsafe(32)
 c.execute('INSERT INTO sessions(token,user_id,remember,expires_at) VALUES(?,?,?,?)',(token,user_id,int(bool(remember)),expires.isoformat()))
 return token

def log_action(c, user, action, entity='', entity_id=''):
 c.execute('INSERT INTO audit_log(user_id,username,action,entity,entity_id,created_at) VALUES(?,?,?,?,?,?)',
           (user['id'] if user else None,user['username'] if user else '',action,entity,str(entity_id),datetime.now(timezone.utc).isoformat()))

def backup_database():
 if IS_POSTGRES: return None
 if not DB.exists(): return None
 backup_dir=Path(os.environ.get('BACKUP_DIR',str(ROOT/'backups'))).expanduser()
 backup_dir.mkdir(parents=True,exist_ok=True)
 target=backup_dir/f"workshop_{datetime.now().strftime('%Y%m%d_%H%M%S')}.db"
 with sqlite3.connect(DB) as source, sqlite3.connect(target) as destination: source.backup(destination)
 backups=sorted(backup_dir.glob('workshop_*.db'),key=lambda item:item.stat().st_mtime,reverse=True)
 for old in backups[7:]: old.unlink()
 return target

class Handler(SimpleHTTPRequestHandler):
 def __init__(self,*a,**kw): super().__init__(*a,directory=str(ROOT/'static'),**kw)
 def send_json(self,data,status=200):
  raw=json.dumps(data,ensure_ascii=False).encode(); self.send_response(status); self.send_header('Content-Type','application/json; charset=utf-8'); self.send_header('Content-Length',str(len(raw))); self.send_header('Cache-Control','no-store'); self.end_headers(); self.wfile.write(raw)
 def body(self):
  length=int(self.headers.get('Content-Length',0))
  if length<0 or length>MAX_BODY: raise ValueError('Размер запроса превышает допустимый')
  raw=self.rfile.read(length) if length else b'{}'
  result=json.loads(raw or b'{}')
  if not isinstance(result,dict): raise ValueError('Ожидался объект с данными формы')
  return result
 def auth_token(self): return self.headers.get('Authorization','').removeprefix('Bearer ').strip()
 def client_ip(self):
  peer=self.client_address[0]
  # The local Tailscale bridge connects over loopback. Render also places
  # trusted Cloudflare/Render proxies in front of the service and provides
  # RENDER_SERVICE_ID at runtime, so trust the overwritten CF header there.
  # Do not trust caller-supplied forwarding headers on arbitrary direct hosts.
  if peer in ('127.0.0.1','::1') or (PLATFORM_PUBLIC_INGRESS and os.environ.get('RENDER_SERVICE_ID')):
   forwarded=self.headers.get('CF-Connecting-IP','').strip()
   try: return str(ipaddress.ip_address(forwarded))
   except ValueError: pass
  return peer
 def request_allowed(self, scope, limit, window_seconds, cooldown_seconds):
  digest=hashlib.sha256(f'{scope}|{self.client_ip()}'.encode()).hexdigest()
  key=f'{scope}:{digest}'; now=int(time.time())
  with connect() as c:
   row=c.execute('SELECT attempts,window_started,blocked_until FROM request_limits WHERE key=?',(key,)).fetchone()
   if row and row['blocked_until']>now: return False
   if not row or now-row['window_started']>=window_seconds or row['blocked_until']:
    c.execute('INSERT INTO request_limits(key,attempts,window_started,blocked_until) VALUES(?,?,?,0) ON CONFLICT(key) DO UPDATE SET attempts=1,window_started=excluded.window_started,blocked_until=0',(key,1,now))
    return True
   if row['attempts']>=limit:
    c.execute('UPDATE request_limits SET blocked_until=? WHERE key=?',(now+cooldown_seconds,key))
    return False
   c.execute('UPDATE request_limits SET attempts=attempts+1 WHERE key=?',(key,))
   return True
 def authed(self):
  token=self.auth_token()
  if not token: return None
  with connect() as c:
   row=c.execute('SELECT users.* FROM sessions JOIN users ON users.id=sessions.user_id WHERE token=? AND (sessions.expires_at IS NULL OR sessions.expires_at>?)',(token,datetime.now(timezone.utc).isoformat())).fetchone()
   if not row: c.execute('DELETE FROM sessions WHERE token=?',(token,))
   return row
 def login_key(self,username):
  raw=f"{self.client_ip()}|{username.lower()}".encode()
  return hashlib.sha256(raw).hexdigest()
 def auth_required(self):
  user=self.authed()
  if not user: self.send_json({'error':'Сессия завершена. Войдите снова'},401); return None
  return user
 def end_headers(self):
  self.send_header('X-Content-Type-Options','nosniff'); self.send_header('Referrer-Policy','same-origin'); self.send_header('X-Frame-Options','DENY')
  self.send_header('Content-Security-Policy',"default-src 'self'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'; object-src 'none'; img-src 'self' https: data:; font-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; connect-src 'self'")
  self.send_header('Permissions-Policy','camera=(), microphone=(), geolocation=()')
  if APP_ENV=='production' and PLATFORM_PUBLIC_INGRESS: self.send_header('Strict-Transport-Security','max-age=31536000; includeSubDomains')
  super().end_headers()
 def do_GET(self):
  path=urlparse(self.path).path.strip('/')
  if path=='api/config':
   with connect() as c: has_users=bool(c.execute('SELECT 1 FROM users LIMIT 1').fetchone())
   return self.send_json({'client_mode':CLIENT_MODE,'has_users':has_users})
  if path=='api/public/services':
   with connect() as c: rows=c.execute('SELECT id,name,description,price,duration FROM services ORDER BY id').fetchall()
   return self.send_json([dict(row) for row in rows])
  if path=='api/me':
   u=self.authed()
   if not u: return self.send_json({},401)
   prefs=notification_preferences(u['notification_preferences'])
   result={'username':u['username'],'role':u['role'],'full_name':u['full_name'] or u['username'],'email':u['email'] or '', 'phone':u['phone'] or '', 'profile_image':u['profile_image'] or '', 'notification_preferences':prefs}
   if u['role']=='Клиент' and u['client_id']:
    with connect() as c:
     client=c.execute('SELECT name,phone,email FROM clients WHERE id=?',(u['client_id'],)).fetchone()
    if client: result['client']=dict(client)
   if u['employee_id']:
    with connect() as c: employee=c.execute('SELECT name,phone,specialty FROM employees WHERE id=?',(u['employee_id'],)).fetchone()
    if employee: result['employee']=dict(employee)
   return self.send_json(result)
  if path=='api/admin/users':
   u=self.authed()
   if not u: return self.send_json({'error':'Требуется вход'},401)
   if u['role']!='Администратор': return self.send_json({'error':'Действие доступно администратору'},403)
   with connect() as c:
    rows=c.execute('SELECT users.id,users.username,users.role,COALESCE(clients.name,employees.name) AS name,clients.email FROM users LEFT JOIN clients ON clients.id=users.client_id LEFT JOIN employees ON employees.id=users.employee_id ORDER BY users.id').fetchall()
   return self.send_json([dict(row) for row in rows])
  if path=='api/admin/audit':
   u=self.authed()
   if not u: return self.send_json({'error':'Требуется вход'},401)
   if u['role']!='Администратор': return self.send_json({'error':'Действие доступно администратору'},403)
   with connect() as c: rows=c.execute('SELECT username,action,entity,entity_id,created_at FROM audit_log ORDER BY id DESC LIMIT 100').fetchall()
   return self.send_json([dict(row) for row in rows])
  if path.startswith('api/'):
   u=self.authed()
   if not u: return self.send_json({'error':'Требуется вход'},401)
   t={'orders':'repair_orders','parts':'spare_parts'}.get(path[4:],path[4:])
   if t not in TABLES: return self.send_json({'error':'Раздел не найден'},404)
   with connect() as c:
    if u['role']=='Клиент':
     if t=='repair_orders':
      if not u['client_id']: return self.send_json({'error':'Профиль клиента не найден'},403)
      rows=c.execute('SELECT * FROM repair_orders WHERE client_id=? ORDER BY id DESC',(u['client_id'],)).fetchall()
      return self.send_json([dict(x) for x in rows])
     if t=='watches':
      if not u['client_id']: return self.send_json({'error':'Профиль клиента не найден'},403)
      rows=c.execute('SELECT * FROM watches WHERE client_id=? ORDER BY id DESC',(u['client_id'],)).fetchall()
      return self.send_json([dict(x) for x in rows])
     if t=='notifications':
      rows=c.execute('SELECT * FROM notifications WHERE user_id=? ORDER BY id DESC',(u['id'],)).fetchall()
      return self.send_json([dict(x) for x in rows])
     if t=='services': return self.send_json([dict(x) for x in c.execute('SELECT * FROM services ORDER BY id DESC')])
     return self.send_json({'error':'У клиента нет доступа к этому разделу'},403)
    if u['role']=='Мастер' and t not in ('repair_orders','repairs','services'):
     return self.send_json({'error':'У мастера нет доступа к этому разделу'},403)
    if u['role']=='Мастер' and t=='repair_orders':
     if not u['employee_id']: return self.send_json({'error':'Профиль мастера не найден'},403)
     employee=c.execute('SELECT name FROM employees WHERE id=?',(u['employee_id'],)).fetchone()
     rows=c.execute('SELECT * FROM repair_orders WHERE employee_id=? OR master=? ORDER BY id DESC',(u['employee_id'],employee['name'] if employee else '')).fetchall()
     return self.send_json([dict(x) for x in rows])
    return self.send_json([dict(x) for x in c.execute(f'SELECT * FROM {t} ORDER BY id DESC')])
  if not path: self.path='/index.html'
  return super().do_GET()
 def do_POST(self):
  path=urlparse(self.path).path.strip('/')
  try: data=self.body()
  except (ValueError,json.JSONDecodeError) as error: return self.send_json({'error':str(error) or 'Некорректные данные запроса'},400)
  if path=='api/logout':
   token=self.auth_token()
   with connect() as c: c.execute('DELETE FROM sessions WHERE token=?',(token,))
   return self.send_json({'ok':True})
  if path=='api/admin/users':
   u=self.authed()
   if not u: return self.send_json({'error':'Требуется вход'},401)
   if u['role']!='Администратор': return self.send_json({'error':'Создавать рабочие аккаунты может только администратор'},403)
   username=str(data.get('username','')).strip().lower(); password=str(data.get('password','')); role=str(data.get('role',''))
   name=str(data.get('name','')).strip(); phone=str(data.get('phone','')).strip(); specialty=str(data.get('specialty','')).strip()
   if not re.fullmatch(r'[a-zа-яё0-9_.-]{3,32}',username,re.IGNORECASE): return self.send_json({'error':'Проверьте логин (3–32 символа)'},400)
   if not 8<=len(password)<=128: return self.send_json({'error':'Пароль должен содержать от 8 до 128 символов'},400)
   if role not in ('Мастер','Менеджер') or not 2<=len(name)<=100 or len(phone)>40 or len(specialty)>120: return self.send_json({'error':'Проверьте имя, телефон, специализацию и роль'},400)
   try:
    with connect() as c:
     employee_id=insert_id(c,'INSERT INTO employees(name,role,phone,specialty) VALUES(?,?,?,?)',(name,role,phone,specialty))
     user_id=insert_id(c,'INSERT INTO users(username,password_hash,role,client_id,employee_id,full_name,phone) VALUES(?,?,?,?,?,?,?)',(username,hash_password(password),role,None,employee_id,name,phone))
     log_action(c,u,'Создан рабочий аккаунт','users',user_id)
   except INTEGRITY_ERRORS: return self.send_json({'error':'Логин уже занят'},409)
   return self.send_json({'ok':True,'username':username,'role':role},201)
  if path=='api/register':
   if not self.request_allowed('register',8,3600,3600): return self.send_json({'error':'Слишком много регистраций с этого адреса. Попробуйте позже'},429)
   username=str(data.get('username','')).strip().lower(); password=str(data.get('password',''))
   if not re.fullmatch(r'[a-zа-яё0-9_.-]{3,32}',username,re.IGNORECASE): return self.send_json({'error':'Логин: от 3 до 32 букв, цифр, точки, дефиса или подчёркивания'},400)
   if len(password)<8 or len(password)>128: return self.send_json({'error':'Пароль должен содержать от 8 до 128 символов'},400)
   full_name=str(data.get('full_name','')).strip(); phone=str(data.get('phone','')).strip(); email=str(data.get('email','')).strip().lower()
   if len(full_name)<2 or len(full_name)>100: return self.send_json({'error':'Укажите имя (от 2 до 100 символов)'},400)
   if len(phone)>40: return self.send_json({'error':'Телефон не должен быть длиннее 40 символов'},400)
   if len(email)>254 or (email and not re.fullmatch(r'[^\s@]+@[^\s@]+\.[^\s@]+',email)): return self.send_json({'error':'Проверьте адрес электронной почты'},400)
   try:
    with connect() as c:
     c.execute('BEGIN IMMEDIATE')
     if email and c.execute('SELECT 1 FROM clients WHERE lower(email)=?',(email,)).fetchone(): return self.send_json({'error':'Этот адрес уже используется'},409)
     role='Клиент'
     client_id=insert_id(c,'INSERT INTO clients(name,phone,email,notes) VALUES(?,?,?,?)',(full_name,phone,email,''))
     user_id=insert_id(c,'INSERT INTO users(username,password_hash,role,client_id,full_name,email,phone) VALUES(?,?,?,?,?,?,?)',(username,hash_password(password),role,client_id,full_name,email,phone))
     token=create_session(c,user_id,False)
     log_action(c,{'id':user_id,'username':username},'Регистрация клиента','clients',client_id)
   except INTEGRITY_ERRORS: return self.send_json({'error':'Этот логин уже занят. Выберите другой'},409)
   return self.send_json({'token':token,'username':username,'role':role},201)
  if path=='api/login':
   identifier=str(data.get('username','')).strip().lower(); password=str(data.get('password',''))
   if len(identifier)>254 or len(password)>128: return self.send_json({'error':'Неверный логин или пароль'},401)
   key=self.login_key(identifier); now=int(time.time())
   with connect() as c:
    attempt=c.execute('SELECT attempts,blocked_until FROM login_attempts WHERE key=?',(key,)).fetchone()
    if attempt and attempt['blocked_until']>now: return self.send_json({'error':'Слишком много попыток. Попробуйте позже'},429)
    u=c.execute('SELECT users.* FROM users LEFT JOIN clients ON clients.id=users.client_id WHERE lower(users.username)=? OR (users.role=? AND lower(clients.email)=?) ORDER BY users.id LIMIT 2',(identifier,'Клиент',identifier)).fetchall()
    u=u[0] if len(u)==1 else None
    if not u or (CLIENT_MODE and u['role']!='Клиент'):
     attempts=(attempt['attempts'] if attempt and attempt['blocked_until']<=now else 0)+1
     c.execute('INSERT INTO login_attempts(key,attempts,blocked_until) VALUES(?,?,?) ON CONFLICT(key) DO UPDATE SET attempts=excluded.attempts,blocked_until=excluded.blocked_until',(key,attempts,now+900 if attempts>=5 else 0))
     return self.send_json({'error':'Неверный логин или пароль'},401)
    valid,legacy=verify_password(u['password_hash'],password)
    if not valid:
     attempts=(attempt['attempts'] if attempt and attempt['blocked_until']<=now else 0)+1
     c.execute('INSERT INTO login_attempts(key,attempts,blocked_until) VALUES(?,?,?) ON CONFLICT(key) DO UPDATE SET attempts=excluded.attempts,blocked_until=excluded.blocked_until',(key,attempts,now+900 if attempts>=5 else 0))
     return self.send_json({'error':'Неверный логин или пароль'},401)
    c.execute('DELETE FROM login_attempts WHERE key=?',(key,))
    if legacy: c.execute('UPDATE users SET password_hash=? WHERE id=?',(hash_password(password),u['id']))
    token=create_session(c,u['id'],bool(data.get('remember')))
   return self.send_json({'token':token,'username':u['username'],'role':u['role']})
  if path=='api/account':
   u=self.authed()
   if not u: return self.send_json({'error':'Войдите снова, чтобы изменить данные'},401)
   current_password=str(data.get('current_password','')); username=str(data.get('username',u['username'])).strip().lower(); new_password=str(data.get('new_password',''))
   if not re.fullmatch(r'[a-zа-яё0-9_.-]{3,32}',username,re.IGNORECASE): return self.send_json({'error':'Логин должен содержать от 3 до 32 букв, цифр, точки, дефиса или подчёркивания'},400)
   if new_password and not 8<=len(new_password)<=128: return self.send_json({'error':'Новый пароль должен содержать от 8 до 128 символов'},400)
   full_name=str(data.get('full_name',u['full_name'] or u['username'])).strip(); email=str(data.get('email',u['email'] or '')).strip().lower(); phone=str(data.get('phone',u['phone'] or '')).strip()
   if not 2<=len(full_name)<=100: return self.send_json({'error':'Имя должно содержать от 2 до 100 символов'},400)
   if len(email)>254 or (email and not re.fullmatch(r'[^\s@]+@[^\s@]+\.[^\s@]+',email)): return self.send_json({'error':'Проверьте адрес электронной почты'},400)
   if len(phone)>40 or (phone and (not re.fullmatch(r'[+0-9 ()\-.]{5,40}',phone) or sum(ch.isdigit() for ch in phone)<5)): return self.send_json({'error':'Проверьте номер телефона'},400)
   sensitive_change=(username!=u['username'] or email!=(u['email'] or '') or phone!=(u['phone'] or '') or bool(new_password))
   if sensitive_change and not verify_password(u['password_hash'],current_password)[0]: return self.send_json({'error':'Для изменения логина, контактов или пароля подтвердите текущий пароль'},403)
   try:
    image=validate_profile_image(data.get('profile_image',u['profile_image'] or ''))
    prefs=notification_preferences(data.get('notification_preferences'),u['notification_preferences'])
   except ValueError as error: return self.send_json({'error':str(error)},400)
   try:
    with connect() as c:
     if email:
      duplicate=c.execute('SELECT id FROM users WHERE lower(email)=? AND id<>?',(email,u['id'])).fetchone()
      if duplicate: return self.send_json({'error':'Эта электронная почта уже привязана к другому аккаунту'},409)
      if u['client_id']:
       duplicate=c.execute('SELECT id FROM clients WHERE lower(email)=? AND id<>?',(email,u['client_id'])).fetchone()
       if duplicate: return self.send_json({'error':'Эта электронная почта уже используется'},409)
     c.execute('UPDATE users SET username=?,full_name=?,email=?,phone=?,profile_image=?,notification_preferences=? WHERE id=?',(username,full_name,email,phone,image,json.dumps(prefs,ensure_ascii=False),u['id']))
     if new_password: c.execute('UPDATE users SET password_hash=? WHERE id=?',(hash_password(new_password),u['id']))
     if u['client_id']: c.execute('UPDATE clients SET name=?,phone=?,email=? WHERE id=?',(full_name,phone,email,u['client_id']))
     if u['employee_id']: c.execute('UPDATE employees SET name=?,phone=? WHERE id=?',(full_name,phone,u['employee_id']))
     c.execute('DELETE FROM sessions WHERE user_id=? AND token<>?',(u['id'],self.auth_token()))
     log_action(c,u,'Изменён профиль пользователя','users',u['id'])
   except INTEGRITY_ERRORS: return self.send_json({'error':'Этот логин уже занят'},409)
   return self.send_json({'ok':True,'username':username,'full_name':full_name,'email':email,'phone':phone,'profile_image':image,'notification_preferences':prefs,'password_changed':bool(new_password)})
  if path=='api/admin/reset-password':
   u=self.authed()
   if not u: return self.send_json({'error':'Требуется вход'},401)
   if u['role']!='Администратор': return self.send_json({'error':'Действие доступно администратору'},403)
   target_id=data.get('user_id'); new_password=str(data.get('new_password',''))
   if not str(target_id or '').isdigit() or not 8<=len(new_password)<=128: return self.send_json({'error':'Проверьте учетную запись и временный пароль (8–128 символов)'},400)
   with connect() as c:
    target=c.execute('SELECT id,username FROM users WHERE id=?',(int(target_id),)).fetchone()
    if not target: return self.send_json({'error':'Аккаунт не найден'},404)
    c.execute('UPDATE users SET password_hash=? WHERE id=?',(hash_password(new_password),target['id']))
    c.execute('DELETE FROM sessions WHERE user_id=?',(target['id'],))
    log_action(c,u,'Сброшен пароль пользователю','users',target['id'])
   return self.send_json({'ok':True,'username':target['username'],'message':'Временный пароль задан. Попросите пользователя сразу сменить его в профиле.'})
  if path.startswith('api/'):
   u=self.authed()
   if not u: return self.send_json({'error':'Требуется вход'},401)
   if u['role']=='Клиент' or CLIENT_MODE:
    if path!='api/orders' or u['role']!='Клиент': return self.send_json({'error':'У клиента нет доступа к этому действию'},403)
    watch=str(data.get('watch','')).strip(); problem=str(data.get('problem','')).strip()
    if not u['client_id']: return self.send_json({'error':'Профиль клиента не найден'},403)
    if not self.request_allowed('orders:'+str(u['id']),10,3600,3600): return self.send_json({'error':'Слишком много заявок за короткое время. Попробуйте позже'},429)
    if not watch or len(watch)>120 or len(problem)<5 or len(problem)>1000: return self.send_json({'error':'Укажите модель часов и опишите неисправность (от 5 до 1000 символов)'},400)
    with connect() as c:
     client=c.execute('SELECT name FROM clients WHERE id=?',(u['client_id'],)).fetchone()
     if not client: return self.send_json({'error':'Профиль клиента не найден'},403)
     number=f"ЗК-{date.today():%y%m%d}-{secrets.token_hex(2).upper()}"
     order_id=insert_id(c,'INSERT INTO repair_orders(number,client,watch,problem,received,due,master,price,status,client_id) VALUES(?,?,?,?,?,?,?,?,?,?)',(number,client['name'],watch,problem,date.today().isoformat(),'','','0','Новая заявка',u['client_id']))
     row=c.execute('SELECT * FROM repair_orders WHERE id=?',(order_id,)).fetchone()
     log_action(c,u,'Создана заявка','repair_orders',order_id)
     recipients=c.execute("SELECT id,notification_preferences FROM users WHERE role IN ('Администратор','Менеджер','Мастер','Сотрудник')").fetchall()
     for recipient in recipients:
      if notification_preferences(recipient['notification_preferences']).get('new_orders',True):
       c.execute('INSERT INTO notifications(title,message,date,read,user_id) VALUES(?,?,?,?,?)',('Новая заявка',f"{number}: {watch}",date.today().isoformat(),'0',recipient['id']))
    return self.send_json(dict(row),201)
   if u['role']=='Мастер' and path not in ('api/orders','api/repairs','api/part_usage'):
    return self.send_json({'error':'У мастера нет доступа к этому действию'},403)
   if u['role'] not in ('Администратор','Менеджер','Мастер','Сотрудник'):
    return self.send_json({'error':'Недостаточно прав'},403)
   t={'orders':'repair_orders','parts':'spare_parts'}.get(path[4:],path[4:])
   if t not in TABLES: return self.send_json({'error':'Раздел не найден'},404)
   fields=TABLES[t]; vals=[str(data.get(f,'')).strip() for f in fields]
   if not vals[0]: return self.send_json({'error':'Заполните обязательное поле'},400)
   with connect() as c:
    row_id=insert_id(c,f"INSERT INTO {t} ({','.join(fields)}) VALUES ({','.join('?' for _ in fields)})",vals); row=c.execute(f'SELECT * FROM {t} WHERE id=?',(row_id,)).fetchone()
   return self.send_json(dict(row),201)
  return self.send_json({'error':'Не найдено'},404)
 def do_PUT(self):
  u=self.authed()
  if not u: return self.send_json({'error':'Требуется вход'},401)
  if CLIENT_MODE or u['role']=='Клиент': return self.send_json({'error':'У клиента нет доступа к изменению записей'},403)
  path=urlparse(self.path).path.strip('/'); bits=path.split('/')
  if len(bits)!=3 or bits[0]!='api': return self.send_json({'error':'Не найдено'},404)
  t={'orders':'repair_orders','parts':'spare_parts'}.get(bits[1],bits[1])
  if t not in TABLES: return self.send_json({'error':'Не найдено'},404)
  if u['role']=='Мастер' and t not in ('repair_orders','repairs','part_usage'): return self.send_json({'error':'У мастера нет прав на изменение этого раздела'},403)
  if u['role'] not in ('Администратор','Менеджер','Мастер','Сотрудник'): return self.send_json({'error':'Недостаточно прав'},403)
  try: data=self.body()
  except (ValueError,json.JSONDecodeError) as error: return self.send_json({'error':str(error)},400)
  fields=TABLES[t]; vals=[str(data.get(f,'')).strip() for f in fields]
  if not vals[0]: return self.send_json({'error':'Заполните обязательное поле'},400)
  if any(len(value)>5000 for value in vals): return self.send_json({'error':'Одно из полей слишком длинное'},400)
  if t=='repair_orders' and data.get('status') not in ('Новая заявка','Новый','Принято','Диагностика','Ожидает согласования','В ремонте','Проверка качества','Готов к выдаче','Выдан'):
   return self.send_json({'error':'Выберите допустимый статус заказа'},400)
  if t=='spare_parts':
   try:
    if float(data.get('qty',0))<0 or float(data.get('minimum',0))<0 or float(data.get('price',0))<0: raise ValueError
   except (ValueError,TypeError): return self.send_json({'error':'Остаток, минимум и цена должны быть числами не меньше нуля'},400)
  if t in ('repair_orders','services','spare_parts'):
   key='price'
   try:
    if key in fields and float(data.get(key,0))<0: raise ValueError
   except (ValueError,TypeError): return self.send_json({'error':'Стоимость должна быть числом не меньше нуля'},400)
  with connect() as c:
   before=c.execute(f'SELECT * FROM {t} WHERE id=?',(bits[2],)).fetchone()
   if not before: return self.send_json({'error':'Запись не найдена'},404)
   c.execute(f"UPDATE {t} SET {','.join(f+'=?' for f in fields)} WHERE id=?",vals+[bits[2]])
   row=c.execute(f'SELECT * FROM {t} WHERE id=?',(bits[2],)).fetchone()
   log_action(c,u,'Изменена запись',t,bits[2])
   if t=='repair_orders' and (before['status']!=row['status'] or before['price']!=row['price']):
    users=c.execute('SELECT id,notification_preferences FROM users WHERE client_id=?',(row['client_id'],)).fetchall() if row['client_id'] else []
    if row['employee_id']:
     users.extend(c.execute('SELECT id,notification_preferences FROM users WHERE employee_id=?',(row['employee_id'],)).fetchall())
    users.extend(c.execute("SELECT id,notification_preferences FROM users WHERE role='Администратор'").fetchall())
    detail='Статус заказа изменён: '+row['status'] if before['status']!=row['status'] else 'Обновлена стоимость ремонта: '+str(row['price'])+' ₸'
    for recipient in {int(item['id']):item for item in users}.values():
     if notification_preferences(recipient['notification_preferences']).get('repair_updates',True):
      c.execute('INSERT INTO notifications(title,message,date,read,user_id) VALUES(?,?,?,?,?)',('Обновление ремонта',detail,date.today().isoformat(),'0',recipient['id']))
  return self.send_json(dict(row) if row else {},200 if row else 404)
 def do_DELETE(self):
  u=self.authed()
  if not u: return self.send_json({'error':'Требуется вход'},401)
  if CLIENT_MODE or u['role']=='Клиент': return self.send_json({'error':'У клиента нет доступа к удалению записей'},403)
  if u['role'] not in ('Администратор','Менеджер'): return self.send_json({'error':'Удалять записи может администратор или менеджер'},403)
  bits=urlparse(self.path).path.strip('/').split('/')
  if len(bits)!=3 or bits[0]!='api' or bits[1] not in TABLES: return self.send_json({'error':'Не найдено'},404)
  t={'orders':'repair_orders','parts':'spare_parts'}.get(bits[1],bits[1])
  with connect() as c:
   row=c.execute(f'SELECT * FROM {t} WHERE id=?',(bits[2],)).fetchone()
   if not row: return self.send_json({'error':'Запись не найдена'},404)
   c.execute(f'DELETE FROM {t} WHERE id=?',(bits[2],)); log_action(c,u,'Удалена запись',t,bits[2])
  return self.send_json({'ok':True})

if __name__=='__main__':
 if not IS_POSTGRES: DB.parent.mkdir(parents=True,exist_ok=True)
 try: backup_database()
 except Exception: logging.exception('Не удалось создать резервную копию базы перед запуском')
 init()
 if APP_ENV=='production' and HOST not in ('127.0.0.1','::1','localhost') and not PLATFORM_PUBLIC_INGRESS:
  raise SystemExit('В production разрешен только localhost за HTTPS proxy. Для управляемой платформы явно задайте PLATFORM_PUBLIC_INGRESS=1.')
 print(f'АРМ часовой мастерской: http://{HOST}:{PORT} (APP_ENV={APP_ENV})')
 ThreadingHTTPServer((HOST,PORT),Handler).serve_forever()
