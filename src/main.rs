mod cssmin;

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use askama::Template;
use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, DefaultBodyLimit, Form, Multipart, Query, Request, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::Response;
use axum::routing::{get, post};
use axum::Router;
use rusqlite::Connection;
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;

struct Page {
    html: &'static str,
    br: &'static [u8],
    etag: &'static str,
}

macro_rules! page {
    ($name:literal) => {
        Page {
            html: include_str!(concat!(env!("OUT_DIR"), "/", $name, ".html")),
            br: include_bytes!(concat!(env!("OUT_DIR"), "/", $name, ".br")),
            etag: include_str!(concat!(env!("OUT_DIR"), "/", $name, ".etag")),
        }
    };
}

static P_INDEX: Page = page!("index");
static P_INDEX_USER: Page = page!("index_user");
static P_INDEX_ADMIN: Page = page!("index_admin");
static P_LOGIN: Page = page!("login");
static P_REGISTER: Page = page!("register");
static P_LOGIN_ERR: Page = page!("login_err");
static P_NOTFOUND: Page = page!("notfound");
static P_NOTFOUND_USER: Page = page!("notfound_user");
static P_NOTFOUND_ADMIN: Page = page!("notfound_admin");
static P_REGISTER_ERRS: [Page; 4] = [
    page!("register_err_0"),
    page!("register_err_1"),
    page!("register_err_2"),
    page!("register_err_3"),
];

static CSS: &str = include_str!(concat!(env!("OUT_DIR"), "/style.min.css"));

// Pages custom : toujours révalider (ETag → 304 si inchangée, contenu frais
// dès qu'elle est remplacée). Le 304 coûte 0 octet, l'update est instantané.
const CACHE_PAGE: &str = "public, no-cache";
const CACHE_REVALIDE: &str = "private, no-cache";
const CACHE_PRIVE: &str = "no-store";
const CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; connect-src 'self'; form-action 'self'; base-uri 'none'";
const SESSION_SECS: i64 = 30 * 24 * 3600;
const PAGE_MAX: usize = 1_400_000;

static PAGE_429: &str = "<!DOCTYPE html><html lang=fr><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'><title>Trop de tentatives — Mon site</title><meta name=color-scheme content='light dark'><link rel=icon href='data:,'><style>body{font:100%/1.5 system-ui,sans-serif;max-width:40rem;margin-inline:auto;padding:2rem}h1{margin-bottom:1rem}</style><h1>Trop de tentatives</h1><p>Réessaie dans __N__ secondes.</p>";

#[derive(Clone)]
struct AppState {
    db: Arc<Mutex<Connection>>,
    pages: Arc<Mutex<HashMap<String, CustomPage>>>,
    login_limit: Arc<RateLimiter>,
    register_limit: Arc<RateLimiter>,
}

#[derive(Clone)]
struct CustomPage {
    html: Bytes,
    br: Bytes,   // vide = pas de brotli disponible (compression échouée) → servi brut
    etag: String,
}

struct SessionUser {
    token: String,
    user_id: String,
    username: String,
    is_admin: bool,
}

struct RateLimiter {
    window: Duration,
    max: usize,
    hits: Mutex<HashMap<String, VecDeque<Instant>>>,
    checks: AtomicU64,
}

impl RateLimiter {
    fn new(max: usize, window_secs: u64) -> Self {
        Self { window: Duration::from_secs(window_secs), max, hits: Mutex::new(HashMap::new()), checks: AtomicU64::new(0) }
    }

    fn check(&self, key: &str) -> Result<(), u64> {
        let mut map = self.hits.lock().unwrap();
        let now = Instant::now();
        let bloque = {
            let dq = map.entry(key.to_string()).or_default();
            while dq.front().is_some_and(|&t| now.duration_since(t) >= self.window) {
                dq.pop_front();
            }
            if dq.len() >= self.max {
                let reste = self.window - now.duration_since(*dq.front().unwrap());
                Some(reste.as_secs().max(1))
            } else {
                dq.push_back(now);
                None
            }
        };
        if let Some(retry) = bloque {
            return Err(retry);
        }
        if self.checks.fetch_add(1, Ordering::Relaxed) % 512 == 0 {
            map.retain(|_, dq| {
                dq.retain(|&t| now.duration_since(t) < self.window);
                !dq.is_empty()
            });
        }
        Ok(())
    }
}

fn client_ip(headers: &HeaderMap, addr: SocketAddr) -> String {
    if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
        if let Some(last) = xff.split(',').next_back() {
            let ip = last.trim();
            if !ip.is_empty() {
                return ip.to_string();
            }
        }
    }
    addr.ip().to_string()
}

#[derive(Template)]
#[template(path = "profile.html")]
struct ProfileTpl {
    css: &'static str,
    username: String,
    user_id: String,
    csrf: String,
    message: Option<String>,
    is_admin: bool,
}

struct PageInfo {
    path: String,
    updated: String,
}

#[derive(Template)]
#[template(path = "admin.html")]
struct AdminTpl {
    css: &'static str,
    username: String,
    csrf: String,
    message: Option<String>,
    pages: Vec<PageInfo>,
}

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    to_hex(&h.finalize())
}

fn random_hex(n: usize) -> String {
    let mut buf = vec![0u8; n];
    getrandom::getrandom(&mut buf).expect("RNG système indisponible");
    to_hex(&buf)
}

fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn argon() -> Argon2<'static> {
    let params = Params::new(19_456, 2, 1, None).unwrap();
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
}

fn hash_password(pw: &str) -> String {
    let mut bytes = [0u8; 16];
    getrandom::getrandom(&mut bytes).expect("RNG système indisponible");
    let salt = SaltString::encode_b64(&bytes).expect("sel encodable");
    argon().hash_password(pw.as_bytes(), &salt).unwrap().to_string()
}

fn verify_password(hash: &str, pw: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(hash) else { return false };
    Argon2::default().verify_password(pw.as_bytes(), &parsed).is_ok()
}

fn valid_username(u: &str) -> bool {
    (3..=30).contains(&u.chars().count())
        && u.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

fn normalize_path(input: &str) -> Option<String> {
    let p = input.trim();
    if p.is_empty() || p.len() > 100 {
        return None;
    }
    let p = if p.starts_with('/') { p.to_string() } else { format!("/{p}") };
    let rest = &p[1..];
    if rest.is_empty() || rest.contains("..") || rest.contains("//") || rest.ends_with('/') {
        return None;
    }
    if !rest.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/')) {
        return None;
    }
    const RESERVES: [&str; 6] = ["/", "/login", "/register", "/logout", "/profil", "/admin"];
    if RESERVES.contains(&p.as_str()) {
        return None;
    }
    Some(p)
}

fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    for pair in raw.split(';') {
        if let Some((k, v)) = pair.trim().split_once('=') {
            if k == name {
                return Some(v.to_string());
            }
        }
    }
    None
}

fn session_cookie(token: &str, max_age: i64) -> String {
    let mut c = format!("session={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}");
    if std::env::var("SITE_INSECURE_COOKIES").is_err() {
        c.push_str("; Secure");
    }
    c
}

fn csrf_token(session_token: &str) -> String {
    let mut h = Sha256::new();
    h.update(session_token.as_bytes());
    h.update(b"|csrf-v1");
    to_hex(&h.finalize())
}

fn csrf_ok(session_token: &str, provided: &str) -> bool {
    ct_eq(csrf_token(session_token).as_bytes(), provided.as_bytes())
}

fn db_row<P, F, T>(db: &Connection, sql: &'static str, params: P, f: F) -> Option<T>
where
    P: rusqlite::Params,
    F: FnOnce(&rusqlite::Row<'_>) -> rusqlite::Result<T>,
{
    let mut st = db.prepare_cached(sql).ok()?;
    st.query_row(params, f).ok()
}

fn lookup_session(state: &AppState, headers: &HeaderMap) -> Option<SessionUser> {
    let token = cookie_value(headers, "session")?;
    if token.len() != 64 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let token_hash = sha256_hex(token.as_bytes());
    let db = state.db.lock().unwrap();
    let (user_id, username, is_admin) = db_row(
        &db,
        "SELECT s.user_id, u.username, u.is_admin FROM sessions s
         JOIN users u ON u.id = s.user_id
         WHERE s.token_hash = ?1 AND s.expires_at > ?2",
        rusqlite::params![token_hash, now()],
        |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, bool>(2)?)),
    )?;
    Some(SessionUser { token, user_id, username, is_admin })
}

fn create_session(state: &AppState, user_id: &str) -> String {
    let token = random_hex(32);
    let token_hash = sha256_hex(token.as_bytes());
    let db = state.db.lock().unwrap();
    db.execute(
        "INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?1, ?2, ?3)",
        rusqlite::params![token_hash, user_id, now() + SESSION_SECS],
    )
    .expect("insert session");
    let _ = db.execute("DELETE FROM sessions WHERE expires_at <= ?1", rusqlite::params![now()]);
    token
}

fn init_db(path: &str) -> Connection {
    let conn = Connection::open(path).expect("impossible d'ouvrir la base SQLite");
    let _wal: String = conn
        .query_row("PRAGMA journal_mode = WAL", rusqlite::params![], |r| r.get(0))
        .expect("WAL");
    conn.pragma_update(None, "synchronous", "NORMAL").unwrap();
    conn.pragma_update(None, "foreign_keys", "ON").unwrap();
    conn.pragma_update(None, "busy_timeout", 5000).unwrap();
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS users (
            id            TEXT PRIMARY KEY,
            username      TEXT NOT NULL COLLATE NOCASE UNIQUE,
            password_hash TEXT NOT NULL,
            created_at    INTEGER NOT NULL,
            is_admin      INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS sessions (
            token_hash TEXT PRIMARY KEY,
            user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            expires_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS pages (
            path       TEXT PRIMARY KEY,
            content    BLOB NOT NULL,
            content_br BLOB NOT NULL,
            etag       TEXT NOT NULL,
            updated_at INTEGER NOT NULL,
            original   BLOB
        );",
    )
    .expect("migration SQLite");
    for alter in [
        "ALTER TABLE users ADD COLUMN is_admin INTEGER NOT NULL DEFAULT 0",
        "ALTER TABLE pages ADD COLUMN original BLOB",
    ] {
        if let Err(e) = conn.execute(alter, []) {
            let s = e.to_string();
            if !s.contains("duplicate column") {
                panic!("{e}");
            }
        }
    }
    conn
}

// Pipeline complet d'une page : minify HTML → minify CSS → Brotli q11 → ETag.
// SITE_NO_MINIFY=1 → fichier servi tel qu'uploadé (diagnostic).
// Si la compression brotli échoue ou produit un flux vide : br vide →
// la page sera servie non compressée plutôt que cassée.
fn process_page(original: &[u8]) -> (Vec<u8>, Vec<u8>, String) {
    let html: Vec<u8> = if std::env::var("SITE_NO_MINIFY").is_ok() {
        original.to_vec()
    } else {
        let min = cssmin::minify_html_safe(original);
        min
    };
    let params = brotli::enc::BrotliEncoderParams { quality: 11, ..Default::default() };
    let mut out = Vec::new();
    let ok = brotli::BrotliCompress(&mut std::io::Cursor::new(&html), &mut out, &params)
        .map(|_| !out.is_empty())
        .unwrap_or(false);
    if !ok {
        out.clear();
    }
    let etag = format!("\"{}\"", sha256_hex(if out.is_empty() { &html } else { &out }));
    (html, out, etag)
}

// Chargement au démarrage : RETRAITE chaque page depuis son fichier original
// (colonne `original`). Tout correctif apporté au pipeline s'applique donc
// automatiquement à toutes les pages existantes au prochain démarrage.
fn load_pages(conn: &Connection) -> HashMap<String, CustomPage> {
    let rows: Vec<(String, Option<Vec<u8>>, Vec<u8>, Vec<u8>, String)> = {
        let mut st = conn
            .prepare("SELECT path, original, content, content_br, etag FROM pages")
            .unwrap();
        let rows = st
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Option<Vec<u8>>>(1)?,
                    r.get::<_, Vec<u8>>(2)?,
                    r.get::<_, Vec<u8>>(3)?,
                    r.get::<_, String>(4)?,
                ))
            })
            .unwrap();
        rows.filter_map(|x| x.ok()).collect()
    };

    let mut m = HashMap::new();
    for (path, original, content, content_br, etag) in rows {
        let (html, br, etag) = match original {
            Some(orig) if !orig.is_empty() => {
                let derived = process_page(&orig);
                let _ = conn.execute(
                    "UPDATE pages SET content = ?1, content_br = ?2, etag = ?3 WHERE path = ?4",
                    rusqlite::params![derived.0, derived.1, derived.2, path],
                );
                derived
            }
            _ => (content, content_br, etag),
        };
        m.insert(path, CustomPage { html: Bytes::from(html), br: Bytes::from(br), etag });
    }
    m
}

fn redirect(to: &str) -> Response {
    Response::builder()
        .status(StatusCode::SEE_OTHER)
        .header(header::LOCATION, to)
        .body(Body::empty())
        .unwrap()
}

fn redirect_with_cookie(to: &str, cookie: &str) -> Response {
    Response::builder()
        .status(StatusCode::SEE_OTHER)
        .header(header::LOCATION, to)
        .header(header::SET_COOKIE, cookie)
        .body(Body::empty())
        .unwrap()
}

fn serve_dyn(html: Bytes, br: Bytes, etag: &str, cache: &str, headers: &HeaderMap, apply_csp: bool) -> Response {
    let use_etag = !etag.is_empty();
    if use_etag
        && headers
            .get(header::IF_NONE_MATCH)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.contains(etag))
    {
        return Response::builder()
            .status(StatusCode::NOT_MODIFIED)
            .header(header::ETAG, etag)
            .header(header::CACHE_CONTROL, cache)
            .header(header::VARY, "Accept-Encoding")
            .body(Body::empty())
            .unwrap();
    }

    // br vide = compression indisponible → servir le HTML brut, jamais cassé
    let wants_br = !br.is_empty()
        && headers
            .get(header::ACCEPT_ENCODING)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.contains("br"));

    let mut b = Response::builder()
        .header(header::CACHE_CONTROL, cache)
        .header(header::VARY, "Accept-Encoding")
        .header(header::REFERRER_POLICY, "no-referrer")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff");
    if apply_csp {
        b = b.header(header::CONTENT_SECURITY_POLICY, CSP);
    }
    if use_etag {
        b = b.header(header::ETAG, etag);
    }

    if wants_br {
        b = b.header(header::CONTENT_ENCODING, "br")
            .header(header::CONTENT_TYPE, "text/html; charset=utf-8");
        b.body(Body::from(br)).unwrap()
    } else {
        b = b.header(header::CONTENT_TYPE, "text/html; charset=utf-8");
        b.body(Body::from(html)).unwrap()
    }
}

fn serve_page(p: &Page, cache: &str, headers: &HeaderMap) -> Response {
    serve_dyn(
        Bytes::from_static(p.html.as_bytes()),
        Bytes::from_static(p.br),
        p.etag,
        cache,
        headers,
        true,
    )
}

async fn page_html(t: impl Template, headers: &HeaderMap) -> Response {
    let html = t.render().unwrap();
    let wants_br = headers
        .get(header::ACCEPT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.contains("br"));

    let mut b = Response::builder()
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .header(header::CONTENT_SECURITY_POLICY, CSP)
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(header::REFERRER_POLICY, "no-referrer")
        .header(header::CACHE_CONTROL, CACHE_PRIVE)
        .header(header::VARY, "Accept-Encoding");

    if wants_br {
        let src = html.clone().into_bytes();
        let br = tokio::task::spawn_blocking(move || {
            let params = brotli::enc::BrotliEncoderParams { quality: 5, ..Default::default() };
            let mut out = Vec::new();
            let ok = brotli::BrotliCompress(&mut std::io::Cursor::new(&src), &mut out, &params)
                .map(|_| !out.is_empty())
                .unwrap_or(false);
            if ok { out } else { Vec::new() }
        })
        .await
        .unwrap();
        if !br.is_empty() {
            b = b.header(header::CONTENT_ENCODING, "br");
            return b.body(Body::from(Bytes::from(br))).unwrap();
        }
    }
    b.body(Body::from(html)).unwrap()
}

fn too_many_requests(retry: u64) -> Response {
    let html = PAGE_429.replace("__N__", &retry.to_string());
    Response::builder()
        .status(StatusCode::TOO_MANY_REQUESTS)
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .header(header::RETRY_AFTER, retry.to_string())
        .header(header::CONTENT_SECURITY_POLICY, CSP)
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(header::CACHE_CONTROL, CACHE_PRIVE)
        .body(Body::from(html))
        .unwrap()
}

async fn index(State(state): State<AppState>, headers: HeaderMap) -> Response {
    match lookup_session(&state, &headers) {
        Some(s) if s.is_admin => serve_page(&P_INDEX_ADMIN, CACHE_REVALIDE, &headers),
        Some(_) => serve_page(&P_INDEX_USER, CACHE_REVALIDE, &headers),
        None => serve_page(&P_INDEX, CACHE_REVALIDE, &headers),
    }
}

async fn login_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if lookup_session(&state, &headers).is_some() {
        return redirect("/profil");
    }
    serve_page(&P_LOGIN, CACHE_REVALIDE, &headers)
}

async fn register_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if lookup_session(&state, &headers).is_some() {
        return redirect("/profil");
    }
    serve_page(&P_REGISTER, CACHE_REVALIDE, &headers)
}

async fn register_post(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    if let Err(retry) = state.register_limit.check(&client_ip(&headers, addr)) {
        return too_many_requests(retry);
    }

    let username = form.get("username").map(|s| s.trim()).unwrap_or("");
    let password = form.get("password").map(|s| s.as_str()).unwrap_or("");
    let password2 = form.get("password2").map(|s| s.as_str()).unwrap_or("");

    if !valid_username(username) {
        return serve_page(&P_REGISTER_ERRS[0], CACHE_PRIVE, &headers);
    }
    if password.len() < 8 {
        return serve_page(&P_REGISTER_ERRS[1], CACHE_PRIVE, &headers);
    }
    if password != password2 {
        return serve_page(&P_REGISTER_ERRS[2], CACHE_PRIVE, &headers);
    }
    {
        let db = state.db.lock().unwrap();
        if db_row(&db, "SELECT 1 FROM users WHERE username = ?1", rusqlite::params![username], |_| Ok(())).is_some() {
            return serve_page(&P_REGISTER_ERRS[3], CACHE_PRIVE, &headers);
        }
    }

    let pw = password.to_string();
    let hash = tokio::task::spawn_blocking(move || hash_password(&pw)).await.unwrap();

    let id = random_hex(16);
    {
        let db = state.db.lock().unwrap();
        db.execute(
            "INSERT INTO users (id, username, password_hash, created_at) VALUES (?1, ?2, ?3, ?4)",
            rusqlite::params![id, username, hash, now()],
        )
        .expect("insert user");
    }

    let token = create_session(&state, &id);
    redirect_with_cookie("/profil", &session_cookie(&token, SESSION_SECS))
}

async fn login_post(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    if let Err(retry) = state.login_limit.check(&client_ip(&headers, addr)) {
        return too_many_requests(retry);
    }

    let username = form.get("username").map(|s| s.trim()).unwrap_or("");
    let password = form.get("password").map(|s| s.as_str()).unwrap_or("");

    let creds = {
        let db = state.db.lock().unwrap();
        db_row(
            &db,
            "SELECT id, password_hash FROM users WHERE username = ?1",
            rusqlite::params![username],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
        )
    };

    match creds {
        Some((id, hash)) => {
            let (h, pw) = (hash, password.to_string());
            let ok = tokio::task::spawn_blocking(move || verify_password(&h, &pw)).await.unwrap();
            if !ok {
                return serve_page(&P_LOGIN_ERR, CACHE_PRIVE, &headers);
            }
            let token = create_session(&state, &id);
            redirect_with_cookie("/profil", &session_cookie(&token, SESSION_SECS))
        }
        None => {
            let pw = password.to_string();
            let _ = tokio::task::spawn_blocking(move || hash_password(&pw)).await.unwrap();
            serve_page(&P_LOGIN_ERR, CACHE_PRIVE, &headers)
        }
    }
}

async fn logout_post(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    if let Some(sess) = lookup_session(&state, &headers) {
        let csrf = form.get("csrf").map(|s| s.as_str()).unwrap_or("");
        if csrf_ok(&sess.token, csrf) {
            let db = state.db.lock().unwrap();
            let _ = db.execute(
                "DELETE FROM sessions WHERE token_hash = ?1",
                rusqlite::params![sha256_hex(sess.token.as_bytes())],
            );
        }
    }
    redirect_with_cookie("/", &session_cookie("", 0))
}

fn profile_message(q: &HashMap<String, String>) -> Option<String> {
    match q.get("ok").map(String::as_str) {
        Some("pseudo") => Some("Pseudo mis à jour.".into()),
        Some("mdp") => Some("Mot de passe mis à jour. Les autres sessions ont été déconnectées.".into()),
        _ => match q.get("err").map(String::as_str) {
            Some("oldpass") => Some("Mot de passe actuel incorrect.".into()),
            Some("pris") => Some("Ce pseudo est déjà pris.".into()),
            Some("invalide") => Some("Pseudo invalide (3-30 caractères : lettres, chiffres, . _ -).".into()),
            Some("court") => Some("Mot de passe trop court : 8 caractères minimum.".into()),
            Some("csrf") => Some("Session expirée, action annulée. Recharge la page.".into()),
            _ => None,
        },
    }
}

async fn profile_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let Some(sess) = lookup_session(&state, &headers) else {
        return redirect("/login");
    };
    page_html(
        ProfileTpl {
            css: CSS,
            username: sess.username,
            user_id: sess.user_id,
            csrf: csrf_token(&sess.token),
            message: profile_message(&q),
            is_admin: sess.is_admin,
        },
        &headers,
    )
    .await
}

async fn profile_username_post(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    let Some(sess) = lookup_session(&state, &headers) else {
        return redirect("/login");
    };
    let csrf = form.get("csrf").map(|s| s.as_str()).unwrap_or("");
    if !csrf_ok(&sess.token, csrf) {
        return redirect("/profil?err=csrf");
    }
    let nouveau = form.get("username").map(|s| s.trim()).unwrap_or("");
    if !valid_username(nouveau) {
        return redirect("/profil?err=invalide");
    }
    let res = {
        let db = state.db.lock().unwrap();
        db.execute("UPDATE users SET username = ?1 WHERE id = ?2", rusqlite::params![nouveau, sess.user_id])
    };
    match res {
        Ok(_) => redirect("/profil?ok=pseudo"),
        Err(rusqlite::Error::SqliteFailure(e, _))
            if e.code == rusqlite::ErrorCode::ConstraintViolation =>
            redirect("/profil?err=pris"),
        Err(_) => redirect("/profil?err=invalide"),
    }
}

async fn profile_password_post(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    let Some(sess) = lookup_session(&state, &headers) else {
        return redirect("/login");
    };
    if let Err(retry) = state.login_limit.check(&client_ip(&headers, addr)) {
        return too_many_requests(retry);
    }
    let csrf = form.get("csrf").map(|s| s.as_str()).unwrap_or("");
    if !csrf_ok(&sess.token, csrf) {
        return redirect("/profil?err=csrf");
    }
    let old = form.get("old_password").map(|s| s.as_str()).unwrap_or("");
    let new = form.get("new_password").map(|s| s.as_str()).unwrap_or("");
    if new.len() < 8 {
        return redirect("/profil?err=court");
    }

    let hash = {
        let db = state.db.lock().unwrap();
        db_row(&db, "SELECT password_hash FROM users WHERE id = ?1", rusqlite::params![sess.user_id], |r| r.get::<_, String>(0))
            .unwrap_or_default()
    };

    let (h, o, n) = (hash, old.to_string(), new.to_string());
    let ok = tokio::task::spawn_blocking(move || verify_password(&h, &o)).await.unwrap();
    if !ok {
        return redirect("/profil?err=oldpass");
    }
    let new_hash = tokio::task::spawn_blocking(move || hash_password(&n)).await.unwrap();

    {
        let db = state.db.lock().unwrap();
        db.execute(
            "UPDATE users SET password_hash = ?1 WHERE id = ?2",
            rusqlite::params![new_hash, sess.user_id],
        )
        .expect("update password");
        db.execute(
            "DELETE FROM sessions WHERE user_id = ?1 AND token_hash != ?2",
            rusqlite::params![sess.user_id, sha256_hex(sess.token.as_bytes())],
        )
        .expect("purge sessions");
    }
    redirect("/profil?ok=mdp")
}

fn admin_message(q: &HashMap<String, String>) -> Option<String> {
    match q.get("ok").map(String::as_str) {
        Some("save") => Some("Page enregistrée.".into()),
        Some("del") => Some("Page supprimée.".into()),
        _ => match q.get("err").map(String::as_str) {
            Some("chemin") => Some("Chemin invalide ou réservé (exemple valide : /chateaux/maison).".into()),
            Some("fichier") => Some("Fichier HTML manquant ou vide.".into()),
            Some("taille") => Some("Fichier trop volumineux (1,4 Mo max).".into()),
            Some("csrf") => Some("Session expirée, action annulée. Recharge la page.".into()),
            _ => None,
        },
    }
}

async fn admin_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let Some(sess) = lookup_session(&state, &headers) else {
        return redirect("/login");
    };
    if !sess.is_admin {
        return redirect("/profil");
    }
    let pages = {
        let db = state.db.lock().unwrap();
        let mut st = db
            .prepare("SELECT path, datetime(updated_at, 'unixepoch', 'localtime') FROM pages ORDER BY path")
            .unwrap();
        let rows = st
            .query_map([], |r| Ok(PageInfo { path: r.get(0)?, updated: r.get(1)? }))
            .unwrap();
        rows.filter_map(|x| x.ok()).collect()
    };
    page_html(
        AdminTpl {
            css: CSS,
            username: sess.username,
            csrf: csrf_token(&sess.token),
            message: admin_message(&q),
            pages,
        },
        &headers,
    )
    .await
}

async fn admin_pages_post(
    State(state): State<AppState>,
    headers: HeaderMap,
    mut mp: Multipart,
) -> Response {
    let Some(sess) = lookup_session(&state, &headers) else {
        return redirect("/login");
    };
    if !sess.is_admin {
        return redirect("/profil");
    }

    let mut csrf = String::new();
    let mut path_in = String::new();
    let mut file: Option<Vec<u8>> = None;
    while let Ok(Some(field)) = mp.next_field().await {
        let name = field.name().unwrap_or("").to_string();
        match name.as_str() {
            "csrf" => csrf = field.text().await.unwrap_or_default(),
            "path" => path_in = field.text().await.unwrap_or_default(),
            "html" => file = Some(field.bytes().await.unwrap_or_default().to_vec()),
            _ => {}
        }
    }

    if !csrf_ok(&sess.token, &csrf) {
        return redirect("/admin?err=csrf");
    }
    let Some(path) = normalize_path(&path_in) else {
        return redirect("/admin?err=chemin");
    };
    let Some(content) = file else {
        return redirect("/admin?err=fichier");
    };
    if content.is_empty() {
        return redirect("/admin?err=fichier");
    }
    if content.len() > PAGE_MAX {
        return redirect("/admin?err=taille");
    }

    let orig = content.clone();
    let (html, br, etag) = tokio::task::spawn_blocking(move || process_page(&content))
        .await
        .unwrap();
    println!("→ page {path} : {} o → {} o (minifié) → {} o (brotli)", orig.len(), html.len(), br.len());

    {
        let db = state.db.lock().unwrap();
        db.execute(
            "INSERT OR REPLACE INTO pages (path, content, content_br, etag, updated_at, original)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            rusqlite::params![path, html, br, etag, now(), orig],
        )
        .expect("upsert page");
    }
    {
        let mut pages = state.pages.lock().unwrap();
        pages.insert(
            path.clone(),
            CustomPage { html: Bytes::from(html), br: Bytes::from(br), etag },
        );
    }
    redirect("/admin?ok=save")
}

async fn admin_pages_delete(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    let Some(sess) = lookup_session(&state, &headers) else {
        return redirect("/login");
    };
    if !sess.is_admin {
        return redirect("/profil");
    }
    let csrf = form.get("csrf").map(|s| s.as_str()).unwrap_or("");
    if !csrf_ok(&sess.token, csrf) {
        return redirect("/admin?err=csrf");
    }
    if let Some(path) = form.get("path").and_then(|p| normalize_path(p)) {
        let db = state.db.lock().unwrap();
        let _ = db.execute("DELETE FROM pages WHERE path = ?1", rusqlite::params![path]);
        drop(db);
        let mut pages = state.pages.lock().unwrap();
        pages.remove(&path);
    }
    redirect("/admin?ok=del")
}

async fn custom_or_404(State(state): State<AppState>, req: Request) -> Response {
    let path = req.uri().path().to_string();
    let headers = req.headers().clone();

    {
        let pages = state.pages.lock().unwrap();
        if let Some(p) = pages.get(&path) {
            return serve_dyn(p.html.clone(), p.br.clone(), &p.etag, CACHE_PAGE, &headers, false);
        }
    }

    match lookup_session(&state, &headers) {
        Some(s) if s.is_admin => serve_page(&P_NOTFOUND_ADMIN, CACHE_PRIVE, &headers),
        Some(_) => serve_page(&P_NOTFOUND_USER, CACHE_PRIVE, &headers),
        None => serve_page(&P_NOTFOUND, CACHE_PRIVE, &headers),
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let db_path = std::env::var("SITE_DB").unwrap_or_else(|_| "site.db".into());
    let conn = init_db(&db_path);

    if let Ok(admin) = std::env::var("SITE_ADMIN") {
        let admin = admin.trim();
        let n = conn
            .execute("UPDATE users SET is_admin = 1 WHERE username = ?1", rusqlite::params![admin])
            .unwrap();
        if n > 0 {
            println!("→ {admin} promu administrateur");
        }
    }

    let pages = load_pages(&conn);
    println!("→ {} pages personnalisées chargées (retraitées depuis les originaux)", pages.len());
    let state = AppState {
        db: Arc::new(Mutex::new(conn)),
        pages: Arc::new(Mutex::new(pages)),
        login_limit: Arc::new(RateLimiter::new(10, 60)),
        register_limit: Arc::new(RateLimiter::new(5, 60)),
    };

    let app = Router::new()
        .route("/", get(index))
        .route("/login", get(login_page).post(login_post))
        .route("/register", get(register_page).post(register_post))
        .route("/logout", post(logout_post))
        .route("/profil", get(profile_page))
        .route("/profil/username", post(profile_username_post))
        .route("/profil/password", post(profile_password_post))
        .route("/admin", get(admin_page))
        .route("/admin/pages", post(admin_pages_post))
        .route("/admin/pages/delete", post(admin_pages_delete))
        .fallback(get(custom_or_404))
        .layer(DefaultBodyLimit::max(1_500_000))
        .with_state(state);

    let bind = std::env::var("SITE_BIND").unwrap_or_else(|_| "127.0.0.1:8080".into());
    let listener = TcpListener::bind(bind.as_str())
        .await
        .expect("port 8080 indisponible");
    println!("Serveur prêt — http://{bind} (bdd : {db_path})");
    axum::serve(listener, app.into_make_service_with_connect_info::<std::net::SocketAddr>())
        .await
        .unwrap();
}
