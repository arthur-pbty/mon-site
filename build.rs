use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::io::Cursor;
use std::{env, fs, path::PathBuf};

include!("src/cssmin.rs");

const NAV_ANON: &str = r#"<a href="/">Accueil</a><a href="/login">Connexion</a><a href="/register">Inscription</a>"#;
const NAV_USER: &str = r#"<a href="/">Accueil</a><a href="/profil">Profil</a>"#;
const NAV_ADMIN: &str = r#"<a href="/">Accueil</a><a href="/profil">Profil</a><a href="/admin">Admin</a>"#;

fn main() {
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    let root = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());

    let css = fs::read_to_string(root.join("static/style.css")).expect("style.css introuvable");
    let css_min = collapse_css(&css);

    // ⚠ Ordre des messages d'erreur register = index de P_REGISTER_ERRS dans main.rs
    let register_errs = [
        "Pseudo invalide : 3 à 30 caractères (lettres, chiffres, . _ -).",
        "Mot de passe trop court : 8 caractères minimum.",
        "Les deux mots de passe ne correspondent pas.",
        "Ce pseudo est déjà pris.",
    ];

    for (tpl, name) in [("index", "index"), ("404", "notfound")] {
        let raw = fs::read_to_string(root.join(format!("templates/{tpl}.html")))
            .unwrap_or_else(|_| panic!("templates/{tpl}.html introuvable"));
        let raw = raw.replace("{{css}}", &css_min).replace("<!--ERR-->", "");
        emit(&out, &raw.replace("{{nav}}", NAV_ANON), name);
        emit(&out, &raw.replace("{{nav}}", NAV_USER), &format!("{name}_user"));
        emit(&out, &raw.replace("{{nav}}", NAV_ADMIN), &format!("{name}_admin"));
    }

    simple(&out, &root, &css_min, "login", "login", "");
    simple(&out, &root, &css_min, "register", "register", "");
    simple(&out, &root, &css_min, "login", "login_err", "<p class=\"error\">Identifiants incorrects.</p>");
    for (i, msg) in register_errs.iter().enumerate() {
        simple(&out, &root, &css_min, "register", &format!("register_err_{i}"),
            &format!("<p class=\"error\">{msg}</p>"));
    }

    fs::write(out.join("style.min.css"), &css_min).unwrap();

    println!("cargo:rerun-if-changed=templates");
    println!("cargo:rerun-if-changed=static/style.css");
    println!("cargo:rerun-if-changed=src/cssmin.rs");
}

fn simple(out: &PathBuf, root: &PathBuf, css: &str, template: &str, name: &str, error: &str) {
    let raw = fs::read_to_string(root.join(format!("templates/{template}.html")))
        .unwrap_or_else(|_| panic!("templates/{template}.html introuvable"));
    let raw = raw.replace("{{css}}", css).replace("<!--ERR-->", error);
    emit(out, &raw.replace("{{nav}}", NAV_ANON), name);
}

fn emit(out: &PathBuf, html: &str, name: &str) {
    let min = minify_html_safe_str(html);
    let params = brotli::enc::BrotliEncoderParams { quality: 11, ..Default::default() };
    let mut br = Vec::new();
    brotli::BrotliCompress(&mut Cursor::new(&min), &mut br, &params).expect("compression brotli");
    let mut h = DefaultHasher::new();
    br.hash(&mut h);
    let etag = format!("\"{:x}\"", h.finish());
    fs::write(out.join(format!("{name}.html")), &min).unwrap();
    fs::write(out.join(format!("{name}.br")), &br).unwrap();
    fs::write(out.join(format!("{name}.etag")), &etag).unwrap();
}
