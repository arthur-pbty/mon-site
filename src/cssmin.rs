// Minification CSS sûre + minification HTML « prouvée sûre ».
// Une seule implémentation, partagée par build.rs (pages système)
// et process_page (pages uploadées).

// ─── CSS : chaque suite de blancs → une espace, hors chaînes/commentaires ───
pub fn collapse_css(css: &str) -> String {
    let mut out = String::with_capacity(css.len());
    let mut chars = css.chars().peekable();
    #[derive(Clone, Copy)]
    enum St { Norm, Dq, Sq, Com }
    let mut st = St::Norm;
    let mut pending_space = false;

    while let Some(c) = chars.next() {
        match st {
            St::Norm => {
                if c.is_whitespace() {
                    pending_space = true;
                } else {
                    if pending_space {
                        out.push(' ');
                        pending_space = false;
                    }
                    match c {
                        '"' => { st = St::Dq; out.push(c); }
                        '\'' => { st = St::Sq; out.push(c); }
                        '/' if chars.peek() == Some(&'*') => { chars.next(); st = St::Com; }
                        _ => out.push(c),
                    }
                }
            }
            St::Dq => {
                out.push(c);
                if c == '\\' {
                    if let Some(&n) = chars.peek() { out.push(n); chars.next(); }
                } else if c == '"' { st = St::Norm; }
            }
            St::Sq => {
                out.push(c);
                if c == '\\' {
                    if let Some(&n) = chars.peek() { out.push(n); chars.next(); }
                } else if c == '\'' { st = St::Norm; }
            }
            St::Com => {
                if c == '*' && chars.peek() == Some(&'/') { chars.next(); st = St::Norm; }
            }
        }
    }
    if pending_space { out.push(' '); }
    out
}

// ─── HTML sûr ───
// Transformations appliquées — et ONLY celles-là :
//   1. texte : suite de blancs → une seule espace (le parseur HTML le fait
//      de toute façon au rendo → sortie visuellement identique, garanti)
//   2. commentaires <!-- … --> : supprimés (aucun effet au rendu)
//   3. <style> : contenu minifié par collapse_css
// Tout le reste est copié OCTET PAR OCTET : intérieur des balises (attributs,
// guillemets, doctype), <script>, <pre>, <textarea>.
pub fn minify_html_safe(input: &[u8]) -> Vec<u8> {
    let html = String::from_utf8_lossy(input);
    minify_html_safe_str(&html).into_bytes()
}

pub fn minify_html_safe_str(html: &str) -> String {
    let b = html.as_bytes();
    let lower = html.to_ascii_lowercase();
    let mut out = String::with_capacity(html.len());
    let mut i = 0usize;
    let mut pending_space = false;

    while i < b.len() {
        // Copie rapide jusqu'au prochain '<' ou blanc (jamais dans du multi-octet UTF-8)
        let next = b[i..].iter().position(|&c| c == b'<' || c.is_ascii_whitespace());
        let end = next.map_or(b.len(), |n| i + n);
        if end > i {
            if pending_space {
                out.push(' ');
                pending_space = false;
            }
            out.push_str(&html[i..end]);
            i = end;
        }
        if i >= b.len() {
            break;
        }

        if b[i] == b'<' {
            if pending_space {
                out.push(' ');
                pending_space = false;
            }
            // Commentaire → supprimé intégralement
            if lower[i..].starts_with("<!--") {
                match find_seq(b, i, b"-->") {
                    Some(e) => i = e,
                    None => break, // non fermé : on jette la fin
                }
                continue;
            }
            let is_tag = i + 1 < b.len()
                && (b[i + 1] == b'/' || b[i + 1] == b'!' || b[i + 1] == b'?' || b[i + 1].is_ascii_alphabetic());
            if is_tag {
                let tend = find_tag_end(b, i);
                out.push_str(&html[i..tend]);
                let tag_l = &lower[i..tend];
                i = tend;

                // Éléments à contenu brut : copiés tel quel (style → CSS minifié)
                let name = tag_name(tag_l);
                let is_open = !tag_l.starts_with("</");
                if is_open && matches!(name.as_str(), "script" | "style" | "pre" | "textarea") {
                    match find_raw_end(&lower, b, i, &name) {
                        Some((raw_start, raw_end, close_end)) => {
                            if name == "style" {
                                out.push_str(&collapse_css(&html[raw_start..raw_end]));
                            } else {
                                out.push_str(&html[raw_start..raw_end]);
                            }
                            out.push_str(&html[raw_end..close_end]);
                            i = close_end;
                        }
                        None => {
                            out.push_str(&html[i..]);
                            break;
                        }
                    }
                }
                continue;
            }
            // '<' littéral dans du texte
            out.push('<');
            i += 1;
            continue;
        }

        // Suite de blancs → une seule espace en attente
        pending_space = true;
        let next = b[i..].iter().position(|&c| !c.is_ascii_whitespace());
        i = next.map_or(b.len(), |n| i + n);
    }
    out
}

fn find_seq(b: &[u8], from: usize, pat: &[u8]) -> Option<usize> {
    if from >= b.len() || from + pat.len() > b.len() {
        return None;
    }
    b[from..]
        .windows(pat.len())
        .position(|w| w == pat)
        .map(|p| from + p + pat.len())
}

// Fin d'une balise (index APRÈS '>'), en respectant les quotes :
// un '>' dans value="…>" ne termine pas la balise.
fn find_tag_end(b: &[u8], start: usize) -> usize {
    let mut i = start + 1;
    let mut quote: Option<u8> = None;
    while i < b.len() {
        let c = b[i];
        match quote {
            Some(q) => {
                if c == q { quote = None; }
            }
            None => {
                if c == b'"' || c == b'\'' {
                    quote = Some(c);
                } else if c == b'>' {
                    return i + 1;
                }
            }
        }
        i += 1;
    }
    b.len()
}

fn tag_name(tag_lower: &str) -> String {
    let inner = &tag_lower[1..];
    let inner = inner.strip_prefix('/').unwrap_or(inner);
    inner
        .chars()
        .take_while(|c| c.is_ascii_alphabetic() || *c == '-')
        .collect()
}

// Fin du contenu brut d'un élément script/style/pre/textarea.
// La balise fermante doit être suivie d'un blanc, '>' ou '/'.
fn find_raw_end(lower: &str, b: &[u8], content_start: usize, name: &str) -> Option<(usize, usize, usize)> {
    let close = format!("</{name}");
    let mut from = content_start;
    loop {
        let pos = lower[from..].find(&close)? + from;
        let after = pos + close.len();
        let ok = matches!(b.get(after), None | Some(&b'>') | Some(&b'/'))
            || b.get(after).is_some_and(|&c| c.is_ascii_whitespace());
        if ok {
            return Some((content_start, pos, find_tag_end(b, pos)));
        }
        from = pos + 1;
    }
}
