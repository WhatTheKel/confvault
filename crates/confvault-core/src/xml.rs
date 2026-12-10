//! Indenting XML, so configurations sent on one line diff line by line.

enum Tok<'a> {
    Open(&'a str),
    Close(&'a str),
    /// `<a/>`, comments, `<?...?>`, `<!DOCTYPE ...>`.
    Single(&'a str),
    /// Text or CDATA, as it is.
    Text(&'a str),
}

fn tokens(s: &str) -> Option<Vec<Tok<'_>>> {
    let mut out = Vec::new();
    let mut i = 0;
    let b = s.as_bytes();
    while i < b.len() {
        let rest = &s[i..];
        let (tok, len) = if rest.starts_with("<!--") {
            let n = rest.find("-->")? + 3;
            (Tok::Single(&rest[..n]), n)
        } else if rest.starts_with("<![CDATA[") {
            let n = rest.find("]]>")? + 3;
            (Tok::Text(&rest[..n]), n)
        } else if rest.starts_with("<?") {
            let n = rest.find("?>")? + 2;
            (Tok::Single(&rest[..n]), n)
        } else if rest.starts_with('<') {
            // To the closing '>', outside quoted attribute values.
            let mut quote = None;
            let mut end = None;
            for (j, c) in rest.char_indices().skip(1) {
                match (quote, c) {
                    (None, '"' | '\'') => quote = Some(c),
                    (Some(q), c) if c == q => quote = None,
                    (None, '>') => {
                        end = Some(j + 1);
                        break;
                    }
                    _ => {}
                }
            }
            let n = end?;
            let tag = &rest[..n];
            let tok = if tag.starts_with("</") {
                Tok::Close(tag)
            } else if tag.ends_with("/>") || tag.starts_with("<!") {
                Tok::Single(tag)
            } else {
                Tok::Open(tag)
            };
            (tok, n)
        } else {
            let n = rest.find('<').unwrap_or(rest.len());
            (Tok::Text(&rest[..n]), n)
        };
        out.push(tok);
        i += len;
    }
    Some(out)
}

/// Each element on its own line, indented by two spaces per level. An
/// element holding only text stays on one line with its text unchanged;
/// whitespace between elements is replaced. Text that is not well-formed
/// enough to follow is returned as it is.
pub fn indent(s: &str) -> String {
    let Some(toks) = tokens(s.trim()) else {
        return s.to_string();
    };
    // Whitespace-only text between tags carries no data in NETCONF replies.
    let toks: Vec<Tok> = toks
        .into_iter()
        .filter(|t| !matches!(t, Tok::Text(x) if x.trim().is_empty()))
        .collect();
    let mut out = String::with_capacity(s.len() + s.len() / 4);
    let mut depth: usize = 0;
    let pad = |out: &mut String, d: usize| out.extend(std::iter::repeat_n("  ", d));
    let mut i = 0;
    while i < toks.len() {
        match (&toks[i], toks.get(i + 1), toks.get(i + 2)) {
            (Tok::Open(o), Some(Tok::Text(t)), Some(Tok::Close(c))) => {
                pad(&mut out, depth);
                out.push_str(&format!("{o}{t}{c}\n"));
                i += 3;
            }
            (Tok::Open(o), Some(Tok::Close(c)), _) => {
                pad(&mut out, depth);
                out.push_str(&format!("{o}{c}\n"));
                i += 2;
            }
            (Tok::Open(o), _, _) => {
                pad(&mut out, depth);
                out.push_str(o);
                out.push('\n');
                depth += 1;
                i += 1;
            }
            (Tok::Close(c), _, _) => {
                depth = depth.saturating_sub(1);
                pad(&mut out, depth);
                out.push_str(c);
                out.push('\n');
                i += 1;
            }
            (Tok::Single(x), _, _) => {
                pad(&mut out, depth);
                out.push_str(x);
                out.push('\n');
                i += 1;
            }
            (Tok::Text(t), _, _) => {
                pad(&mut out, depth);
                out.push_str(t.trim());
                out.push('\n');
                i += 1;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::indent;

    #[test]
    fn indents_one_line_xml() {
        let x = r#"<?xml version="1.0"?><configuration a="x>y"><system><host-name>r1</host-name><services><ssh/></services></system><!-- c --><empty></empty><d><![CDATA[a <b>]]></d></configuration>"#;
        assert_eq!(
            indent(x),
            "<?xml version=\"1.0\"?>\n<configuration a=\"x>y\">\n  <system>\n    <host-name>r1</host-name>\n    <services>\n      <ssh/>\n    </services>\n  </system>\n  <!-- c -->\n  <empty></empty>\n  <d><![CDATA[a <b>]]></d>\n</configuration>\n"
        );
    }

    #[test]
    fn already_indented_xml_comes_out_the_same() {
        let x = "<a>\n  <b>1</b>\n  <c>\n    <d>two words</d>\n  </c>\n</a>\n";
        assert_eq!(indent(x), x);
        assert_eq!(indent(&indent(x)), x);
    }

    #[test]
    fn keeps_text_and_gives_up_on_broken_xml() {
        assert_eq!(
            indent("<d>  line 1\n line 2 </d>"),
            "<d>  line 1\n line 2 </d>\n"
        );
        assert_eq!(indent("<a><b"), "<a><b");
        assert_eq!(
            indent("<a>x<b>y</b>z</a>"),
            "<a>\n  x\n  <b>y</b>\n  z\n</a>\n"
        );
    }
}
