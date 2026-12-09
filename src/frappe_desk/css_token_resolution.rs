//! MIRACENA-CSS-TOKEN-RESOLUTION (GB-119).

use super::super::*;
use super::support::*;
use crate::explain::RuleExplanation;

pub(super) const EXPLAIN: RuleExplanation = RuleExplanation {
    id: "MIRACENA-CSS-TOKEN-RESOLUTION",
    name: "CSS Value That Resolves To No Design Token",
    severity: "ERROR",
    tag: "frappe",
    summary: "A stylesheet of the app that uses a bare `var(--token)` (no fallback) whose token no block of the app defines, or writes a colour property as a named colour keyword (`red`, `white`, ...) or as a bare `color: currentColor`. A definition counts wherever it lives: `:root` in tokens.css or a scoped block such as `.mc-doc`. The token registry `tokens.css` and the e-mail stylesheet `email.css` are exempt from the usage scan; both still supply definitions.",
    rationale: "GB-119: delivering doc.css every colour had to resolve to `var(--mc-*)` or color-mix over a token, verified by hand with a regex sweep; a mistyped token name renders no colour at all and nothing failed. The palette lives in tokens.css, the doc aliases in a `.mc-doc` block, the uses in both files, so only a cross-file read settles it. A `var()` with a fallback resolves by construction and is not judged.",
    bad_example: ".card { color: red; background: var(--mc-undefined) }",
    good_example: ":root { --mc-ink: #101820 }  .card { color: var(--mc-ink) }",
    remediation: "Define the token in a `:root` block of tokens.css (or in the scoped block that owns it), or replace the keyword with the token that carries the intent.",
};

/// Properties whose value is a colour (a keyword there is a literal, never a token).
const COLOUR_PROPERTIES: &[&str] = &[
    "color",
    "background",
    "background-color",
    "border",
    "border-color",
    "border-top",
    "border-right",
    "border-bottom",
    "border-left",
    "border-top-color",
    "border-right-color",
    "border-bottom-color",
    "border-left-color",
    "outline",
    "outline-color",
    "text-decoration",
    "text-decoration-color",
    "box-shadow",
    "text-shadow",
    "fill",
    "stroke",
    "caret-color",
    "accent-color",
    "column-rule",
    "column-rule-color",
    "stop-color",
    "flood-color",
    "lighting-color",
];

/// The CSS named colours of Color Module Level 4. `transparent` is absent on purpose: it is a
/// valid absence, not a literal colour.
const NAMED_COLOURS: &[&str] = &[
    "aliceblue",
    "antiquewhite",
    "aqua",
    "aquamarine",
    "azure",
    "beige",
    "bisque",
    "black",
    "blanchedalmond",
    "blue",
    "blueviolet",
    "brown",
    "burlywood",
    "cadetblue",
    "chartreuse",
    "chocolate",
    "coral",
    "cornflowerblue",
    "cornsilk",
    "crimson",
    "cyan",
    "darkblue",
    "darkcyan",
    "darkgoldenrod",
    "darkgray",
    "darkgreen",
    "darkgrey",
    "darkkhaki",
    "darkmagenta",
    "darkolivegreen",
    "darkorange",
    "darkorchid",
    "darkred",
    "darksalmon",
    "darkseagreen",
    "darkslateblue",
    "darkslategray",
    "darkslategrey",
    "darkturquoise",
    "darkviolet",
    "deeppink",
    "deepskyblue",
    "dimgray",
    "dimgrey",
    "dodgerblue",
    "firebrick",
    "floralwhite",
    "forestgreen",
    "fuchsia",
    "gainsboro",
    "ghostwhite",
    "gold",
    "goldenrod",
    "gray",
    "green",
    "greenyellow",
    "grey",
    "honeydew",
    "hotpink",
    "indianred",
    "indigo",
    "ivory",
    "khaki",
    "lavender",
    "lavenderblush",
    "lawngreen",
    "lemonchiffon",
    "lightblue",
    "lightcoral",
    "lightcyan",
    "lightgoldenrodyellow",
    "lightgray",
    "lightgreen",
    "lightgrey",
    "lightpink",
    "lightsalmon",
    "lightseagreen",
    "lightskyblue",
    "lightslategray",
    "lightslategrey",
    "lightsteelblue",
    "lightyellow",
    "lime",
    "limegreen",
    "linen",
    "magenta",
    "maroon",
    "mediumaquamarine",
    "mediumblue",
    "mediumorchid",
    "mediumpurple",
    "mediumseagreen",
    "mediumslateblue",
    "mediumspringgreen",
    "mediumturquoise",
    "mediumvioletred",
    "midnightblue",
    "mintcream",
    "mistyrose",
    "moccasin",
    "navajowhite",
    "navy",
    "oldlace",
    "olive",
    "olivedrab",
    "orange",
    "orangered",
    "orchid",
    "palegoldenrod",
    "palegreen",
    "paleturquoise",
    "palevioletred",
    "papayawhip",
    "peachpuff",
    "peru",
    "pink",
    "plum",
    "powderblue",
    "purple",
    "rebeccapurple",
    "red",
    "rosybrown",
    "royalblue",
    "saddlebrown",
    "salmon",
    "sandybrown",
    "seagreen",
    "seashell",
    "sienna",
    "silver",
    "skyblue",
    "slateblue",
    "slategray",
    "slategrey",
    "snow",
    "springgreen",
    "steelblue",
    "tan",
    "teal",
    "thistle",
    "tomato",
    "turquoise",
    "violet",
    "wheat",
    "white",
    "whitesmoke",
    "yellow",
    "yellowgreen",
];

/// The text with CSS comments blanked, newlines kept so line numbers hold.
fn strip_comments(text: &str) -> String {
    let Ok(re) = Regex::new(r"(?s)/\*.*?\*/") else {
        return text.to_string();
    };
    re.replace_all(text, |m: &regex::Captures| {
        m[0].chars()
            .map(|ch| if ch == '\n' { '\n' } else { ' ' })
            .collect::<String>()
    })
    .into_owned()
}

/// Every custom property declaration of one stylesheet (`--name:`), wherever it lives: the
/// palette is a `:root` block, the doc aliases are a `.mc-doc` block, and both define tokens.
fn collect_tokens(text: &str, out: &mut BTreeSet<String>) {
    let Ok(name) = Regex::new(r"(--[A-Za-z0-9_-]+)\s*:") else {
        return;
    };
    for n in name.captures_iter(text) {
        out.insert(n[1].to_string());
    }
}

/// The token registry and the e-mail stylesheet define and use colours their own way; their uses
/// are not judged, their definitions still count.
fn exempt(p: &std::path::Path) -> bool {
    p.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
        n.eq_ignore_ascii_case("tokens.css") || n.eq_ignore_ascii_case("email.css")
    })
}

pub(super) fn run(c: &Ctx) -> Vec<Violation> {
    let files: Vec<(PathBuf, String)> = sources(c, &["css"])
        .map(|p| (p.clone(), strip_comments(&read(p))))
        .collect();
    let mut defined: BTreeSet<String> = BTreeSet::new();
    for (_, text) in &files {
        collect_tokens(text, &mut defined);
    }
    let (Ok(var), Ok(decl), Ok(url)) = (
        Regex::new(r"var\(\s*(--[A-Za-z0-9_-]+)\s*\)"),
        Regex::new(r"(?m)(?:^|[;{])\s*([a-z-]+)\s*:\s*([^;{}]+)"),
        Regex::new(r"(?i)url\([^)]*\)"),
    ) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (p, text) in &files {
        if exempt(p) {
            continue;
        }
        let path = rel(&c.root, p);
        let mut seen: BTreeSet<String> = BTreeSet::new();
        for m in var.captures_iter(text) {
            let token = &m[1];
            if defined.contains(token) || !seen.insert(token.to_string()) {
                continue;
            }
            let at = m.get(0).map(|x| x.start()).unwrap_or(0);
            out.push(finding(
                &EXPLAIN,
                &path,
                line_at(text, at),
                token,
                format!(
                    "`var({token})` resolves to nothing: no block of the app defines `{token}`."
                ),
            ));
        }
        for m in decl.captures_iter(text) {
            let property = m[1].to_lowercase();
            if !COLOUR_PROPERTIES.contains(&property.as_str()) {
                continue;
            }
            let value = m[2].trim();
            let at = m.get(0).map(|x| x.start()).unwrap_or(0);
            if property == "color" && value.eq_ignore_ascii_case("currentcolor") {
                out.push(finding(
                    &EXPLAIN,
                    &path,
                    line_at(text, at),
                    "currentColor",
                    "`color: currentColor` sets the inherited colour to itself: the value resolves to nothing."
                        .to_string(),
                ));
                continue;
            }
            let bare = url.replace_all(value, " ").into_owned();
            let keyword = bare
                .split(|ch: char| !(ch.is_ascii_alphanumeric() || ch == '-'))
                .find(|w| {
                    !w.is_empty() && NAMED_COLOURS.iter().any(|c| c.eq_ignore_ascii_case(*w))
                });
            if let Some(word) = keyword {
                out.push(finding(
                    &EXPLAIN,
                    &path,
                    line_at(text, at),
                    &format!("{property}: {value}"),
                    format!(
                        "`{property}: {value}` writes the colour keyword `{word}`, not a design token: the value resolves through no `var(--mc-*)`."
                    ),
                ));
            }
        }
    }
    out
}

pub(super) fn cases() -> Vec<(String, bool)> {
    let tokens = "app/public/css/tokens.css";
    let doc = "app/public/css/doc.css";
    let root = ":root {\n\t--mc-ink: #101820;\n\t--mc-bg: #ffffff;\n}\n";
    let good = "html { color: var(--mc-ink); background: color-mix(in srgb, var(--mc-ink) 8%, var(--mc-bg)); }\n";
    let cross = ".panel { border-color: var(--mc-ink); }\n";
    // doc.css defines its aliases in a `.mc-doc` block, not in `:root`: still defined.
    let scoped = ".mc-doc { --mc-doc-rule: var(--mc-ink); }\n.mc-doc a { border-color: var(--mc-doc-rule); }\n";
    // A fallback resolves the value by construction, so a desk variable is not an app token.
    let fallback = ".notice { border-color: var(--border-color, var(--mc-ink)); }\n";
    let keyword = ".hint { color: red; }\n";
    let undefined = ".panel { background: var(--mc-undefined); }\n";
    let noop = ".card { color: currentColor; }\n";
    vec![(
        EXPLAIN.id.to_string(),
        silent(run, &[(tokens, root), (doc, good)])
            && silent(run, &[(tokens, root), (doc, cross)])
            && silent(run, &[(tokens, root), (doc, scoped)])
            && silent(run, &[(tokens, root), (doc, fallback)])
            && fires(run, &[(tokens, root), (doc, keyword)], 1, &["color: red"])
            && fires(
                run,
                &[(tokens, root), (doc, undefined)],
                1,
                &["--mc-undefined"],
            )
            && fires(run, &[(tokens, root), (doc, noop)], 1, &["currentColor"])
            && silent(run, &[("app/public/css/tokens.css", ".x { color: red }\n")])
            && silent(
                run,
                &[(
                    "app/public/css/email.css",
                    ".x { background: var(--mc-gone) }\n",
                )],
            ),
    )]
}
