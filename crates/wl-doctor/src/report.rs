//! A plain-English report: one line per finding, then "what to do".

use std::fmt::Write;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Good,
    Info,
    Skip,
    Warn,
    Bad,
}

pub struct Finding {
    pub level: Level,
    pub text: String,
}

pub struct Section {
    pub title: &'static str,
    pub findings: Vec<Finding>,
}

#[derive(Default)]
pub struct Report {
    pub sections: Vec<Section>,
    /// (severity, advice); printed worst first, without duplicates.
    pub advice: Vec<(Level, String)>,
}

impl Report {
    pub fn section(&mut self, title: &'static str) -> &mut Section {
        self.sections.push(Section {
            title,
            findings: vec![],
        });
        self.sections.last_mut().unwrap()
    }
    pub fn advise(&mut self, level: Level, text: impl Into<String>) {
        let t = text.into();
        if !self.advice.iter().any(|(_, a)| *a == t) {
            self.advice.push((level, t));
        }
    }
    pub fn worst(&self) -> Level {
        self.sections
            .iter()
            .flat_map(|s| s.findings.iter().map(|f| f.level))
            .max()
            .unwrap_or(Level::Good)
    }

    pub fn render(&self, color: bool) -> String {
        let paint = |code: &str, s: &str| {
            if color {
                format!("\x1b[{code}m{s}\x1b[0m")
            } else {
                s.to_string()
            }
        };
        let mut out = String::new();
        let _ = writeln!(out, "{}", paint("1", "WeakLink doctor"));
        for s in &self.sections {
            let _ = writeln!(out, "\n{}", paint("1;36", s.title));
            for f in &s.findings {
                let mark = match f.level {
                    Level::Good => paint("32", "  ok "),
                    Level::Info => paint("36", "  -- "),
                    Level::Skip => paint("2", "  -- "),
                    Level::Warn => paint("33", "  !! "),
                    Level::Bad => paint("31", "  XX "),
                };
                let text = if f.level == Level::Skip {
                    paint("2", &f.text)
                } else {
                    f.text.clone()
                };
                let _ = writeln!(out, "{mark}{text}");
            }
        }
        let verdict = match self.worst() {
            Level::Good | Level::Info | Level::Skip => paint("1;32", "This path looks healthy."),
            Level::Warn => paint(
                "1;33",
                "This path works, with problems worth knowing about.",
            ),
            Level::Bad => paint("1;31", "This path has a serious problem."),
        };
        let _ = writeln!(out, "\n{verdict}");
        if !self.advice.is_empty() {
            let _ = writeln!(out, "\n{}", paint("1", "What to do"));
            let mut a = self.advice.clone();
            a.sort_by_key(|x| std::cmp::Reverse(x.0));
            for (i, (_, t)) in a.iter().enumerate() {
                let mut first = true;
                for line in wrap(t, 84) {
                    let lead = if first {
                        format!("  {}. ", i + 1)
                    } else {
                        "     ".into()
                    };
                    let _ = writeln!(out, "{lead}{line}");
                    first = false;
                }
            }
        }
        out
    }
}

impl Section {
    pub fn add(&mut self, level: Level, text: impl Into<String>) {
        self.findings.push(Finding {
            level,
            text: text.into(),
        });
    }
}

pub fn ms(d: std::time::Duration) -> String {
    let v = d.as_secs_f64() * 1e3;
    if v < 10.0 {
        format!("{v:.1} ms")
    } else {
        format!("{v:.0} ms")
    }
}

/// Greedy word wrap.
pub fn wrap(text: &str, width: usize) -> Vec<String> {
    let mut lines = vec![];
    let mut cur = String::new();
    for w in text.split_whitespace() {
        if !cur.is_empty() && cur.len() + 1 + w.len() > width {
            lines.push(std::mem::take(&mut cur));
        }
        if !cur.is_empty() {
            cur.push(' ');
        }
        cur.push_str(w);
    }
    if !cur.is_empty() {
        lines.push(cur);
    }
    lines
}
