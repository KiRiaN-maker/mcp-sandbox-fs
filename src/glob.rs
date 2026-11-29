//! Glob patterns for tool names.
//!
//! Supports `*` (any run of characters, including none) and `?` (exactly one
//! character). Every other character matches itself, case-sensitively, and a
//! pattern always has to match the whole name.

use std::fmt;

use regex::Regex;

/// A compiled glob pattern.
#[derive(Clone)]
pub struct Glob {
    pattern: String,
    matcher: Matcher,
}

#[derive(Clone)]
enum Matcher {
    Any,
    Literal,
    Regex(Regex),
}

/// Error returned for patterns that cannot be compiled.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid glob pattern `{pattern}`: {reason}")]
pub struct GlobError {
    pattern: String,
    reason: &'static str,
}

impl Glob {
    /// Compiles a glob pattern.
    pub fn new(pattern: &str) -> Result<Self, GlobError> {
        if pattern.is_empty() {
            return Err(GlobError {
                pattern: pattern.to_owned(),
                reason: "pattern is empty",
            });
        }
        if pattern.chars().any(char::is_control) {
            return Err(GlobError {
                pattern: pattern.to_owned(),
                reason: "pattern contains control characters",
            });
        }
        let matcher = if pattern.chars().all(|c| c == '*') {
            Matcher::Any
        } else if !pattern.contains(['*', '?']) {
            Matcher::Literal
        } else {
            let mut source = String::with_capacity(pattern.len() + 8);
            source.push_str("^(?s:");
            for c in pattern.chars() {
                match c {
                    '*' => source.push_str(".*"),
                    '?' => source.push('.'),
                    other => source.push_str(&regex::escape(other.encode_utf8(&mut [0; 4]))),
                }
            }
            source.push_str(")$");
            let regex = Regex::new(&source).map_err(|_| GlobError {
                pattern: pattern.to_owned(),
                reason: "pattern is too complex",
            })?;
            Matcher::Regex(regex)
        };
        Ok(Self {
            pattern: pattern.to_owned(),
            matcher,
        })
    }

    /// Returns `true` if `name` matches the pattern.
    pub fn is_match(&self, name: &str) -> bool {
        match &self.matcher {
            Matcher::Any => true,
            Matcher::Literal => self.pattern == name,
            Matcher::Regex(regex) => regex.is_match(name),
        }
    }

    /// The source pattern.
    pub fn as_str(&self) -> &str {
        &self.pattern
    }

    /// `true` if the pattern contains no wildcards.
    pub fn is_literal(&self) -> bool {
        matches!(self.matcher, Matcher::Literal)
    }

    /// `true` if the pattern matches every name.
    pub fn matches_everything(&self) -> bool {
        matches!(self.matcher, Matcher::Any)
    }
}

impl fmt::Debug for Glob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Glob").field(&self.pattern).finish()
    }
}

impl fmt::Display for Glob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.pattern)
    }
}

/// Compiles a list of patterns, failing on the first invalid one.
pub fn compile_all<S: AsRef<str>>(patterns: &[S]) -> Result<Vec<Glob>, GlobError> {
    patterns.iter().map(|p| Glob::new(p.as_ref())).collect()
}

/// Returns the first pattern in `globs` that matches `name`.
pub fn first_match<'a>(globs: &'a [Glob], name: &str) -> Option<&'a Glob> {
    globs.iter().find(|g| g.is_match(name))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn glob(p: &str) -> Glob {
        Glob::new(p).unwrap()
    }

    #[test]
    fn literal_patterns_match_exactly() {
        let g = glob("read_file");
        assert!(g.is_literal());
        assert!(g.is_match("read_file"));
        assert!(!g.is_match("read_file2"));
        assert!(!g.is_match("Read_file"));
    }

    #[test]
    fn star_and_question_mark() {
        assert!(glob("fs_*").is_match("fs_read"));
        assert!(glob("fs_*").is_match("fs_"));
        assert!(!glob("fs_*").is_match("xfs_read"));
        assert!(glob("*delete*").is_match("bulk_delete_rows"));
        assert!(glob("v?").is_match("v2"));
        assert!(!glob("v?").is_match("v10"));
        assert!(glob("*").matches_everything());
        assert!(glob("**").is_match("anything"));
    }

    #[test]
    fn regex_metacharacters_are_literal() {
        let g = glob("a.b+(c)*");
        assert!(g.is_match("a.b+(c)xyz"));
        assert!(!g.is_match("aXb+(c)"));
        assert!(glob("[x]").is_match("[x]"));
    }

    #[test]
    fn unicode_names() {
        assert!(glob("чтение_*").is_match("чтение_файла"));
        assert!(glob("?_tool").is_match("é_tool"));
    }

    #[test]
    fn rejects_empty_and_control_characters() {
        assert!(Glob::new("").is_err());
        assert!(Glob::new("a\nb").is_err());
    }

    #[test]
    fn first_match_returns_pattern() {
        let globs = compile_all(&["a*", "b*"]).unwrap();
        assert_eq!(first_match(&globs, "bee").map(Glob::as_str), Some("b*"));
        assert!(first_match(&globs, "cat").is_none());
    }
}
