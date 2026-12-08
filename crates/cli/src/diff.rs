//! A small line-based unified diff for `--dry-run`.
//!
//! The files compared are short drafts and an existing file of at most
//! 1 MiB. Common leading and trailing lines are skipped, and the rest is
//! compared with a longest-common-subsequence table, which gives the
//! shortest diff. If the table would exceed `MAX_CELLS`, the remaining
//! lines are shown as all removed and all added instead.

use hullmark_core::escape_for_log_line;

/// Lines of context around each change.
const CONTEXT: usize = 3;
/// Cells of the LCS table at most (4 bytes each, so 16 MiB).
const MAX_CELLS: usize = 4_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    Same(usize),
    Removed(usize),
    Added(usize),
}

/// The unified diff from `old` (`None`: the file does not exist) to `new`,
/// with headers naming `name`. Returns an empty string if nothing changes.
///
/// Lines are compared with their line endings, so a change from CRLF to
/// LF shows (the `\r` is printed as `\r`); a last line without a line
/// feed is followed by `\ No newline at end of file`, as in GNU diff.
///
/// Every line is escaped with [`escape_for_log_line`], so text from an
/// existing file cannot change the terminal or start CI commands.
pub fn unified(name: &str, old: Option<&str>, new: &str) -> String {
    let a: Vec<&str> = old.map_or_else(Vec::new, |o| o.split_inclusive('\n').collect());
    let b: Vec<&str> = new.split_inclusive('\n').collect();
    let ops = diff(&a, &b);
    let changed: Vec<usize> = (0..ops.len())
        .filter(|&i| !matches!(ops[i], Op::Same(_)))
        .collect();
    if changed.is_empty() && old.is_some() {
        return String::new();
    }
    let from = if old.is_some() {
        format!("a/{name}")
    } else {
        "/dev/null".to_owned()
    };
    let mut out = format!("--- {from}\n+++ b/{name}\n");
    let mut k = 0;
    while k < changed.len() {
        let start = changed[k].saturating_sub(CONTEXT);
        let mut end = changed[k];
        while changed
            .get(k + 1)
            // Hunks separated by at most 2 * CONTEXT unchanged lines are
            // joined, as GNU diff does.
            .is_some_and(|&next| next - end - 1 <= 2 * CONTEXT)
        {
            k += 1;
            end = changed[k];
        }
        k += 1;
        let stop = (end + CONTEXT + 1).min(ops.len());
        let hunk = &ops[start..stop];
        let old_before = ops[..start]
            .iter()
            .filter(|o| !matches!(o, Op::Added(_)))
            .count();
        let new_before = ops[..start]
            .iter()
            .filter(|o| !matches!(o, Op::Removed(_)))
            .count();
        let old_len = hunk.iter().filter(|o| !matches!(o, Op::Added(_))).count();
        let new_len = hunk.iter().filter(|o| !matches!(o, Op::Removed(_))).count();
        out.push_str(&format!(
            "@@ -{} +{} @@\n",
            range(old_before, old_len),
            range(new_before, new_len)
        ));
        for op in hunk {
            let (prefix, line) = match *op {
                Op::Same(i) => (' ', a[i]),
                Op::Removed(i) => ('-', a[i]),
                Op::Added(j) => ('+', b[j]),
            };
            let body = line.strip_suffix('\n');
            out.push_str(&escape_for_log_line(&format!(
                "{prefix}{}",
                body.unwrap_or(line)
            )));
            out.push('\n');
            if body.is_none() {
                out.push_str("\\ No newline at end of file\n");
            }
        }
    }
    out
}

/// `start,len` with a 1-based start, or the line before an empty range.
fn range(before: usize, len: usize) -> String {
    let start = if len == 0 { before } else { before + 1 };
    format!("{start},{len}")
}

fn diff(a: &[&str], b: &[&str]) -> Vec<Op> {
    let prefix = a.iter().zip(b).take_while(|(x, y)| x == y).count();
    let suffix = a[prefix..]
        .iter()
        .rev()
        .zip(b[prefix..].iter().rev())
        .take_while(|(x, y)| x == y)
        .count();
    let (am, bm) = (&a[prefix..a.len() - suffix], &b[prefix..b.len() - suffix]);
    let mut ops: Vec<Op> = (0..prefix).map(Op::Same).collect();
    let (n, m) = (am.len(), bm.len());
    if (n + 1).saturating_mul(m + 1) > MAX_CELLS {
        ops.extend((prefix..prefix + n).map(Op::Removed));
        ops.extend((prefix..prefix + m).map(Op::Added));
    } else {
        // lcs[i * (m + 1) + j]: the LCS length of am[i..] and bm[j..].
        let w = m + 1;
        let mut lcs = vec![0u32; (n + 1) * w];
        for i in (0..n).rev() {
            for j in (0..m).rev() {
                lcs[i * w + j] = if am[i] == bm[j] {
                    lcs[(i + 1) * w + j + 1] + 1
                } else {
                    lcs[(i + 1) * w + j].max(lcs[i * w + j + 1])
                };
            }
        }
        let (mut i, mut j) = (0, 0);
        while i < n || j < m {
            if i < n && j < m && am[i] == bm[j] {
                ops.push(Op::Same(prefix + i));
                (i, j) = (i + 1, j + 1);
            } else if j == m || (i < n && lcs[(i + 1) * w + j] >= lcs[i * w + j + 1]) {
                ops.push(Op::Removed(prefix + i));
                i += 1;
            } else {
                ops.push(Op::Added(prefix + j));
                j += 1;
            }
        }
    }
    ops.extend((0..suffix).map(|s| Op::Same(a.len() - suffix + s)));
    ops
}

#[cfg(test)]
mod tests {
    use super::*;

    fn numbered(n: usize) -> String {
        (1..=n).map(|i| format!("line {i}\n")).collect()
    }

    #[test]
    fn identical_files_have_no_diff() {
        assert_eq!(unified("a.txt", Some("x\ny\n"), "x\ny\n"), "");
    }

    #[test]
    fn new_file_is_all_added() {
        insta::assert_snapshot!(unified("SECURITY.md", None, "one\ntwo\n"), @r"
        --- /dev/null
        +++ b/SECURITY.md
        @@ -0,0 +1,2 @@
        +one
        +two
        ");
        assert_eq!(unified("empty", None, ""), "--- /dev/null\n+++ b/empty\n");
    }

    #[test]
    fn changes_get_context_and_separate_hunks() {
        let old = numbered(20);
        let new = old
            .replace("line 2\n", "line two\n")
            .replace("line 15\n", "")
            .replace("line 20\n", "line 20\nline 21\n");
        insta::assert_snapshot!(unified("f", Some(&old), &new), @r"
        --- a/f
        +++ b/f
        @@ -1,5 +1,5 @@
         line 1
        -line 2
        +line two
         line 3
         line 4
         line 5
        @@ -12,9 +12,9 @@
         line 12
         line 13
         line 14
        -line 15
         line 16
         line 17
         line 18
         line 19
         line 20
        +line 21
        ");
    }

    #[test]
    fn large_inputs_fall_back_to_replacing_everything() {
        let old: String = (0..2100).map(|i| format!("old {i}\n")).collect();
        let new: String = (0..2100).map(|i| format!("new {i}\n")).collect();
        let ops = diff(
            &old.split_inclusive('\n').collect::<Vec<_>>(),
            &new.split_inclusive('\n').collect::<Vec<_>>(),
        );
        assert_eq!(ops.len(), 4200);
        assert!(matches!(ops[2099], Op::Removed(2099)));
        assert!(matches!(ops[2100], Op::Added(0)));
    }

    #[test]
    fn line_endings_are_compared() {
        insta::assert_snapshot!(unified("f", Some("a\r\nb\n"), "a\nb"), @r"
        --- a/f
        +++ b/f
        @@ -1,2 +1,2 @@
        -a\r
        -b
        +a
        +b
        \ No newline at end of file
        ");
    }

    #[test]
    fn hunks_with_six_lines_between_are_joined() {
        let old = numbered(8);
        let new = old
            .replace("line 1\n", "one\n")
            .replace("line 8\n", "eight\n");
        let out = unified("f", Some(&old), &new);
        assert_eq!(out.matches("@@").count(), 2, "{out}");
        let old = numbered(9);
        let new = old
            .replace("line 1\n", "one\n")
            .replace("line 9\n", "nine\n");
        let out = unified("f", Some(&old), &new);
        assert_eq!(out.matches("@@").count(), 4, "{out}");
    }

    #[test]
    fn lines_are_escaped() {
        let out = unified("f", Some("::error::x\n"), "\u{1b}[2J ##[warning]\n");
        assert!(!out.contains('\u{1b}'), "{out}");
        assert!(out.contains("-::error::x"), "{out}");
        assert!(out.contains("##\\[warning]"), "{out}");
        let context = unified("f", Some(" ::error::x\na\n"), " ::error::x\nb\n");
        assert!(context.contains("\n  \\::error::x\n"), "{context}");
    }
}
