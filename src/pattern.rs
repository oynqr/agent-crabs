pub fn is_match(text: &str, pattern: &str) -> bool {
    let text = text.as_bytes();
    let pattern = pattern.as_bytes();
    let (mut position, mut next) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while position < text.len() {
        match pattern.get(next) {
            Some(b'*') => {
                star = Some((next, position));
                next += 1;
            }
            Some(&wanted) if wanted == b'?' || wanted == text[position] => {
                position += 1;
                next += 1;
            }
            _ => match star {
                Some((star_index, start)) => {
                    next = star_index + 1;
                    position = start + 1;
                    star = Some((star_index, start + 1));
                }
                None => return false,
            },
        }
    }
    pattern[next..].iter().all(|&byte| byte == b'*')
}

#[cfg(test)]
mod tests {
    use super::is_match;

    #[test]
    fn patterns_match_like_openssh() {
        for (text, pattern) in [
            ("alice", "alice"),
            ("alice", "a*"),
            ("alice", "*e"),
            ("alice", "a?ice"),
            ("alice", "*"),
            ("", "*"),
            ("a.b.example", "*.example"),
            ("aXbXc", "a*b*c"),
            ("abcabd", "*abd"),
        ] {
            assert!(is_match(text, pattern), "{text} {pattern}");
        }
        for (text, pattern) in [
            ("alice", "bob"),
            ("alice", "alic"),
            ("alice", "?lic"),
            ("", "?"),
            ("example", "*.example"),
            ("Alice", "alice"),
            ("alice", "!alice"),
        ] {
            assert!(!is_match(text, pattern), "{text} {pattern}");
        }
    }
}
