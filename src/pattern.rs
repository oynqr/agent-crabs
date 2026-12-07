pub(crate) fn is_match(text: &str, pattern: &str) -> bool {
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

const MAXIMUM_SUBPATTERN_LENGTH: usize = 1022;
const NEGATION: char = '!';
const LIST_SEPARATOR: char = ',';

pub fn host_list_matches(host: &str, list: &str) -> bool {
    let mut positive = false;
    for subpattern in list.split(LIST_SEPARATOR) {
        let (negated, subpattern) = match subpattern.strip_prefix(NEGATION) {
            Some(rest) => (true, rest),
            None => (false, subpattern),
        };
        if subpattern.len() > MAXIMUM_SUBPATTERN_LENGTH {
            return false;
        }
        let matched = if subpattern.bytes().any(|byte| byte.is_ascii_uppercase()) {
            is_match(host, &subpattern.to_ascii_lowercase())
        } else {
            is_match(host, subpattern)
        };
        if matched {
            if negated {
                return false;
            }
            positive = true;
        }
    }
    positive
}

#[cfg(test)]
mod tests {
    use super::{host_list_matches, is_match};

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

    #[test]
    fn host_lists_match_like_openssh() {
        for (host, list, expected) in [
            ("a.example", "a.example", true),
            ("a.example", "b.example,a.example", true),
            ("a.example", "*.example,!a.example", false),
            ("a.example", "!a.example,*.example", false),
            ("b.example", "*.example,!a.example", true),
            ("a.example", "!b.example", false),
            ("a.example", "A.EXAMPLE", true),
            ("a.example", "[a.example]:22", false),
            ("a.example", "", false),
            ("a.example", "a.example,", true),
        ] {
            assert_eq!(host_list_matches(host, list), expected, "{host} {list}");
        }
        let long = "a".repeat(1023);
        assert!(!host_list_matches(&long, &long));
        let longest = "a".repeat(1022);
        assert!(host_list_matches(&longest, &longest));
    }
}
