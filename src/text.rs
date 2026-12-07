pub const NAME: &str = env!("CARGO_PKG_NAME");

const HIDDEN_CHARACTERS: [(char, char); 22] = [
    ('\u{00ad}', '\u{00ad}'),
    ('\u{0600}', '\u{0605}'),
    ('\u{061c}', '\u{061c}'),
    ('\u{06dd}', '\u{06dd}'),
    ('\u{070f}', '\u{070f}'),
    ('\u{0890}', '\u{0891}'),
    ('\u{08e2}', '\u{08e2}'),
    ('\u{180e}', '\u{180e}'),
    ('\u{200b}', '\u{200f}'),
    ('\u{2028}', '\u{202e}'),
    ('\u{2060}', '\u{2064}'),
    ('\u{2066}', '\u{206f}'),
    ('\u{feff}', '\u{feff}'),
    ('\u{fff9}', '\u{fffb}'),
    ('\u{110bd}', '\u{110bd}'),
    ('\u{110cd}', '\u{110cd}'),
    ('\u{13430}', '\u{1343f}'),
    ('\u{1bca0}', '\u{1bca3}'),
    ('\u{1d173}', '\u{1d17a}'),
    ('\u{e0001}', '\u{e0001}'),
    ('\u{e0020}', '\u{e007f}'),
    ('\u{f0000}', '\u{10ffff}'),
];

pub fn is_hidden(character: char) -> bool {
    character.is_control()
        || HIDDEN_CHARACTERS
            .iter()
            .any(|(first, last)| (*first..=*last).contains(&character))
}

#[cfg(test)]
mod tests {
    use super::is_hidden;

    #[test]
    fn hidden_characters_include_separators_and_private_planes() {
        for character in [
            '\n',
            '\u{1b}',
            '\u{200b}',
            '\u{2028}',
            '\u{2029}',
            '\u{0600}',
            '\u{f0000}',
        ] {
            assert!(is_hidden(character), "{:x}", u32::from(character));
        }
        for character in ['a', ' ', '\u{e9}', '\u{4e2d}', '\u{1f600}'] {
            assert!(!is_hidden(character), "{:x}", u32::from(character));
        }
    }
}
