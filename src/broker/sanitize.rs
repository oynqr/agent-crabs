pub(crate) const REPLACEMENT: char = '\u{fffd}';
pub(crate) const MAXIMUM_SHOWN_LENGTH: usize = 256;
const ELLIPSIS: &str = "...";

const FORMAT_RANGES: [(char, char); 22] = [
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

pub(crate) fn is_unsafe(character: char) -> bool {
    character.is_control()
        || FORMAT_RANGES
            .iter()
            .any(|(first, last)| (*first..=*last).contains(&character))
}

pub fn clean(text: &str) -> String {
    clean_to(text, MAXIMUM_SHOWN_LENGTH)
}

pub(crate) fn clean_to(text: &str, maximum_characters: usize) -> String {
    let mut cleaned = String::with_capacity(text.len().min(maximum_characters * 4));
    for (count, character) in text.chars().enumerate() {
        if count == maximum_characters {
            cleaned.push_str(ELLIPSIS);
            break;
        }
        cleaned.push(if is_unsafe(character) {
            REPLACEMENT
        } else {
            character
        });
    }
    cleaned
}
