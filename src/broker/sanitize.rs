use crate::text::is_hidden;

pub(crate) const REPLACEMENT: char = '\u{fffd}';
pub(crate) const MAXIMUM_SHOWN_LENGTH: usize = 256;
const ELLIPSIS: &str = "...";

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
        cleaned.push(if is_hidden(character) {
            REPLACEMENT
        } else {
            character
        });
    }
    cleaned
}
