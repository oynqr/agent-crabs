use std::fs;

const MAXIMUM_COMM_LENGTH: usize = 64;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ancestor {
    pub pid: u32,
    pub comm: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Requester {
    pub pid: u32,
    pub uid: u32,
    pub comm: String,
    pub argv: Vec<String>,
    pub ancestors: Vec<Ancestor>,
    pub tty: Option<String>,
}

impl Requester {
    pub fn basic(pid: u32, uid: u32) -> Self {
        let comm = if pid == 0 {
            String::new()
        } else {
            fs::read_to_string(format!("/proc/{pid}/comm"))
                .unwrap_or_default()
                .trim_end_matches('\n')
                .chars()
                .take(MAXIMUM_COMM_LENGTH)
                .collect()
        };
        Self {
            pid,
            uid,
            comm,
            ..Self::default()
        }
    }
}
