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
