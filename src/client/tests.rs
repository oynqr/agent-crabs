use std::io::Read as _;
use std::os::unix::net::UnixListener;
use std::thread;

use super::*;
use crate::agent::message::{FAILURE_REPLY, SUCCESS_REPLY};

fn agent_with_reply(reply: &'static [u8]) -> (PathBuf, thread::JoinHandle<Vec<u8>>) {
    let directory = env::temp_dir().join(format!(
        "agent-crabs-forget-{}-{}",
        std::process::id(),
        reply[reply.len() - 1]
    ));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir(&directory).unwrap();
    let path = directory.join("agent.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut request = vec![0; forget_request(true).len()];
        stream.read_exact(&mut request).unwrap();
        stream.write_all(reply).unwrap();
        request
    });
    (path, server)
}

#[test]
fn the_forget_message_names_the_scope() {
    let all = forget_message(true);
    assert_eq!(all[0], EXTENSION);
    assert!(all.ends_with(&[FORGET_ALL]));
    assert!(forget_message(false).ends_with(&[FORGET_TERMINAL]));
    let request = forget_request(false);
    assert_eq!(&request[LENGTH_PREFIX_LENGTH..], forget_message(false));
    assert_eq!(
        u32::from_be_bytes(request[..LENGTH_PREFIX_LENGTH].try_into().unwrap()),
        u32::try_from(forget_message(false).len()).unwrap()
    );
}

#[test]
fn forget_sends_the_request_and_reads_the_answer() {
    let (path, server) = agent_with_reply(&SUCCESS_REPLY);
    forget(&ForgetOptions {
        socket: Some(path.clone()),
        all: true,
    })
    .unwrap();
    assert_eq!(server.join().unwrap(), forget_request(true));
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[test]
fn a_failure_answer_is_an_error() {
    let (path, server) = agent_with_reply(&FAILURE_REPLY);
    let error = forget(&ForgetOptions {
        socket: Some(path.clone()),
        all: false,
    })
    .unwrap_err();
    assert_eq!(error.to_string(), "the agent did not remove the tickets");
    assert_eq!(server.join().unwrap(), forget_request(false));
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}
