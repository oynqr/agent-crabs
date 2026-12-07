use std::io::Read as _;
use std::os::unix::fs::PermissionsExt as _;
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
        all: true,
        user: None,
        client: ClientOptions {
            socket: Some(path.clone()),
        },
    })
    .unwrap();
    assert_eq!(server.join().unwrap(), forget_request(true));
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[test]
fn a_failure_answer_is_an_error() {
    let (path, server) = agent_with_reply(&FAILURE_REPLY);
    let error = forget(&ForgetOptions {
        all: false,
        user: None,
        client: ClientOptions {
            socket: Some(path.clone()),
        },
    })
    .unwrap_err();
    assert_eq!(
        error.to_string(),
        "The agent rejected the request to end the tickets."
    );
    assert_eq!(server.join().unwrap(), forget_request(false));
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

fn management_reply(outcome: &Outcome<'_>) -> &'static [u8] {
    let mut frame = vec![0; LENGTH_PREFIX_LENGTH];
    manage::reply(outcome, &mut frame);
    let length = u32::try_from(frame.len() - LENGTH_PREFIX_LENGTH).unwrap();
    frame[..LENGTH_PREFIX_LENGTH].copy_from_slice(&length.to_be_bytes());
    frame.leak()
}

fn management_agent(name: &str, reply: &'static [u8]) -> (PathBuf, thread::JoinHandle<Vec<u8>>) {
    let directory =
        env::temp_dir().join(format!("agent-crabs-manage-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir(&directory).unwrap();
    let path = directory.join("agent.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut prefix = [0; LENGTH_PREFIX_LENGTH];
        stream.read_exact(&mut prefix).unwrap();
        let mut request = vec![0; usize::try_from(u32::from_be_bytes(prefix)).unwrap()];
        stream.read_exact(&mut request).unwrap();
        stream.write_all(reply).unwrap();
        [&prefix[..], &request].concat()
    });
    (path, server)
}

fn sample_list() -> KeyList {
    KeyList {
        keys: vec![manage::KeyInfo {
            line: "ssh-mldsa44-ed25519 AAAA work".into(),
            source: manage::Source::State,
            hidden: true,
            labels: vec!["first".into(), "second".into()],
        }],
        problems: vec!["ignored /x: broken".into()],
    }
}

#[test]
fn management_answers_are_shown_or_are_errors() {
    let options = |path: &PathBuf| ClientOptions {
        socket: Some(path.clone()),
    };
    let payload = manage::encode_list(&sample_list());
    let (path, server) = management_agent("done", management_reply(&Outcome::Done(&payload)));
    let mut output = Vec::new();
    list(&options(&path), &mut output).unwrap();
    assert_eq!(
        String::from_utf8(output).unwrap(),
        format_list(&sample_list())
    );
    assert_eq!(
        server.join().unwrap(),
        management_request(LIST_EXTENSION, &[]).to_vec()
    );
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    let (path, server) = management_agent("refused", management_reply(&Outcome::Refused("no")));
    let error = status(&options(&path), &mut Vec::new()).unwrap_err();
    assert_eq!(error.to_string(), "no");
    server.join().unwrap();
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    let (path, server) = management_agent("failure", &FAILURE_REPLY);
    let error = status(&options(&path), &mut Vec::new()).unwrap_err();
    assert_eq!(error.to_string(), NOT_PERMITTED);
    server.join().unwrap();
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[test]
fn lists_and_states_are_written_as_text() {
    let text = format_list(&sample_list());
    assert!(text.starts_with(
        "ssh-mldsa44-ed25519 AAAA work\n  stored key, security keys: first, second, hidden with ssh-add"
    ));
    assert!(text.ends_with("problem: ignored /x: broken\n"));
    assert_eq!(format_list(&KeyList::default()), "The agent has no keys.\n");
    let state = Status {
        locked: false,
        keys: 2,
        hidden: 1,
        tickets: 0,
        salt: manage::SaltOrigin::Stored,
        salt_id: Some([0xab; 16]),
        salt_exported: false,
    };
    let text = format_status(&state);
    assert!(text.contains("agent: unlocked\n"));
    assert!(text.contains("keys: 2 (1 hidden with ssh-add)\n"));
    assert!(text.contains(&format!("id {}, no backup exported", "ab".repeat(16))));
    let missing = Status {
        salt: manage::SaltOrigin::Missing,
        salt_id: None,
        ..state
    };
    assert!(format_status(&missing).ends_with("salt secret: missing\n"));
}

#[test]
fn salt_secret_text_is_limited() {
    let contents = read_salt_text(&mut &b"c2VjcmV0\n"[..]).unwrap();
    let mut reader = Reader::new(&contents);
    assert_eq!(reader.str().unwrap(), "c2VjcmV0\n");
    reader.finish().unwrap();
    let long = vec![b'a'; MAXIMUM_SALT_TEXT_LENGTH];
    assert!(read_salt_text(&mut &long[..]).is_err());
}

#[test]
fn control_characters_in_lists_are_escaped() {
    assert_eq!(printable("work"), "work");
    assert_eq!(printable("a\u{1b}[31mb\n"), "a\\u{1b}[31mb\\u{a}");
}

const NEW_KEY_LINE: &str = "ssh-mldsa44-ed25519 AAAAB3 user@example.org";

#[test]
fn keygen_writes_the_public_key_and_the_allowed_signers_line() {
    let made = manage::encode_made(&manage::Made {
        line: NEW_KEY_LINE.into(),
        notes: vec!["no backup".into()],
    });
    let (path, server) = management_agent("keygen", management_reply(&Outcome::Done(&made)));
    let directory = path.parent().unwrap().to_path_buf();
    let public = directory.join("key.pub");
    let allowed = directory.join("allowed_signers");
    let options = KeygenOptions {
        comment: Some("user@example.org".into()),
        algorithm: KeyAlgorithm::MlDsa44Ed25519,
        key: NewKeyOptions {
            output: Some(public.clone()),
            allowed_signers: Some(allowed.clone()),
            minimum_devices: 2,
            user_verification: true,
            client: ClientOptions {
                socket: Some(path.clone()),
            },
        },
    };
    let mut output = Vec::new();
    let mut notes = Vec::new();
    keygen(&options, &mut output, &mut notes).unwrap();
    assert_eq!(output, Vec::<u8>::new());
    assert_eq!(String::from_utf8(notes).unwrap(), "note: no backup\n");
    assert_eq!(
        std::fs::read_to_string(&public).unwrap(),
        format!("{NEW_KEY_LINE}\n")
    );
    assert_eq!(
        std::fs::read_to_string(&allowed).unwrap(),
        "user@example.org namespaces=\"git\" ssh-mldsa44-ed25519 AAAAB3\n"
    );
    let request = manage::encode_keygen(
        &KeygenRequest {
            comment: "user@example.org".into(),
            minimum_devices: 2,
            user_verification: true,
        },
        KeyAlgorithm::MlDsa44Ed25519,
    );
    assert_eq!(
        server.join().unwrap(),
        management_request(KEYGEN_EXTENSION, &request).to_vec()
    );
    let error = keygen(&options, &mut Vec::new(), &mut Vec::new()).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn allowed_signers_need_one_principal() {
    let options = KeygenOptions {
        comment: Some("two words".into()),
        key: NewKeyOptions {
            allowed_signers: Some("/nonexistent/allowed".into()),
            client: ClientOptions {
                socket: Some("/nonexistent/agent.sock".into()),
            },
            ..NewKeyOptions::default()
        },
        ..KeygenOptions::default()
    };
    let error = keygen(&options, &mut Vec::new(), &mut Vec::new()).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert_eq!(allowed_signers_line("a", "broken"), None);
    assert!(default_comment().contains('@'));
    for principal in ["*", "a?", "!a", "#a", "a\"b", "a,b", ""] {
        assert!(!is_principal(principal), "{principal}");
    }
    assert!(is_principal("user@example.org"));
}

#[test]
fn keygen_shows_the_public_key_if_the_output_file_fails() {
    let made = manage::encode_made(&manage::Made {
        line: NEW_KEY_LINE.into(),
        notes: Vec::new(),
    });
    let (path, server) = management_agent("keygen-fail", management_reply(&Outcome::Done(&made)));
    let directory = path.parent().unwrap().to_path_buf();
    let options = KeygenOptions {
        key: NewKeyOptions {
            output: Some(directory.join("missing").join("key.pub")),
            client: ClientOptions {
                socket: Some(path.clone()),
            },
            ..NewKeyOptions::default()
        },
        ..KeygenOptions::default()
    };
    let mut output = Vec::new();
    let error = keygen(&options, &mut output, &mut Vec::new()).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::NotFound);
    assert!(error.to_string().contains("The agent stored the key"));
    assert_eq!(
        String::from_utf8(output).unwrap(),
        format!("{NEW_KEY_LINE}\n")
    );
    server.join().unwrap();
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn import_sends_the_private_key_and_asks_to_remove_the_file() {
    let made = manage::encode_made(&manage::Made {
        line: NEW_KEY_LINE.into(),
        notes: Vec::new(),
    });
    let (path, server) = management_agent("import", management_reply(&Outcome::Done(&made)));
    let directory = path.parent().unwrap().to_path_buf();
    let source = directory.join("id_mldsa");
    std::fs::write(&source, "KEY TEXT").unwrap();
    let options = ImportOptions {
        path: source.clone(),
        comment: None,
        key: NewKeyOptions {
            client: ClientOptions {
                socket: Some(path.clone()),
            },
            ..NewKeyOptions::default()
        },
    };
    let mut output = Vec::new();
    let mut notes = Vec::new();
    import(&options, &mut output, &mut notes).unwrap();
    assert_eq!(
        String::from_utf8(output).unwrap(),
        format!("{NEW_KEY_LINE}\n")
    );
    assert!(
        String::from_utf8(notes)
            .unwrap()
            .contains("Delete the private key file")
    );
    let request = manage::encode_import(
        &KeygenRequest {
            comment: String::new(),
            minimum_devices: 1,
            user_verification: false,
        },
        "KEY TEXT",
    );
    assert_eq!(
        server.join().unwrap(),
        management_request(IMPORT_EXTENSION, &request).to_vec()
    );
    let signers = ImportOptions {
        key: NewKeyOptions {
            allowed_signers: Some(directory.join("allowed")),
            ..options.key
        },
        ..options
    };
    let error = import(&signers, &mut Vec::new(), &mut Vec::new()).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn private_key_files_are_limited() {
    let key = read_private_key(&mut &b"KEY"[..]).unwrap();
    assert_eq!(&key[..], b"KEY");
    let full = vec![b'a'; MAXIMUM_PRIVATE_KEY_LENGTH];
    assert_eq!(read_private_key(&mut &full[..]).unwrap().len(), full.len());
    let long = vec![b'a'; MAXIMUM_PRIVATE_KEY_LENGTH + 1];
    assert!(read_private_key(&mut &long[..]).is_err());
}

#[test]
fn enroll_sends_the_fingerprint_and_shows_the_notes() {
    let made = manage::encode_made(&manage::Made {
        line: NEW_KEY_LINE.into(),
        notes: vec!["the key now uses the security key B".into()],
    });
    let (path, server) = management_agent("enroll", management_reply(&Outcome::Done(&made)));
    let options = EnrollOptions {
        key: "SHA256:abc".into(),
        user_verification: true,
        client: ClientOptions {
            socket: Some(path.clone()),
        },
    };
    let mut output = Vec::new();
    enroll(&options, &mut output).unwrap();
    assert_eq!(
        String::from_utf8(output).unwrap(),
        "the key now uses the security key B\n"
    );
    let request = manage::encode_enroll(&manage::EnrollRequest {
        fingerprint: "SHA256:abc".into(),
        user_verification: true,
    });
    assert_eq!(
        server.join().unwrap(),
        management_request(ENROLL_EXTENSION, &request).to_vec()
    );
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[test]
fn export_writes_a_private_file_and_refuses_binary_text() {
    let text = "-----BEGIN AGENT-CRABS KEY-----\nAAAA\n-----END AGENT-CRABS KEY-----\n";
    let reply = management_reply(&Outcome::Done(&manage::encode_text(text)));
    let (path, server) = management_agent("export", reply);
    let directory = path.parent().unwrap().to_path_buf();
    let target = directory.join("exported.key");
    let options = ExportOptions {
        key: "SHA256:abc".into(),
        output: Some(target.clone()),
        client: ClientOptions {
            socket: Some(path.clone()),
        },
    };
    export(&options, &mut Vec::new()).unwrap();
    assert_eq!(std::fs::read_to_string(&target).unwrap(), text);
    assert_eq!(
        std::fs::metadata(&target).unwrap().permissions().mode() & 0o777,
        EXPORT_FILE_MODE
    );
    assert_eq!(
        server.join().unwrap(),
        management_request(EXPORT_EXTENSION, &manage::encode_fingerprint("SHA256:abc")).to_vec()
    );
    assert_eq!(
        export(&options, &mut Vec::new()).unwrap_err().kind(),
        io::ErrorKind::AlreadyExists
    );
    assert!(is_armored_text(text));
    assert!(!is_armored_text("a\u{1b}[31m"));
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn the_list_numbers_the_security_keys() {
    let text = format_list(&sample_list());
    assert!(
        text.contains("\n  security key 1: first\n  security key 2: second\n"),
        "{text}"
    );
}

struct FullWriter;

impl Write for FullWriter {
    fn write(&mut self, _buffer: &[u8]) -> io::Result<usize> {
        Err(io::ErrorKind::StorageFull.into())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn a_failed_export_write_removes_the_file() {
    let path =
        std::env::temp_dir().join(format!("agent-crabs-partial-export-{}", std::process::id()));
    std::fs::write(&path, b"").unwrap();
    let error = write_or_remove(&path, &mut FullWriter, b"text").unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::StorageFull);
    assert!(!path.exists());
}

#[test]
fn mldsa87_p384_keygen_sends_its_algorithm() {
    const MLDSA87_P384_KEY_LINE: &str = "ssh-mldsa87-p384 AAAAB3 user@example.org";
    let made = manage::encode_made(&manage::Made {
        line: MLDSA87_P384_KEY_LINE.into(),
        notes: Vec::new(),
    });
    let (path, server) =
        management_agent("keygen-mldsa87", management_reply(&Outcome::Done(&made)));
    let options = KeygenOptions {
        comment: Some("user@example.org".into()),
        algorithm: KeyAlgorithm::MlDsa87P384,
        key: NewKeyOptions {
            client: ClientOptions {
                socket: Some(path.clone()),
            },
            ..NewKeyOptions::default()
        },
    };
    let mut output = Vec::new();
    keygen(&options, &mut output, &mut Vec::new()).unwrap();
    assert!(
        String::from_utf8(output)
            .unwrap()
            .contains(MLDSA87_P384_KEY_LINE)
    );
    let request = manage::encode_keygen(
        &KeygenRequest {
            comment: "user@example.org".into(),
            minimum_devices: options.key.minimum_devices,
            user_verification: false,
        },
        KeyAlgorithm::MlDsa87P384,
    );
    assert_eq!(
        server.join().unwrap(),
        management_request(KEYGEN_EXTENSION, &request).to_vec()
    );
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}
