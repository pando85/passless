//! The audit log when the disk is full. The limit on the size of files that stands for it applies to the
//! whole process, so this is the only test here.

use raa_gateway::audit::{Audit, Event};
use serde_json::Value;

fn limit_file_size(bytes: libc::rlim_t) {
    let limit = libc::rlimit {
        rlim_cur: bytes,
        rlim_max: libc::RLIM_INFINITY,
    };
    // SAFETY: both calls only change this process, which runs nothing but this test.
    unsafe {
        libc::signal(libc::SIGXFSZ, libc::SIG_IGN);
        assert_eq!(libc::setrlimit(libc::RLIMIT_FSIZE, &limit), 0);
    }
}

#[test]
fn a_record_that_was_cut_ends_before_the_next_one() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    let audit = Audit::file(&path).unwrap();
    let record = |tool| audit.log(Event::Request, None, None, None, Some(tool), "ok");
    record("first");
    limit_file_size(path.metadata().unwrap().len() + 10);
    record("cut");
    record("lost");
    limit_file_size(libc::RLIM_INFINITY);
    record("next");
    record("last");

    let text = std::fs::read_to_string(&path).unwrap();
    let tools: Vec<Option<String>> = text
        .lines()
        .map(|line| {
            let record: Value = serde_json::from_str(line).ok()?;
            Some(record["tool"].as_str()?.to_string())
        })
        .collect();
    let tool = |name: &str| Some(name.to_string());
    assert_eq!(tools, [tool("first"), None, tool("next"), tool("last")]);
}
