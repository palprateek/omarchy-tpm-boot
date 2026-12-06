#![cfg(feature = "fault-injection")]

use omafaze_disk::transaction::storage::{Publication, Storage};
use std::{
    fs,
    io::{BufRead, BufReader},
    os::unix::{fs::MetadataExt, process::ExitStatusExt},
    process::{Command, Stdio},
    sync::mpsc,
    time::Duration,
};
use tempfile::tempdir;

#[test]
fn crash_worker() {
    let Ok(directory) = std::env::var("OMAFAZE_TEST_DIRECTORY") else {
        return;
    };

    let storage = Storage::acquire(directory.as_ref()).unwrap();

    storage.publish("policy.json", b"candidate").unwrap();

    panic!("Worker did not reach fault point");
}

#[test]
fn sigkill_publication_recovery() {
    let points = ["AFTER_FILE_SYNC", "AFTER_RENAME", "AFTER_DIRECTORY_SYNC"];

    let mut crashes = 0;
    let mut repetitions = 0;

    for point in points {
        for _ in 0..5 {
            let dir = tempdir().unwrap();

            {
                let storage = Storage::acquire(dir.path()).unwrap();

                storage.publish("policy.json", b"previous").unwrap();
            }

            let mut child = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "crash_worker", "--nocapture"])
                .env("OMAFAZE_TEST_DIRECTORY", dir.path())
                .env("OMAFAZE_TEST_FAULT", point)
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();

            let stdout = child.stdout.take().unwrap();
            let (tx, rx) = mpsc::channel();
            let marker = format!("FAULT_POINT:{point}");

            let reader = std::thread::spawn(move || {
                let reached = BufReader::new(stdout)
                    .lines()
                    .map_while(Result::ok)
                    .any(|line| line.contains(&marker));

                let _ = tx.send(reached);
            });

            let reached = rx.recv_timeout(Duration::from_secs(10));

            child.kill().unwrap();

            let status = child.wait().unwrap();

            reader.join().unwrap();

            assert!(reached.unwrap());
            assert_eq!(status.signal(), Some(9));

            crashes += 1;

            let mut storage = Storage::acquire(dir.path()).unwrap();

            let orphan = storage.recover_orphan("policy.json").unwrap();

            assert_eq!(orphan, point == "AFTER_FILE_SYNC");

            let expected: &[u8] = if point == "AFTER_FILE_SYNC" {
                b"previous"
            } else {
                b"candidate"
            };

            assert_eq!(storage.read("policy.json").unwrap().unwrap(), expected);

            let publication = storage.publish("policy.json", b"candidate").unwrap();

            assert_eq!(
                publication,
                if point == "AFTER_FILE_SYNC" {
                    Publication::Replaced
                } else {
                    Publication::Unchanged
                }
            );

            let path = dir.path().join("policy.json");
            let before = fs::metadata(&path).unwrap();

            for _ in 0..100 {
                assert!(!storage.recover_orphan("policy.json").unwrap());

                assert_eq!(
                    storage.publish("policy.json", b"candidate").unwrap(),
                    Publication::Unchanged
                );

                repetitions += 1;
            }

            let after = fs::metadata(&path).unwrap();

            assert_eq!(before.ino(), after.ino());
            assert_eq!(before.modified().unwrap(), after.modified().unwrap());

            assert_eq!(fs::read(path).unwrap(), b"candidate");

            assert!(!dir.path().join(".omafaze-policy.json.tmp").exists());
        }
    }

    assert_eq!(crashes, 15);
    assert_eq!(repetitions, 1500);

    println!("PASS: {crashes} SIGKILL interruptions recovered");

    println!("PASS: {repetitions} idempotent recovery repetitions");
}
