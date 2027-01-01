use std::io::ErrorKind;
use std::net::{Ipv4Addr, TcpListener, TcpStream};

use super::*;

fn tempdir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("fence-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Runs `body` on a new thread, so its fence ends with that thread.
fn on_thread<T: Send + 'static>(body: impl FnOnce() -> T + Send + 'static) -> T {
    std::thread::spawn(body).join().unwrap()
}

fn denied<T>(result: std::io::Result<T>) -> bool {
    matches!(result, Err(e) if e.kind() == ErrorKind::PermissionDenied)
}

#[test]
fn this_kernel_has_the_required_abi() {
    assert!(abi().unwrap() >= REQUIRED_ABI);
}

#[test]
fn a_fence_opens_only_its_paths() {
    let dir = tempdir("paths");
    for sub in ["read/deep", "write", "other"] {
        std::fs::create_dir_all(dir.join(sub)).unwrap();
    }
    for file in ["read/deep/a", "one", "two", "other/b"] {
        std::fs::write(dir.join(file), "x").unwrap();
    }
    let rules = Rules {
        read: vec![dir.join("read"), dir.join("one")],
        write: vec![dir.join("write")],
        ..Rules::default()
    };
    let fence = rules.build().unwrap();
    let inside = dir.clone();
    on_thread(move || {
        let dir = inside;
        fence.enter().unwrap();
        // The read set: a file by name, and a whole tree. No write to either.
        assert_eq!(std::fs::read(dir.join("one")).unwrap(), b"x");
        assert_eq!(std::fs::read(dir.join("read/deep/a")).unwrap(), b"x");
        assert_eq!(std::fs::read_dir(dir.join("read")).unwrap().count(), 1);
        assert!(denied(std::fs::write(dir.join("one"), "y")));
        assert!(denied(std::fs::write(dir.join("read/new"), "y")));
        assert!(denied(std::fs::remove_file(dir.join("read/deep/a"))));
        // The write set: create, list, rename inside, remove.
        std::fs::create_dir(dir.join("write/d")).unwrap();
        std::fs::write(dir.join("write/d/f"), "y").unwrap();
        std::fs::rename(dir.join("write/d/f"), dir.join("write/d/g")).unwrap();
        assert_eq!(std::fs::read_dir(dir.join("write/d")).unwrap().count(), 1);
        std::fs::remove_file(dir.join("write/d/g")).unwrap();
        std::fs::remove_dir(dir.join("write/d")).unwrap();
        assert!(denied(std::os::unix::fs::symlink("/", dir.join("write/l"))));
        // Everything else: a sibling file, the parent directory, and the rest of the system.
        assert!(denied(std::fs::read(dir.join("two"))));
        assert!(denied(std::fs::read(dir.join("other/b"))));
        assert!(denied(std::fs::read_dir(&dir)));
        assert!(denied(std::fs::read("/proc/self/status")));
        assert!(denied(std::fs::read_dir("/")));
        assert!(denied(std::fs::File::open("/dev/null")));
        assert!(denied(std::fs::rename(
            dir.join("write"),
            dir.join("moved")
        )));
        // A file that is missing is still missing, inside the fence and outside.
        for missing in [dir.join("read/none"), dir.join("none"), "/none".into()] {
            let e = std::fs::read(&missing).unwrap_err();
            assert_eq!(e.kind(), ErrorKind::NotFound, "{}", missing.display());
        }
        // A thread started inside the fence stays inside.
        let dir2 = dir.clone();
        assert!(
            std::thread::spawn(move || denied(std::fs::read(dir2.join("two"))))
                .join()
                .unwrap()
        );
    });
    // The fence belongs to its thread.
    assert_eq!(std::fs::read(dir.join("two")).unwrap(), b"x");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_fence_binds_and_connects_only_its_ports() {
    let any = (Ipv4Addr::LOCALHOST, 0);
    let (a, b, c) = (
        TcpListener::bind(any).unwrap(),
        TcpListener::bind(any).unwrap(),
        TcpListener::bind(any).unwrap(),
    );
    let port = |l: &TcpListener| l.local_addr().unwrap().port();
    let (open, closed, mine) = (port(&a), port(&b), port(&c));
    drop(c);
    let rules = Rules {
        bind: vec![mine],
        connect: vec![open],
        ..Rules::default()
    };
    let fence = rules.build().unwrap();
    on_thread(move || {
        fence.enter().unwrap();
        TcpStream::connect((Ipv4Addr::LOCALHOST, open)).unwrap();
        assert!(denied(TcpStream::connect((Ipv4Addr::LOCALHOST, closed))));
        assert!(denied(TcpStream::connect((Ipv4Addr::LOCALHOST, mine))));
        // The fence passes this bind. Another process may hold the free port by now.
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, mine)).map_err(|e| e.kind());
        assert!(
            matches!(listener, Ok(_) | Err(ErrorKind::AddrInUse)),
            "{listener:?}"
        );
        // A port that another socket holds, and a free one: neither is in the bind set.
        assert!(denied(TcpListener::bind((Ipv4Addr::LOCALHOST, open))));
        assert!(denied(TcpListener::bind(any)));
        assert!(denied(TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0))));
        drop(listener);
    });
    // A socket that came from outside still accepts inside the fence.
    let none = Rules::default().build().unwrap();
    let addr = a.local_addr().unwrap();
    // The connection waits in the queue of the listener.
    let client = TcpStream::connect(addr).unwrap();
    on_thread(move || {
        none.enter().unwrap();
        a.accept().unwrap();
        assert!(denied(TcpStream::connect(addr)));
        assert!(denied(std::fs::read("/proc/self/status")));
    });
    drop(client);
    drop(b);
}

#[test]
fn an_execute_rule_runs_the_file_and_nothing_else() {
    use std::os::unix::process::CommandExt as _;
    let run = |rules: Rules, program: &std::path::Path| {
        let fence = rules.build().unwrap();
        let mut command = std::process::Command::new(program);
        command.arg("--list").stdout(std::process::Stdio::null());
        // SAFETY: enter makes two direct system calls.
        unsafe { command.pre_exec(move || fence.enter()) };
        command.status()
    };
    // This test binary: it lists its tests and exits.
    let me = std::env::current_exe().unwrap();
    // A dynamic binary also loads its interpreter and libraries.
    let libs: Vec<PathBuf> = ["/lib", "/lib64", "/usr/lib", "/etc/ld.so.cache"]
        .into_iter()
        .map(PathBuf::from)
        .filter(|p| p.exists())
        .collect();
    let rules = Rules {
        execute: libs.iter().cloned().chain([me.clone()]).collect(),
        read: libs.clone(),
        ..Rules::default()
    };
    assert!(run(rules.clone(), &me).unwrap().success());
    assert!(denied(run(rules, std::path::Path::new("/bin/sh"))));
    let without = Rules {
        execute: libs.clone(),
        read: libs,
        ..Rules::default()
    };
    assert!(denied(run(without, &me)));
}

#[test]
fn a_directory_held_as_a_descriptor_is_a_write_rule() {
    use std::os::fd::AsFd as _;
    let dir = tempdir("fd");
    std::fs::create_dir_all(dir.join("index")).unwrap();
    std::fs::write(dir.join("outside"), "x").unwrap();
    let index = std::fs::File::open(dir.join("index")).unwrap();
    let fence = Rules::default().build_with(&[index.as_fd()]).unwrap();
    let inside = dir.clone();
    on_thread(move || {
        fence.enter().unwrap();
        std::fs::create_dir(inside.join("index/owner")).unwrap();
        std::fs::write(inside.join("index/owner/tag"), "").unwrap();
        std::fs::remove_file(inside.join("index/owner/tag")).unwrap();
        assert!(denied(std::fs::read(inside.join("outside"))));
        assert!(denied(std::fs::read_dir(&inside)));
    });
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_missing_path_fails_the_build() {
    let rules = Rules {
        read: vec!["/nonexistent/fence".into()],
        ..Rules::default()
    };
    assert!(matches!(rules.build(), Err(Error::Landlock(m)) if m.contains("/nonexistent/fence")));
}

#[test]
fn abi_6_is_hard_enforced_when_requested() {
    let kernel_abi = abi().unwrap();
    let result = Rules::default().build_with_abi(&[], 6);
    if kernel_abi >= 6 {
        assert!(result.is_ok());
    } else {
        assert!(matches!(result, Err(Error::OldAbi(got, 6)) if got == kernel_abi));
    }
}
