//! SIGTERM to the launcher goes to QEMU, and the launcher exits 128+15 even when QEMU exits 0.
//! This file runs as its own process, so the signal reaches no other test.

use std::time::Duration;

use triton_kbs_launch::supervise::{GRACE, Idle, supervise};

#[tokio::test]
async fn sigterm_is_forwarded_and_maps_to_a_nonzero_exit() {
    let ready = std::env::temp_dir().join(format!("triton-kbs-launch-sig-{}", std::process::id()));
    let _ = std::fs::remove_file(&ready);
    let script = format!(
        "trap 'echo got-term; exit 0' TERM; echo $$ > {}; while :; do sleep 0.1; done",
        ready.display()
    );
    let argv = ["/bin/sh".into(), "-c".into(), script];
    let path = ready.clone();
    let sender = tokio::spawn(async move {
        while !path.exists() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        // SAFETY: signals this test process; supervise has installed its handler.
        unsafe { libc::kill(libc::getpid(), libc::SIGTERM) };
    });
    let code = supervise::<Idle>(&argv, None, GRACE).await.unwrap();
    sender.await.unwrap();
    assert_eq!(code, 128 + libc::SIGTERM as u8);
    let pid: libc::pid_t = std::fs::read_to_string(&ready)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    // SAFETY: signal 0 only checks that the pid exists.
    assert_ne!(unsafe { libc::kill(pid, 0) }, 0, "QEMU was not reaped");
    let _ = std::fs::remove_file(ready);
}
