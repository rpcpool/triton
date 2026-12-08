//! A monitor result that arrives after SIGTERM was forwarded does not replace the signal exit.
//! This file runs as its own process, so the signal reaches no other test.

use std::time::Duration;

use triton_kbs_launch::Result;
use triton_kbs_launch::supervise::{Check, EXIT_TCB_CHANGED, GRACE, Monitor, supervise};

struct StopAlways;

impl Monitor for StopAlways {
    async fn check(&mut self) -> Result<Check> {
        Ok(Check::Stop(EXIT_TCB_CHANGED))
    }
}

#[tokio::test]
async fn a_monitor_stop_during_the_grace_period_keeps_the_signal_exit() {
    let ready =
        std::env::temp_dir().join(format!("triton-kbs-launch-sigmon-{}", std::process::id()));
    let _ = std::fs::remove_file(&ready);
    // QEMU takes 1.5 s to exit after SIGTERM; the monitor asks to stop at 0.6 s.
    let script = format!(
        "trap 'sleep 1.5; exit 0' TERM; echo $$ > {}; while :; do sleep 0.05; done",
        ready.display()
    );
    let argv = ["/bin/sh".into(), "-c".into(), script];
    let path = ready.clone();
    let sender = tokio::spawn(async move {
        while !path.exists() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        // SAFETY: signals this test process; supervise has installed its handler.
        unsafe { libc::kill(libc::getpid(), libc::SIGTERM) };
    });
    let code = supervise(&argv, Some((Duration::from_millis(600), StopAlways)), GRACE)
        .await
        .unwrap();
    sender.await.unwrap();
    assert_eq!(code, 128 + libc::SIGTERM as u8);
    let _ = std::fs::remove_file(ready);
}
