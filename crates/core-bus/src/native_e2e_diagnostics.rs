use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use wpmmcc_protocol::EnvAction;

static NEXT_SEQUENCE: AtomicU64 = AtomicU64::new(1);

pub(crate) struct EnvTrace<'a> {
    data_dir: &'a Path,
    action: EnvAction,
    sequence: u64,
    started: Option<Instant>,
}

impl<'a> EnvTrace<'a> {
    pub(crate) fn new(data_dir: &'a Path, action: EnvAction) -> Self {
        let enabled = std::env::var("WPMMCC_NATIVE_E2E_ENV_TRACE").as_deref() == Ok("1");
        let trace = Self {
            data_dir,
            action,
            sequence: if enabled {
                NEXT_SEQUENCE.fetch_add(1, Ordering::Relaxed)
            } else {
                0
            },
            started: enabled.then(Instant::now),
        };
        trace.mark("entered");
        trace
    }

    pub(crate) fn mark_provider(&self, provider: &'static str, phase: &'static str) {
        if self.started.is_some() {
            let provider = match provider {
                "mise" | "uv" | "caddy" => provider,
                _ => "other",
            };
            self.mark(&format!("provider_{provider}_{phase}"));
        }
    }

    pub(crate) fn mark(&self, phase: &str) {
        let Some(started) = self.started else { return };
        let line = format!(
            "{} {:?} {phase} {}\n",
            self.sequence,
            self.action,
            started.elapsed().as_millis()
        );
        if let Ok(mut trace) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.data_dir.join("native-env-control.trace"))
        {
            let _ = trace.write_all(line.as_bytes());
        }
    }
}

impl Drop for EnvTrace<'_> {
    fn drop(&mut self) {
        self.mark("returned");
    }
}
