//! Connect the PTY reader and the process lifecycle to OSC 7577 state.
use crate::events::AppEvent;
use crate::platform::program_resume as platform;
use crate::program_resume::{Command, State};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::runtime::Handle;
use tokio::sync::mpsc;

static ENABLED: AtomicBool = AtomicBool::new(false);

pub(crate) fn set_enabled(enabled: bool) {
    ENABLED.store(enabled, Ordering::Relaxed);
}

#[derive(Default, Clone)]
pub(super) struct Runtime(Option<Arc<Mutex<State>>>);

impl Runtime {
    pub fn prepare(cmd: &mut portable_pty::CommandBuilder) -> Self {
        Self::prepare_with_policy(cmd, ENABLED.load(Ordering::Relaxed))
    }

    fn prepare_with_policy(cmd: &mut portable_pty::CommandBuilder, enabled: bool) -> Self {
        // Even disabled panes must not inherit the outer terminal's token.
        cmd.env_remove("OSC7577_TOKEN");
        if !enabled {
            return Self::default();
        }
        let Some(uid) = platform::user() else {
            return Self::default();
        };
        let Some(token) = platform::token() else {
            return Self::default();
        };
        cmd.env("OSC7577_TOKEN", &token);
        Self(Some(Arc::new(Mutex::new(State::new(uid, token)))))
    }

    pub fn command(&self) -> Option<Command> {
        self.0.as_ref()?.lock().ok()?.command().cloned()
    }

    #[cfg(unix)]
    pub fn handoff(&self) -> Option<State> {
        Some(self.0.as_ref()?.lock().ok()?.clone())
    }

    #[cfg(unix)]
    pub fn import(state: Option<State>, shell: u32, events: &mpsc::Sender<AppEvent>) -> Self {
        let Some(mut state) =
            state.filter(|s| ENABLED.load(Ordering::Relaxed) && s.belongs_to(platform::user()))
        else {
            return Self::default();
        };
        let watch = state.start_monitor();
        let shared = Arc::new(Mutex::new(state));
        if watch {
            monitor(&shared, shell, events.clone(), &Handle::current());
        }
        Self(Some(shared))
    }

    pub fn observe(
        &self,
        shell: u32,
        reports: Vec<Vec<u8>>,
        events: &mpsc::Sender<AppEvent>,
        rt: &Handle,
    ) {
        if reports.is_empty() {
            return;
        }
        let Some(shared) = &self.0 else { return };
        let Ok(now) = SystemTime::now().duration_since(UNIX_EPOCH) else {
            return;
        };
        let Ok(mut state) = shared.lock() else { return };
        let mut changed = false;
        for body in reports {
            changed |= state.accept(
                &body,
                now.as_secs(),
                |pid, uid| platform::owner_start(shell, pid, uid),
                crate::platform::process_cwd,
            );
        }
        if !changed {
            return;
        }
        if state.start_monitor() {
            monitor(shared, shell, events.clone(), rt);
        }
        drop(state);
        if let Err(mpsc::error::TrySendError::Full(event)) =
            events.try_send(AppEvent::ProgramResumeChanged)
        {
            let events = events.clone();
            rt.spawn(async move {
                let _ = events.send(event).await;
            });
        }
    }
}

// Only active records need a liveness check. Allow one full interval for
// shutdown signals to reach the owner shortly before the server itself.
fn monitor(shared: &Arc<Mutex<State>>, shell: u32, events: mpsc::Sender<AppEvent>, rt: &Handle) {
    let weak = Arc::downgrade(shared);
    rt.spawn(async move {
        let mut missing = None;
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            let Some(shared) = weak.upgrade() else { break };
            {
                let Ok(mut state) = shared.lock() else { break };
                let Some(owner) = state.monitored_owner() else {
                    break;
                };
                if platform::owner_start(shell, owner.pid, owner.uid) == Some(owner.start) {
                    missing = None;
                    continue;
                }
                if missing != Some(owner) {
                    missing = Some(owner);
                    continue;
                }
                state.expire();
            }
            let _ = events.send(AppEvent::ProgramResumeChanged).await;
            break;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn program_resume_never_inherits_or_reuses_a_token() {
        let mut cmd = portable_pty::CommandBuilder::new("shell");
        cmd.env("OSC7577_TOKEN", "outer");
        Runtime::prepare_with_policy(&mut cmd, false);
        assert!(cmd.get_env("OSC7577_TOKEN").is_none());
        cmd.env("OSC7577_TOKEN", "outer");
        Runtime::prepare_with_policy(&mut cmd, true);
        if platform::user().is_none() {
            assert!(cmd.get_env("OSC7577_TOKEN").is_none());
            return;
        }
        let first = cmd.get_env("OSC7577_TOKEN").unwrap().to_owned();
        assert!((22..=64).contains(&first.len()));
        Runtime::prepare_with_policy(&mut cmd, true);
        assert!(cmd.get_env("OSC7577_TOKEN").unwrap() != first);
    }
}
