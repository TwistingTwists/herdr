//! Per-PTY OSC 7577 records. Only the selected command goes into session.json.
//! The token and replay window belong to the live PTY.
mod protocol;

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Command {
    uid: u32,
    pub argv: Vec<String>,
    pub cwd: Option<PathBuf>,
}

impl Command {
    pub fn can_restore(&self, user: Option<u32>) -> bool {
        Some(self.uid) == user
            && protocol::valid_argv(&self.argv)
            && self
                .cwd
                .as_ref()
                .is_none_or(|dir| dir.is_absolute() && dir.is_dir())
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Owner {
    pub pid: u32,
    pub start: u64,
    pub uid: u32,
}

#[derive(Clone, Serialize, Deserialize)]
struct Record {
    owner: Owner,
    command: Command,
}

/// Sent only through the authenticated, private socket on live handoff.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct State {
    token: String,
    uid: u32,
    times: HashMap<u32, u64>,
    record: Option<Record>,
    #[serde(skip)]
    monitoring: bool,
}

impl std::fmt::Debug for State {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ProgramResume([private])")
    }
}

impl State {
    pub fn new(uid: u32, token: String) -> Self {
        Self {
            uid,
            token,
            times: HashMap::new(),
            record: None,
            monitoring: false,
        }
    }

    #[cfg(unix)]
    pub fn belongs_to(&self, user: Option<u32>) -> bool {
        Some(self.uid) == user
    }

    pub fn command(&self) -> Option<&Command> {
        self.record.as_ref().map(|r| &r.command)
    }

    pub fn start_monitor(&mut self) -> bool {
        self.record.is_some() && !std::mem::replace(&mut self.monitoring, true)
    }

    pub fn monitored_owner(&mut self) -> Option<Owner> {
        self.monitoring = self.record.is_some();
        self.record.as_ref().map(|r| r.owner)
    }

    pub fn expire(&mut self) {
        self.record = None;
        self.monitoring = false;
    }

    pub fn accept(
        &mut self,
        payload: &[u8],
        now: u64,
        start: impl FnOnce(u32, u32) -> Option<u64>,
        cwd: impl FnOnce(u32) -> Option<PathBuf>,
    ) -> bool {
        let Some(report) = protocol::authenticate(payload, &self.token, now) else {
            return false;
        };
        let pid = report.pid;
        if self.times.get(&pid).is_some_and(|last| *last > report.time) {
            return false;
        }
        self.times
            .retain(|_, t| now.saturating_sub(*t) <= protocol::WINDOW);
        let owns_record = self.record.as_ref().is_some_and(|r| r.owner.pid == pid);
        // Accept a clear even if the reporting helper has already exited.
        // Keep the time after clearing to prevent an older report re-arming it.
        let start = start(pid, self.uid);
        if start.is_some() || owns_record || self.times.contains_key(&pid) {
            self.times.insert(pid, report.time);
        }
        let (Some(start), Some(request)) = (start, report.command) else {
            return owns_record && self.record.take().is_some();
        };
        let command = Command {
            uid: self.uid,
            argv: request.argv,
            cwd: request
                .cwd
                .or_else(|| cwd(pid).filter(|dir| dir.is_absolute() && dir.to_str().is_some())),
        };
        let owner = Owner {
            pid,
            start,
            uid: self.uid,
        };
        if self
            .record
            .as_ref()
            .is_some_and(|record| record.command == command && record.owner == owner)
        {
            return false;
        }
        self.record = Some(Record { owner, command });
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    const TOKEN: &str = "dummy-token-replace-me";

    fn report(state: &mut State, pid: u32, time: u64, fields: &str) -> bool {
        let body = format!("time={time}:pid={pid}:{fields}");
        let digest = Sha256::digest(format!("{body}:{TOKEN}"));
        let payload = format!("{body}:mac={digest:x}");
        // Simulate a PTY with one owner. Process 8 belongs to another pane.
        state.accept(
            payload.as_bytes(),
            100,
            |owner, uid| (owner == 7 && uid == 3).then_some(42),
            |_| Some(std::env::temp_dir()),
        )
    }

    #[test]
    fn program_resume_keeps_owner_and_high_water_mark_across_clear() {
        let mut state = State::new(3, TOKEN.into());
        assert!(report(&mut state, 7, 99, "argv=YQ"));
        assert!(!report(&mut state, 8, 100, "argv=Yg"));
        assert!(!report(&mut state, 8, 100, "clear=1"));
        assert!(!report(&mut state, 7, 98, "clear=1"));
        assert!(!report(&mut state, 7, 161, "clear=1"));
        assert_eq!(state.command().unwrap().argv, ["a"]);
        assert!(report(&mut state, 7, 100, "clear=1"));
        assert!(!report(&mut state, 7, 99, "argv=Yg"));
        assert!(state.command().is_none());
        assert!(report(&mut state, 7, 100, "argv=Yw"));
        assert_eq!(state.command().unwrap().argv, ["c"]);
        assert!(report(&mut state, 7, 101, "argv=YQ:need=unknown"));
        assert!(state.command().is_none());
    }

    #[test]
    fn program_resume_does_not_persist_token_or_restart_under_another_user() {
        let mut state = State::new(3, TOKEN.into());
        assert!(report(&mut state, 7, 100, "argv=YQ"));
        let command = state.command().unwrap();
        assert!(!serde_json::to_string(command).unwrap().contains(TOKEN));
        assert!(!format!("{state:?}").contains(TOKEN));
        assert_eq!(command.cwd, Some(std::env::temp_dir()));
        assert!(command.can_restore(Some(3)));
        assert!(!command.can_restore(Some(4)));
        assert!(!command.can_restore(None));
        assert!(state.start_monitor());
        assert!(!state.start_monitor());
        assert_eq!(state.monitored_owner().unwrap().start, 42);
        state.expire();
        assert!(state.command().is_none());
        assert!(state.monitored_owner().is_none());
    }

    #[cfg(unix)]
    #[test]
    fn program_resume_handoff_keeps_authentication_and_replay_window() {
        let mut state = State::new(3, TOKEN.into());
        assert!(report(&mut state, 7, 100, "argv=YQ:cwd=L3RtcA=="));
        assert!(state.start_monitor());
        let mut imported: State =
            serde_json::from_slice(&serde_json::to_vec(&state).unwrap()).unwrap();
        assert!(imported.belongs_to(Some(3)));
        assert!(imported.start_monitor());
        assert!(!report(&mut imported, 7, 99, "clear=1"));
        assert_eq!(imported.command().unwrap().cwd, Some("/tmp".into()));
        assert!(report(&mut imported, 7, 100, "clear=1"));
        assert!(imported.command().is_none());
    }
}
