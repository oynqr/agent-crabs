use std::time::{Duration, Instant};

use crate::prompt::protocol::{KeyDescription, Prompt, Purpose, TicketUse};
use crate::requester::Requester;

pub(crate) const UPDATE_INTERVAL: Duration = Duration::from_secs(10);
pub(crate) const QUIET_PERIOD: Duration = Duration::from_secs(60);
pub(crate) const MAXIMUM_GROUP_AGE: Duration = Duration::from_secs(300);
pub const MAXIMUM_GROUPS: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Notice {
    TicketUsed(Box<TicketUse>),
    DeviceMissing(Box<Prompt>),
    Queued(Box<Prompt>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    TicketUsed,
    DeviceMissing,
    Queued,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Topic {
    kind: Kind,
    fingerprint: String,
    uid: u32,
    terminal: Option<String>,
    program: String,
    purpose: Purpose,
}

impl Notice {
    fn parts(&self) -> (Kind, &KeyDescription, &Requester, &Purpose) {
        match self {
            Self::TicketUsed(ticket) => (
                Kind::TicketUsed,
                &ticket.key,
                &ticket.requester,
                &ticket.purpose,
            ),
            Self::DeviceMissing(prompt) => (
                Kind::DeviceMissing,
                &prompt.key,
                &prompt.requester,
                &prompt.purpose,
            ),
            Self::Queued(prompt) => (
                Kind::Queued,
                &prompt.key,
                &prompt.requester,
                &prompt.purpose,
            ),
        }
    }

    fn topic(&self) -> Topic {
        let (kind, key, requester, purpose) = self.parts();
        Topic {
            kind,
            fingerprint: key.fingerprint.clone(),
            uid: requester.uid,
            terminal: requester.tty.clone(),
            program: requester.comm.clone(),
            purpose: purpose.clone(),
        }
    }
}

pub type NotificationId = u32;

pub trait Show: FnMut(&Notice, u32, Option<NotificationId>) -> Option<NotificationId> {}

impl<F> Show for F where F: FnMut(&Notice, u32, Option<NotificationId>) -> Option<NotificationId> {}

struct Group {
    topic: Topic,
    latest: Notice,
    count: u32,
    shown_count: u32,
    notification: Option<NotificationId>,
    started_at: Instant,
    shown_at: Instant,
    used_at: Instant,
}

impl Group {
    const fn has_update(&self) -> bool {
        self.shown_count < self.count
    }

    fn update_due(&self) -> Instant {
        self.shown_at + UPDATE_INTERVAL
    }

    fn quiet_since(&self) -> Instant {
        self.used_at + QUIET_PERIOD
    }

    fn too_old(&self, now: Instant) -> bool {
        now >= self.started_at + MAXIMUM_GROUP_AGE
    }

    fn show(&mut self, now: Instant, shown: &mut impl Show) {
        if let Some(id) = shown(&self.latest, self.count, self.notification) {
            self.notification = Some(id);
        }
        self.shown_count = self.count;
        self.shown_at = now;
    }

    fn end(mut self, now: Instant, shown: &mut impl Show) {
        if self.has_update() {
            self.show(now, shown);
        }
    }
}

#[derive(Default)]
pub struct Coalescer {
    groups: Vec<Group>,
}

impl Coalescer {
    pub fn receive(&mut self, notice: Notice, now: Instant, shown: &mut impl Show) {
        self.tick(now, shown);
        let topic = notice.topic();
        if let Some(index) = self.groups.iter().position(|group| group.topic == topic) {
            if self.groups[index].too_old(now) {
                self.groups.remove(index).end(now, shown);
            } else {
                let group = &mut self.groups[index];
                group.latest = notice;
                group.count = group.count.saturating_add(1);
                group.used_at = now;
                if now >= group.update_due() {
                    group.show(now, shown);
                }
                return;
            }
        }
        if self.groups.len() >= MAXIMUM_GROUPS
            && let Some(oldest) =
                (0..self.groups.len()).min_by_key(|&index| self.groups[index].used_at)
        {
            self.groups.remove(oldest).end(now, shown);
        }
        let mut group = Group {
            topic,
            latest: notice,
            count: 1,
            shown_count: 0,
            notification: None,
            started_at: now,
            shown_at: now,
            used_at: now,
        };
        group.show(now, shown);
        self.groups.push(group);
    }

    pub(crate) fn tick(&mut self, now: Instant, shown: &mut impl Show) {
        for group in &mut self.groups {
            if group.has_update() && now >= group.update_due() {
                group.show(now, shown);
            }
        }
        self.groups
            .retain(|group| group.has_update() || now < group.quiet_since());
    }

    pub(crate) fn next_deadline(&self) -> Option<Instant> {
        self.groups
            .iter()
            .map(|group| {
                if group.has_update() {
                    group.update_due()
                } else {
                    group.quiet_since()
                }
            })
            .min()
    }

    pub fn finish(&mut self, now: Instant, shown: &mut impl Show) {
        for group in self.groups.drain(..) {
            group.end(now, shown);
        }
    }
}
