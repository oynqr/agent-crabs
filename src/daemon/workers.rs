use std::collections::VecDeque;
use std::io;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::Duration;

pub(crate) type Job = Box<dyn FnOnce() + Send>;

#[derive(Default)]
struct State {
    waiting: usize,
    queue: VecDeque<Job>,
}

pub(crate) struct Workers {
    name: &'static str,
    maximum_waiting: usize,
    idle_timeout: Duration,
    state: Mutex<State>,
    wake: Condvar,
}

impl Workers {
    pub fn new(name: &'static str, maximum_waiting: usize, idle_timeout: Duration) -> Arc<Self> {
        Arc::new(Self {
            name,
            maximum_waiting,
            idle_timeout,
            state: Mutex::default(),
            wake: Condvar::new(),
        })
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn execute(self: &Arc<Self>, job: Job) -> io::Result<()> {
        {
            let mut state = self.state();
            if state.waiting > state.queue.len() {
                state.queue.push_back(job);
                drop(state);
                self.wake.notify_one();
                return Ok(());
            }
        }
        let workers = Arc::clone(self);
        thread::Builder::new()
            .name(self.name.into())
            .spawn(move || workers.work(job))
            .map(drop)
    }

    #[cfg(test)]
    pub(crate) fn waiting(&self) -> usize {
        let state = self.state();
        state.waiting - state.queue.len()
    }

    fn work(&self, first: Job) {
        let mut job = first;
        loop {
            job();
            let mut state = self.state();
            if state.waiting >= self.maximum_waiting {
                return;
            }
            state.waiting += 1;
            let (mut state, _) = self
                .wake
                .wait_timeout_while(state, self.idle_timeout, |state| state.queue.is_empty())
                .unwrap_or_else(PoisonError::into_inner);
            state.waiting -= 1;
            match state.queue.pop_front() {
                Some(next) => job = next,
                None => return,
            }
        }
    }
}
