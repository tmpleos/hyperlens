//! The threads running vCPUs 1 and up. vCPU 0 runs on the thread calling `Vm::resume`.
//!
//! Each thread waits at the gate until `resume` starts a shift that includes its vCPU, runs the
//! vCPU until it stops, reports why, and waits for the next shift. A vCPU that stops for a
//! reason of its own kicks the others in the shift, and `resume` waits for every report before
//! it returns, so no vCPU runs between `resume`s.
//!
//! A vCPU thread uses `KVM_RUN` only on its own vCPU, so KVM never has to move a vCPU between
//! threads. Other ioctls on it, such as reading registers, come from the thread calling
//! `resume`, while the vCPU waits at the gate.

use std::io::{self, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;

use super::debug::{install_kick_handler, kick_thread, set_kick_target};
use super::{Bus, Event, Result, Stop, Vcpu, locked, run_vcpu};

/// Why a vCPU stopped: its index and the event, or the error that stopped it.
pub(super) type Report = (usize, Result<Stop>);

/// Which vCPUs run, numbered so a thread can tell a new shift from the one it just finished.
struct Shift {
    number: u64,
    running: Vec<bool>,
    /// From `release` until `resume` has every report: whether a kick now can reach this shift.
    active: bool,
    quit: bool,
}

pub(super) struct Gate {
    shift: Mutex<Shift>,
    wake: Condvar,
    /// The thread running each vCPU, to kick it; vCPU 0's is whoever called `resume` last.
    /// Emptied before the threads end, since signalling a thread that has exited is undefined.
    threads: Mutex<Vec<libc::pthread_t>>,
    /// The latest shift asked to stop. A kick can reach a vCPU thread after it stopped, and
    /// then its next `KVM_RUN` returns at once; this tells that stale kick from a real one.
    /// Only changed with `shift` locked, so no shift can start between choosing and asking.
    stop: AtomicU64,
}

impl Gate {
    /// Asks the current shift to stop, before its vCPUs are kicked; between shifts, the next
    /// one. A kick between shifts must still stop something: while single-stepping, the next
    /// shift may run only one of vCPUs 1 and up, which a kick for the shift that ended lets
    /// run on, and if it halts, nothing else ever stops it.
    fn ask_stop(&self) {
        let shift = locked(&self.shift);
        let number = if shift.active { shift.number } else { shift.number + 1 };
        self.stop.fetch_max(number, Ordering::SeqCst);
    }

    /// Whether a kick that stopped a vCPU of `shift` was meant for it.
    fn stop_asked(&self, shift: u64) -> bool {
        self.stop.load(Ordering::SeqCst) >= shift
    }

    /// Kicks every vCPU in `running` but `except`.
    fn kick(&self, running: &[bool], except: usize) {
        self.ask_stop();
        let threads = locked(&self.threads);
        for (cpu, &thread) in threads.iter().enumerate() {
            if cpu != except && running.get(cpu) == Some(&true) {
                // SAFETY: a thread listed here is alive: the vCPU threads are removed before
                // they end, and vCPU 0's runs `resume`, which waits for every vCPU in the shift
                // to stop kicking (by reporting) before it returns.
                unsafe { kick_thread(thread) };
            }
        }
    }

    /// Stops vCPUs 1 and up that run in the current shift, or between shifts, those the next one
    /// starts. Each reports `Interrupted`, which kicks nobody, so vCPU 0 must be kicked after
    /// this, or it runs on alone.
    pub(super) fn kick_crew(&self) {
        self.ask_stop();
        let threads = locked(&self.threads);
        for &thread in threads.iter().skip(1) {
            // SAFETY: as in `kick`; vCPU 0's thread isn't touched.
            unsafe { kick_thread(thread) };
        }
    }
}

pub(super) struct Crew {
    gate: Arc<Gate>,
    threads: Vec<JoinHandle<()>>,
    reports: Receiver<Report>,
}

impl Crew {
    /// Starts a thread for each of `vcpus`, which are vCPUs 1 and up, waiting for a shift.
    pub(super) fn start<W: Write + Send + 'static>(
        vcpus: &[Arc<Mutex<Vcpu>>],
        bus: &Arc<Bus<W>>,
    ) -> io::Result<Self> {
        install_kick_handler();
        let cpus = vcpus.len() + 1;
        let gate = Arc::new(Gate {
            shift: Mutex::new(Shift {
                number: 0,
                running: vec![false; cpus],
                active: false,
                quit: false,
            }),
            wake: Condvar::new(),
            // SAFETY: pthread_self has no preconditions.
            threads: Mutex::new(vec![unsafe { libc::pthread_self() }]),
            stop: AtomicU64::new(0),
        });
        let (tx, reports) = mpsc::channel();
        let (started_tx, started) = mpsc::channel();
        let mut crew = Self { gate: gate.clone(), threads: Vec::new(), reports };
        for (i, vcpu) in vcpus.iter().enumerate() {
            let (cpu, vcpu, bus, gate) = (i + 1, vcpu.clone(), bus.clone(), gate.clone());
            let (tx, started_tx) = (tx.clone(), started_tx.clone());
            let thread = std::thread::Builder::new()
                .name(format!("vcpu{cpu}"))
                .spawn(move || serve(cpu, &vcpu, &bus, &gate, &tx, &started_tx))?;
            crew.threads.push(thread);
            // Listed in order, so a thread's place in `threads` is its vCPU.
            let thread = started.recv().expect("a vCPU thread reports in before anything else");
            locked(&crew.gate.threads).push(thread);
        }
        Ok(crew)
    }

    /// Starts a shift for the vCPUs `running` says, but vCPU 0, which the caller runs itself.
    pub(super) fn release(&self, running: &[bool]) {
        // SAFETY: pthread_self has no preconditions.
        locked(&self.gate.threads)[0] = unsafe { libc::pthread_self() };
        let mut shift = locked(&self.gate.shift);
        shift.number += 1;
        shift.running = running.to_vec();
        shift.active = true;
        self.gate.wake.notify_all();
    }

    /// Ends the shift, once every vCPU in it has reported: kicks from now on are for the next.
    pub(super) fn end(&self) {
        locked(&self.gate.shift).active = false;
    }

    /// Stops every vCPU in `running` but `except`.
    pub(super) fn kick(&self, running: &[bool], except: usize) {
        self.gate.kick(running, except);
    }

    /// Waits for the next vCPU of the shift to stop.
    pub(super) fn report(&self) -> Report {
        self.reports.recv().expect("vCPU threads only end when the crew drops")
    }

    pub(super) fn gate(&self) -> Arc<Gate> {
        self.gate.clone()
    }
}

impl Drop for Crew {
    fn drop(&mut self) {
        // Every thread waits at the gate: `resume` doesn't return while any of them runs.
        locked(&self.gate.threads).clear();
        locked(&self.gate.shift).quit = true;
        self.gate.wake.notify_all();
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
    }
}

/// A vCPU thread: runs vCPU `cpu` for each shift it's in, until the crew drops.
fn serve<W: Write>(
    cpu: usize,
    vcpu: &Mutex<Vcpu>,
    bus: &Bus<W>,
    gate: &Gate,
    reports: &Sender<Report>,
    started: &Sender<libc::pthread_t>,
) {
    set_kick_target(locked(vcpu).fd.get_kvm_run());
    // SAFETY: pthread_self has no preconditions.
    let _ = started.send(unsafe { libc::pthread_self() });
    let mut seen = 0;
    loop {
        let running = {
            let mut shift = locked(&gate.shift);
            loop {
                if shift.quit {
                    set_kick_target(std::ptr::null_mut());
                    return;
                }
                if shift.number != seen {
                    seen = shift.number;
                    if shift.running[cpu] {
                        break shift.running.clone();
                    }
                }
                shift = gate.wake.wait(shift).unwrap_or_else(|e| e.into_inner());
            }
        };
        let result = loop {
            let result = run_vcpu(&mut locked(vcpu), bus);
            // A kick left over from an earlier shift: this one goes on.
            if matches!(result, Ok(Stop::Event(Event::Interrupted))) && !gate.stop_asked(seen) {
                continue;
            }
            break result;
        };
        if !matches!(result, Ok(Stop::Event(Event::Interrupted))) {
            gate.kick(&running, cpu);
        }
        if reports.send((cpu, result)).is_err() {
            return;
        }
    }
}
