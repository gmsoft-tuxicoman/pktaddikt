use crate::timer::{TimerManager, TimerId, TimerCb};
use crate::packet::PktTime;

use std::sync::{Arc, Weak, Mutex};
use std::any::Any;
use tracing::{debug, trace};
use std::time::Duration;
use std::sync::atomic::{AtomicU64, Ordering};
use serde::Serialize;
use std::collections::HashMap;
use std::mem;



pub type ConntrackRef = Arc<Mutex<Conntrack>>;
pub type ConntrackWeakRef = Weak<Mutex<Conntrack>>;
pub type ConntrackTimerCb = Arc<dyn Fn(ConntrackRef) + Send + Sync>;

#[derive(Debug, Copy, Clone, PartialEq, Eq, Serialize)]
#[repr(usize)]
pub enum ConntrackDirection {
    Forward,
    Reverse
}

impl ConntrackDirection {

    pub fn opposite(&self) -> Self {
        match self {
            ConntrackDirection::Forward => ConntrackDirection::Reverse,
            ConntrackDirection::Reverse => ConntrackDirection::Forward
        }
    }
}

pub trait ConntrackKey {
    fn key(&self) -> u64;
    fn is_both_dir(&self) -> bool;
    fn fwd_eq(&self, other: &Self) -> bool;
    fn rev_eq(&self, other: &Self) -> bool;
    fn swap(&mut self);
}

#[derive(Copy, Clone, PartialEq, Eq, Hash)]
pub struct ConntrackKeyBidir<T> {
    pub a: T,
    pub b: T,
}

impl<T> ConntrackKey for ConntrackKeyBidir<T>
    where T: Copy + PartialEq + Into<u64>
{

    /// Calculate the reversible hash key
    fn key(&self) -> u64 {
        // FIXME: This hash algo is wayy too simple
        self.a.into().overflowing_mul(self.b.into()).0
    }

    /// Check if it's not possible to know if the key matched in a specific direction
    fn is_both_dir(&self) -> bool {
        self.a == self.b
    }

    /// Match the key in the forward direction
    fn fwd_eq(&self, other: &Self) -> bool {
        self == other
    }

    /// Match the key in the reverse direction
    fn rev_eq(&self, other: &Self) -> bool {
        self.a == other.b && self.b == other.a
    }

    fn swap(&mut self) {
        mem::swap(&mut self.a, &mut self.b);
    }
}

pub type ConntrackData = Box<dyn Any + Send + Sync>;

type ConntrackId = u64;

pub struct Conntrack {
    data: Option<ConntrackData>,
    children: Vec<ConntrackRef>,
    cleanup_cb: TimerCb,
    timer: Option<TimerId>,
}

type ConntrackList<K> = Vec<ConntrackEntry<K>>;

struct ConntrackEntry<K: ConntrackKey> {
    key: K,
    parent: Option<ConntrackRef>,
    ce: ConntrackRef,
    id: ConntrackId,
}

pub struct ConntrackTable<K: ConntrackKey> {
    entries: Arc<Vec<Mutex<ConntrackList<K>>>>,
    next_id: AtomicU64,
}

pub struct ConntrackTableUnique {
    entries: Arc<Mutex<HashMap<usize, ConntrackRef>>>
}

impl ConntrackTableUnique {

    pub fn new() -> Self {
        Self {
            entries: Arc::new(Mutex::new(HashMap::new()))
        }
    }

    pub fn get(&self, parent: (ConntrackWeakRef, ConntrackDirection)) -> (ConntrackRef, ConntrackDirection) {

        let mut entries_locked = self.entries.lock().unwrap();
        let key = parent.0.as_ptr() as usize;
        let ce = entries_locked.entry(key).or_insert_with(|| {

            let entries = self.entries.clone();
            let cleanup_cb = Arc::new(move || {
                    ConntrackTableUnique::remove(entries.clone(), key);
            });
            Conntrack::new(cleanup_cb)
        });

        (ce.clone(), parent.1)
    }

    fn remove(entries: Arc<Mutex<HashMap<usize, ConntrackRef>>>, key: usize) {
        let mut entries = entries.lock().unwrap();
        entries.remove(&key);
    }

}

pub struct ConntrackTimer {
    timer: TimerId,
}

impl Conntrack {

    pub fn new(cleanup_cb: TimerCb) -> ConntrackRef
    {
        Arc::new(Mutex::new(
        Conntrack {
            data: None,
            children: Vec::new(),
            cleanup_cb: cleanup_cb,
            timer: None,
        }))

    }

    pub fn get_or_insert_with<F>(&mut self, f: F) -> &mut ConntrackData
    where
        F: FnOnce() -> ConntrackData,
    {
        self.data.get_or_insert_with(f)
    }

    pub fn data(&self) -> Option<&ConntrackData> {
        self.data.as_ref()
    }

    pub fn has_children(&self) -> bool {
        self.children.len() > 0
    }

    pub fn set_timeout(&mut self, duration: Duration, now: PktTime) {

        if duration.is_zero() {
            if self.timer.is_some() {
                TimerManager::destroy(self.timer.take().unwrap());
            }
        } else {
            match self.timer {
                Some(timer) => { TimerManager::requeue(timer, duration, now); },
                None => self.timer = Some(TimerManager::queue_new(duration, now, self.cleanup_cb.clone()))
            }

        }
    }

}

impl Drop for Conntrack {

    fn drop(&mut self) {
        trace!("Conntrack {:p} dropped", self);
        if self.timer.is_some() {
            TimerManager::destroy(self.timer.unwrap());
        }
    }

}


impl<K: ConntrackKey + Send + 'static> ConntrackTable<K> {

    pub fn new(size: usize) -> Self {

        let mut entries = Vec::with_capacity(size);

        for _ in 0..size {
            entries.push(Mutex::new(ConntrackList::new()));
        }

        Self { entries: Arc::new(entries), next_id: AtomicU64::new(1) }
    }

    //#[tracing::instrument(skip(self))]
    pub fn get(&self, mut key: K, parent: Option<(ConntrackWeakRef, ConntrackDirection)>) -> (ConntrackRef, ConntrackDirection) {

        // Calculate the key and try to find it in the array
        let ct_index = self.index(&key);

        trace!("Searching for conntrack with key {} and parent {:?}", key.key(), parent);

        let mut ct_list = self.entries[ct_index].lock().unwrap();

        let mut found: Option<&mut ConntrackEntry<K>> = None;

        let mut direction = parent.as_ref().map_or(ConntrackDirection::Forward, |(_, d)| *d);

        for ct_entry in ct_list.iter_mut() { // Try to find the exact conntrack in the ConntrackList

            if let Some((ref parent_weak, _)) = parent { // If we were provided a parent
                if let Some(ct_parent) = &ct_entry.parent { // Check the parent of the conntrack entry
                    trace!("Comparing ct_entry {:p} with parent {:p}", Arc::as_ptr(&ct_parent), Weak::as_ptr(&parent_weak));
                    // Make sure the parent is the same
                    if Arc::as_ptr(&ct_parent) != Weak::as_ptr(&parent_weak) {
                        trace!("Parent did not match");
                        continue;
                    }
                } else {
                    // We need a conntrack with a parent
                    continue;
                }
            } else {
                if ct_entry.parent.is_some() {
                    // We need a conntrack without parent
                    continue;
                }

            };

            if ct_entry.key.fwd_eq(&key) {
                // Conntrack found, forward direction
                if !ct_entry.key.is_both_dir() { // If conntrack is both dir, use parent's direction
                    direction = ConntrackDirection::Forward;
                }
                trace!("Conntrack found in {:?} direction", direction);
                found = Some(ct_entry);
                break;
            } else if ct_entry.key.rev_eq(&key) {
                // Conntrack found, reverse direction
                trace!("Conntrack found in reverse direction");
                found = Some(ct_entry);
                direction = ConntrackDirection::Reverse;
                break;
            };


        }

        if let Some(entry) = found {
            return (entry.ce.clone(), direction);
        }

        // Not found, create and add to the ConntrackList

        let parent_strong = parent.map(|(p, _)| p.upgrade().unwrap());
        let next_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let entries_weak = Arc::downgrade(&self.entries);
        let cleanup_cb = Arc::new(move ||
            if let Some(entries) = entries_weak.upgrade() {
                ConntrackTable::remove(entries, ct_index, next_id, true);
            }
        );
        let ce = Conntrack::new(cleanup_cb);
        if parent_strong.is_some() {
            parent_strong.as_ref().unwrap().lock().unwrap().children.push(ce.clone());
        }

        if direction == ConntrackDirection::Reverse {
            // Parent's direction is reverse, match the direction
            key.swap();
        }

        let ct_entry = ConntrackEntry {
            key: key,
            parent: parent_strong,
            ce: ce.clone(),
            id: next_id,
        };
        trace!("Created new conntrack {:p}", Arc::as_ptr(&ct_entry.ce));
        ct_list.push(ct_entry);


        (ce, direction)
    }

    fn index(&self, key: &K) -> usize {
        let hash_key = key.key();
        (((hash_key >> 32) as u32 ^ hash_key as u32)) as usize % self.entries.capacity()
    }

    // Replace a conntrack with a new one, when its key is reused by a new connection.
    // The caller must not hold the conntrack lock.
    pub fn replace(&self, key: K, parent: Option<(ConntrackWeakRef, ConntrackDirection)>, ce: &ConntrackRef) -> (ConntrackRef, ConntrackDirection) {

        let ct_index = self.index(&key);
        let id = self.entries[ct_index].lock().unwrap().iter().find(|ct| Arc::ptr_eq(&ct.ce, ce)).map(|ct| ct.id);
        if let Some(id) = id {
            // Keep the parent, the new conntrack will be its child
            ConntrackTable::remove(self.entries.clone(), ct_index, id, false);
        }

        self.get(key, parent)
    }

    fn remove(entries: Arc<Vec<Mutex<ConntrackList<K>>>>, ct_index: usize, id: ConntrackId, cleanup_parent: bool) {

        let ct_entry;
        {
            let mut ct_list = entries[ct_index].lock().unwrap();

            let pos = match ct_list.iter().position(|ct| ct.id == id) {
                Some(p) => p,
                None => return
            };

            ct_entry = ct_list.remove(pos);
        }

        let mut parent_cleanup: Option<TimerCb> = None;
        if let Some(parent) = ct_entry.parent {
            let mut parent_locked = parent.lock().unwrap();
            if let Some(pos) = parent_locked.children.iter().position(|item| Arc::ptr_eq(item, &ct_entry.ce)) {
                parent_locked.children.swap_remove(pos);
                trace!("Child removed from parent children list");
            } else {
                debug!("Child not found in parent children");
            }

            if cleanup_parent && parent_locked.children.len() == 0 {
               parent_cleanup = Some(parent_locked.cleanup_cb.clone());
            }

        }

        // Cleanup when parent isn't locked
        if let Some(cleanup_cb) = parent_cleanup {
            cleanup_cb();
        }

        let children_cleanup: Vec<TimerCb>  = {
            ct_entry.ce.lock().unwrap().children.iter().map(
                |child| child.lock().unwrap().cleanup_cb.clone())
            .collect()
        };

        for cleanup_cb in children_cleanup {
            cleanup_cb();
        }


    }

    pub fn purge(&self) {

        for ct_list in self.entries.iter() {
            ct_list.lock().unwrap().clear();
        }

    }
}


impl ConntrackTimer {

    pub fn new(ce: &ConntrackRef, duration: Duration, now: PktTime, action: ConntrackTimerCb) -> Self {


        let ce_weak = Arc::downgrade(ce);
        ConntrackTimer {
            timer: TimerManager::queue_new(duration, now, Arc::new(move || ConntrackTimer::process(ce_weak.clone(), action.clone())))
        }

    }

    pub fn requeue(&self, duration: Duration, now: PktTime) {
        TimerManager::requeue(self.timer, duration, now);
    }

    fn process(ce_weak: ConntrackWeakRef, action: ConntrackTimerCb) {

        let ce = Weak::upgrade(&ce_weak);
        if ce.is_none() {
            return
        }
        action(ce.unwrap());
    }
}

impl Drop for ConntrackTimer {

    fn drop(&mut self) {
        TimerManager::destroy(self.timer);
    }

}


#[cfg(test)]
mod tests {

    use super::*;
    use tracing_test::traced_test;


    type ConntrackKeyTest = ConntrackKeyBidir<u32>;

    fn ct_len<K: ConntrackKey>(ct: &ConntrackTable<K>) -> usize {
        let mut count = 0;

        for entry in ct.entries.iter() {
            count = count + entry.lock().unwrap().len();
        }
        count
    }

    static CT_TEST_SIZE :usize = 16;

    #[test]
    #[traced_test]
    fn add_remove() {

        let ct_key = ConntrackKeyTest{ a: 1, b: 2};
        let ct = ConntrackTable::new(CT_TEST_SIZE);
        let (ce, _) = ct.get(ct_key, None);
        assert_eq!(ct_len(&ct), 1);

        // Cannot call cleanup_cb while locked
        let cleanup_cb = ce.lock().unwrap().cleanup_cb.clone();

        cleanup_cb();

        assert_eq!(ct_len(&ct), 0);
    }


    #[test]
    #[traced_test]
    fn add_child_remove_parent() {

        // Use the same ct_key for parent and child to make sure it creates different conntracks
        let ct_key = ConntrackKeyTest{ a: 1, b: 2};

        let ct = ConntrackTable::new(CT_TEST_SIZE);

        let (parent, dir) = ct.get(ct_key, None);
        ct.get(ct_key, Some((Arc::downgrade(&parent), dir)));
        assert_eq!(ct_len(&ct), 2);

        // Cannot call cleanup_cb while locked
        let cleanup_cb = parent.lock().unwrap().cleanup_cb.clone();

        cleanup_cb();
        assert_eq!(ct_len(&ct), 0);

    }

    #[test]
    #[traced_test]
    fn match_fwd_rev() {

        let ct_key_fwd = ConntrackKeyTest{ a: 1, b: 2};
        let ct_key_rev = ConntrackKeyTest{ a: 2, b: 1};

        let ct = ConntrackTable::new(CT_TEST_SIZE);

        let (ce_fwd, _) = ct.get(ct_key_fwd, None);
        assert_eq!(ct_len(&ct), 1);
        let (ce_rev, _) = ct.get(ct_key_rev, None);
        assert_eq!(ct_len(&ct), 1);

        assert_eq!(Arc::as_ptr(&ce_fwd), Arc::as_ptr(&ce_rev));

    }

    #[test]
    #[traced_test]
    fn purge() {

        let ct = ConntrackTable::new(CT_TEST_SIZE);
        let ct_key1 = ConntrackKeyTest{ a: 1, b: 2};
        let ct_key2 = ConntrackKeyTest{ a: 2, b: 3};
        let ct_key3 = ConntrackKeyTest{ a: 3, b: 4};

        ct.get(ct_key1, None);
        ct.get(ct_key2, None);
        ct.get(ct_key3, None);
        assert_eq!(ct_len(&ct), 3);
        ct.purge();
        assert_eq!(ct_len(&ct), 0);
    }

    #[test]
    #[traced_test]
    fn replace() {

        let ct_key = ConntrackKeyTest{ a: 1, b: 2};

        let ct = ConntrackTable::new(CT_TEST_SIZE);

        let (parent, dir) = ct.get(ct_key, None);
        let parent_ce = Some((Arc::downgrade(&parent), dir));
        let (old, _) = ct.get(ct_key, parent_ce.clone());
        ct.get(ct_key, Some((Arc::downgrade(&old), dir))); // Child of the old conntrack
        assert_eq!(ct_len(&ct), 3);

        let (new, _) = ct.replace(ct_key, parent_ce.clone(), &old);
        assert!(!Arc::ptr_eq(&old, &new));
        assert_eq!(ct_len(&ct), 2); // Old conntrack and its child are gone, parent is kept

        let (found, _) = ct.get(ct_key, parent_ce);
        assert!(Arc::ptr_eq(&found, &new));
        assert_eq!(parent.lock().unwrap().children.len(), 1);
    }


}

