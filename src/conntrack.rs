use crate::timer::{TimerManager, TimerId, TimerCb};
use crate::packet::{PktTime, PktInfoStack};
use crate::base::UniqueId;

use std::sync::{Arc, Weak, Mutex};
use tracing::{debug, trace};
use std::time::Duration;
use std::sync::atomic::{AtomicU64, Ordering};
use serde::Serialize;
use std::collections::HashMap;
use std::mem;
use std::net::IpAddr;



// Conntrack with its protocol data, as handed out by the protocol's table
pub type ConntrackRefOf<D> = Arc<Mutex<Conntrack<Option<D>>>>;
// Type-erased conntrack, used to link conntracks across protocols
pub type ConntrackRef = Arc<Mutex<Conntrack<dyn ConntrackData>>>;
pub type ConntrackWeakRef = Weak<Mutex<Conntrack<dyn ConntrackData>>>;
pub type ConntrackTimerCb<D> = Arc<dyn Fn(ConntrackRefOf<D>) + Send + Sync>;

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

type ConntrackId = u64;

// Protocol data stored in a conntrack
pub trait ConntrackData: Send {
    // Connection info, only for protocols that carry a connection (TCP, UDP)
    fn flow(&mut self) -> Option<&mut ConntrackFlow> { None }
}

impl ConntrackData for () {}

impl<D: ConntrackData> ConntrackData for Option<D> {
    fn flow(&mut self) -> Option<&mut ConntrackFlow> {
        self.as_mut().and_then(|d| d.flow())
    }
}

// A connection between a client and a server
pub struct ConntrackFlow {
    pub conn_id: UniqueId,
    client_dir: ConntrackDirection,
    // Endpoints as seen by a packet in the forward direction
    fwd_src: (IpAddr, u16),
    fwd_dst: (IpAddr, u16),
}

impl ConntrackFlow {

    // Guess the client from the first packet: the lower port is the server,
    // with equal ports the sender is the client. Protocols can update it later.
    pub fn new(conn_id: UniqueId, infos: &PktInfoStack, dir: ConntrackDirection) -> Self {
        let conn_info = infos.get_conn_info();
        let src = (conn_info.src_host.unwrap(), conn_info.src_port.unwrap());
        let dst = (conn_info.dst_host.unwrap(), conn_info.dst_port.unwrap());
        let (fwd_src, fwd_dst) = match dir {
            ConntrackDirection::Forward => (src, dst),
            ConntrackDirection::Reverse => (dst, src),
        };
        let client_dir = match src.1 < dst.1 {
            true => dir.opposite(),
            false => dir,
        };
        Self { conn_id, client_dir, fwd_src, fwd_dst }
    }

    pub fn client_dir(&self) -> ConntrackDirection {
        self.client_dir
    }

    pub fn set_client_dir(&mut self, dir: ConntrackDirection) {
        self.client_dir = dir;
    }

    // Endpoint sending the packets in the given direction
    pub fn endpoint(&self, dir: ConntrackDirection) -> (IpAddr, u16) {
        match dir {
            ConntrackDirection::Forward => self.fwd_src,
            ConntrackDirection::Reverse => self.fwd_dst,
        }
    }

    pub fn client(&self) -> (IpAddr, u16) {
        self.endpoint(self.client_dir)
    }

    pub fn server(&self) -> (IpAddr, u16) {
        self.endpoint(self.client_dir.opposite())
    }
}

// The protocol data must be the last field: this lets the compiler coerce
// Arc<Mutex<Conntrack<Option<D>>>> into Arc<Mutex<Conntrack<dyn ConntrackData>>> (the
// same unsizing used for Arc<T> -> Arc<dyn Trait>). The erased form is used to
// link conntracks of different protocols while still giving direct access to
// the non-generic fields. See https://doc.rust-lang.org/nomicon/exotic-sizes.html
pub struct Conntrack<D: ?Sized> {
    children: Vec<ConntrackRef>,
    cleanup_cb: TimerCb,
    timer: Option<TimerId>,
    data: D,
}

type ConntrackList<K, D> = Vec<ConntrackEntry<K, D>>;

struct ConntrackEntry<K: ConntrackKey, D> {
    key: K,
    parent: Option<ConntrackRef>,
    ce: ConntrackRefOf<D>,
    id: ConntrackId,
}

pub struct ConntrackTable<K: ConntrackKey, D> {
    entries: Arc<Vec<Mutex<ConntrackList<K, D>>>>,
    next_id: AtomicU64,
}

pub struct ConntrackTableUnique<D> {
    entries: Arc<Mutex<HashMap<usize, ConntrackRefOf<D>>>>
}

impl<D: ConntrackData + 'static> ConntrackTableUnique<D> {

    pub fn new() -> Self {
        Self {
            entries: Arc::new(Mutex::new(HashMap::new()))
        }
    }

    pub fn get(&self, parent: &ConntrackRef) -> ConntrackRefOf<D> {

        let mut entries_locked = self.entries.lock().unwrap();
        let key = Arc::as_ptr(parent) as *const () as usize;
        let ce = entries_locked.entry(key).or_insert_with(|| {

            let entries = self.entries.clone();
            let cleanup_cb = Arc::new(move || {
                    ConntrackTableUnique::remove(entries.clone(), key);
            });
            let ce = Conntrack::new(cleanup_cb);
            // The parent cleans up its unique child when it goes away
            parent.lock().unwrap().children.push(ce.clone() as ConntrackRef);
            ce
        });

        ce.clone()
    }

    fn remove(entries: Arc<Mutex<HashMap<usize, ConntrackRefOf<D>>>>, key: usize) {
        let mut entries = entries.lock().unwrap();
        entries.remove(&key);
    }

}

pub struct ConntrackTimer {
    timer: TimerId,
}

impl<D> Conntrack<Option<D>> {

    pub fn new(cleanup_cb: TimerCb) -> ConntrackRefOf<D>
    {
        Arc::new(Mutex::new(
        Conntrack {
            children: Vec::new(),
            cleanup_cb: cleanup_cb,
            timer: None,
            data: None,
        }))

    }

    pub fn get_or_insert_with<F>(&mut self, f: F) -> &mut D
    where
        F: FnOnce() -> D,
    {
        self.data.get_or_insert_with(f)
    }

    pub fn data(&self) -> Option<&D> {
        self.data.as_ref()
    }
}

impl<D: ConntrackData + ?Sized> Conntrack<D> {

    pub fn flow(&mut self) -> Option<&mut ConntrackFlow> {
        self.data.flow()
    }
}

impl<D: ?Sized> Conntrack<D> {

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

impl<D: ?Sized> Drop for Conntrack<D> {

    fn drop(&mut self) {
        trace!("Conntrack {:p} dropped", self);
        if self.timer.is_some() {
            TimerManager::destroy(self.timer.unwrap());
        }
    }

}


impl<K: ConntrackKey + Send + 'static, D: ConntrackData + 'static> ConntrackTable<K, D> {

    pub fn new(size: usize) -> Self {

        let mut entries = Vec::with_capacity(size);

        for _ in 0..size {
            entries.push(Mutex::new(ConntrackList::new()));
        }

        Self { entries: Arc::new(entries), next_id: AtomicU64::new(1) }
    }

    //#[tracing::instrument(skip(self))]
    pub fn get(&self, mut key: K, parent: Option<(ConntrackWeakRef, ConntrackDirection)>) -> (ConntrackRefOf<D>, ConntrackDirection) {

        // Calculate the key and try to find it in the array
        let ct_index = self.index(&key);

        trace!("Searching for conntrack with key {} and parent {:?}", key.key(), parent);

        let mut ct_list = self.entries[ct_index].lock().unwrap();

        let mut found: Option<&mut ConntrackEntry<K, D>> = None;

        let mut direction = parent.as_ref().map_or(ConntrackDirection::Forward, |(_, d)| *d);

        for ct_entry in ct_list.iter_mut() { // Try to find the exact conntrack in the ConntrackList

            if let Some((ref parent_weak, _)) = parent { // If we were provided a parent
                if let Some(ct_parent) = &ct_entry.parent { // Check the parent of the conntrack entry
                    trace!("Comparing ct_entry {:p} with parent {:p}", Arc::as_ptr(&ct_parent), Weak::as_ptr(&parent_weak));
                    // Make sure the parent is the same
                    if !std::ptr::addr_eq(Arc::as_ptr(&ct_parent), Weak::as_ptr(&parent_weak)) {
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
            parent_strong.as_ref().unwrap().lock().unwrap().children.push(ce.clone() as ConntrackRef);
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
    pub fn replace(&self, key: K, parent: Option<(ConntrackWeakRef, ConntrackDirection)>, ce: &ConntrackRefOf<D>) -> (ConntrackRefOf<D>, ConntrackDirection) {

        let ct_index = self.index(&key);
        let id = self.entries[ct_index].lock().unwrap().iter().find(|ct| Arc::ptr_eq(&ct.ce, ce)).map(|ct| ct.id);
        if let Some(id) = id {
            // Keep the parent, the new conntrack will be its child
            ConntrackTable::remove(self.entries.clone(), ct_index, id, false);
        }

        self.get(key, parent)
    }

    fn remove(entries: Arc<Vec<Mutex<ConntrackList<K, D>>>>, ct_index: usize, id: ConntrackId, cleanup_parent: bool) {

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
            if let Some(pos) = parent_locked.children.iter().position(|item| std::ptr::addr_eq(Arc::as_ptr(item), Arc::as_ptr(&ct_entry.ce))) {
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

    pub fn new<D: Send + 'static>(ce: &ConntrackRefOf<D>, duration: Duration, now: PktTime, action: ConntrackTimerCb<D>) -> Self {


        let ce_weak = Arc::downgrade(ce);
        ConntrackTimer {
            timer: TimerManager::queue_new(duration, now, Arc::new(move || ConntrackTimer::process(ce_weak.clone(), action.clone())))
        }

    }

    pub fn requeue(&self, duration: Duration, now: PktTime) {
        TimerManager::requeue(self.timer, duration, now);
    }

    fn process<D>(ce_weak: Weak<Mutex<Conntrack<Option<D>>>>, action: ConntrackTimerCb<D>) {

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


/// Payload bytes and packets of a connection in each direction.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize)]
pub struct ConntrackFlowCounters {
    pub fwd_bytes: u64,
    pub rev_bytes: u64,
    pub fwd_pkts: u64,
    pub rev_pkts: u64,
}

/// Payload of the per-protocol flow update events: one connection's running
/// totals at the end of [start, end), the interval it last had traffic in.
/// Connection lifecycle (start, end, addresses) is left to the protocol's
/// connection events.
#[derive(Debug, Serialize)]
pub struct ConntrackFlowUpdate {
    pub conn_id: UniqueId,
    pub client_dir: ConntrackDirection,
    pub start: PktTime,
    pub end: PktTime,
    #[serde(flatten)]
    pub totals: ConntrackFlowCounters,
}

impl ConntrackFlowUpdate {

    /// Called for every packet of a connection before it's counted, with the
    /// connection's `totals` so far and `last_ts`, its previous packet's time.
    /// Returns the update to publish when `ts` starts a new `interval`, for the
    /// interval of the previous packet. An update is thus as late as the
    /// connection's next packet; traffic no packet follows is left to the end
    /// event's totals.
    pub fn on_packet(flow: &ConntrackFlow, totals: ConntrackFlowCounters, last_ts: PktTime, ts: PktTime, interval: PktTime) -> Option<Self> {

        let interval = u64::from(interval);
        assert!(interval > 0, "flow interval can't be zero");

        let prev = u64::from(last_ts) / interval;
        if u64::from(ts) / interval <= prev || totals == ConntrackFlowCounters::default() {
            return None;
        }

        let start = PktTime::from_micros(prev * interval);
        let end = PktTime::from_micros((prev + 1) * interval);
        Some(Self { conn_id: flow.conn_id.clone(), client_dir: flow.client_dir, start, end, totals })

    }
}


#[cfg(test)]
mod tests {

    use super::*;
    use tracing_test::traced_test;


    type ConntrackKeyTest = ConntrackKeyBidir<u32>;
    type ConntrackTableTest = ConntrackTable<ConntrackKeyTest, ()>;

    fn downgrade(ce: &ConntrackRefOf<()>) -> ConntrackWeakRef {
        Arc::downgrade(ce) as ConntrackWeakRef
    }

    fn ct_len<K: ConntrackKey, D>(ct: &ConntrackTable<K, D>) -> usize {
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
        let ct = ConntrackTableTest::new(CT_TEST_SIZE);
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

        let ct = ConntrackTableTest::new(CT_TEST_SIZE);

        let (parent, dir) = ct.get(ct_key, None);
        ct.get(ct_key, Some((downgrade(&parent), dir)));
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

        let ct = ConntrackTableTest::new(CT_TEST_SIZE);

        let (ce_fwd, _) = ct.get(ct_key_fwd, None);
        assert_eq!(ct_len(&ct), 1);
        let (ce_rev, _) = ct.get(ct_key_rev, None);
        assert_eq!(ct_len(&ct), 1);

        assert_eq!(Arc::as_ptr(&ce_fwd), Arc::as_ptr(&ce_rev));

    }

    #[test]
    #[traced_test]
    fn purge() {

        let ct = ConntrackTableTest::new(CT_TEST_SIZE);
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

        let ct = ConntrackTableTest::new(CT_TEST_SIZE);

        let (parent, dir) = ct.get(ct_key, None);
        let parent_ce = Some((downgrade(&parent), dir));
        let (old, _) = ct.get(ct_key, parent_ce.clone());
        ct.get(ct_key, Some((downgrade(&old), dir))); // Child of the old conntrack
        assert_eq!(ct_len(&ct), 3);

        let (new, _) = ct.replace(ct_key, parent_ce.clone(), &old);
        assert!(!Arc::ptr_eq(&old, &new));
        assert_eq!(ct_len(&ct), 2); // Old conntrack and its child are gone, parent is kept

        let (found, _) = ct.get(ct_key, parent_ce);
        assert!(Arc::ptr_eq(&found, &new));
        assert_eq!(parent.lock().unwrap().children.len(), 1);
    }

    #[test]
    #[traced_test]
    fn unique_removed_with_parent() {

        let ct_key = ConntrackKeyTest{ a: 1, b: 2};

        let ct = ConntrackTableTest::new(CT_TEST_SIZE);
        let unique = ConntrackTableUnique::<()>::new();

        let (parent, _) = ct.get(ct_key, None);
        let parent_ref = parent.clone() as ConntrackRef;
        let child = unique.get(&parent_ref);
        assert_eq!(parent.lock().unwrap().children.len(), 1);

        // Same parent returns the same unique conntrack
        let child2 = unique.get(&parent_ref);
        assert!(Arc::ptr_eq(&child, &child2));
        assert_eq!(parent.lock().unwrap().children.len(), 1);

        // Cannot call cleanup_cb while locked
        let cleanup_cb = parent.lock().unwrap().cleanup_cb.clone();

        cleanup_cb();
        assert_eq!(ct_len(&ct), 0);
        assert_eq!(unique.entries.lock().unwrap().len(), 0);
    }

    #[test]
    fn flow_reported_once_per_new_interval() {
        let interval = PktTime::from_secs(60);
        let addr = IpAddr::from([127, 0, 0, 1]);
        let flow = ConntrackFlow { conn_id: UniqueId::new(PktTime::from_secs(0)), client_dir: ConntrackDirection::Reverse, fwd_src: (addr, 1), fwd_dst: (addr, 2) };
        let pkts = |n| ConntrackFlowCounters { fwd_pkts: n, ..Default::default() };
        let packet = |n, last, ts| ConntrackFlowUpdate::on_packet(&flow, pkts(n), PktTime::from_secs(last), PktTime::from_secs(ts), interval);

        // Nothing for the first packet, nor within an interval.
        assert!(packet(0, 0, 70).is_none());
        assert!(packet(1, 10, 59).is_none());

        // The first packet in a later interval reports the totals before it,
        // for the interval of the previous packet.
        let u = packet(2, 59, 200).unwrap();
        assert_eq!((u.start, u.end, u.totals), (PktTime::from_secs(0), PktTime::from_secs(60), pkts(2)));
        assert_eq!(u.client_dir, ConntrackDirection::Reverse);

        // Out of order timestamps don't go back.
        assert!(packet(3, 200, 100).is_none());
    }
}
