use std::collections::{HashMap, VecDeque};
use std::hash::Hash;

/// Bounded O(1)-amortized LRU table with strict capacity enforcement.
/// Replaces all runtime `.clear()` calls so hot flows, FakeIP mappings, and
/// DNAT entries are never mass-evicted when a table hits capacity.
pub struct LruTable<K, V>
where
    K: Eq + Hash + Clone,
{
    cap: usize,
    map: HashMap<K, (V, u64)>,
    order: VecDeque<(K, u64)>,
    seq: u64,
}

impl<K, V> LruTable<K, V>
where
    K: Eq + Hash + Clone,
{
    pub fn new(cap: usize) -> Self {
        let cap = cap.max(1);
        Self {
            cap,
            map: HashMap::with_capacity(cap.min(256)),
            order: VecDeque::with_capacity(cap.min(256)),
            seq: 0,
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.map.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    #[inline]
    pub fn capacity(&self) -> usize {
        self.cap
    }

    #[inline]
    pub fn contains_key(&self, key: &K) -> bool {
        self.map.contains_key(key)
    }

    #[inline]
    pub fn keys(&self) -> impl Iterator<Item = &K> {
        self.map.keys()
    }

    #[inline]
    pub fn peek(&self, key: &K) -> Option<&V> {
        self.map.get(key).map(|(v, _)| v)
    }

    #[inline]
    pub fn get(&mut self, key: &K) -> Option<&V> {
        if let Some((_, stamp)) = self.map.get_mut(key) {
            self.seq = self.seq.wrapping_add(1);
            *stamp = self.seq;
            self.order.push_back((key.clone(), self.seq));
            self.compact_if_needed();
            self.map.get(key).map(|(v, _)| v)
        } else {
            None
        }
    }

    #[inline]
    pub fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        if let Some((_, stamp)) = self.map.get_mut(key) {
            self.seq = self.seq.wrapping_add(1);
            *stamp = self.seq;
            self.order.push_back((key.clone(), self.seq));
            self.compact_if_needed();
            self.map.get_mut(key).map(|(v, _)| v)
        } else {
            None
        }
    }

    /// Inserts or updates `key -> value`, evicting only the single oldest entry if full.
    /// Returns the evicted `(K, V)` pair if eviction occurred.
    pub fn insert(&mut self, key: K, value: V) -> Option<(K, V)> {
        self.seq = self.seq.wrapping_add(1);
        let stamp = self.seq;
        if let Some((slot_val, slot_stamp)) = self.map.get_mut(&key) {
            *slot_val = value;
            *slot_stamp = stamp;
            self.order.push_back((key, stamp));
            self.compact_if_needed();
            return None;
        }
        let evicted = if self.map.len() >= self.cap {
            self.evict_oldest()
        } else {
            None
        };
        self.order.push_back((key.clone(), stamp));
        self.map.insert(key, (value, stamp));
        self.compact_if_needed();
        evicted
    }

    pub fn remove(&mut self, key: &K) -> Option<V> {
        self.map.remove(key).map(|(v, _)| v)
    }

    pub fn evict_oldest(&mut self) -> Option<(K, V)> {
        while let Some((k, stamp)) = self.order.pop_front() {
            if let Some((_, cur_stamp)) = self.map.get(&k) {
                if *cur_stamp == stamp {
                    if let Some((v, _)) = self.map.remove(&k) {
                        return Some((k, v));
                    }
                }
            }
        }
        None
    }

    /// Trims entries down to `target_len` (oldest first) and shrinks excess heap capacity.
    pub fn trim_to(&mut self, target_len: usize) -> usize {
        let mut removed = 0usize;
        while self.map.len() > target_len {
            if self.evict_oldest().is_some() {
                removed += 1;
            } else {
                break;
            }
        }
        self.compact_order();
        self.map.shrink_to(target_len.max(16));
        self.order.shrink_to(target_len.max(16));
        removed
    }

    /// Retains only entries matching `predicate` and compacts stale queue nodes.
    pub fn retain<F>(&mut self, mut predicate: F)
    where
        F: FnMut(&K, &mut V) -> bool,
    {
        self.map.retain(|k, (v, _)| predicate(k, v));
        self.compact_order();
    }

    /// Used strictly on full tunnel reset / shutdown (never during normal runtime eviction).
    pub fn reset_on_shutdown(&mut self) {
        self.map.clear();
        self.order.clear();
        self.seq = 0;
    }

    fn compact_if_needed(&mut self) {
        if self.order.len() > self.cap.saturating_mul(2).max(64) {
            self.compact_order();
        }
    }

    fn compact_order(&mut self) {
        let map = &self.map;
        self.order.retain(|(k, stamp)| {
            map.get(k).map(|(_, cur)| *cur == *stamp).unwrap_or(false)
        });
        let target_cap = self.cap.saturating_mul(2).max(64);
        if self.order.capacity() > target_cap.saturating_mul(2) {
            self.order.shrink_to(target_cap);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_lru_evicts_single_oldest_not_whole_table() {
        let mut lru = LruTable::new(3);
        assert!(lru.insert("a", 1).is_none());
        assert!(lru.insert("b", 2).is_none());
        assert!(lru.insert("c", 3).is_none());
        // Touch "a" so "b" becomes the oldest
        assert_eq!(lru.get(&"a"), Some(&1));
        let evicted = lru.insert("d", 4);
        assert_eq!(evicted, Some(("b", 2)));
        assert_eq!(lru.len(), 3);
        assert_eq!(lru.peek(&"a"), Some(&1));
        assert_eq!(lru.peek(&"b"), None);
        assert_eq!(lru.peek(&"c"), Some(&3));
        assert_eq!(lru.peek(&"d"), Some(&4));
    }

    #[test]
    fn test_lru_trim_to_preserves_hottest_entries() {
        let mut lru = LruTable::new(8);
        for i in 0..8 {
            lru.insert(i, i * 10);
        }
        let removed = lru.trim_to(3);
        assert_eq!(removed, 5);
        assert_eq!(lru.len(), 3);
        assert_eq!(lru.peek(&5), Some(&50));
        assert_eq!(lru.peek(&6), Some(&60));
        assert_eq!(lru.peek(&7), Some(&70));
    }
}
