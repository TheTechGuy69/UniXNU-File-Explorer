// SPDX-License-Identifier: GPL-3.0-or-later
// Author: TheTechGuy69

//! Bounded LRU cache in front of a read-only source. Only aligned metadata-sized reads
//! (B-tree nodes, superblocks) are cached; bulk file reads pass straight through.

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};

use crate::device::ReadAt;
use crate::error::ScannerError;

const MAX_CACHED_READ: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, Default, serde::Serialize)]
pub struct CacheStats {
    pub capacity: usize,
    pub entries: usize,
    pub hits: u64,
    pub misses: u64,
}

#[derive(Default)]
struct State {
    map: HashMap<(u64, usize), (Vec<u8>, u64)>,
    order: BTreeMap<u64, (u64, usize)>,
    tick: u64,
    hits: u64,
    misses: u64,
}

pub struct CachedSource<'a> {
    inner: &'a dyn ReadAt,
    capacity: usize,
    state: RefCell<State>,
}

impl<'a> CachedSource<'a> {
    /// `capacity` is the maximum number of cached reads (blocks); 0 disables caching.
    pub fn new(inner: &'a dyn ReadAt, capacity: usize) -> Self {
        Self {
            inner,
            capacity,
            state: RefCell::new(State::default()),
        }
    }

    pub fn stats(&self) -> CacheStats {
        let s = self.state.borrow();
        CacheStats {
            capacity: self.capacity,
            entries: s.map.len(),
            hits: s.hits,
            misses: s.misses,
        }
    }
}

impl<'a> ReadAt for CachedSource<'a> {
    fn size(&self) -> u64 {
        self.inner.size()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), ScannerError> {
        let len = buf.len();
        if self.capacity == 0 || len == 0 || len > MAX_CACHED_READ || offset % len as u64 != 0 {
            return self.inner.read_at(offset, buf);
        }
        let key = (offset, len);
        let mut s = self.state.borrow_mut();
        s.tick += 1;
        let tick = s.tick;
        if let Some((data, last)) = s.map.get_mut(&key) {
            buf.copy_from_slice(data);
            let old = std::mem::replace(last, tick);
            s.order.remove(&old);
            s.order.insert(tick, key);
            s.hits += 1;
            return Ok(());
        }
        s.misses += 1;
        drop(s);
        self.inner.read_at(offset, buf)?;
        let mut s = self.state.borrow_mut();
        s.map.insert(key, (buf.to_vec(), tick));
        s.order.insert(tick, key);
        while s.map.len() > self.capacity {
            let Some((_, oldest)) = s.order.pop_first() else { break };
            s.map.remove(&oldest);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    struct Counting {
        data: Vec<u8>,
        reads: Cell<usize>,
    }
    impl ReadAt for Counting {
        fn size(&self) -> u64 {
            self.data.len() as u64
        }
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), ScannerError> {
            self.reads.set(self.reads.get() + 1);
            let o = offset as usize;
            buf.copy_from_slice(&self.data[o..o + buf.len()]);
            Ok(())
        }
    }

    #[test]
    fn caches_aligned_reads_and_evicts_lru() {
        let inner = Counting {
            data: (0..4 * 4096).map(|i| (i / 4096) as u8).collect(),
            reads: Cell::new(0),
        };
        let c = CachedSource::new(&inner, 2);
        let mut b = vec![0u8; 4096];
        c.read_at(0, &mut b).unwrap();
        c.read_at(4096, &mut b).unwrap();
        c.read_at(0, &mut b).unwrap(); // hit, block 0 now most recent
        assert_eq!((inner.reads.get(), b[0]), (2, 0));
        c.read_at(8192, &mut b).unwrap(); // evicts block 1 (LRU)
        c.read_at(0, &mut b).unwrap(); // still cached
        assert_eq!(inner.reads.get(), 3);
        c.read_at(4096, &mut b).unwrap(); // was evicted
        assert_eq!((inner.reads.get(), b[0]), (4, 1));
        let st = c.stats();
        assert_eq!((st.entries, st.hits, st.misses), (2, 2, 4));
        // Unaligned reads bypass the cache.
        let mut small = [0u8; 10];
        c.read_at(5, &mut small).unwrap();
        assert_eq!(inner.reads.get(), 5);
    }
}
