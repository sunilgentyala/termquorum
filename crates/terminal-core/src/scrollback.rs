//! Bounded scrollback buffer.

use std::collections::VecDeque;

/// Keeps the most recent `capacity` bytes of terminal output.
#[derive(Debug)]
pub struct Scrollback {
    buf: VecDeque<u8>,
    capacity: usize,
    total_written: u64,
}

impl Scrollback {
    pub fn new(capacity: usize) -> Self {
        Self { buf: VecDeque::with_capacity(capacity.min(64 * 1024)), capacity, total_written: 0 }
    }

    pub fn push(&mut self, data: &[u8]) {
        self.total_written += data.len() as u64;
        if self.capacity == 0 {
            return;
        }
        if data.len() >= self.capacity {
            self.buf.clear();
            self.buf.extend(&data[data.len() - self.capacity..]);
            return;
        }
        let overflow = (self.buf.len() + data.len()).saturating_sub(self.capacity);
        self.buf.drain(..overflow);
        self.buf.extend(data);
    }

    /// Copy of the buffered bytes, oldest first.
    pub fn snapshot(&self) -> Vec<u8> {
        let (a, b) = self.buf.as_slices();
        let mut v = Vec::with_capacity(a.len() + b.len());
        v.extend_from_slice(a);
        v.extend_from_slice(b);
        v
    }

    pub fn len(&self) -> usize {
        self.buf.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub fn total_written(&self) -> u64 {
        self.total_written
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_most_recent_bytes() {
        let mut s = Scrollback::new(5);
        s.push(b"abc");
        s.push(b"defg");
        assert_eq!(s.snapshot(), b"cdefg");
        s.push(b"0123456789");
        assert_eq!(s.snapshot(), b"56789");
        assert_eq!(s.total_written(), 17);
    }

    #[test]
    fn zero_capacity_keeps_nothing() {
        let mut s = Scrollback::new(0);
        s.push(b"abc");
        assert!(s.is_empty());
        assert_eq!(s.total_written(), 3);
    }

    #[test]
    fn never_exceeds_capacity() {
        let mut s = Scrollback::new(100);
        for i in 0..1000u32 {
            s.push(&i.to_le_bytes());
            assert!(s.len() <= 100);
        }
    }
}
