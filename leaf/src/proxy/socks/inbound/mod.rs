mod datagram;
mod stream;

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

pub use datagram::Handler as DatagramHandler;
pub use stream::Handler as StreamHandler;

/// The clients that hold a UDP association, by address.
///
/// SOCKS5 authenticates the TCP connection a client asks for UDP on, and
/// nothing about the datagrams that follow: they arrive on their own socket,
/// from whoever sends them. RFC 1928 has the relay drop datagrams that do not
/// come from the client that asked. Without that, an inbound that requires a
/// password relays UDP for anyone who can reach its port.
///
/// A client is known by its IP address alone. The port a client names in its
/// request is often zero, and the one it sends from is not known until the
/// first datagram, so the address is as close as the relay can get.
#[derive(Default)]
pub struct Associations(Mutex<HashMap<IpAddr, usize>>);

impl Associations {
    /// Records an association for `ip`, which lasts as long as the guard.
    pub fn open(self: &Arc<Self>, ip: IpAddr) -> AssociationGuard {
        *self.lock().entry(ip).or_insert(0) += 1;
        AssociationGuard {
            associations: Arc::clone(self),
            ip,
        }
    }

    pub fn contains(&self, ip: &IpAddr) -> bool {
        self.lock().contains_key(ip)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<IpAddr, usize>> {
        self.0.lock().unwrap_or_else(|err| err.into_inner())
    }
}

/// An open association. Dropping it closes the association.
pub struct AssociationGuard {
    associations: Arc<Associations>,
    ip: IpAddr,
}

impl Drop for AssociationGuard {
    fn drop(&mut self) {
        let mut map = self.associations.lock();
        if let Some(count) = map.get_mut(&self.ip) {
            *count -= 1;
            if *count == 0 {
                map.remove(&self.ip);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_association_lasts_as_long_as_its_last_guard() {
        let associations = Arc::new(Associations::default());
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        assert!(!associations.contains(&ip));
        let first = associations.open(ip);
        let second = associations.open(ip);
        drop(first);
        assert!(associations.contains(&ip));
        drop(second);
        assert!(!associations.contains(&ip));
    }
}
