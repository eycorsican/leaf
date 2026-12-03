use std::collections::HashMap;
use std::sync::Arc;

use anyhow::anyhow;
use anyhow::Result;
use async_recursion::async_recursion;
use cidr::IpCidr;
use futures::TryFutureExt;
use maxminddb::geoip2::Country;
use maxminddb::Mmap;
#[cfg(feature = "rule-process-name")]
use regex::Regex;
use tracing::{debug, warn};

use crate::app::SyncDnsClient;
use crate::config;
use crate::session::{Network, Session, SocksAddr};

pub trait Condition: Send + Sync + Unpin {
    fn apply(&self, sess: &Session) -> bool;
}

struct Rule {
    target: String,
    condition: Box<dyn Condition>,
}

impl Rule {
    fn new(target: String, condition: Box<dyn Condition>) -> Self {
        Rule { target, condition }
    }
}

impl Condition for Rule {
    fn apply(&self, sess: &Session) -> bool {
        self.condition.apply(sess)
    }
}

struct MmdbMatcher {
    reader: Arc<maxminddb::Reader<Mmap>>,
    country_code: String,
}

impl MmdbMatcher {
    fn new(reader: Arc<maxminddb::Reader<Mmap>>, country_code: String) -> Self {
        MmdbMatcher {
            reader,
            country_code,
        }
    }
}

impl Condition for MmdbMatcher {
    fn apply(&self, sess: &Session) -> bool {
        let destination = sess
            .destination_for_routing()
            .unwrap_or_else(|_| std::borrow::Cow::Borrowed(&sess.destination));
        if !destination.is_domain() {
            if let Some(ip) = destination.ip() {
                if let Ok(country) = self.reader.lookup::<Country>(ip) {
                    if let Some(country) = country.country {
                        if let Some(iso_code) = country.iso_code {
                            if iso_code.to_lowercase() == self.country_code.to_lowercase() {
                                debug!("[{}] matches geoip code [{}]", ip, &self.country_code);
                                return true;
                            }
                        }
                    }
                }
            }
        }
        false
    }
}

struct IpCidrMatcher {
    values: Vec<IpCidr>,
}

impl IpCidrMatcher {
    fn new(ips: &mut [String]) -> Self {
        let mut cidrs = Vec::new();
        for ip in ips.iter_mut() {
            let ip = std::mem::take(ip);
            match ip.parse::<IpCidr>() {
                Ok(cidr) => cidrs.push(cidr),
                Err(err) => {
                    debug!("parsing cidr {} failed: {}", ip, err);
                }
            }
            drop(ip);
        }
        IpCidrMatcher { values: cidrs }
    }
}

impl Condition for IpCidrMatcher {
    fn apply(&self, sess: &Session) -> bool {
        let destination = sess
            .destination_for_routing()
            .unwrap_or_else(|_| std::borrow::Cow::Borrowed(&sess.destination));
        if !destination.is_domain() {
            for cidr in &self.values {
                if let Some(ip) = destination.ip() {
                    if cidr.contains(&ip) {
                        debug!("[{}] matches ip-cidr [{}]", ip, &cidr);
                        return true;
                    }
                }
            }
        }
        false
    }
}

struct InboundTagMatcher {
    values: Vec<String>,
}

impl InboundTagMatcher {
    fn new(tags: &mut [String]) -> Self {
        let mut values = Vec::new();
        for t in tags.iter_mut() {
            values.push(std::mem::take(t));
        }
        Self { values }
    }
}

impl Condition for InboundTagMatcher {
    fn apply(&self, sess: &Session) -> bool {
        for v in &self.values {
            if v == &sess.inbound_tag {
                debug!("[{}] matches inbound tag [{}]", &sess.inbound_tag, v);
                return true;
            }
        }
        false
    }
}

struct NetworkMatcher {
    values: Vec<Network>,
}

impl NetworkMatcher {
    fn new(networks: &mut [String]) -> Self {
        let mut values = Vec::new();
        for net in networks.iter_mut() {
            match std::mem::take(net).to_uppercase().as_str() {
                "TCP" => values.push(Network::Tcp),
                "UDP" => values.push(Network::Udp),
                _ => (),
            }
        }
        Self { values }
    }
}

impl Condition for NetworkMatcher {
    fn apply(&self, sess: &Session) -> bool {
        for v in &self.values {
            if v == &sess.network {
                debug!("[{}] matches network [{}]", &sess.network, v);
                return true;
            }
        }
        false
    }
}

struct PortMatcher {
    condition: Box<dyn Condition>,
}

impl PortMatcher {
    fn new(port_ranges: &[String]) -> Self {
        let mut cond_or = ConditionOr::new();
        for pr in port_ranges.iter() {
            match PortRangeMatcher::new(pr) {
                Ok(m) => cond_or.add(Box::new(m)),
                Err(e) => warn!("failed to add port range matcher: {}", e),
            }
        }
        PortMatcher {
            condition: Box::new(cond_or),
        }
    }
}

impl Condition for PortMatcher {
    fn apply(&self, sess: &Session) -> bool {
        self.condition.apply(sess)
    }
}

struct PortRangeMatcher {
    start: u16,
    end: u16,
}

impl PortRangeMatcher {
    fn new(port_range: &str) -> Result<Self> {
        let parts: Vec<&str> = port_range.split('-').collect();
        if parts.len() != 2 {
            return Err(anyhow!("invalid port range"));
        }
        let start = if let Ok(v) = parts[0].parse::<u16>() {
            v
        } else {
            return Err(anyhow!("invalid port range"));
        };
        let end = if let Ok(v) = parts[1].parse::<u16>() {
            v
        } else {
            return Err(anyhow!("invalid port range"));
        };
        if start > end {
            return Err(anyhow!("invalid port range"));
        }
        Ok(PortRangeMatcher { start, end })
    }
}

impl Condition for PortRangeMatcher {
    fn apply(&self, sess: &Session) -> bool {
        let port = sess
            .destination_for_routing()
            .unwrap_or_else(|_| std::borrow::Cow::Borrowed(&sess.destination))
            .port();
        if port >= self.start && port <= self.end {
            debug!(
                "[{}] matches port range [{}-{}]",
                port, self.start, self.end
            );
            true
        } else {
            false
        }
    }
}

struct DomainKeywordMatcher {
    value: String,
}

impl DomainKeywordMatcher {
    fn new(value: String) -> Self {
        DomainKeywordMatcher { value }
    }
}

impl Condition for DomainKeywordMatcher {
    fn apply(&self, sess: &Session) -> bool {
        let destination = sess
            .destination_for_routing()
            .unwrap_or_else(|_| std::borrow::Cow::Borrowed(&sess.destination));
        if destination.is_domain() {
            if let Some(domain) = destination.domain() {
                if domain.contains(&self.value) {
                    debug!("[{}] matches domain keyword [{}]", domain, &self.value);
                    return true;
                }
            }
        }
        false
    }
}

struct DomainSuffixMatcher {
    value: String,
}

impl DomainSuffixMatcher {
    fn new(value: String) -> Self {
        DomainSuffixMatcher { value }
    }
}

// test if domain1 is a subdomain of domain2
// examples:
//   video.google.com vs google.com -> true
//   video.google.com vs gle.com -> false
//   google.com vs video.google.com -> false
fn is_sub_domain(d1: &str, d2: &str) -> bool {
    let d1_parts: Vec<&str> = d1.split('.').rev().collect();
    let d2_parts: Vec<&str> = d2.split('.').rev().collect();
    if d1_parts.len() < d2_parts.len() {
        return false;
    }
    let d2_enum = d2_parts.iter().enumerate();
    for (i, v) in d2_enum {
        if &d1_parts[i] != v {
            return false;
        }
    }
    true
}

impl Condition for DomainSuffixMatcher {
    fn apply(&self, sess: &Session) -> bool {
        let destination = sess
            .destination_for_routing()
            .unwrap_or_else(|_| std::borrow::Cow::Borrowed(&sess.destination));
        if destination.is_domain() {
            if let Some(domain) = destination.domain() {
                if is_sub_domain(domain, &self.value) {
                    debug!("[{}] matches domain suffix [{}]", domain, &self.value);
                    return true;
                }
            }
        }
        false
    }
}

struct DomainFullMatcher {
    value: String,
}

impl DomainFullMatcher {
    fn new(value: String) -> Self {
        DomainFullMatcher { value }
    }
}

impl Condition for DomainFullMatcher {
    fn apply(&self, sess: &Session) -> bool {
        let destination = sess
            .destination_for_routing()
            .unwrap_or_else(|_| std::borrow::Cow::Borrowed(&sess.destination));
        if destination.is_domain() {
            if let Some(domain) = destination.domain() {
                if domain == &self.value {
                    debug!("{} matches domain [{}]", domain, &self.value);
                    return true;
                }
            }
        }
        false
    }
}

struct DomainMatcher {
    condition: Box<dyn Condition>,
}

impl DomainMatcher {
    fn new(domains: &mut [config::router::rule::Domain]) -> Self {
        let mut cond_or = ConditionOr::new();
        for rr_domain in domains.iter_mut() {
            let filter = std::mem::take(&mut rr_domain.value);
            match rr_domain.type_.unwrap() {
                config::router::rule::domain::Type::PLAIN => {
                    cond_or.add(Box::new(DomainKeywordMatcher::new(filter)));
                }
                config::router::rule::domain::Type::DOMAIN => {
                    cond_or.add(Box::new(DomainSuffixMatcher::new(filter)));
                }
                config::router::rule::domain::Type::FULL => {
                    cond_or.add(Box::new(DomainFullMatcher::new(filter)));
                }
            }
        }
        DomainMatcher {
            condition: Box::new(cond_or),
        }
    }
}

impl Condition for DomainMatcher {
    fn apply(&self, sess: &Session) -> bool {
        self.condition.apply(sess)
    }
}

#[cfg(feature = "rule-process-name")]
pub struct ProcessNameMatcher {
    regexes: Vec<Regex>,
}

#[cfg(feature = "rule-process-name")]
impl ProcessNameMatcher {
    pub fn new(patterns: Vec<String>) -> Self {
        let mut regexes = Vec::new();
        for pattern in patterns {
            if let Ok(regex) = Regex::new(&pattern) {
                regexes.push(regex);
            } else {
                warn!("Invalid regex pattern: {}", pattern);
            }
        }
        Self { regexes }
    }
}

#[cfg(feature = "rule-process-name")]
impl Condition for ProcessNameMatcher {
    fn apply(&self, sess: &Session) -> bool {
        if let Some(process_name) = sess.process_name.as_ref() {
            for regex in &self.regexes {
                if regex.is_match(process_name) {
                    debug!("Matched process_name={} with regex", process_name);
                    return true;
                }
            }
        }
        false
    }
}

struct ConditionAnd {
    conditions: Vec<Box<dyn Condition>>,
}

impl ConditionAnd {
    fn new() -> Self {
        ConditionAnd {
            conditions: Vec::new(),
        }
    }

    fn add(&mut self, cond: Box<dyn Condition>) {
        self.conditions.push(cond)
    }

    fn is_empty(&self) -> bool {
        self.conditions.len() == 0
    }
}

impl Condition for ConditionAnd {
    fn apply(&self, sess: &Session) -> bool {
        for cond in &self.conditions {
            if !cond.apply(sess) {
                return false;
            }
        }
        true
    }
}

struct ConditionOr {
    conditions: Vec<Box<dyn Condition>>,
}

impl ConditionOr {
    fn new() -> Self {
        ConditionOr {
            conditions: Vec::new(),
        }
    }

    fn add(&mut self, cond: Box<dyn Condition>) {
        self.conditions.push(cond)
    }

    fn is_empty(&self) -> bool {
        self.conditions.is_empty()
    }
}

impl Condition for ConditionOr {
    fn apply(&self, sess: &Session) -> bool {
        for cond in &self.conditions {
            if cond.apply(sess) {
                return true;
            }
        }
        false
    }
}

pub struct Router {
    rules: Vec<Rule>,
    domain_resolve: bool,
    dns_client: SyncDnsClient,
}

impl Router {
    fn load_rules(rules: &mut Vec<Rule>, routing_rules: &mut [config::router::Rule]) {
        let mut mmdb_readers: HashMap<String, Arc<maxminddb::Reader<Mmap>>> = HashMap::new();
        for rr in routing_rules.iter_mut() {
            let mut cond_and = ConditionAnd::new();

            if !rr.domains.is_empty() {
                cond_and.add(Box::new(DomainMatcher::new(&mut rr.domains)));
            }

            if !rr.ip_cidrs.is_empty() {
                cond_and.add(Box::new(IpCidrMatcher::new(&mut rr.ip_cidrs)));
            }

            if !rr.mmdbs.is_empty() {
                // One rule's country codes are alternatives, as the values of
                // every other condition are: an address is in one country,
                // so requiring all of them would match nothing.
                let mut countries = ConditionOr::new();
                for mmdb in rr.mmdbs.iter() {
                    let reader = match mmdb_readers.get(&mmdb.file) {
                        Some(r) => r.clone(),
                        None => match maxminddb::Reader::open_mmap(&mmdb.file) {
                            Ok(r) => {
                                let r = Arc::new(r);
                                mmdb_readers.insert(mmdb.file.to_owned(), r.clone());
                                r
                            }
                            Err(e) => {
                                warn!("open mmdb file {} failed: {:?}", mmdb.file, e);
                                continue;
                            }
                        },
                    };
                    countries.add(Box::new(MmdbMatcher::new(
                        reader,
                        mmdb.country_code.clone(),
                    )));
                }
                // A country that cannot be looked up matches nothing. Leaving
                // the condition out instead would let the rest of the rule
                // match on its own: a rule for one country's TCP traffic
                // would take all of it.
                if countries.is_empty() {
                    warn!(
                        "dropping a rule for [{}]: none of its geoip databases could be opened",
                        rr.target_tag
                    );
                    continue;
                }
                cond_and.add(Box::new(countries));
            }

            if !rr.port_ranges.is_empty() {
                cond_and.add(Box::new(PortMatcher::new(&rr.port_ranges)));
            }

            if !rr.networks.is_empty() {
                cond_and.add(Box::new(NetworkMatcher::new(&mut rr.networks)));
            }

            if !rr.inbound_tags.is_empty() {
                cond_and.add(Box::new(InboundTagMatcher::new(&mut rr.inbound_tags)));
            }

            #[cfg(feature = "rule-process-name")]
            if !rr.process_names.is_empty() {
                cond_and.add(Box::new(ProcessNameMatcher::new(rr.process_names.clone())));
            }

            if cond_and.is_empty() {
                warn!("empty rule at target {}", rr.target_tag);
                continue;
            }

            let tag = std::mem::take(&mut rr.target_tag);
            rules.push(Rule::new(tag, Box::new(cond_and)));
        }
    }

    pub fn new(
        router: &mut protobuf::MessageField<config::Router>,
        dns_client: SyncDnsClient,
    ) -> Self {
        let mut rules: Vec<Rule> = Vec::new();
        let mut domain_resolve = false;
        if let Some(router) = router.as_mut() {
            Self::load_rules(&mut rules, &mut router.rules);
            domain_resolve = router.domain_resolve;
        }
        Router {
            rules,
            domain_resolve,
            dns_client,
        }
    }

    pub fn reload(&mut self, router: &mut protobuf::MessageField<config::Router>) -> Result<()> {
        self.rules.clear();
        if let Some(router) = router.as_mut() {
            Self::load_rules(&mut self.rules, &mut router.rules);
            self.domain_resolve = router.domain_resolve;
        }
        Ok(())
    }

    #[async_recursion]
    pub async fn pick_route<'a>(&'a self, sess: &'a Session) -> Result<Option<&'a String>> {
        let effective_dest = &sess.destination;
        for rule in &self.rules {
            if rule.apply(sess) {
                return Ok(Some(&rule.target));
            }
        }
        if effective_dest.is_domain() && self.domain_resolve && !sess.skip_resolve {
            debug!("resolve routing domain={:?}", effective_dest.domain());
            let ips = {
                self.dns_client
                    .read()
                    .await
                    .lookup(
                        effective_dest
                            .domain()
                            .ok_or_else(|| anyhow!("illegal domain name"))?,
                    )
                    .map_err(|e| anyhow!("lookup failed: {}", e))
                    .await?
            };
            if !ips.is_empty() {
                let mut new_sess = sess.clone();
                new_sess.destination = SocksAddr::from((ips[0], effective_dest.port()));
                new_sess.dns_sniffed_domain = None;
                new_sess.tls_sniffed_domain = None;
                new_sess.http_sniffed_domain = None;
                debug!("re-matching with resolved ip={}", ips[0]);
                for rule in &self.rules {
                    if rule.apply(&new_sess) {
                        return Ok(Some(&rule.target));
                    }
                }
            }
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use crate::session::SocksAddr;

    use super::*;

    #[test]
    fn test_is_sub_domain() {
        let d1 = "video.google.com".to_string();
        let d2 = "google.com".to_string();
        assert!(is_sub_domain(&d1, &d2));

        let d1 = "video.google.com".to_string();
        let d2 = "gle.com".to_string();
        assert!(!is_sub_domain(&d1, &d2));
    }

    #[test]
    fn test_port_matcher() {
        let mut sess = Session {
            destination: SocksAddr::Domain("www.google.com".to_string(), 22),
            ..Default::default()
        };

        // test port range
        let m = PortMatcher::new(&vec!["1024-5000".to_string(), "6000-7000".to_string()]);
        sess.destination = SocksAddr::Domain("www.google.com".to_string(), 2000);
        assert!(m.apply(&sess));
        sess.destination = SocksAddr::Domain("www.google.com".to_string(), 5001);
        assert!(!m.apply(&sess));
        sess.destination = SocksAddr::Domain("www.google.com".to_string(), 6001);
        assert!(m.apply(&sess));

        // test single port range
        let m = PortMatcher::new(&vec!["22-22".to_string()]);
        sess.destination = SocksAddr::Domain("www.google.com".to_string(), 22);
        assert!(m.apply(&sess));

        // test invalid port ranges
        let m = PortRangeMatcher::new("22-21");
        assert!(m.is_err());
        let m = PortRangeMatcher::new("22");
        assert!(m.is_err());
        let m = PortRangeMatcher::new("22-");
        assert!(m.is_err());
        let m = PortRangeMatcher::new("-22");
        assert!(m.is_err());
        let m = PortRangeMatcher::new("22-abc");
        assert!(m.is_err());
        let m = PortRangeMatcher::new("22-23-24");
        assert!(m.is_err());
    }

    #[test]
    fn test_domain_matchers() {
        let sess = Session {
            destination: SocksAddr::Domain("www.google.com".to_string(), 80),
            ..Default::default()
        };

        // Keyword matcher
        let m = DomainKeywordMatcher::new("google".to_string());
        assert!(m.apply(&sess));
        let m = DomainKeywordMatcher::new("baidu".to_string());
        assert!(!m.apply(&sess));

        // Suffix matcher
        let m = DomainSuffixMatcher::new("google.com".to_string());
        assert!(m.apply(&sess));
        let m = DomainSuffixMatcher::new("com".to_string());
        assert!(m.apply(&sess));
        let m = DomainSuffixMatcher::new("www.google.com".to_string());
        assert!(m.apply(&sess));
        let m = DomainSuffixMatcher::new("gle.com".to_string());
        assert!(!m.apply(&sess));

        // Full matcher
        let m = DomainFullMatcher::new("www.google.com".to_string());
        assert!(m.apply(&sess));
        let m = DomainFullMatcher::new("google.com".to_string());
        assert!(!m.apply(&sess));
    }

    #[test]
    fn test_ip_cidr_matcher() {
        use std::net::IpAddr;

        let mut sess = Session::default();

        let mut ips = vec!["192.168.1.0/24".to_string(), "10.0.0.1/32".to_string()];
        let m = IpCidrMatcher::new(&mut ips);

        sess.destination = SocksAddr::from(("192.168.1.100".parse::<IpAddr>().unwrap(), 80));
        assert!(m.apply(&sess));

        sess.destination = SocksAddr::from(("192.168.2.1".parse::<IpAddr>().unwrap(), 80));
        assert!(!m.apply(&sess));

        sess.destination = SocksAddr::from(("10.0.0.1".parse::<IpAddr>().unwrap(), 80));
        assert!(m.apply(&sess));

        sess.destination = SocksAddr::from(("10.0.0.2".parse::<IpAddr>().unwrap(), 80));
        assert!(!m.apply(&sess));
    }

    /// Builds a MaxMind database in which 1.0.0.0/8 is country `AA` and
    /// 2.0.0.0/8 is `BB`, and writes it to a file of its own.
    fn country_db(name: &str) -> String {
        fn string(out: &mut Vec<u8>, s: &str) {
            out.push(0x40 | s.len() as u8);
            out.extend_from_slice(s.as_bytes());
        }
        fn uint16(out: &mut Vec<u8>, key: &str, v: u16) {
            string(out, key);
            out.push(0xa2);
            out.extend_from_slice(&v.to_be_bytes());
        }

        // Data: {"country": {"iso_code": code}} for each country.
        let mut data = Vec::new();
        let mut offsets = Vec::new();
        for code in ["AA", "BB"] {
            offsets.push(data.len() as u32);
            data.push(0xe1);
            string(&mut data, "country");
            data.push(0xe1);
            string(&mut data, "iso_code");
            string(&mut data, code);
        }

        // A tree over the first octet: seven nodes down each path, the last
        // one pointing at the country.
        const EMPTY: u32 = u32::MAX;
        let mut nodes: Vec<[u32; 2]> = vec![[EMPTY; 2]];
        let mut leaves = Vec::new();
        for (octet, offset) in [(1u8, offsets[0]), (2u8, offsets[1])] {
            let mut node = 0usize;
            for bit in (0..8).rev() {
                let side = ((octet >> bit) & 1) as usize;
                if bit == 0 {
                    leaves.push((node, side, offset));
                } else {
                    if nodes[node][side] == EMPTY {
                        nodes.push([EMPTY; 2]);
                        nodes[node][side] = (nodes.len() - 1) as u32;
                    }
                    node = nodes[node][side] as usize;
                }
            }
        }
        let count = nodes.len() as u32;
        for (node, side, offset) in leaves {
            nodes[node][side] = count + 16 + offset;
        }
        let mut db = Vec::new();
        for node in &nodes {
            for record in node {
                let record = if *record == EMPTY { count } else { *record };
                db.extend_from_slice(&record.to_be_bytes()[1..]);
            }
        }
        db.extend_from_slice(&[0; 16]);
        db.extend_from_slice(&data);

        db.extend_from_slice(b"\xab\xcd\xefMaxMind.com");
        db.push(0xe9);
        string(&mut db, "node_count");
        db.push(0xc4);
        db.extend_from_slice(&count.to_be_bytes());
        uint16(&mut db, "record_size", 24);
        uint16(&mut db, "ip_version", 4);
        string(&mut db, "database_type");
        string(&mut db, "Test");
        string(&mut db, "languages");
        db.extend_from_slice(&[0x00, 0x04]);
        uint16(&mut db, "binary_format_major_version", 2);
        uint16(&mut db, "binary_format_minor_version", 0);
        string(&mut db, "build_epoch");
        db.extend_from_slice(&[0x08, 0x02]);
        db.extend_from_slice(&0u64.to_be_bytes());
        string(&mut db, "description");
        db.push(0xe0);

        let path =
            std::env::temp_dir().join(format!("leaf-router-{}-{}.mmdb", name, std::process::id()));
        std::fs::write(&path, db).unwrap();
        path.to_string_lossy().into_owned()
    }

    fn geoip_rule(files_and_codes: &[(&str, &str)], ports: &[&str]) -> Vec<Rule> {
        let mut rule = config::router::Rule::new();
        rule.target_tag = "out".to_string();
        for (file, code) in files_and_codes {
            let mut mmdb = config::router::rule::Mmdb::new();
            mmdb.file = file.to_string();
            mmdb.country_code = code.to_string();
            rule.mmdbs.push(mmdb);
        }
        rule.port_ranges = ports.iter().map(|p| p.to_string()).collect();
        let mut rules = Vec::new();
        Router::load_rules(&mut rules, &mut [rule]);
        rules
    }

    fn to(ip: &str) -> Session {
        Session {
            destination: SocksAddr::from((ip.parse::<std::net::IpAddr>().unwrap(), 443)),
            ..Default::default()
        }
    }

    #[test]
    fn test_geoip_codes_in_one_rule_are_alternatives() {
        let db = country_db("alternatives");
        let rules = geoip_rule(&[(&db, "aa"), (&db, "BB")], &[]);
        assert_eq!(rules.len(), 1);
        assert!(rules[0].apply(&to("1.2.3.4")));
        assert!(rules[0].apply(&to("2.2.3.4")));
        assert!(!rules[0].apply(&to("3.2.3.4")));
        let _ = std::fs::remove_file(db);
    }

    #[test]
    fn test_geoip_without_a_database_matches_nothing() {
        // The port condition alone would match everything; the rule must not
        // fall back to it.
        let rules = geoip_rule(&[("/nonexistent/geo.mmdb", "AA")], &["1-65535"]);
        assert!(rules.iter().all(|rule| !rule.apply(&to("1.2.3.4"))));
    }

    #[test]
    fn test_geoip_with_one_missing_database_keeps_the_others() {
        let db = country_db("partial");
        let rules = geoip_rule(&[("/nonexistent/geo.mmdb", "BB"), (&db, "AA")], &[]);
        assert_eq!(rules.len(), 1);
        assert!(rules[0].apply(&to("1.2.3.4")));
        assert!(!rules[0].apply(&to("2.2.3.4")));
        let _ = std::fs::remove_file(db);
    }
}
