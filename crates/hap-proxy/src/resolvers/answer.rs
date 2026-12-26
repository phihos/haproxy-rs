//! What has been answered to one name: the records kept between answers, the
//! reading of an answer into them and the choice of an address.
//! C: resolvers.c: resolv_validate_dns_response(),
//! resolv_get_ip_from_response()

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use hap_core::hash::xxh32;

use super::wire::{self, MAX_NAME, read_name};

/// A server, as its backend and its place in it.
pub type ServerId = (usize, usize);

/// The address families answers may bring (`resolv_active_families()`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Families {
    pub ipv4: bool,
    pub ipv6: bool,
}

impl Families {
    pub fn takes(self, address: IpAddr) -> bool {
        match address {
            IpAddr::V4(_) => self.ipv4,
            IpAddr::V6(_) => self.ipv6,
        }
    }
}

/// What a record says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Data {
    Address(IpAddr),
    /// The labels of a `CNAME` or `SRV` record, or the text of a `TXT` one.
    Target(Box<[u8]>),
    /// Of a type nothing looks at.
    Other,
}

/// The address an additional record gave for an `SRV` target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Additional {
    pub address: IpAddr,
    pub last_seen: u64,
}

/// One record kept (`struct resolv_answer_item`).
#[derive(Debug, Clone)]
pub struct Record {
    /// Records are told apart by it, in the order they came.
    pub number: u64,
    /// The order of C's tree.
    key: u32,
    pub kind: u16,
    pub data: Data,
    pub port: u16,
    pub weight: u16,
    pub last_seen: u64,
    pub additional: Option<Additional>,
    /// The servers which have this address, or serve this `SRV` record.
    pub servers: Vec<ServerId>,
}

impl Record {
    pub fn address(&self) -> Option<IpAddr> {
        match self.data {
            Data::Address(address) => Some(address),
            _ => None,
        }
    }

    pub fn target(&self) -> &[u8] {
        match &self.data {
            Data::Target(target) => target,
            _ => &[],
        }
    }
}

/// The records of a resolution (`struct resolv_response`).
#[derive(Debug)]
pub struct Answers {
    /// By key, and by arrival under one key.
    records: Vec<Record>,
    /// Where the next choice starts.
    next: Option<u64>,
    numbers: u64,
    /// The name of the last answer's question. What a longer one left behind
    /// its end stays, which the names of records are compared with.
    question: [u8; MAX_NAME + 1],
    /// The type of the last answer's question.
    pub question_type: u16,
}

impl Default for Answers {
    fn default() -> Answers {
        Answers {
            records: Vec::new(),
            next: None,
            numbers: 0,
            question: [0; MAX_NAME + 1],
            question_type: 0,
        }
    }
}

/// What became of an answer (`RSLV_RESP_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Valid,
    Invalid,
    Error,
    NxDomain,
    Refused,
    NoAnswers,
    WrongName,
    CnameError,
    Truncated,
    QueryCount,
}

/// What an answer is checked against.
#[derive(Debug, Clone, Copy)]
pub struct Asked<'a> {
    pub labels: &'a [u8],
    pub query_type: u16,
    /// The most records an answer may announce.
    pub max_records: usize,
    /// A truncated answer to an `SRV` question is read for what it has.
    pub truncated_srv: bool,
    pub families: Families,
    pub now: u64,
}

struct Reader<'a> {
    message: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn bytes(&mut self, length: usize) -> Result<&'a [u8], Outcome> {
        let taken = self
            .message
            .get(self.at..self.at + length)
            .ok_or(Outcome::Invalid)?;
        self.at += length;
        Ok(taken)
    }

    fn word(&mut self) -> Result<u16, Outcome> {
        let bytes = self.bytes(2)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }
}

/// The fixed part of a record, after its name.
struct Head {
    kind: u16,
    length: usize,
}

impl Head {
    fn read(reader: &mut Reader<'_>) -> Result<Head, Outcome> {
        if reader.at >= reader.message.len() {
            return Err(Outcome::Invalid);
        }
        let kind = reader.word()?;
        // Class and time to live are not looked at.
        reader.bytes(2)?;
        reader.bytes(4)?;
        let length = usize::from(reader.word()?);
        if reader.at + length > reader.message.len() {
            return Err(Outcome::Invalid);
        }
        Ok(Head { kind, length })
    }
}

fn address(kind: u16, data: &[u8]) -> Result<IpAddr, Outcome> {
    match kind {
        wire::TYPE_A => <[u8; 4]>::try_from(data)
            .map(|a| IpAddr::V4(Ipv4Addr::from(a)))
            .map_err(|_| Outcome::Invalid),
        _ => <[u8; 16]>::try_from(data)
            .map(|a| IpAddr::V6(Ipv6Addr::from(a)))
            .map_err(|_| Outcome::Invalid),
    }
}

impl Answers {
    pub fn records(&self) -> &[Record] {
        &self.records
    }

    pub fn position(&self, number: u64) -> Option<usize> {
        self.records.iter().position(|r| r.number == number)
    }

    pub fn record_mut(&mut self, number: u64) -> Option<&mut Record> {
        self.records.iter_mut().find(|r| r.number == number)
    }

    pub fn remove(&mut self, at: usize) -> Record {
        let record = self.records.remove(at);
        if self.next == Some(record.number) {
            self.next = None;
        }
        record
    }

    /// `resolv_purge_resolution_answer_records()`
    pub fn clear(&mut self) {
        self.records.clear();
        self.next = None;
    }

    /// Reads an answer. Records it could read before a mistake are kept.
    pub fn read(&mut self, message: &[u8], asked: &Asked<'_>) -> Outcome {
        match self.parse(message, asked) {
            Ok(()) => Outcome::Valid,
            Err(outcome) => outcome,
        }
    }

    fn parse(&mut self, message: &[u8], asked: &Asked<'_>) -> Result<(), Outcome> {
        let mut reader = Reader { message, at: 0 };
        reader.word()?;
        // The flags are read before they are passed by.
        let flags = reader.word()?;
        // One without the QR bit is a query.
        if flags & 0x8000 == 0 {
            return Err(Outcome::Invalid);
        }
        match flags & 0xf {
            0 => {}
            3 => return Err(Outcome::NxDomain),
            5 => return Err(Outcome::Refused),
            _ => return Err(Outcome::Error),
        }
        if reader.word()? != 1 {
            return Err(Outcome::QueryCount);
        }
        let answers = usize::from(reader.word()?);
        if answers > asked.max_records {
            return Err(Outcome::Invalid);
        }
        let authorities = reader.word()?;
        let additionals = reader.word()?;

        let name = read_name(message, reader.at, &mut self.question[..MAX_NAME]);
        if name.length == 0 {
            return Err(Outcome::Invalid);
        }
        if self.question[..name.length] != *asked.labels {
            return Err(Outcome::WrongName);
        }
        reader.at += name.taken;
        let kind = reader.word()?;
        let class = reader.word()?;
        self.question_type = kind;
        // The answer to an A question may come once AAAA is asked.
        let address_type = |t: u16| t == wire::TYPE_A || t == wire::TYPE_AAAA;
        if class != wire::CLASS_IN
            || (kind != asked.query_type && !(address_type(kind) && address_type(asked.query_type)))
        {
            return Err(Outcome::Invalid);
        }
        if flags & 0x0200 != 0 && (kind != wire::TYPE_SRV || !asked.truncated_srv) {
            return Err(Outcome::Truncated);
        }
        if answers == 0 {
            return Err(Outcome::NoAnswers);
        }
        self.answer_records(&mut reader, answers, kind, asked)?;
        if kind == wire::TYPE_SRV {
            self.additional_records(&mut reader, authorities, additionals, asked)?;
        }
        Ok(())
    }

    fn answer_records(
        &mut self,
        reader: &mut Reader<'_>,
        count: usize,
        question_type: u16,
        asked: &Asked<'_>,
    ) -> Result<(), Outcome> {
        let message = reader.message;
        // The name records are to have: that of the question, or the target
        // of the last CNAME.
        let mut expected = self.question;
        let mut name_buffer = [0; MAX_NAME];
        // What a record of an unknown type is filed under.
        let mut key = 0;
        for i in 0..count {
            if reader.at >= message.len() {
                return Err(Outcome::Invalid);
            }
            let name = read_name(message, reader.at, &mut name_buffer);
            if name.length == 0 {
                return Err(Outcome::Invalid);
            }
            if question_type != wire::TYPE_SRV
                && expected[..name.length] != name_buffer[..name.length]
            {
                // The first record is not about what was asked, or the chain
                // of CNAMEs is broken.
                return Err(if i == 0 {
                    Outcome::Invalid
                } else {
                    Outcome::CnameError
                });
            }
            reader.at += name.taken;
            let head = Head::read(reader)?;
            let start = reader.at;
            let data = &message[start..start + head.length];
            let mut record = Record {
                number: 0,
                key: 0,
                kind: head.kind,
                data: Data::Other,
                port: 0,
                weight: 0,
                last_seen: asked.now,
                additional: None,
                servers: Vec::new(),
            };
            // The bytes passed over, which for SRV is what its name takes.
            let mut passed = head.length;
            match head.kind {
                wire::TYPE_A | wire::TYPE_AAAA => {
                    record.data = Data::Address(address(head.kind, data)?);
                    key = xxh32(data, head.kind.into());
                }
                wire::TYPE_CNAME => {
                    // A CNAME leads to nothing if no record follows.
                    if i + 1 == count {
                        return Err(Outcome::CnameError);
                    }
                    let target = read_name(message, start, &mut name_buffer);
                    if target.length == 0 {
                        return Err(Outcome::Invalid);
                    }
                    let target = &name_buffer[..target.length];
                    record.data = Data::Target(target.into());
                    key = xxh32(target, head.kind.into());
                    expected = [0; MAX_NAME + 1];
                    expected[..target.len()].copy_from_slice(target);
                }
                wire::TYPE_SRV => {
                    if head.length <= 6 {
                        return Err(Outcome::Invalid);
                    }
                    // The priority comes first, which nothing uses.
                    record.weight = u16::from_be_bytes([data[2], data[3]]);
                    record.port = u16::from_be_bytes([data[4], data[5]]);
                    let target = read_name(message, start + 6, &mut name_buffer);
                    if target.length == 0 {
                        return Err(Outcome::Invalid);
                    }
                    let labels = &name_buffer[..target.length];
                    record.data = Data::Target(labels.into());
                    key = xxh32(labels, head.kind.into());
                    passed = 6 + target.taken;
                }
                wire::TYPE_TXT => {
                    let (&length, text) = data.split_first().ok_or(Outcome::Invalid)?;
                    let text = text.get(..length.into()).ok_or(Outcome::Invalid)?;
                    record.data = Data::Target(text.into());
                    key = xxh32(text, head.kind.into());
                }
                _ => {}
            }
            reader.at = start + passed;
            self.keep(record, key);
        }
        Ok(())
    }

    /// Refreshes the record which says the same, or adds this one.
    fn keep(&mut self, mut record: Record, key: u32) {
        let first = self.records.partition_point(|r| r.key < key);
        let same = self.records[first..]
            .iter_mut()
            .take_while(|r| r.key == key)
            .filter(|r| r.kind == record.kind)
            .find(|r| match record.kind {
                wire::TYPE_A | wire::TYPE_AAAA | wire::TYPE_TXT => r.data == record.data,
                wire::TYPE_SRV => r.data == record.data && r.port == record.port,
                // CNAMEs and unknown types are added each time.
                _ => false,
            });
        if let Some(same) = same {
            if record.kind == wire::TYPE_SRV {
                same.weight = record.weight;
            }
            same.last_seen = record.last_seen;
            return;
        }
        record.number = self.numbers;
        self.numbers += 1;
        record.key = key;
        let at = self.records.partition_point(|r| r.key <= key);
        self.records.insert(at, record);
    }

    fn additional_records(
        &mut self,
        reader: &mut Reader<'_>,
        authorities: u16,
        additionals: u16,
        asked: &Asked<'_>,
    ) -> Result<(), Outcome> {
        let message = reader.message;
        // What follows the name of a record; the name itself may be zeroed.
        let mut name_buffer = [0; MAX_NAME + 1];
        for _ in 0..authorities {
            let name = read_name(message, reader.at, &mut name_buffer[..MAX_NAME]);
            // A broken name, or the root: without the latter's zero there is
            // no telling where the next record starts.
            if name.length == 0 && message.get(reader.at) != Some(&0) {
                return Ok(());
            }
            if reader.at + name.taken + 10 > message.len() {
                return Err(Outcome::Invalid);
            }
            reader.at += name.taken + 8;
            let length = usize::from(reader.word()?);
            reader.bytes(length)?;
        }
        for _ in 0..additionals {
            if reader.at >= message.len() {
                return Err(Outcome::Invalid);
            }
            name_buffer = [0; MAX_NAME + 1];
            let name = read_name(message, reader.at, &mut name_buffer[..MAX_NAME]);
            if name.length == 0 && message.get(reader.at) != Some(&0) {
                return Ok(());
            }
            name_buffer[name.length..].fill(0);
            reader.at += name.taken;
            let head = Head::read(reader)?;
            let data = reader.bytes(head.length)?;
            let wanted = match head.kind {
                wire::TYPE_A => asked.families.ipv4,
                wire::TYPE_AAAA => asked.families.ipv6,
                _ => false,
            };
            if wanted {
                let found = address(head.kind, data)?;
                self.additional(found, &name_buffer, name.length, asked.now);
            }
        }
        Ok(())
    }

    /// Gives an `SRV` record the address of an additional record.
    fn additional(&mut self, found: IpAddr, name: &[u8], length: usize, now: u64) {
        let srv = |r: &&mut Record| r.kind == wire::TYPE_SRV;
        let begins = |r: &Record| name.get(..r.target().len()) == Some(r.target());
        // The one which has it already, unless this answer gave it that.
        let known = self.records.iter_mut().filter(srv).find(|r| {
            r.target().len() == length
                && begins(r)
                && r.additional
                    .as_ref()
                    .is_some_and(|a| a.address == found && a.last_seen != now)
        });
        if let Some(known) = known {
            if let Some(additional) = &mut known.additional {
                additional.last_seen = now;
            }
            return;
        }
        let free = self
            .records
            .iter_mut()
            .filter(srv)
            .find(|r| r.additional.is_none() && begins(r));
        if let Some(free) = free {
            free.additional = Some(Additional {
                address: found,
                last_seen: now,
            });
        }
    }
}

/// What a requester prefers among the addresses.
#[derive(Debug, Clone, Default)]
pub struct Preference {
    /// The family which counts more, IPv4 if true; neither counts if the
    /// configuration says nothing.
    pub ipv4: Option<bool>,
    /// `resolve-net`: networks and their masks.
    pub networks: Vec<(IpAddr, IpAddr)>,
    pub duplicates: bool,
}

/// What the choice says (`RSLV_UPD_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Choice {
    /// The server keeps what it has.
    Keep,
    /// It is to have this address.
    Change(IpAddr),
    NoAddress,
}

/// The server a choice is made for.
pub struct Owner<'a> {
    /// The address it has, if it is one of the internet.
    pub current: Option<IpAddr>,
    /// Whether another server of its backend has the address of the record.
    pub taken: &'a dyn Fn(&[ServerId]) -> bool,
}

fn inside(address: IpAddr, (network, mask): (IpAddr, IpAddr)) -> bool {
    match (address, network, mask) {
        (IpAddr::V4(a), IpAddr::V4(n), IpAddr::V4(m)) => {
            a.to_bits() & m.to_bits() == n.to_bits() & m.to_bits()
        }
        (IpAddr::V6(a), IpAddr::V6(n), IpAddr::V6(m)) => {
            a.to_bits() & m.to_bits() == n.to_bits() & m.to_bits()
        }
        _ => false,
    }
}

impl Answers {
    /// The address which suits best: that of the preferred family, then of a
    /// preferred network, then one no other server of the backend has, then
    /// the current one. The search starts where the last one found its best.
    ///
    /// Returns the choice and the number of the record the server is to be
    /// filed under.
    pub fn choose(
        &mut self,
        preference: &Preference,
        owner: Option<&Owner<'_>>,
        families: Families,
    ) -> (Choice, Option<u64>) {
        if self.records.is_empty() {
            return (Choice::NoAddress, None);
        }
        let start = self.next.and_then(|n| self.position(n)).unwrap_or(0);
        let mut best: [Option<IpAddr>; 2] = [None, None];
        let mut found = None;
        let mut current_found = false;
        let mut best_score = None;
        let count = self.records.len();
        for at in (start..count).chain(0..start) {
            let record = &self.records[at];
            let Some(address) = record.address().filter(|&a| families.takes(a)) else {
                continue;
            };
            let ipv4 = address.is_ipv4();
            let mut score = if preference.ipv4 == Some(ipv4) { 8 } else { 0 };
            if preference.networks.iter().any(|&n| inside(address, n)) {
                score += 4;
            }
            match owner {
                Some(owner) if (owner.taken)(&record.servers) => {
                    if !preference.duplicates {
                        continue;
                    }
                }
                _ => score += 2,
            }
            let current = owner.and_then(|o| o.current) == Some(address);
            score += i32::from(current);
            if best_score.is_none_or(|best| score > best) {
                self.next = self.records.get(at + 1).map(|r| r.number);
                best[usize::from(ipv4)] = Some(address);
                found = Some(record.number);
                current_found = current;
                if score == 15 {
                    return (Choice::Keep, owner.and(found));
                }
                best_score = Some(score);
            }
        }
        let [v6, v4] = best;
        let chosen = if preference.ipv4 == Some(true) {
            v4.or(v6)
        } else {
            v6.or(v4)
        };
        let Some(chosen) = chosen else {
            return (Choice::NoAddress, None);
        };
        let choice = if current_found {
            Choice::Keep
        } else {
            Choice::Change(chosen)
        };
        (choice, owner.and(found))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NAME: &[u8] = b"\x01a\x04test";

    /// An answer to a question of `kind` with these records, each a type and
    /// its data, under the name of the question.
    fn message(kind: u16, records: &[(u16, &[u8])]) -> Vec<u8> {
        let count = records.len() as u8;
        let mut out = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, count, 0, 0, 0, 0];
        out.extend_from_slice(NAME);
        out.extend_from_slice(&[0, 0, kind as u8, 0, 1]);
        for (kind, data) in records {
            out.extend_from_slice(&[0xc0, 0x0c, 0, *kind as u8, 0, 1, 0, 0, 0, 30]);
            out.extend_from_slice(&[0, data.len() as u8]);
            out.extend_from_slice(data);
        }
        out
    }

    fn asked(query_type: u16) -> Asked<'static> {
        Asked {
            labels: NAME,
            query_type,
            max_records: 35,
            truncated_srv: false,
            families: Families {
                ipv4: true,
                ipv6: true,
            },
            now: 0,
        }
    }

    fn read(message: &[u8]) -> (Outcome, usize) {
        let mut answers = Answers::default();
        let outcome = answers.read(message, &asked(wire::TYPE_A));
        (outcome, answers.records().len())
    }

    #[test]
    fn the_same_address_twice_is_one_record() {
        let a = [127, 0, 0, 1];
        let answer = message(1, &[(1, &a), (1, &a)]);
        assert_eq!(read(&answer), (Outcome::Valid, 1));
    }

    #[test]
    fn what_was_read_before_a_mistake_stays() {
        let answer = message(1, &[(1, &[127, 0, 0, 1]), (1, &[127, 0, 0])]);
        assert_eq!(read(&answer), (Outcome::Invalid, 1));
    }

    #[test]
    fn answers_which_are_refused() {
        let good = message(1, &[(1, &[127, 0, 0, 1])]);
        let flagged = |at: usize, value: u8| {
            let mut answer = good.clone();
            answer[at] = value;
            read(&answer).0
        };
        assert_eq!(flagged(2, 0x01), Outcome::Invalid);
        assert_eq!(flagged(2, 0x83), Outcome::Truncated);
        assert_eq!(flagged(3, 0x83), Outcome::NxDomain);
        assert_eq!(flagged(3, 0x85), Outcome::Refused);
        assert_eq!(flagged(3, 0x82), Outcome::Error);
        assert_eq!(flagged(5, 2), Outcome::QueryCount);
        assert_eq!(flagged(7, 0), Outcome::NoAnswers);
        assert_eq!(flagged(7, 36), Outcome::Invalid);
        assert_eq!(flagged(13, b'b'), Outcome::WrongName);
        assert_eq!(read(&message(1, &[(5, b"\x01b\0")])).0, Outcome::CnameError);
        for end in 0..good.len() {
            assert_ne!(read(&good[..end]).0, Outcome::Valid, "cut at {end}");
        }
    }

    #[test]
    fn a_server_with_no_preference_takes_what_comes_first() {
        let four = [127, 0, 0, 1];
        let six = [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let answer = message(1, &[(1, &four), (28, &six)]);
        let choice = |prefer| {
            let mut answers = Answers::default();
            answers.read(&answer, &asked(wire::TYPE_A));
            let preference = Preference {
                ipv4: prefer,
                ..Preference::default()
            };
            let families = asked(wire::TYPE_A).families;
            answers.choose(&preference, None, families).0
        };
        let first = {
            let mut answers = Answers::default();
            answers.read(&answer, &asked(wire::TYPE_A));
            answers.records()[0].address().expect("an address")
        };
        assert_eq!(choice(None), Choice::Change(first));
        assert_eq!(choice(Some(true)), Choice::Change(four.into()));
        assert_eq!(choice(Some(false)), Choice::Change(six.into()));
    }
}
