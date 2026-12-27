//! What a resolution does to those who want it: servers take addresses, `SRV`
//! records take servers, and both go under maintenance when names fail.
//! C: server.c: snr_resolution_cb(), snr_resolution_error_cb(),
//! srvrq_resolution_error_cb(), srv_set_fqdn(); resolvers.c:
//! resolv_check_response()

use hap_core::msg;
use std::collections::VecDeque;
use std::fmt::Display;

use hap_core::text::invalid_prefix_char;

use super::answer::{Choice, Data, Owner, Preference, ServerId};
use super::engine::{Cause, Engine, Requester, Status, Target, World, count};
use super::wire;

/// A server which has a `resolvers` section.
#[derive(Debug, Default)]
pub struct Member {
    /// The name it has now.
    pub hostname: Option<Vec<u8>>,
    pub preference: Preference,
    pub ignore_weight: bool,
    /// Its name is not to be resolved: an additional record or nothing gives
    /// it its address (`SRV_F_NO_RESOLUTION`).
    pub no_resolution: bool,
    pub request: Option<u64>,
    /// The `SRV` name which fills it.
    pub srvrq: Option<usize>,
    /// Until when the name a server state file has given it waits for its
    /// record.
    pub named_until: Option<u64>,
    /// The record whose address it has: resolution and number.
    pub(super) address_link: Option<(u64, u64)>,
    /// The `SRV` record it serves.
    pub(super) service_link: Option<(u64, u64)>,
}

/// An `SRV` name of a backend (`struct resolv_srvrq`).
#[derive(Debug)]
pub struct Srvrq {
    pub proxy: usize,
    /// The servers no record uses.
    free: VecDeque<ServerId>,
    /// And those which have a name already, from a server state file.
    named: Vec<ServerId>,
}

/// What names a server cannot have.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unset;

impl Engine {
    /// Links a server to the resolution of its name, unless it has none.
    pub fn link_server(&mut self, server: ServerId, now: u64) {
        let Some(member) = self.members.get(&server) else {
            return;
        };
        let bufsize = self.config.bufsize;
        let labels = member
            .hostname
            .as_ref()
            .and_then(|name| wire::to_labels(name, bufsize));
        let ipv4 = member.preference.ipv4;
        let request = match member.request {
            Some(request) => request,
            None => {
                let request = self.add_request(Requester::Server(server));
                if let Some(member) = self.members.get_mut(&server) {
                    member.request = Some(request);
                }
                request
            }
        };
        if self.resolution_of(request).is_none() {
            let kind = self.address_type(ipv4 == Some(true));
            self.attach(request, labels, kind, now);
        }
    }

    pub fn resolution_of(&self, request: u64) -> Option<u64> {
        self.requests.get(&request)?.resolution
    }

    /// Adds the `SRV` name of a backend and starts to resolve it.
    pub fn add_srvrq(&mut self, proxy: usize, name: &[u8], now: u64) -> usize {
        let at = self.srvrqs.len();
        let labels = wire::to_labels(name, self.config.bufsize);
        let request = self.add_request(Requester::Srvrq(at));
        self.srvrqs.push(Srvrq {
            proxy,
            free: VecDeque::new(),
            named: Vec::new(),
        });
        self.attach(request, labels, wire::TYPE_SRV, now);
        at
    }

    /// Makes a server one for the records of an `SRV` name to take.
    pub fn offer(&mut self, srvrq: usize, server: ServerId) {
        if let Some(member) = self.members.get_mut(&server) {
            member.srvrq = Some(srvrq);
            self.srvrqs[srvrq].free.push_back(server);
        }
    }

    /// Gives a server of an `SRV` name the host name a server state file had
    /// for it (`srv_apply_server_state_line`).
    pub fn offer_named(&mut self, srvrq: usize, server: ServerId, name: &[u8], until: u64) {
        if let Some(member) = self.members.get_mut(&server) {
            member.srvrq = Some(srvrq);
            member.hostname = Some(name.to_vec());
            member.named_until = Some(until);
            self.srvrqs[srvrq].named.push(server);
            self.named_due = Some(self.named_due.map_or(until, |due| due.min(until)));
        }
    }

    /// The server which waits for a record with this target and port, in
    /// either case of letters.
    fn take_named(
        &mut self,
        world: &mut dyn World,
        srvrq: usize,
        target: &[u8],
        port: u16,
    ) -> Option<ServerId> {
        let named = &self.srvrqs[srvrq].named;
        if named.is_empty() {
            return None;
        }
        let target = wire::from_labels(target)?;
        let at = named.iter().position(|&server| {
            let name = self.members.get(&server).and_then(|m| m.hostname.as_ref());
            name.is_some_and(|name| name.eq_ignore_ascii_case(&target))
                && world.current(server).target.port == port
        })?;
        Some(self.srvrqs[srvrq].named.remove(at))
    }

    /// Frees the servers whose name no record has taken in time
    /// (`resolv_srvrq_expire_task`).
    pub fn expire_named(&mut self, world: &mut dyn World, now: u64) {
        if self.named_due.is_none_or(|due| due > now) {
            return;
        }
        for srvrq in 0..self.srvrqs.len() {
            for server in self.srvrqs[srvrq].named.clone() {
                let until = self.members.get(&server).and_then(|m| m.named_until);
                if until.is_some_and(|until| until <= now) {
                    self.srvrqs[srvrq].named.retain(|&s| s != server);
                    self.clean_up(world, server, now);
                }
            }
        }
        let waiting = self.srvrqs.iter().flat_map(|s| &s.named);
        let untils = waiting.filter_map(|server| self.members.get(server)?.named_until);
        self.named_due = untils.min();
    }

    fn unlink_address(&mut self, server: ServerId) {
        let member = self.members.get_mut(&server);
        let link = member.and_then(|m| m.address_link.take());
        self.unfile(server, link);
    }

    fn unlink_service(&mut self, server: ServerId) {
        let member = self.members.get_mut(&server);
        let link = member.and_then(|m| m.service_link.take());
        self.unfile(server, link);
    }

    fn unfile(&mut self, server: ServerId, link: Option<(u64, u64)>) {
        if let Some((resolution, number)) = link
            && let Some(resolution) = self.resolutions.get_mut(&resolution)
            && let Some(record) = resolution.answers.record_mut(number)
        {
            record.servers.retain(|&s| s != server);
        }
    }

    /// Cuts the links to records which are about to be forgotten.
    pub fn forget_links(&mut self, servers: &[ServerId], resolution: u64) {
        for server in servers {
            let Some(member) = self.members.get_mut(server) else {
                continue;
            };
            for link in [&mut member.address_link, &mut member.service_link] {
                if link.is_some_and(|(of, _)| of == resolution) {
                    *link = None;
                }
            }
        }
    }

    /// What a requester loses with its resolution
    /// (`resolv_detach_from_resolution_answer_items()`).
    pub fn detach(&mut self, world: &mut dyn World, id: u64, owner: &Requester, now: u64) {
        match *owner {
            Requester::Server(server) => self.unlink_address(server),
            Requester::Srvrq(at) => {
                let Some(resolution) = self.resolutions.get(&id) else {
                    return;
                };
                let records = resolution.answers.records().iter();
                let mine: Vec<ServerId> = records
                    .filter(|r| r.kind == wire::TYPE_SRV)
                    .flat_map(|r| r.servers.iter().copied())
                    .filter(|s| self.members.get(s).is_some_and(|m| m.srvrq == Some(at)))
                    .collect();
                for server in mine {
                    self.clean_up(world, server, now);
                }
            }
            Requester::Stream(_) | Requester::Text(_) => {}
        }
    }

    /// Frees a server from the `SRV` record it served
    /// (`resolv_srvrq_cleanup_srv()`).
    fn clean_up(&mut self, world: &mut dyn World, server: ServerId, now: u64) {
        let Some(member) = self.members.get(&server) else {
            return;
        };
        let srvrq = member.srvrq;
        if let Some(request) = member.request {
            self.unlink(world, request, now);
        }
        if srvrq.is_some() && !world.current(server).down {
            world.set_down(server, Cause::NoEntry);
        }
        if let Some(member) = self.members.get_mut(&server) {
            member.hostname = None;
            member.no_resolution = true;
        }
        let none = Target {
            address: None,
            port: 0,
            mapped: false,
        };
        world.set_target(server, none, Updater::None);
        self.unlink_service(server);
        if let Some(srvrq) = srvrq {
            self.srvrqs[srvrq].free.push_back(server);
        }
    }

    /// Puts a server under maintenance if the state of its resolution calls
    /// for it now. False if nothing changed (`snr_set_srv_down()`).
    fn set_down(&mut self, world: &mut dyn World, server: ServerId, now: u64) -> bool {
        if world.current(server).down {
            return false;
        }
        let Some(member) = self.members.get(&server) else {
            return false;
        };
        let resolution = member
            .request
            .and_then(|request| self.resolution_of(request))
            .and_then(|id| self.resolutions.get(&id));
        let cause = match resolution {
            None if member.srvrq.is_some() => Cause::NoEntry,
            None => return false,
            Some(resolution) => {
                let expired = |hold: u32| resolution.last_valid + u64::from(hold) <= now;
                let hold = &self.config.hold;
                match resolution.status {
                    Status::None => return false,
                    Status::Valid => Cause::NoAddress,
                    Status::Nx if expired(hold.nx) => Cause::NxDomain,
                    Status::Timeout if expired(hold.timeout) => Cause::Timeout,
                    Status::Refused if expired(hold.refused) => Cause::Refused,
                    Status::Invalid | Status::Other if expired(hold.other) => Cause::Other,
                    _ => return false,
                }
            }
        };
        world.set_down(server, cause);
        true
    }

    fn unset_address(&mut self, world: &mut dyn World, server: ServerId) {
        let mut target = world.current(server).target;
        target.address = None;
        world.set_target(server, target, Updater::None);
    }

    /// Gives a server the address of the records, if it wants another
    /// (`snr_resolution_cb()`).
    fn take_address(
        &mut self,
        world: &mut dyn World,
        id: u64,
        server: ServerId,
        nameserver: Option<usize>,
        now: u64,
    ) {
        let Some(member) = self.members.get(&server) else {
            return;
        };
        if member.srvrq.is_some() && member.no_resolution {
            return;
        }
        let current = world.current(server);
        let families = self.config.families;
        let linked = member.address_link.is_some();
        let (choice, record) = if current.foreign {
            if let Some(nameserver) = nameserver {
                count(&self.nameservers[nameserver].counters.invalid);
            }
            (Choice::NoAddress, None)
        } else if linked {
            (Choice::Keep, None)
        } else {
            let Some(resolution) = self.resolutions.get_mut(&id) else {
                return;
            };
            let taken = |servers: &[ServerId]| {
                servers
                    .iter()
                    .any(|&other| other.0 == server.0 && other != server)
            };
            let owner = Owner {
                current: current.target.address,
                taken: &taken,
            };
            resolution
                .answers
                .choose(&member.preference, Some(&owner), families)
        };
        if let Some(number) = record
            && let Some(resolution) = self.resolutions.get_mut(&id)
            && let Some(record) = resolution.answers.record_mut(number)
        {
            record.servers.push(server);
            if let Some(member) = self.members.get_mut(&server) {
                member.address_link = Some((id, number));
            }
        }
        match choice {
            Choice::Keep => {}
            Choice::Change(address) => {
                let by = match nameserver {
                    Some(nameserver) => {
                        let nameserver = &self.nameservers[nameserver];
                        count(&nameserver.counters.update);
                        Updater::Resolver(self.config.name.clone(), nameserver.name.clone())
                    }
                    None => Updater::Cache,
                };
                let target = Target {
                    address: Some(address),
                    ..current.target
                };
                world.set_target(server, target, by);
            }
            Choice::NoAddress => {
                if self.set_down(world, server, now) {
                    self.unset_address(world, server);
                }
            }
        }
    }

    /// Tells one requester of an answer.
    pub fn succeeded(
        &mut self,
        world: &mut dyn World,
        id: u64,
        request: u64,
        nameserver: Option<usize>,
        now: u64,
    ) {
        match self.requests.get(&request).map(|r| &r.owner) {
            Some(&Requester::Server(server)) => {
                self.take_address(world, id, server, nameserver, now);
            }
            Some(Requester::Stream(wake)) => wake.notify_one(),
            Some(Requester::Text(reader)) => {
                let records = self.resolutions.get(&id).map(|r| r.answers.records());
                let texts = records.unwrap_or_default().iter();
                let texts = texts.filter(|r| r.kind == wire::TYPE_TXT);
                reader.answered(Ok(texts.map(|r| r.target().to_vec()).collect()));
            }
            Some(Requester::Srvrq(_)) | None => {}
        }
    }

    /// Tells one requester of a failure. True if the records are to be kept.
    pub fn failed(&mut self, world: &mut dyn World, id: u64, request: u64, now: u64) -> bool {
        let Some(owner) = self.requests.get(&request).map(|r| r.owner.clone()) else {
            return false;
        };
        match &owner {
            Requester::Server(server) => {
                let server = *server;
                if !self.set_down(world, server, now) {
                    return true;
                }
                self.unset_address(world, server);
                self.detach(world, id, &owner, now);
            }
            Requester::Srvrq(_) => {
                let Some(resolution) = self.resolutions.get(&id) else {
                    return false;
                };
                let hold = &self.config.hold;
                let wait = match resolution.status {
                    Status::Nx => hold.nx,
                    Status::Timeout => hold.timeout,
                    Status::Refused => hold.refused,
                    _ => hold.other,
                };
                if resolution.last_valid + u64::from(wait) > now {
                    return true;
                }
                self.detach(world, id, &owner, now);
            }
            Requester::Stream(wake) => wake.notify_one(),
            Requester::Text(reader) => {
                let status = self.resolutions.get(&id).map(|r| r.status);
                reader.answered(Err(status.unwrap_or(Status::None).number()));
            }
        }
        false
    }

    /// Forgets the records nobody has heard of for too long, and gives the
    /// `SRV` records servers (`resolv_check_response()`).
    pub fn check_records(&mut self, world: &mut dyn World, id: u64, now: u64) {
        let obsolete = u64::from(self.config.hold.obsolete);
        let Some(resolution) = self.resolutions.get(&id) else {
            return;
        };
        let records = resolution.answers.records().iter();
        let numbers: Vec<u64> = records.map(|r| r.number).collect();
        let requesters = resolution.requesters.clone();
        for number in numbers {
            let Some(resolution) = self.resolutions.get_mut(&id) else {
                return;
            };
            let Some(record) = resolution.answers.record_mut(number) else {
                continue;
            };
            if record
                .additional
                .as_ref()
                .is_some_and(|a| a.last_seen + obsolete < now)
            {
                record.additional = None;
            }
            let kind = record.kind;
            if record.last_seen + obsolete < now {
                let servers = record.servers.clone();
                match kind {
                    wire::TYPE_SRV => {
                        for server in servers {
                            self.clean_up(world, server, now);
                        }
                    }
                    _ => self.forget_links(&servers, id),
                }
                if let Some(resolution) = self.resolutions.get_mut(&id)
                    && let Some(at) = resolution.answers.position(number)
                {
                    resolution.answers.remove(at);
                }
                continue;
            }
            if kind != wire::TYPE_SRV {
                continue;
            }
            for &request in &requesters {
                if let Some(&Requester::Srvrq(srvrq)) =
                    self.requests.get(&request).map(|r| &r.owner)
                {
                    self.serve(world, (id, number), srvrq, now);
                }
            }
        }
    }

    /// Finds the server of an `SRV` record and updates it.
    fn serve(&mut self, world: &mut dyn World, (id, number): (u64, u64), srvrq: usize, now: u64) {
        let Some(resolution) = self.resolutions.get_mut(&id) else {
            return;
        };
        let Some(record) = resolution.answers.record_mut(number) else {
            return;
        };
        let used = record
            .servers
            .iter()
            .copied()
            .find(|s| self.members.get(s).is_some_and(|m| m.srvrq == Some(srvrq)));
        let port = record.port;
        let weight = record.weight;
        let additional = record.additional.as_ref().map(|a| a.address);
        let target_labels: Box<[u8]> = match &record.data {
            Data::Target(target) => target.clone(),
            _ => return,
        };
        let used = used.or_else(|| self.take_named(world, srvrq, &target_labels, port));
        let Some(server) = used.or_else(|| self.srvrqs[srvrq].free.pop_front()) else {
            return;
        };
        let Some(member) = self.members.get_mut(&server) else {
            return;
        };
        member.no_resolution = additional.is_some();
        member.named_until = None;
        let (hostname, ignore_weight) = (member.hostname.is_some(), member.ignore_weight);
        let own = member.request;
        let mut target = world.current(server).target;
        target.port = port;
        target.mapped = false;
        match additional {
            Some(address) => {
                target.address = Some(address);
                // Its own resolution is of no use.
                if let Some(own) = own {
                    self.unlink(world, own, now);
                }
                world.set_target(server, target, Updater::Additional);
            }
            None => world.set_target(server, target, Updater::None),
        }
        if !hostname {
            let Some(name) = wire::from_labels(&target_labels) else {
                return;
            };
            let message = self.update_fqdn(world, server, &name, "SRV record", now);
            world.notice(server, message);
        }
        if let Some(resolution) = self.resolutions.get_mut(&id)
            && let Some(record) = resolution.answers.record_mut(number)
            && let Some(member) = self.members.get_mut(&server)
            && member.service_link.is_none()
        {
            record.servers.push(server);
            member.service_link = Some((id, number));
        }
        let member = self.members.get(&server);
        if member.is_some_and(|m| !m.no_resolution)
            && own.and_then(|own| self.resolution_of(own)).is_none()
        {
            self.link_server(server, now);
        }
        if !ignore_weight {
            world.set_weight(server, weight.div_ceil(256));
        }
    }

    /// Changes the name of a server (`srv_set_fqdn()`). Fails for one whose
    /// resolution was not set up at start.
    fn set_fqdn(
        &mut self,
        world: &mut dyn World,
        server: ServerId,
        name: &[u8],
        now: u64,
    ) -> Result<(), Unset> {
        let member = self.members.get(&server).ok_or(Unset)?;
        if member.request.is_none() && member.srvrq.is_none() {
            return Err(Unset);
        }
        let labels = wire::to_labels(name, self.config.bufsize).ok_or(Unset)?;
        let resolution = member
            .request
            .and_then(|request| self.resolution_of(request))
            .and_then(|id| self.resolutions.get(&id));
        if resolution.is_some_and(|r| r.labels.as_deref() == Some(&labels[..])) {
            return Ok(());
        }
        if let Some(request) = member.request {
            self.unlink(world, request, now);
        }
        let Some(member) = self.members.get_mut(&server) else {
            return Ok(());
        };
        member.hostname = Some(name.to_vec());
        if !member.no_resolution {
            self.link_server(server, now);
        }
        Ok(())
    }

    /// Changes the name of a server and says what became of it
    /// (`srv_update_fqdn()`).
    pub fn update_fqdn(
        &mut self,
        world: &mut dyn World,
        server: ServerId,
        name: &[u8],
        updater: impl Display,
        now: u64,
    ) -> Vec<u8> {
        let old = self.members.get(&server).and_then(|m| m.hostname.clone());
        let message = if old.as_deref() == Some(name) {
            b"no need to change the FDQN".to_vec()
        } else if name.len() > wire::MAX_NAME || invalid_prefix_char(name).is_some() {
            msg!("invalid fqdn '{}'", name)
        } else {
            let of = world.name(server);
            let old = old.as_deref().unwrap_or(b"(null)");
            match self.set_fqdn(world, server, name, now) {
                Ok(()) => {
                    world.renamed(server);
                    msg!("{} changed its FQDN from {} to {}", of, old, name)
                }
                Err(Unset) => msg!("could not update {} FQDN", of),
            }
        };
        msg!("{} by '{}'\n", message, updater.to_string())
    }
}

/// Who changes the address of a server (`SERVER_INETADDR_UPDATER_*`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Updater {
    /// Nobody is told.
    None,
    /// The section and the name server which answered.
    Resolver(Vec<u8>, Vec<u8>),
    /// An answer another server already got.
    Cache,
    /// An additional record.
    Additional,
}
