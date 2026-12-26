//! The challenge of an authorization, and what is done so that the server
//! finds the answer to it.
//! C: acme.c: acme_res_auth()

use hap_lua::api::AcmeDeploy;
use hap_sample::mjson_string;
use hap_tls::jose::SigningKey;

use super::messages::{starts, string, value};
use super::task::{Step, Task};
use super::{NOTICE, log};
use crate::runtime::Shared;

/// `LOG_INFO`
const INFO: u8 = 6;

/// How many `issuer-domain-names` a `dns-persist-01` challenge may name.
const ISSUERS: usize = 10;

impl Task {
    /// Takes the challenge of the section's kind from the authorization and
    /// prepares the answer to it.
    pub(super) fn choose_challenge(
        &mut self,
        shared: &Shared,
        body: &[u8],
        url: &[u8],
        size: usize,
    ) -> Result<(), Step> {
        let section = self.section.clone();
        let wanted = &section.config.challenge;
        let is = |kind: &str| wanted.eq_ignore_ascii_case(kind.as_bytes());
        for number in 0.. {
            if number >= 1000 {
                return Err(Step::Retry(Vec::new()));
            }
            let Some(challenge) = value(body, &format!("$.challenges[{number}]")) else {
                break;
            };
            let missing = |what: &str| {
                let said = format!(
                    "couldn't get a {what} in challenges[{number}] from Authorization URL \""
                );
                Step::Retry([said.as_bytes(), url, b"\""].concat())
            };
            let kind = string(challenge, "$.type", size);
            let kind = kind.ok_or_else(|| missing("challenge type"))?;
            if !starts(wanted, &kind) {
                continue;
            }
            let target = string(challenge, "$.url", size);
            let target = target.ok_or_else(|| missing("challenge URL"))?;
            self.authorizations[self.at].challenge = target;
            if is("dns-persist-01") {
                self.say_persistent(shared, challenge, size)?;
                break;
            }
            // Its digest is of the whole token, zero bytes included.
            let token = mjson_string(challenge, b"$.token", size);
            let token = token.ok_or_else(|| missing("token"))?;
            if is("dns-01") {
                self.deploy(shared, &token, body);
            } else {
                let token = string(challenge, "$.token", size).unwrap_or_default();
                self.authorizations[self.at].token = Some(token.clone());
                if !is("http-01") {
                    let why = [b"impossible acme challenge: ", &wanted[..]].concat();
                    return Err(Step::Retry(why));
                }
                self.add_token(shared, &token).map_err(Step::Retry)?;
            }
            break;
        }
        Ok(())
    }

    /// Says which `TXT` record a `dns-persist-01` challenge accepts.
    fn say_persistent(
        &self,
        shared: &Shared,
        challenge: &[u8],
        size: usize,
    ) -> Result<(), Step> {
        let fail = |why: &str| Step::Retry(why.as_bytes().to_vec());
        let (domain, wildcard) = {
            let state = self.progress.state.lock();
            let one = &state.list[self.at];
            (one.dns.clone(), one.wildcard)
        };
        let account = self.kid.as_deref().unwrap_or_default();
        let mut values = Vec::new();
        for number in 0.. {
            let path = format!("$.issuer-domain-names[{number}]");
            if value(challenge, &path).is_none() {
                if number == 0 {
                    return Err(fail("0 entries in acme issuer-domain-names"));
                }
                break;
            }
            if number >= ISSUERS {
                return Err(fail("more than 10 entries in acme issuer-domain-names"));
            }
            let issuer = string(challenge, &path, size);
            let issuer = issuer.ok_or_else(|| {
                fail("found values other than strings in acme issuer-domain-names")
            })?;
            if number > 0 {
                values.extend_from_slice(b" OR ");
            }
            let policy: &[u8] = if wildcard { b"; policy=wildcard" } else { b"" };
            let entry = [b"\"", &issuer[..], b"; accounturi=", account, policy, b"\""];
            values.extend(entry.concat());
            // A buffer holds no more.
            values.truncate(size.saturating_sub(1));
        }
        log(
            shared,
            INFO,
            &[
                b"acme: ",
                self.name(),
                b": dns-persist-01 requires to set the \"_validation-persist.",
                &domain,
                b"\" TXT record to ",
                &values,
            ],
        );
        Ok(())
    }

    /// Tells the operator, the `dpapi` ring and scripts which `TXT` record a
    /// `dns-01` challenge wants.
    fn deploy(&mut self, shared: &Shared, token: &[u8], body: &[u8]) {
        let thumbprint = self.account.thumbprint();
        let record = SigningKey::txt_record(token, &thumbprint);
        self.authorizations[self.at].token = Some(record.clone());
        let section = self.section.clone();
        let (domain, wildcard) = {
            let state = self.progress.state.lock();
            let one = &state.list[self.at];
            (one.dns.clone(), one.wildcard)
        };
        let name = self.name();
        if section.cond() & hap_config::sections::acme::ready::CLI != 0 {
            let star: &[u8] = if wildcard { b"*." } else { b"" };
            log(
                shared,
                NOTICE,
                &[
                    b"acme: ",
                    name,
                    b": dns-01 requires to set the \"_acme-challenge.",
                    &domain,
                    b"\" TXT record to \"",
                    &record,
                    b"\" and use the \"acme challenge_ready ",
                    name,
                    b" domain ",
                    star,
                    &domain,
                    b"\" command over the CLI",
                ],
            );
        }
        let mut lines = [
            b"acme deploy ",
            name,
            b" thumbprint ",
            thumbprint.as_bytes(),
            b"\n",
        ]
        .concat();
        let settings = [
            (&b"provider-name"[..], &section.config.provider),
            (b"acme-vars", &section.config.vars),
        ];
        for (keyword, setting) in settings {
            if let Some(setting) = setting {
                lines.extend([keyword, b" \"", setting, b"\"\n"].concat());
            }
        }
        lines.extend([b"dns-01-record \"", &record[..], b"\"\n"].concat());
        lines.extend([body, b"\n"].concat());
        shared.logs.event(b"dpapi", &lines, shared.local_time);
        crate::lua::events::acme(shared, name, || {
            Some(AcmeDeploy {
                domain,
                wildcard,
                thumbprint: thumbprint.into_bytes(),
                dns_record: record,
                provider: section.config.provider.clone(),
                vars: section.config.vars.clone(),
            })
        });
    }
}
