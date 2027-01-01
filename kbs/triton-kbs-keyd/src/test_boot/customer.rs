//! What a customer key protects, through the front, the writer and Trustee: a secret that needs an
//! approval of the machine, and the own secrets of a machine before and after a handover.

use triton_kbs_sandbox::console;
use triton_kbs_writer::testing::triton_approval::{GroupId, Handover, KeySet, Scope, Statement};
use triton_kbs_writer::testing::{self as writer_testing, CustomerKey, TEST_OWNER};

use super::probe::{Client, Guest, bearer, claims, ear, failed, mint, now};
use crate::keys::DerivedKeys;
use crate::{Error, Result, token};

const MACHINE: &str = "0123456789abcdef";
const VALUE: &str = "a protected value";

fn bad(why: impl std::fmt::Display) -> Error {
    Error::Supervise(format!("test probe: customer key: {why}"))
}

/// One Machine as Trustee's AS attests it: its packed init-data and its HOST_DATA.
struct Machine {
    init_data: String,
    host_data: String,
    bearer: String,
}

struct Customer<'a> {
    client: &'a Client,
    guest: Guest,
    key: CustomerKey,
    group: GroupId,
    genesis: [u8; 64],
    ticket: String,
}

impl Customer<'_> {
    fn scope(&self) -> Scope<'_> {
        Scope {
            genesis: &self.genesis,
            account: TEST_OWNER,
        }
    }

    fn machine(&self, keys: &DerivedKeys, note: &str, space: Option<&str>) -> Result<Machine> {
        let (init_data, host_data) =
            writer_testing::init_data(self.group.as_str(), TEST_OWNER, note);
        let mut claims = ear(TEST_OWNER)?;
        let cpu = &mut claims["submods"]["cpu0"];
        cpu["ear_attester_claims"]["init_data"] = host_data.as_str().into();
        let verified = &mut cpu["ear_verifier_claims"];
        verified["runtime_data"] = self.guest.runtime_data()?;
        verified["init_data"]["triton.resources"] = format!("_secret.{}/db", self.group).into();
        if let Some(space) = space {
            verified["init_data"]["triton.space"] = space.into();
        }
        let jwt = mint(&keys.token, &token::certificate(keys)?, &claims, "ES384")?;
        Ok(Machine {
            init_data,
            host_data,
            bearer: format!("Bearer {jwt}"),
        })
    }

    /// One request with the customer's ticket.
    async fn ticket(&self, method: &str, path: &str, body: &str, want: u16) -> Result<()> {
        self.signed(method, path, None, body, want).await
    }

    async fn signed(
        &self,
        method: &str,
        path: &str,
        signature: Option<&str>,
        body: &str,
        want: u16,
    ) -> Result<()> {
        let mut headers = vec![("authorization", self.ticket.as_str())];
        headers.extend(signature.map(|s| ("triton-signature", s)));
        let path = format!("/triton/v1/{path}");
        let answer = self.client.tls(method, &path, &headers, body).await?;
        match answer.status == want {
            true => Ok(()),
            false => Err(failed(&format!("{method} {path}, want {want}"), &answer)),
        }
    }

    /// A read from inside a Machine. With `want`, the Machine decrypts this value, else it gets 403.
    async fn read(&self, machine: &Machine, path: &str, want: Option<&str>) -> Result<String> {
        let path = format!("/kbs/v0/resource/{path}");
        let headers = [("authorization", machine.bearer.as_str())];
        let answer = self.client.tls("GET", &path, &headers, "").await?;
        if answer.status != if want.is_some() { 200 } else { 403 } {
            return Err(failed(&format!("machine read of {path}"), &answer));
        }
        let value = match want {
            None => return Ok(String::new()),
            Some(_) => String::from_utf8(self.guest.open(&answer.body)?).map_err(bad)?,
        };
        match want {
            Some(want) if !want.is_empty() && value != want => Err(bad(format!("value of {path}"))),
            _ => Ok(value),
        }
    }

    /// The write key that Trustee gives to the Machine for its own secret `db`.
    async fn grant(&self, machine: &Machine) -> Result<String> {
        let path = format!("triton-guest/{TEST_OWNER}/db");
        self.read(machine, &path, Some("")).await
    }

    async fn write(&self, grant: &str, value: &str, want: u16) -> Result<()> {
        let proof = writer_testing::guest_proof(grant, value.as_bytes());
        let path = format!("/triton/v1/resource/{TEST_OWNER}/_machine.self/db");
        let headers = [("authorization", proof.as_str())];
        let answer = self.client.tls("PUT", &path, &headers, value).await?;
        match answer.status == want {
            true => Ok(()),
            false => Err(failed(&format!("own secret, want {want}"), &answer)),
        }
    }
}

pub(super) async fn probe(client: &Client, keys: &DerivedKeys, genesis: [u8; 64]) -> Result<()> {
    let key = CustomerKey::new(0x21);
    let members = KeySet::parse(&[key.text()]).map_err(bad)?;
    let customer = Customer {
        client,
        guest: Guest::new(),
        group: members.group_id(),
        key,
        genesis,
        ticket: bearer(&claims(client, TEST_OWNER, now())),
    };
    protected(&customer, keys).await?;
    own(&customer, keys).await?;
    clean_up(client).await
}

/// A protected secret needs a signature to be stored and an approval of the Machine to be read.
async fn protected(c: &Customer<'_>, keys: &DerivedKeys) -> Result<()> {
    use sha2_10::Digest as _;
    let Customer { group, key, .. } = c;
    let first = serde_json::json!({"change": 0, "keys": [key.text()]}).to_string();
    let path = format!("group/{TEST_OWNER}/{group}");
    c.ticket("PUT", &path, &first, 204).await?;

    let hash: [u8; 48] = sha2_10::Sha384::digest(VALUE).into();
    let statement = Statement::store(c.scope(), group, "db", &hash).map_err(bad)?;
    let signature = serde_json::json!({"keys": [key.text()], "by": key.sign(&statement)});
    let signature = signature.to_string();
    let path = format!("resource/{TEST_OWNER}/_secret.{group}/db");
    c.ticket("PUT", &path, VALUE, 403).await?;
    let sign = Some(signature.as_str());
    c.signed("PUT", &path, sign, "another value", 422).await?;
    c.signed("PUT", &path, sign, VALUE, 204).await?;

    let machine = c.machine(keys, "protected", None)?;
    let secret = format!("{TEST_OWNER}/_secret.{group}/db");
    c.read(&machine, &secret, None).await?;
    let host_data = hash_bytes(&machine.host_data)?;
    let statement = Statement::approval(c.scope(), MACHINE, &host_data).map_err(bad)?;
    let approval = serde_json::json!({
        "keys": [key.text()], "by": key.sign(&statement), "machine": MACHINE,
    });
    let path = format!("approval/{TEST_OWNER}/{group}/{}", machine.host_data);
    c.ticket("PUT", &path, &approval.to_string(), 204).await?;
    c.read(&machine, &secret, Some(VALUE)).await?;
    // Another Machine with the same list has no approval.
    let other = c.machine(keys, "other", None)?;
    c.read(&other, &secret, None).await?;
    c.ticket("DELETE", &path, "", 204).await?;
    c.read(&machine, &secret, None).await?;
    console!("triton-kbs-keyd: test: a protected secret follows the approval of the machine");
    Ok(())
}

/// A Machine keeps its own secrets until the customer hands them over to another version.
async fn own(c: &Customer<'_>, keys: &DerivedKeys) -> Result<()> {
    let Customer { group, key, .. } = c;
    let old = c.machine(keys, "old", None)?;
    let space = &old.host_data[..48];
    let new = c.machine(keys, "new", Some(space))?;
    let own = format!("{TEST_OWNER}/_machine.self/db");
    c.write(&c.grant(&old).await?, "old", 204).await?;
    c.read(&old, &own, Some("old")).await?;
    c.read(&new, &own, None).await?;
    c.read(&new, &format!("triton-guest/{TEST_OWNER}/db"), None)
        .await?;
    // The name with the space in it is for no Machine.
    let full = format!("{TEST_OWNER}/_machine.{space}/db");
    c.read(&old, &full, None).await?;
    // Trustee ignores a condition that a Machine sends.
    let path = format!("/kbs/v0/resource/{own}?record=_holder.{space}&current=x");
    let answer = c.client.trustee_with("GET", &path, &old.bearer, "").await?;
    if answer.status != 200 {
        return Err(failed("own secret with a query", &answer));
    }

    let late = c.grant(&old).await?;
    let handover = Handover {
        space: &space.parse().map_err(bad)?,
        number: 1,
        holder_sha256: &hash_bytes(&old.host_data)?,
    };
    let host_data = hash_bytes(&new.host_data)?;
    let statement = Statement::handover(c.scope(), MACHINE, &host_data, handover).map_err(bad)?;
    let body = serde_json::json!({
        "keys": [key.text()],
        "by": key.sign(&statement),
        "machine": MACHINE,
        "handover": {"space": space, "number": 1, "holder": old.host_data},
        "holder_init_data": old.init_data,
    });
    let path = format!("approval/{TEST_OWNER}/{group}/{}", new.host_data);
    c.ticket("PUT", &path, &body.to_string(), 200).await?;

    c.write(&late, "late", 409).await?;
    c.read(&old, &own, None).await?;
    let clean = |m: &Machine| format!("machine/{TEST_OWNER}/{space}/{}/db", m.host_data);
    c.ticket("DELETE", &clean(&old), "", 409).await?;
    c.read(&new, &own, Some("old")).await?;
    c.write(&c.grant(&new).await?, "new", 204).await?;
    c.read(&new, &own, Some("new")).await?;
    // Trustee itself refuses a change that was on its way before the handover.
    let admin = admin()?;
    for method in ["POST", "DELETE"] {
        let path = format!("/kbs/v0/resource/{full}?record=_holder.{space}&current=");
        let answer = c.client.trustee_with(method, &path, &admin, "late").await?;
        if answer.status != 412 {
            return Err(failed("a late change", &answer));
        }
    }
    c.read(&new, &own, Some("new")).await?;
    c.ticket("DELETE", &clean(&new), "", 204).await?;
    console!("triton-kbs-keyd: test: the own secrets of a machine follow the handover");
    Ok(())
}

fn hash_bytes(host_data: &str) -> Result<[u8; 32]> {
    let mut bytes = [0; 32];
    hex::decode_to_slice(host_data, &mut bytes).map_err(bad)?;
    Ok(bytes)
}

fn admin() -> Result<String> {
    let path = std::path::Path::new(crate::config::ADMIN_DIR).join("writer.key");
    let pem = std::fs::read_to_string(&path).map_err(|e| Error::Io("writer.key".into(), e))?;
    let key = triton_kbs_writer::admin::AdminKey::from_pem(&pem).map_err(Error::Config)?;
    Ok(format!("Bearer {}", key.token(now())))
}

/// Deletes every name with an underscore type, also the records that no customer deletes. The
/// next boot counts the names.
async fn clean_up(client: &Client) -> Result<()> {
    let admin = admin()?;
    let list = client
        .trustee_with("GET", "/kbs/v0/resource", &admin, "")
        .await?;
    let names: Vec<String> = serde_json::from_str(&list.body).map_err(bad)?;
    for name in names.iter().filter(|name| name.contains("/_")) {
        let path = format!("/kbs/v0/resource/{name}");
        let answer = client.trustee_with("DELETE", &path, &admin, "").await?;
        if answer.status != 200 {
            return Err(failed("delete of a record", &answer));
        }
    }
    Ok(())
}
