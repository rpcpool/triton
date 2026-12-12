//! The registry credential that the Triton API issues. Only this module sends it to a
//! registry, and only to the origin of its own. It also writes the Docker auth file that
//! genpolicy and the guest read.

use anyhow::{Context as _, bail, ensure};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use reqwest::header::{AUTHORIZATION, WWW_AUTHENTICATE};
use reqwest::{Method, RequestBuilder, Url};

use super::registry::{Creds, Reference, parse_challenge, read_token, same_origin, token_request};

/// A credential for one registry, bound to the HTTPS origin of that registry. Its client
/// follows no redirect out of the origin.
pub struct ApiCredential {
    registry: String,
    origin: Url,
    username: String,
    secret: String,
    http: reqwest::Client,
}

impl std::fmt::Debug for ApiCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "ApiCredential({}, {}, <redacted>)",
            self.registry, self.username
        )
    }
}

impl ApiCredential {
    /// The credential for the registry host `registry`, reached at `https://<registry>`.
    /// The host is kept in lower case without `:443`, the form its origin has.
    pub fn new(registry: &str, username: &str, secret: &str) -> anyhow::Result<Self> {
        let registry = registry.trim_end_matches('/');
        let origin = Url::parse(&format!("https://{registry}"))
            .ok()
            .filter(|u| authority(u).is_some_and(|a| same_host(&a, registry)) && u.path() == "/")
            .with_context(|| format!("{registry:?} is not a registry host"))?;
        let host = authority(&origin).context("the registry has no host")?;
        Self::bound(origin, &host, username, secret)
    }

    /// A credential for the HTTPS registry at `origin`.
    pub(super) fn for_origin(origin: &Url, username: &str, secret: &str) -> anyhow::Result<Self> {
        ensure!(
            origin.scheme() == "https",
            "the registry {origin} is not HTTPS"
        );
        let host = authority(origin).context("the registry has no host")?;
        Self::bound(origin.clone(), &host, username, secret)
    }

    /// A credential for a test registry at `origin`, which may be plain HTTP.
    #[cfg(test)]
    pub(crate) fn at(origin: &str, username: &str, secret: &str) -> Self {
        let origin = Url::parse(origin).unwrap();
        let registry = authority(&origin).unwrap();
        Self::bound(origin, &registry, username, secret).unwrap()
    }

    fn bound(origin: Url, registry: &str, username: &str, secret: &str) -> anyhow::Result<Self> {
        let own = origin.clone();
        let inside = reqwest::redirect::Policy::custom(move |attempt| {
            if !same_origin(attempt.url(), &own) {
                attempt.error("the registry redirects out of its origin")
            } else if attempt.previous().len() > 10 {
                attempt.error("too many redirects")
            } else {
                attempt.follow()
            }
        });
        let http = reqwest::Client::builder()
            .user_agent(concat!("triton/", env!("CARGO_PKG_VERSION")))
            .timeout(std::time::Duration::from_secs(60))
            .connect_timeout(std::time::Duration::from_secs(30))
            .https_only(origin.scheme() == "https")
            .redirect(inside)
            .build()?;
        Ok(Self {
            registry: registry.to_owned(),
            origin,
            username: username.to_owned(),
            secret: secret.to_owned(),
            http,
        })
    }

    /// Another credential for the same registry and origin, such as one from the Docker config.
    pub(super) fn with(&self, username: &str, secret: &str) -> anyhow::Result<Self> {
        Self::bound(self.origin.clone(), &self.registry, username, secret)
    }

    /// Whether `r` names this registry in any spelling [`same_host`] accepts, and `base`, its
    /// API URL, is the origin of the credential.
    pub(super) fn serves(&self, r: &Reference, base: &Url) -> bool {
        same_host(&r.registry, &self.registry) && same_origin(base, &self.origin)
    }

    /// The registry host, in lower case without `:443`.
    pub(super) fn registry(&self) -> &str {
        &self.registry
    }

    fn basic(&self) -> String {
        let pair = format!("{}:{}", self.username, self.secret);
        format!("Basic {}", STANDARD.encode(pair))
    }

    fn inside(&self, url: &Url) -> anyhow::Result<()> {
        ensure!(
            same_origin(url, &self.origin),
            "{} is outside the registry {}: the Triton credential is not sent there. Run \
             docker login for {}",
            url.origin().ascii_serialization(),
            self.registry,
            self.registry
        );
        Ok(())
    }

    /// The URL of `path` in the registry.
    pub(crate) fn url(&self, path: &str) -> anyhow::Result<Url> {
        let url = self.origin.join(path)?;
        self.inside(&url)?;
        Ok(url)
    }

    /// A request to `url` in the registry. It carries `bearer`, or the credential as Basic.
    pub(crate) fn request(
        &self,
        method: Method,
        url: Url,
        bearer: Option<&str>,
    ) -> anyhow::Result<RequestBuilder> {
        self.inside(&url)?;
        let value = match bearer {
            Some(token) => format!("Bearer {token}"),
            None => self.basic(),
        };
        Ok(self.http.request(method, url).header(AUTHORIZATION, value))
    }

    /// Answers a 401 challenge of the registry: a bearer token from a realm in the registry,
    /// or None when the registry takes the credential as Basic.
    pub(super) async fn answer(
        &self,
        r: &Reference,
        challenge: &str,
        scope: Option<&str>,
    ) -> anyhow::Result<Option<String>> {
        let (scheme, params) = parse_challenge(challenge);
        if scheme.eq_ignore_ascii_case("basic") {
            return Ok(None);
        }
        if !scheme.eq_ignore_ascii_case("bearer") {
            bail!("{}: unsupported registry auth {challenge:?}", r.registry);
        }
        let (realm, query) = token_request(r, &params, scope)?;
        let url = self.realm(&realm)?;
        let req = self.http.get(url).query(&query);
        let token = read_token(r, req.header(AUTHORIZATION, self.basic()), &realm).await?;
        Ok(Some(token))
    }

    /// The token URL of a bearer challenge. It must be in the registry.
    fn realm(&self, realm: &str) -> anyhow::Result<Url> {
        let url = Url::parse(realm)
            .ok()
            .filter(|u| same_origin(u, &self.origin));
        url.with_context(|| {
            format!(
                "{} asks for a token at {realm}, outside the registry: the Triton credential \
                 is not sent there. Run docker login for {}",
                self.registry, self.registry
            )
        })
    }

    /// Asks the registry for its challenges, without the credential, and refuses a token
    /// realm outside the registry. It runs before another program gets the credential.
    pub(super) async fn check_realm(&self) -> anyhow::Result<()> {
        let url = self.origin.join("/v2/")?;
        let resp = self.http.get(url.clone()).send().await;
        let resp = resp.with_context(|| format!("GET {url}"))?;
        // A client may act on a challenge of any answer, so the status does not matter.
        for value in resp.headers().get_all(WWW_AUTHENTICATE) {
            let value = value
                .to_str()
                .context("the registry challenge is not text")?;
            self.check_challenges(value)?;
        }
        Ok(())
    }

    /// Checks one `WWW-Authenticate` value. It passes when the whole value parses and every
    /// challenge is Basic or Bearer with its realm in the registry.
    fn check_challenges(&self, value: &str) -> anyhow::Result<()> {
        let refused = || format!("{} sent the challenge {value:?}", self.registry);
        for (scheme, realm) in challenges(value).with_context(refused)? {
            match (scheme, realm) {
                (Scheme::Bearer, None) => bail!("{}: bearer challenge has no realm", refused()),
                (Scheme::Basic, Some(label)) if !label.contains("://") => {}
                (Scheme::Basic, None) => {}
                (_, Some(realm)) => drop(self.realm(&realm)?),
            }
        }
        Ok(())
    }

    /// The Docker auth file that names this credential for its registry and nothing else.
    /// The guest reads it from the KBS.
    pub(super) fn docker_auth(&self) -> Vec<u8> {
        write_auths(Some((self, &[])), &[])
    }
}

/// A Docker auth file for genpolicy: `others`, each a config key and its credential, and `own`
/// under its registry and each alias. An alias must name the same registry as `own`.
pub(super) fn auth_file(
    own: Option<(&ApiCredential, &[String])>,
    others: &[(String, Creds)],
) -> anyhow::Result<Vec<u8>> {
    if let Some((api, aliases)) = own
        && let Some(bad) = aliases.iter().find(|a| !same_host(a, &api.registry))
    {
        bail!("{bad:?} is not the registry {}", api.registry);
    }
    Ok(write_auths(own, others))
}

fn write_auths(own: Option<(&ApiCredential, &[String])>, others: &[(String, Creds)]) -> Vec<u8> {
    let entry = |pair: String| serde_json::json!({ "auth": STANDARD.encode(pair) });
    let mut auths = serde_json::Map::new();
    for (key, c) in others {
        auths.insert(key.clone(), entry(format!("{}:{}", c.username, c.secret)));
    }
    if let Some((api, aliases)) = own {
        let pair = || format!("{}:{}", api.username, api.secret);
        for key in aliases.iter().chain([&api.registry]) {
            auths.insert(key.clone(), entry(pair()));
        }
    }
    serde_json::json!({ "auths": auths })
        .to_string()
        .into_bytes()
}

/// The auth schemes that the probe accepts.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Scheme {
    Basic,
    Bearer,
}

/// The challenges in one `WWW-Authenticate` value: each scheme and its realm. The value is
/// `scheme name=value, name=value, scheme ...` and any other text is an error.
fn challenges(value: &str) -> anyhow::Result<Vec<(Scheme, Option<String>)>> {
    let visible = value.bytes().all(|b| (b' '..=b'~').contains(&b));
    ensure!(visible, "it has a character outside visible ASCII");
    let mut found: Vec<(Scheme, Option<String>)> = Vec::new();
    let mut names: Vec<String> = Vec::new();
    let mut rest = value.trim_matches(' ');
    loop {
        let (word, after) = token(rest);
        ensure!(!word.is_empty(), "a scheme or a parameter name is missing");
        rest = after;
        // A word without `=` is a scheme. A parameter may follow it after spaces.
        let mut name = word;
        if !rest.starts_with('=') {
            let scheme = match word.to_ascii_lowercase().as_str() {
                "basic" => Scheme::Basic,
                "bearer" => Scheme::Bearer,
                _ => bail!("the scheme {word} is not Basic or Bearer"),
            };
            found.push((scheme, None));
            names.clear();
            let spaced = rest.trim_start_matches(' ');
            (name, rest) = match spaced.len() < rest.len() {
                true => token(spaced),
                false => ("", rest),
            };
        }
        if !name.is_empty() || rest.starts_with('=') {
            ensure!(!name.is_empty(), "a parameter has no name");
            let text = rest.strip_prefix('=');
            let text = text.with_context(|| format!("the parameter {name} has no value"))?;
            let (text, after) = param_value(text).with_context(|| format!("parameter {name}"))?;
            rest = after;
            let name = name.to_ascii_lowercase();
            let last = found.last_mut().context("a parameter has no scheme")?;
            ensure!(
                !names.contains(&name),
                "the parameter {name} is there twice"
            );
            if name == "realm" {
                last.1 = Some(text);
            }
            names.push(name);
        }
        rest = rest.trim_start_matches(' ');
        if rest.is_empty() {
            return Ok(found);
        }
        let next = rest.strip_prefix(',');
        rest = next.context("a comma is missing")?.trim_start_matches(' ');
    }
}

/// Splits `text` after its leading HTTP token, which is empty when no token starts it.
fn token(text: &str) -> (&str, &str) {
    let part = |c: char| c.is_ascii_alphanumeric() || "!#$%&'*+-.^_`|~".contains(c);
    text.split_at(text.find(|c| !part(c)).unwrap_or(text.len()))
}

/// Reads a parameter value, a token or a quoted string, and returns it with the text after
/// it. A backslash in a quoted string escapes the next character.
fn param_value(text: &str) -> anyhow::Result<(String, &str)> {
    let Some(quoted) = text.strip_prefix('"') else {
        let (word, rest) = token(text);
        ensure!(
            !word.is_empty(),
            "the value is not a token or a quoted string"
        );
        return Ok((word.to_owned(), rest));
    };
    let (mut out, mut escaped) = (String::new(), false);
    for (i, c) in quoted.char_indices() {
        match c {
            _ if escaped => escaped = false,
            '\\' => {
                escaped = true;
                continue;
            }
            '"' => return Ok((out, &quoted[i + 1..])),
            _ => {}
        }
        out.push(c);
    }
    bail!("the quoted string does not end")
}

/// Whether two registry hosts name the same HTTPS origin: ASCII case and `:443` do not count.
pub(crate) fn same_host(a: &str, b: &str) -> bool {
    let bare = |s: &str| s.strip_suffix(":443").unwrap_or(s).to_owned();
    bare(a).eq_ignore_ascii_case(&bare(b))
}

/// `host` or `host:port` of `url`, as a registry reference writes it.
pub(crate) fn authority(url: &Url) -> Option<String> {
    let host = url.host_str()?;
    Some(match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use axum::http::{HeaderMap, StatusCode as S};

    use super::*;

    type Seen = Arc<Mutex<Vec<String>>>;

    /// A server that records the Authorization header of every request. `/token` answers a
    /// token, `/in` redirects to `/token` and `/out` redirects to `out`.
    async fn serve(out: String) -> (String, Seen) {
        let seen = Seen::default();
        let s = seen.clone();
        let app = axum::Router::new().fallback(move |h: HeaderMap, uri: axum::http::Uri| {
            let (s, out) = (s.clone(), out.clone());
            async move {
                let auth = h.get("authorization").and_then(|v| v.to_str().ok());
                s.lock().unwrap().push(auth.unwrap_or("none").to_owned());
                let to = |location: String| (S::FOUND, [("location", location)], String::new());
                match uri.path() {
                    "/in" => to("/token".into()),
                    "/out" => to(out),
                    _ => (S::OK, [("x", String::new())], r#"{"token":"t"}"#.to_owned()),
                }
            }
        });
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let host = l.local_addr().unwrap().to_string();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        (host, seen)
    }

    fn reference(host: &str) -> Reference {
        Reference::parse(&format!("{host}/acct/app:1")).unwrap()
    }

    #[test]
    fn the_credential_serves_only_its_registry_over_https() {
        let api = ApiCredential::new("registry.ontriton.io/", "api", "s").unwrap();
        let serves = |image: &str, base: &str| {
            api.serves(
                &Reference::parse(image).unwrap(),
                &Url::parse(base).unwrap(),
            )
        };
        let own = "https://registry.ontriton.io";
        assert!(serves("registry.ontriton.io/acct/app:1", own));
        // Plain HTTP, another port, another registry and a look-alike host never get it.
        assert!(!serves(
            "registry.ontriton.io/acct/app:1",
            "http://registry.ontriton.io"
        ));
        assert!(!serves(
            "registry.ontriton.io/acct/app:1",
            "https://registry.ontriton.io:444"
        ));
        assert!(!serves("ghcr.io/acct/app:1", "https://ghcr.io"));
        assert!(!serves("ghcr.io/acct/app:1", own));
        assert!(!serves("registry.ontriton.io.example.org/acct/app:1", own));
        // A local registry is reached over plain HTTP, so its credential serves nothing.
        let local = ApiCredential::new("localhost:5000", "api", "s").unwrap();
        let r = Reference::parse("localhost:5000/acct/app:1").unwrap();
        assert!(!local.serves(&r, &Url::parse("http://localhost:5000").unwrap()));
        for bad in [
            "",
            "registry.ontriton.io/v2",
            "u@registry.ontriton.io",
            "http://x",
            "a b",
        ] {
            assert!(ApiCredential::new(bad, "api", "s").is_err(), "{bad:?}");
        }
        assert!(!format!("{api:?}").contains("\"s\""));
    }

    #[test]
    fn a_bound_origin_must_be_https_and_aliases_get_the_same_secret() {
        let http = Url::parse("http://registry.ontriton.io").unwrap();
        assert!(ApiCredential::for_origin(&http, "api", "s").is_err());
        let https = Url::parse("https://registry.ontriton.io").unwrap();
        let api = ApiCredential::for_origin(&https, "api", "s").unwrap();
        let aliases = ["Registry.OnTriton.io".to_owned()];
        let file: serde_json::Value =
            serde_json::from_slice(&auth_file(Some((&api, &aliases)), &[]).unwrap()).unwrap();
        let entry = serde_json::json!({"auth": "YXBpOnM="});
        let want = serde_json::json!({"auths": {"registry.ontriton.io": entry, "Registry.OnTriton.io": entry}});
        assert_eq!(file, want);
        assert_eq!(auth_file(None, &[]).unwrap(), br#"{"auths":{}}"#);
        // The secret is never written under another registry's name.
        for foreign in [
            "ghcr.io",
            "registry.ontriton.io:444",
            "registry.ontriton.io.evil",
        ] {
            let err = auth_file(Some((&api, &[foreign.to_owned()])), &[]).unwrap_err();
            assert!(err.to_string().contains("is not the registry"), "{foreign}");
        }
    }

    #[test]
    fn every_spelling_of_the_registry_is_served_and_urls_stay_inside() {
        let base = Url::parse("https://registry.ontriton.io").unwrap();
        for host in ["REGISTRY.OnTriton.io", "registry.ontriton.io:443"] {
            let api = ApiCredential::new(host, "api", "s").unwrap();
            assert_eq!(api.registry(), "registry.ontriton.io");
            for image in [
                "Registry.OnTriton.io/acct/app:1",
                "registry.ontriton.io:443/acct/app:1",
            ] {
                assert!(
                    api.serves(&Reference::parse(image).unwrap(), &base),
                    "{host} {image}"
                );
            }
            let port = Reference::parse("registry.ontriton.io:444/acct/app:1").unwrap();
            assert!(!api.serves(&port, &base));
            assert_eq!(
                api.url("/v2/").unwrap().as_str(),
                "https://registry.ontriton.io/v2/"
            );
            for out in ["//evil.example/v2/", "http://registry.ontriton.io/v2/"] {
                assert!(api.url(out).is_err(), "{out}");
            }
        }
    }

    #[test]
    fn a_request_outside_the_origin_gets_no_credential() {
        let api = ApiCredential::new("registry.ontriton.io", "api", "s").unwrap();
        let header = |url: &str, bearer: Option<&str>| {
            let req = api.request(Method::GET, Url::parse(url).unwrap(), bearer)?;
            let req = req.build()?;
            Ok::<_, anyhow::Error>(req.headers()[AUTHORIZATION].to_str()?.to_owned())
        };
        let own = "https://registry.ontriton.io/v2/";
        assert_eq!(header(own, None).unwrap(), "Basic YXBpOnM=");
        assert_eq!(header(own, Some("t")).unwrap(), "Bearer t");
        for other in [
            "http://registry.ontriton.io/v2/",
            "https://registry.ontriton.io:444/v2/",
            "https://blobs.example/v2/",
        ] {
            let err = header(other, None).unwrap_err().to_string();
            assert!(err.contains("outside the registry"), "{err}");
            assert!(header(other, Some("t")).is_err());
        }
        let auth: serde_json::Value = serde_json::from_slice(&api.docker_auth()).unwrap();
        let want = serde_json::json!({"auths": {"registry.ontriton.io": {"auth": "YXBpOnM="}}});
        assert_eq!(auth, want);
    }

    #[tokio::test]
    async fn a_token_realm_outside_the_registry_gets_no_request() {
        let (host, seen) = serve(String::new()).await;
        let api = ApiCredential::at(&format!("http://{host}"), "api", "s");
        let r = reference(&host);
        let challenge = |realm: &str| format!(r#"Bearer realm="{realm}",service="reg""#);
        let own = challenge(&format!("http://{host}/token"));
        assert_eq!(
            api.answer(&r, &own, None).await.unwrap().as_deref(),
            Some("t")
        );
        assert_eq!(*seen.lock().unwrap(), ["Basic YXBpOnM="]);
        // A Basic challenge needs no token: the requests carry the credential themselves.
        assert_eq!(
            api.answer(&r, r#"Basic realm="x""#, None).await.unwrap(),
            None
        );
        // Another host, another port and another scheme get no request at all.
        let (other, elsewhere) = serve(String::new()).await;
        for realm in [
            format!("http://{other}/token"),
            format!("https://{host}/token"),
            "https://auth.example/token".to_owned(),
            "token".to_owned(),
        ] {
            let err = api.answer(&r, &challenge(&realm), None).await.unwrap_err();
            assert!(err.to_string().contains("outside the registry"), "{err}");
        }
        assert_eq!(seen.lock().unwrap().len(), 1);
        assert!(elsewhere.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_redirect_out_of_the_registry_is_not_followed() {
        let (other, elsewhere) = serve(String::new()).await;
        let (host, seen) = serve(format!("http://{other}/token")).await;
        let api = ApiCredential::at(&format!("http://{host}"), "api", "s");
        let get = |path: &str| {
            let url = Url::parse(&format!("http://{host}{path}")).unwrap();
            api.request(Method::GET, url, None).unwrap().send()
        };
        // A redirect inside the registry is followed with the credential.
        assert_eq!(get("/in").await.unwrap().status(), S::OK);
        assert_eq!(*seen.lock().unwrap(), ["Basic YXBpOnM=", "Basic YXBpOnM="]);
        // One that leaves it fails, and the other server sees no request.
        let err = get("/out").await.unwrap_err();
        assert!(
            format!("{err:#?}").contains("out of its origin"),
            "{err:#?}"
        );
        assert!(elsewhere.lock().unwrap().is_empty());
        // The token request and the realm probe run on the same client.
        let r = reference(&host);
        let challenge = format!(r#"Bearer realm="http://{host}/out""#);
        assert!(api.answer(&r, &challenge, None).await.is_err());
        assert!(elsewhere.lock().unwrap().is_empty());
    }

    /// A registry whose `/v2/` answers `status` with the `WWW-Authenticate` values in `challenges`.
    async fn challenging(status: S, challenges: &[&str]) -> (ApiCredential, Seen) {
        let seen = Seen::default();
        let s = seen.clone();
        let values: Vec<String> = challenges.iter().map(|c| (*c).to_owned()).collect();
        let app = axum::Router::new().fallback(move |h: HeaderMap| {
            let (s, values) = (s.clone(), values.clone());
            async move {
                let auth = h.get("authorization").and_then(|v| v.to_str().ok());
                s.lock().unwrap().push(auth.unwrap_or("none").to_owned());
                let mut headers = HeaderMap::new();
                for value in values {
                    headers.append("www-authenticate", value.parse().unwrap());
                }
                (status, headers)
            }
        });
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let host = l.local_addr().unwrap().to_string();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        (
            ApiCredential::at(&format!("http://{host}"), "api", "s"),
            seen,
        )
    }

    #[tokio::test]
    async fn the_probe_reads_every_challenge_of_any_answer() {
        let out = r#"Bearer realm="https://auth.example/token",service="reg""#;
        let label = r#"Basic realm="Registry Realm""#;
        let refused: [(S, &[&str]); 6] = [
            (S::UNAUTHORIZED, &[out]),
            // A client may act on a challenge that comes with a 200.
            (S::OK, &[out]),
            // The second challenge of one value, and the second value.
            (
                S::UNAUTHORIZED,
                &[r#"Basic realm="r", Bearer realm="https://auth.example/token""#],
            ),
            (S::UNAUTHORIZED, &[label, out]),
            (
                S::UNAUTHORIZED,
                &[r#"BEARER service="reg",REALM=https://auth.example/token"#],
            ),
            (S::UNAUTHORIZED, &["Bearer service=\"reg\""]),
        ];
        for (status, challenges) in refused {
            let (api, seen) = challenging(status, challenges).await;
            assert!(api.check_realm().await.is_err(), "{status} {challenges:?}");
            // The probe carries no credential.
            assert_eq!(*seen.lock().unwrap(), ["none"]);
        }
        // Basic with a label, no challenge at all and a realm inside the registry pass.
        for (status, challenges) in [(S::UNAUTHORIZED, vec![label]), (S::OK, vec![])] {
            let (api, _) = challenging(status, &challenges).await;
            api.check_realm().await.unwrap();
        }
        let (api, _) = challenging(S::OK, &[]).await;
        let own = format!(r#"Basic realm="r", Bearer realm="{}token""#, api.origin);
        api.check_challenges(&own).unwrap();
        let want = [
            (Scheme::Basic, Some("r".to_owned())),
            (Scheme::Bearer, Some(format!("{}token", api.origin))),
        ];
        assert_eq!(challenges(&own).unwrap(), want);
    }

    #[tokio::test]
    async fn the_probe_passes_only_a_challenge_that_it_reads_completely() {
        let (api, _) = challenging(S::OK, &[]).await;
        let own = format!("{}token", api.origin);
        let out = "https://auth.example/token";
        // An escaped quote ends no quoted string, so the outside realm after it is seen.
        let escaped = format!(r#"Basic realm="{own}/a\"b", Bearer realm="{out}""#);
        assert!(api.check_challenges(&escaped).is_err());
        let inside = format!(r#"Basic realm="{own}/a\"b", Bearer realm="{own}""#);
        api.check_challenges(&inside).unwrap();
        let read = challenges(r#"Basic realm="a, \"Bearer\" \\ b""#).unwrap();
        assert_eq!(
            read,
            [(Scheme::Basic, Some(r#"a, "Bearer" \ b"#.to_owned()))]
        );

        let refused = [
            // A quoted string without an end, also when a backslash eats the last quote.
            format!(r#"Basic realm="r, Bearer realm="{own}"#),
            r#"Basic realm="r\""#.to_owned(),
            // A scheme other than Basic and Bearer, alone or beside a good challenge.
            "Negotiate".to_owned(),
            r#"Basic realm="r", Digest realm="r""#.to_owned(),
            // A realm that is there twice, in any case of the name.
            format!(r#"Bearer realm="{own}",realm="{out}""#),
            format!(r#"Bearer realm="{out}",REALM="{own}""#),
            r#"Basic realm="r",realm="r""#.to_owned(),
            // A tab, a control character and a character outside ASCII.
            format!("Bearer\trealm=\"{own}\""),
            "Basic realm=\"r\u{7f}\"".to_owned(),
            "Basic realm=\"r\u{e9}\"".to_owned(),
            // Text that is no parameter: spaces around `=`, a bare word, a token68, no name,
            // no value, a value that is no token, text after a quoted string.
            format!(r#"Bearer realm ="{own}""#),
            format!(r#"Bearer realm= "{own}""#),
            format!(r#"Bearer realm="{own}" service"#),
            "Basic dXNlcjpwYXNz==".to_owned(),
            r#"Basic ="r""#.to_owned(),
            "Basic realm=".to_owned(),
            format!("Bearer realm={own}"),
            r#"Basic realm="r"x"#.to_owned(),
            // Two challenges without a comma between them.
            format!(r#"Basic realm="r" Bearer realm="{own}""#),
            // A parameter before any scheme, an empty element and a comma at the end.
            r#"realm="r""#.to_owned(),
            r#"Basic realm="r",,charset="UTF-8""#.to_owned(),
            r#"Basic realm="r","#.to_owned(),
            ",".to_owned(),
            // A Basic realm that is a URL outside the registry.
            format!(r#"Basic realm="{out}""#),
        ];
        for value in &refused {
            assert!(api.check_challenges(value).is_err(), "{value:?}");
        }
        let passes = [
            r#"Basic realm="Registry Realm""#.to_owned(),
            "Basic".to_owned(),
            r#"basic realm=r, charset="UTF-8""#.to_owned(),
            format!(r#"Bearer realm="{own}",service="reg",scope="repository:a/b:pull""#),
            format!(r#"BEARER service="reg" , REALM="{own}",error="invalid_token""#),
            format!(r#"Basic realm="{own}", Bearer realm="{own}", Basic"#),
        ];
        for value in &passes {
            api.check_challenges(value).unwrap();
        }
    }

    #[tokio::test]
    async fn the_https_credential_makes_no_plain_request() {
        // The client refuses plain HTTP even where the origin check would be wrong.
        let (host, seen) = serve(String::new()).await;
        let api = ApiCredential::new("registry.ontriton.io", "api", "s").unwrap();
        let sent = api.http.get(format!("http://{host}/token")).send().await;
        assert!(sent.is_err());
        assert!(seen.lock().unwrap().is_empty());
    }
}
