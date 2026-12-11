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
    pub fn new(registry: &str, username: &str, secret: &str) -> anyhow::Result<Self> {
        let registry = registry.trim_end_matches('/');
        let origin = Url::parse(&format!("https://{registry}"))
            .ok()
            .filter(|u| authority(u).as_deref() == Some(registry) && u.path() == "/")
            .with_context(|| format!("{registry:?} is not a registry host"))?;
        Self::bound(origin, registry, username, secret)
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

    /// Whether `r` is in this registry and `base`, its API URL, is the origin of the credential.
    pub(super) fn serves(&self, r: &Reference, base: &Url) -> bool {
        r.registry == self.registry && same_origin(base, &self.origin)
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

    /// A request to `url` in the registry. It carries `bearer`, or the credential as Basic.
    pub(super) fn request(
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

    /// Checks one `WWW-Authenticate` value, which can hold several challenges. The realm of
    /// a bearer challenge, and any realm that is a URL, must be in the registry.
    fn check_challenges(&self, value: &str) -> anyhow::Result<()> {
        for (scheme, realm) in challenges(value) {
            let bearer = scheme.eq_ignore_ascii_case("bearer");
            match realm {
                Some(realm) if bearer || realm.contains("://") => drop(self.realm(&realm)?),
                None if bearer => bail!("bearer challenge has no realm"),
                _ => {}
            }
        }
        Ok(())
    }

    /// The Docker auth file that names this credential for its registry and nothing else.
    /// The guest reads it from the KBS.
    pub(super) fn docker_auth(&self) -> Vec<u8> {
        self.docker_auth_with(&[])
    }

    /// The Docker auth file for genpolicy: `others`, each a config key and its credential,
    /// and this credential for its registry. genpolicy reads it from a private folder.
    pub(super) fn docker_auth_with(&self, others: &[(String, Creds)]) -> Vec<u8> {
        let entry = |pair: String| serde_json::json!({ "auth": STANDARD.encode(pair) });
        let mut auths = serde_json::Map::new();
        for (key, c) in others {
            auths.insert(key.clone(), entry(format!("{}:{}", c.username, c.secret)));
        }
        let own = entry(format!("{}:{}", self.username, self.secret));
        auths.insert(self.registry.clone(), own);
        serde_json::json!({ "auths": auths })
            .to_string()
            .into_bytes()
    }
}

/// The challenges in one `WWW-Authenticate` value: each scheme and its realm.
fn challenges(value: &str) -> Vec<(String, Option<String>)> {
    let mut found: Vec<(String, Option<String>)> = Vec::new();
    // Commas split the parameters and the challenges, except inside a quoted string.
    let mut quoted = false;
    let items = value.split(|c| {
        quoted ^= c == '"';
        c == ',' && !quoted
    });
    for item in items.map(str::trim).filter(|i| !i.is_empty()) {
        // A new challenge starts with a scheme: a word before the first parameter, or alone.
        let (word, rest) = item.split_once(' ').unwrap_or((item, ""));
        let param = match word.contains('=') {
            true => item,
            false => {
                found.push((word.to_owned(), None));
                rest.trim()
            }
        };
        let Some((name, text)) = param.split_once('=') else {
            continue;
        };
        if let (true, Some(last)) = (name.trim().eq_ignore_ascii_case("realm"), found.last_mut()) {
            last.1 = Some(text.trim().trim_matches('"').to_owned());
        }
    }
    found
}

/// `host` or `host:port` of `url`, as a registry reference writes it.
fn authority(url: &Url) -> Option<String> {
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
            ("Basic".to_owned(), Some("r".to_owned())),
            ("Bearer".to_owned(), Some(format!("{}token", api.origin))),
        ];
        assert_eq!(challenges(&own), want);
        // A comma inside a quoted realm splits nothing.
        let quoted = challenges(r#"Basic realm="a, Bearer b", Negotiate"#);
        assert_eq!(quoted.len(), 2);
        assert_eq!(quoted[0].1.as_deref(), Some("a, Bearer b"));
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
