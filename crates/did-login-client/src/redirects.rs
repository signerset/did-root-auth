use super::*;
use reqwest::header::{ACCEPT, LOCATION};
use std::net::IpAddr;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ResponseMode {
    Query,
    Fragment,
}
pub struct Callback {
    raw: String,
    url: Url,
    state: String,
    mode: ResponseMode,
}
pub struct SignInResult {
    pub parameters: HashMap<String, String>,
}
fn pairs(raw: &str) -> Result<HashMap<String, String>, Error> {
    let mut result = HashMap::new();
    for (k, v) in url::form_urlencoded::parse(raw.as_bytes()) {
        if k.is_empty() || result.insert(k.into_owned(), v.into_owned()).is_some() {
            return Err(Error::CallbackMismatch);
        }
    }
    Ok(result)
}
impl Callback {
    pub fn new(raw: &str, state: &str, mode: ResponseMode) -> Result<Self, Error> {
        let url = Url::parse(raw).map_err(|_| Error::InvalidConfiguration)?;
        let allowed = match url.scheme() {
            "https" => url.host().is_some(),
            "http" => {
                url.host().is_some_and(|host| match host {
                    url::Host::Ipv4(v) => IpAddr::V4(v).is_loopback(),
                    url::Host::Ipv6(v) => v.is_loopback(),
                    _ => false,
                }) && url.port().is_some()
                    && mode == ResponseMode::Query
            }
            other => {
                other.contains('.')
                    && url.host().is_none()
                    && mode == ResponseMode::Query
                    && !url.cannot_be_a_base()
            }
        };
        if !allowed
            || state.is_empty()
            || url.fragment().is_some()
            || !url.username().is_empty()
            || url.password().is_some()
        {
            return Err(Error::InvalidConfiguration);
        }
        let reserved = [
            "state",
            "code",
            "error",
            "error_description",
            "error_uri",
            "iss",
        ];
        if pairs(url.query().unwrap_or(""))?
            .keys()
            .any(|k| reserved.contains(&k.as_str()))
        {
            return Err(Error::InvalidConfiguration);
        }
        Ok(Self {
            raw: raw.into(),
            url,
            state: state.into(),
            mode,
        })
    }
    fn parse(&self, raw: &str, url: &Url) -> Result<Option<SignInResult>, Error> {
        if url.scheme() != self.url.scheme()
            || url.host() != self.url.host()
            || url.port() != self.url.port()
            || url.path() != self.url.path()
            || url.username() != self.url.username()
            || url.password() != self.url.password()
        {
            return Ok(None);
        }
        let params = match self.mode {
            ResponseMode::Fragment => {
                let (head, fragment) = raw.split_once('#').ok_or(Error::CallbackMismatch)?;
                if head != self.raw {
                    return Err(Error::CallbackMismatch);
                }
                let params = pairs(fragment)?;
                let registered = pairs(self.url.query().unwrap_or(""))?;
                if registered.keys().any(|k| params.contains_key(k)) {
                    return Err(Error::CallbackMismatch);
                }
                params
            }
            ResponseMode::Query => {
                if url.fragment().is_some() {
                    return Err(Error::CallbackMismatch);
                }
                let (head, query) = raw.split_once('?').ok_or(Error::CallbackMismatch)?;
                if head != self.raw.split('?').next().unwrap_or("") {
                    return Err(Error::CallbackMismatch);
                }
                let mut params = pairs(query)?;
                if let Some(registered) = self.url.query().filter(|q| !q.is_empty()) {
                    // Preserve each raw registered pair, permitting reordering. Parsing
                    // the whole query above also rejects a duplicate encoded key.
                    let received: std::collections::HashSet<_> = query.split('&').collect();
                    if !registered.split('&').all(|pair| received.contains(pair)) {
                        return Err(Error::CallbackMismatch);
                    }
                    for (key, _) in self.url.query_pairs() {
                        params.remove(key.as_ref());
                    }
                }
                params
            }
        };
        if params.get("state") != Some(&self.state)
            || params.contains_key("code") == params.contains_key("error")
            || params.get("code").is_some_and(String::is_empty)
        {
            return Err(Error::CallbackMismatch);
        }
        Ok(Some(SignInResult { parameters: params }))
    }
}
/// A checked application callback or the first service page after provider authentication.
pub enum SignInStep<'a> {
    Complete(SignInResult),
    Page(Box<ServicePage<'a>>),
}

/// One response on the initiating service after the provider accepted the signature.
/// The jar cannot be exported. Submitting consumes this attempt.
pub struct ServicePage<'a> {
    /// First redirect issued by the service for this specific attempt.
    pub first_redirect: Url,
    pub url: Url,
    pub html: String,
    http: reqwest::Client,
    destination: Url,
    callback: &'a Callback,
    remaining: usize,
}

async fn redirect(res: reqwest::Response) -> Result<(String, Url), Error> {
    if !matches!(res.status().as_u16(), 301 | 302 | 303 | 307 | 308) {
        return Err(service_document(res)
            .await
            .err()
            .unwrap_or(Error::InvalidResponse));
    }
    let location = res
        .headers()
        .get(LOCATION)
        .and_then(|v| v.to_str().ok())
        .ok_or(Error::InvalidResponse)?;
    let url = res
        .url()
        .join(location)
        .map_err(|_| Error::UntrustedDestination)?;
    let raw = if Url::parse(location).is_ok() {
        location.to_owned()
    } else {
        url.to_string()
    };
    Ok((raw, url))
}

fn continuation_target(service: &Url, raw: &str, next: &Url) -> Result<(), Error> {
    if https(raw)?.origin() != service.origin() || next.fragment().is_some() {
        return Err(Error::UntrustedDestination);
    }
    Ok(())
}

impl ServicePage<'_> {
    /// Submit to the URL that served this page and continue to the registered callback.
    /// A second interactive page ends the attempt with `BrowserRequired`.
    pub async fn submit(self, fields: &[(&str, &str)]) -> Result<SignInResult, Error> {
        let body: String = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(fields.iter().copied())
            .finish();
        let mut res = self
            .http
            .post(self.destination.clone())
            .header("content-type", "application/x-www-form-urlencoded")
            .body(body)
            .send()
            .await?;
        for _ in 0..self.remaining {
            if res.status().is_success() {
                return Err(Error::BrowserRequired);
            }
            let (raw, next) = redirect(res).await?;
            if let Some(done) = self.callback.parse(&raw, &next)? {
                return Ok(done);
            }
            continuation_target(&self.destination, &raw, &next)?;
            res = self.http.get(next).send().await?;
        }
        Err(Error::RedirectLimit)
    }
}
impl DeviceClient {
    /// Start at the configured service and follow its redirects using a fresh cookie jar.
    pub async fn sign_in(
        &self,
        account: &str,
        service_start: &str,
        client_id: &str,
        callback: &Callback,
    ) -> Result<SignInResult, Error> {
        match self
            .follow(account, service_start, client_id, callback, false)
            .await?
        {
            SignInStep::Complete(result) => Ok(result),
            SignInStep::Page(_) => Err(Error::BrowserRequired),
        }
    }

    /// Opt in to inspecting and submitting one post-authentication service page.
    /// The caller must validate the page against the service transaction it started.
    pub async fn sign_in_to_page<'a>(
        &self,
        account: &str,
        service_start: &str,
        client_id: &str,
        callback: &'a Callback,
    ) -> Result<SignInStep<'a>, Error> {
        self.follow(account, service_start, client_id, callback, true)
            .await
    }

    async fn follow<'a>(
        &self,
        account: &str,
        service_start: &str,
        client_id: &str,
        callback: &'a Callback,
        pages: bool,
    ) -> Result<SignInStep<'a>, Error> {
        let http = self.transport.client(true)?;
        let start = https(service_start)?;
        if start.origin() == self.base.origin()
            || start.fragment().is_some()
            || client_id.is_empty()
        {
            return Err(Error::UntrustedDestination);
        }
        let authorization = self.endpoint("authorization_endpoint")?;
        let mut raw = start.as_str().to_owned();
        let service = start.origin();
        let mut first_redirect = None;
        let mut current = start;
        let mut completed = false;
        for hop in 0..20 {
            if let Some(result) = callback.parse(&raw, &current)? {
                return Ok(SignInStep::Complete(result));
            }
            https(&raw)?;
            if current.fragment().is_some() {
                return Err(Error::UntrustedDestination);
            }
            if current.origin() == authorization.origin() {
                if completed || current.path() != authorization.path() {
                    return Err(Error::UntrustedDestination);
                }
                let result = document(
                    http.get(current.clone())
                        .header(ACCEPT, "application/json")
                        .send()
                        .await?,
                    Endpoint::Provider,
                )
                .await?;
                if result["issuer"] != self.issuer || result["client_id"] != client_id {
                    return Err(Error::UntrustedDestination);
                }
                let id = result["request_id"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .ok_or(Error::InvalidResponse)?;
                let done = self
                    .signed(
                        &http,
                        self.endpoint("siwk_authorize_endpoint")?,
                        "AuthorizeRequest",
                        Some(account),
                        json!({"request_id":id}),
                    )
                    .await?;
                raw = done["redirect_to"]
                    .as_str()
                    .ok_or(Error::InvalidResponse)?
                    .into();
                // The next iteration recognizes the registered native callback before
                // applying the HTTPS requirement to any URL that would be fetched.
                current = Url::parse(&raw).map_err(|_| Error::UntrustedDestination)?;
                completed = true;
                continue;
            }
            if pages && current.origin() != service {
                return Err(Error::UntrustedDestination);
            }
            let mut res = http.get(current.clone()).send().await?;
            if res.status().is_success() {
                if !pages || !completed {
                    return Err(Error::BrowserRequired);
                }
                let mut bytes = Vec::new();
                while let Some(chunk) = res.chunk().await? {
                    if bytes.len() + chunk.len() > 256 * 1024 {
                        return Err(Error::InvalidResponse);
                    }
                    bytes.extend_from_slice(&chunk);
                }
                return Ok(SignInStep::Page(Box::new(ServicePage {
                    first_redirect: first_redirect.ok_or(Error::InvalidResponse)?,
                    url: current.clone(),
                    destination: current,
                    html: String::from_utf8(bytes).map_err(|_| Error::InvalidResponse)?,
                    callback,
                    http,
                    remaining: 20 - hop,
                })));
            }
            (raw, current) = redirect(res).await?;
            first_redirect.get_or_insert_with(|| current.clone());
        }
        Err(Error::RedirectLimit)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn continuation_stays_on_service() {
        let service = Url::parse("https://service.test/consent").unwrap();
        for (target, valid) in [
            ("https://service.test/done", true),
            ("https://issuer.test/authorize", false),
            ("http://service.test/done", false),
            ("https://service.test/done#other", false),
        ] {
            assert_eq!(
                continuation_target(&service, target, &Url::parse(target).unwrap()).is_ok(),
                valid
            );
        }
    }
    #[test]
    fn callback_modes() {
        for raw in [
            "http://127.0.0.1:4000/cb?app=a",
            "com.example.app:/cb?app=a",
            "https://app.test/done?app=a",
        ] {
            let cb = Callback::new(raw, "r", ResponseMode::Query).unwrap();
            for (tail, valid) in [
                ("&code=x&state=r", true),
                ("&code=x&state=s", false),
                ("&state=r&state=r&code=x", false),
                ("&state=r&code=x&app=a", false),
                ("#code=x&state=r", false),
            ] {
                let target = format!("{raw}{tail}");
                assert_eq!(
                    cb.parse(&target, &Url::parse(&target).unwrap())
                        .is_ok_and(|v| v.is_some()),
                    valid
                );
            }
        }
        let raw = "org.example.app:/cb?app=a%20b&v=1";
        let cb = Callback::new(raw, "r", ResponseMode::Query).unwrap();
        for (query, valid) in [
            ("v=1&code=x&state=r&app=a%20b", true),
            ("v=1&app=a+b&code=x&state=r", false),
            ("v=1&code=x&state=r", false),
            ("v=1&code=x&state=r&app=a%20b&%76=1", false),
        ] {
            let target = format!("org.example.app:/cb?{query}");
            assert_eq!(
                cb.parse(&target, &Url::parse(&target).unwrap())
                    .is_ok_and(|v| v.is_some_and(|r| !r.parameters.contains_key("app"))),
                valid
            );
        }
        let cb = Callback::new(
            "https://app.test/cb?original=1",
            "w",
            ResponseMode::Fragment,
        )
        .unwrap();
        for (raw, ok) in [
            ("https://app.test/cb?original=1#state=w&code=x", true),
            ("https://app.test/cb?original=2#state=w&code=x", false),
            ("https://app.test/cb?original=1&state=w&code=x", false),
            ("https://app.test:444/cb?original=1#state=w&code=x", false),
        ] {
            assert_eq!(
                cb.parse(raw, &Url::parse(raw).unwrap())
                    .is_ok_and(|v| v.is_some()),
                ok
            );
        }
    }
}
