//! Settings shared by the configuration check and the provider startup path.
use std::collections::BTreeSet;
use url::Url;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Admission {
    Issuer,
    Evaluation,
    Approval,
    Open,
}

#[derive(Debug)]
pub struct Config {
    pub issuer: Url,
    pub admission: BTreeSet<Admission>,
}

impl Config {
    pub fn from_settings(
        issuer: Option<&str>,
        admission: Option<&str>,
        development: bool,
    ) -> Result<Self, &'static str> {
        let invalid = "DID_LOGIN_ISSUER must be a canonical HTTPS origin";
        let issuer_text = issuer.ok_or("DID_LOGIN_ISSUER is required")?;
        let issuer = Url::parse(issuer_text).map_err(|_| invalid)?;
        if issuer.scheme() != "https" || issuer.origin().ascii_serialization() != issuer_text {
            return Err(invalid);
        }

        let mut modes = BTreeSet::new();
        if let Some(list) = admission.filter(|value| !value.is_empty()) {
            for mode in list.split(',').map(str::trim) {
                modes.insert(match mode {
                    "evaluation" => Admission::Evaluation,
                    "issuer" => Admission::Issuer,
                    "omatrust" => return Err("OMATrust signup is deferred in this release"),
                    "approval" => Admission::Approval,
                    "open" if development => Admission::Open,
                    "open" => return Err("open signup requires DID_LOGIN_DEVELOPMENT=true"),
                    _ => return Err("DID_LOGIN_SIGNUP_MODES contains an unknown mode"),
                });
            }
        }
        if modes.contains(&Admission::Evaluation) && modes.len() != 1 {
            return Err("evaluation cannot be combined with another signup mode");
        }
        Ok(Self {
            issuer,
            admission: modes,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn p0_03_signup_requires_explicit_configuration() {
        let origin = Some("https://login.example.org");
        assert!(
            Config::from_settings(origin, None, true)
                .unwrap()
                .admission
                .is_empty()
        );
        assert!(Config::from_settings(origin, Some("open"), false).is_err());
        assert!(Config::from_settings(origin, Some("unrecognized"), true).is_err());
        assert!(Config::from_settings(origin, Some("evaluation"), false).is_ok());
        for mode in ["approval", "issuer", "open"] {
            assert!(
                Config::from_settings(origin, Some(&format!("evaluation,{mode}")), true).is_err()
            );
        }
        for unsupported in ["x402", "web-bot-auth", "app-attest"] {
            assert!(Config::from_settings(origin, Some(unsupported), true).is_err());
        }
        assert_eq!(
            Config::from_settings(origin, Some("issuer"), false)
                .unwrap()
                .admission,
            [Admission::Issuer].into()
        );
        assert!(Config::from_settings(origin, Some("omatrust,issuer"), false).is_err());
    }

    #[test]
    fn p0_03_require_an_exact_https_issuer_origin() {
        assert!(
            Config::from_settings(None, None, false)
                .unwrap_err()
                .contains("DID_LOGIN_ISSUER")
        );
        for invalid in [
            "http://login.test",
            "https://user@login.test",
            "https://login.test/path",
            "https://login.test?query",
            "https://login.test#frag",
        ] {
            assert!(Config::from_settings(Some(invalid), None, false).is_err());
        }
    }
}
