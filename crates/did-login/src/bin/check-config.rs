use did_login::config::Config;
use std::env;
use std::process::ExitCode;

fn main() -> ExitCode {
    let result = Config::from_settings(
        env::var("DID_LOGIN_ISSUER").ok().as_deref(),
        env::var("DID_LOGIN_SIGNUP_MODES").ok().as_deref(),
        env::var("DID_LOGIN_DEVELOPMENT").as_deref() == Ok("true"),
    );
    match result {
        Ok(_) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("{message}");
            ExitCode::FAILURE
        }
    }
}
