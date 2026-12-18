mod admin;
mod alerts;
mod audit;
mod backup;
mod cli;
mod console;
mod enrollment;
mod factory;
mod gateway;
mod guest;
mod identity;
mod inspect;
mod install;
mod json;
mod lifecycle;
mod model;
mod network;
mod nfs;
mod platform;
mod policy;
mod profile;
mod proxy;
mod versions;

#[allow(deprecated)]
fn main() -> std::process::ExitCode {
    let _ = rustls::crypto::ring::default_provider().install_default();
    cli::run(std::env::args_os()).into()
}
