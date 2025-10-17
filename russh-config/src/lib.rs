#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
use std::path::{Path, PathBuf};
use std::{env, fs, io};

use globset::Glob;
use log::debug;
use thiserror::*;

#[derive(Debug, Error)]
/// anyhow::Errors.
pub enum Error {
    #[error("URI malformed")]
    MalformedUri,
    #[error("Host not found")]
    HostNotFound,
    #[error("No home directory")]
    NoHome,
    #[error("{}", 0)]
    Io(#[from] std::io::Error),
}

mod proxy;
pub use proxy::*;
use tokio::net::{self, UnixStream};

#[derive(Clone, Debug, Default)]
pub struct HostConfig {
    /// <http://man.openbsd.org/OpenBSD-current/man5/ssh_config.5#User>
    pub user: Option<String>,
    /// <http://man.openbsd.org/OpenBSD-current/man5/ssh_config.5#Hostname>
    pub hostname: String,
    /// <http://man.openbsd.org/OpenBSD-current/man5/ssh_config.5#Port>
    pub port: Option<u16>,
    /// <http://man.openbsd.org/OpenBSD-current/man5/ssh_config.5#IdentityFile>
    pub identity_file: Option<Vec<PathBuf>>,
    /// <http://man.openbsd.org/OpenBSD-current/man5/ssh_config.5#IdentityAgent>
    pub identity_agent: Option<IdentityAgent>,
    /// <http://man.openbsd.org/OpenBSD-current/man5/ssh_config.5#ProxyCommand>
    pub proxy_command: Option<String>,
    /// <http://man.openbsd.org/OpenBSD-current/man5/ssh_config.5#ProxyJump>
    pub proxy_jump: Option<Vec<String>>,
    /// <http://man.openbsd.org/OpenBSD-current/man5/ssh_config.5#AddKeysToAgent>
    pub add_keys_to_agent: Option<AddKeysToAgent>,
    /// <http://man.openbsd.org/OpenBSD-current/man5/ssh_config.5#UserKnownHostsFile>
    pub user_known_hosts_file: Option<PathBuf>,
    /// <http://man.openbsd.org/OpenBSD-current/man5/ssh_config.5#StrictHostKeyChecking>
    pub strict_host_key_checking: Option<bool>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum IdentityAgent {
    Var(String),
    Path(String),
}

impl IdentityAgent {
    pub fn resolve_path(&self) -> Result<PathBuf, Error> {
        match self {
            Self::Path(path) => path.as_str().expand_home(),
            Self::Var(var) => env::var(&var)
                .map_err(|e| {
                    io::Error::new(
                        io::ErrorKind::NotFound,
                        format!("Failed to read environment variable {var}: {e:?}"),
                    )
                    .into()
                })
                .and_then(|s| s.as_str().expand_home()),
        }
    }

    pub async fn stream(&self) -> Result<net::UnixStream, Error> {
        UnixStream::connect(self.resolve_path()?)
            .await
            .map_err(|e| e.into())
    }
}

impl HostConfig {
    fn merge(mut left: Self, right: &Self) -> Self {
        macro_rules! clone_if_none {
            ($left:ident, $right:ident, $($field:ident),+) => {
                $(if $left.$field.is_none() && $right.$field.is_some() {
                    $left.$field = $right.$field.clone();
                })+
            };
        }

        clone_if_none!(
            left,
            right,
            user,
            port,
            identity_agent,
            proxy_command,
            proxy_jump,
            add_keys_to_agent,
            user_known_hosts_file,
            strict_host_key_checking
        );

        if left.hostname.is_empty() {
            left.hostname = right.hostname.clone();
        }

        // Special-case IdentityFile param
        if let Some(right_identity_files) = right.identity_file.as_deref() {
            if let Some(identity_files) = left.identity_file.as_mut() {
                identity_files.extend(right_identity_files.iter().cloned());
            } else {
                left.identity_file = Some(Vec::from_iter(right_identity_files.iter().cloned()));
            }
        }
        left
    }

    // Look for any of the ssh_config(5) percent-style tokens and expand them
    // based on current data in the struct, returning a new String. This function
    // can be employed late/lazy eg just before establishing a stream using ProxyCommand
    // but also can be used to modify Hostname as config parse time
    fn expand_tokens(&self, original: &str) -> String {
        let mut string = original.to_string();
        string = string.replace("%u", self.user.as_deref().unwrap_or_default());
        string = string.replace("%h", &self.hostname.clone());
        string = string.replace("%H", &self.hostname.clone());
        string = string.replace("%p", &self.port.unwrap_or(22).to_string());
        string = string.replace("%%", "%");
        string
    }

    pub async fn stream(
        &self,
        config: &SshConfig,
    ) -> Result<(Stream, Vec<(String, String, u16)>), Error> {
        let (user, host, port) = match &self.proxy_jump {
            Some(jumps) if !jumps.is_empty() => config.parse_uri_with_config(&jumps[1]),
            _ => (self.user.clone(), self.hostname.clone(), self.port),
        };
        let stream = if let Some(ref proxy_command) = self.proxy_command {
            let proxy_command = self.expand_tokens(proxy_command);
            let cmd: Vec<&str> = proxy_command.split(' ').collect();
            Stream::proxy_command(cmd.first().unwrap_or(&""), cmd.get(1..).unwrap_or(&[]))
                .await
                .map_err(Into::<Error>::into)
        } else {
            Stream::tcp_connect((self.hostname.clone(), self.port.unwrap_or(22)))
                .await
                .map_err(Into::into)
        };

        todo!()
    }
}

/// https://man.openbsd.org/OpenBSD-current/man5/ssh_config.5#PATTERNS
#[derive(Clone, Debug)]
struct HostPattern {
    pattern: String,
    negated: bool,
}

#[derive(Clone, Debug, Default)]
struct HostEntry {
    host_patterns: Vec<HostPattern>,
    host_config: HostConfig,
}

impl HostEntry {
    fn matches(&self, host: &str) -> bool {
        let mut matches = false;
        for host_pattern in self.host_patterns.iter() {
            if check_host_against_glob_pattern(host, &host_pattern.pattern) {
                if host_pattern.negated {
                    // "If a negated entry is matched, then the Host entry is ignored, regardless of whether any other patterns on the line match."
                    return false;
                }
                matches = true;
            }
        }
        matches
    }
}

#[derive(Clone, Debug)]
pub struct SshConfig {
    entries: Vec<HostEntry>,
}

impl SshConfig {
    pub fn parse(s: &str) -> Result<Self, Error> {
        parse_ssh_config(s)
    }

    pub fn parse_path<P: AsRef<Path>>(path: P) -> Result<Self, Error> {
        Self::parse(fs::read_to_string(path)?.as_str())
    }

    pub fn parse_home() -> Result<Self, Error> {
        let mut home = if let Some(home) = home::home_dir() {
            home
        } else {
            return Err(Error::NoHome);
        };
        home.push(".ssh");
        home.push("config");
        Self::parse_path(home)
    }

    pub fn query(&self, host: &str) -> HostConfig {
        let mut entry = self
            .entries
            .iter()
            .filter_map(|e| {
                if e.matches(host) {
                    Some(&e.host_config)
                } else {
                    None
                }
            })
            .fold(HostConfig::default(), HostConfig::merge);

        let hostname = &mut entry.hostname;
        if hostname.is_empty() {
            *hostname = host.to_string();
        }
        entry
    }

    pub fn parse_uri_with_config(&self, uri: &str) -> (Option<String>, String, Option<u16>) {
        let (mut user, mut host, mut port) = parse_uri(uri);
        let config_entry = self.query(&host);

        user = user.or(config_entry.user.clone());
        if !config_entry.host().is_empty() {
            host = config_entry.host().to_owned();
        }
        port = port.or(config_entry.port);

        (user, host, port)
    }
}

pub fn parse_uri(uri: &str) -> (Option<String>, String, Option<u16>) {
    let uri = uri.strip_prefix("ssh://").unwrap_or(uri);
    let (u, rest) = uri
        .split_once('@')
        .map(|(u, rest)| (Some(u.to_string()), rest))
        .unwrap_or((None, uri));
    let (h, p) = rest
        .split_once(':')
        .map(|(h, p)| (h.to_string(), p.parse::<u16>().ok()))
        .unwrap_or((rest.to_string(), None));
    (u, h, p)
}

#[inline(always)]
fn parse_ssh_config(contents: &str) -> Result<SshConfig, Error> {
    let mut entries = Vec::new();

    let mut host_patterns: Option<Vec<HostPattern>> = None;
    let mut config = HostConfig::default();
    let mut found_params = false;

    'parse_loop: for line in contents.lines().map(str::trim) {
        // Line is a comment
        if line.starts_with('#') || line.is_empty() {
            continue 'parse_loop;
        }

        // Tokens WILL be of length 2
        let tokens = {
            // First try splitting on '='
            let tokens_split_on_eq = line.split('=').collect::<Vec<_>>();
            if tokens_split_on_eq.len() == 2 {
                tokens_split_on_eq
            } else {
                // Then try splitting on whitespace
                let tokens_split_on_wsp = line.splitn(2, ' ').collect::<Vec<_>>();
                if tokens_split_on_wsp.len() == 2 {
                    tokens_split_on_wsp
                } else {
                    // If both fail, skip this entry
                    continue 'parse_loop;
                }
            }
        };

        let (key, value) = (tokens[0].trim_end(), tokens[1].trim_start());
        let lower = key.to_lowercase();
        if lower != "host" {
            found_params = true;
        }
        match lower.as_str() {
            "host" => {
                let patterns = value
                    .split_ascii_whitespace()
                    .filter_map(|pattern| {
                        if pattern.is_empty() {
                            None
                        } else {
                            let (pattern, negated) =
                                if let Some(pattern) = pattern.strip_prefix('!') {
                                    (pattern, true)
                                } else {
                                    (pattern, false)
                                };
                            Some(HostPattern {
                                pattern: pattern.to_string(),
                                negated,
                            })
                        }
                    })
                    .collect();

                if let Some(host_patterns) = host_patterns.take() {
                    let host_config = std::mem::take(&mut config);
                    entries.push(HostEntry {
                        host_patterns,
                        host_config,
                    });
                } else if found_params {
                    return Err(Error::HostNotFound);
                }

                found_params = false;
                host_patterns = Some(patterns);
            }
            "user" => config.user = Some(value.strip_quotes().to_string()),
            "hostname" => config.hostname = value.strip_quotes().to_string(),
            "port" => {
                if let Ok(port) = value.parse::<u16>() {
                    config.port = Some(port)
                }
            }
            "identityfile" => {
                let identity_file = value.strip_quotes().expand_home()?;
                if let Some(files) = config.identity_file.as_mut() {
                    files.push(identity_file);
                } else {
                    config.identity_file = Some(vec![identity_file])
                }
            }
            "identityagent" => {
                let identity_agent = value.strip_quotes();
                let socket_path = if identity_agent == "SSH_AUTH_SOCK" {
                    IdentityAgent::Var("SSH_AUTH_SOCK".to_string())
                } else if identity_agent.starts_with('$') {
                    IdentityAgent::Var(identity_agent.to_string())
                } else {
                    IdentityAgent::Path(identity_agent.to_string())
                };
                config.identity_agent = Some(socket_path);
            }
            "proxycommand" => config.proxy_command = Some(value.strip_quotes().to_string()),
            "proxyjump" => {
                config.proxy_jump =
                    Some(value.strip_quotes().split(',').map(String::from).collect())
            }
            "addkeystoagent" => {
                let value = match value.to_lowercase().as_str() {
                    "yes" => AddKeysToAgent::Yes,
                    "confirm" => AddKeysToAgent::Confirm,
                    "ask" => AddKeysToAgent::Ask,
                    _ => AddKeysToAgent::No,
                };
                config.add_keys_to_agent = Some(value)
            }
            "userknownhostsfile" => {
                config.user_known_hosts_file = Some(value.strip_quotes().expand_home()?);
            }
            "stricthostkeychecking" => match value.to_lowercase().as_str() {
                "no" => config.strict_host_key_checking = Some(false),
                _ => config.strict_host_key_checking = Some(true),
            },
            other_key => {
                debug!("{:?}", other_key);
            }
        }
    }

    if let Some(host_patterns) = host_patterns.take() {
        let host_config = std::mem::take(&mut config);
        entries.push(HostEntry {
            host_patterns,
            host_config,
        });
    } else if found_params {
        // Found configurations, but no Host (or Match) key.
        return Err(Error::HostNotFound);
    }

    Ok(SshConfig { entries })
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum AddKeysToAgent {
    Yes,
    Confirm,
    Ask,
    #[default]
    No,
}

fn check_host_against_glob_pattern(candidate: &str, glob_pattern: &str) -> bool {
    match Glob::new(glob_pattern) {
        Ok(glob) => glob.compile_matcher().is_match(candidate),
        _ => false,
    }
}

trait SshConfigStrExt {
    fn strip_quotes(&self) -> Self;
    fn expand_home(&self) -> Result<PathBuf, Error>;
}

impl SshConfigStrExt for &str {
    fn strip_quotes(&self) -> Self {
        if self.len() > 1
            && ((self.starts_with('\'') && self.ends_with('\''))
                || (self.starts_with('\"') && self.ends_with('\"')))
        {
            #[allow(clippy::indexing_slicing)] // length checked
            &self[1..self.len() - 1]
        } else {
            self
        }
    }

    fn expand_home(&self) -> Result<PathBuf, Error> {
        if self.starts_with("~/") {
            if let Some(mut home) = home::home_dir() {
                home.push(self.split_at(2).1);
                Ok(home)
            } else {
                Err(Error::NoHome)
            }
        } else {
            Ok(self.into())
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]
    use std::path::{Path, PathBuf};

    use crate::{AddKeysToAgent, Error, IdentityAgent, SshConfig, SshConfigStrExt};

    #[test]
    fn strip_quotes() {
        let value = "'this is a test'";
        assert_eq!("this is a test", value.strip_quotes());
        let value = "\"this is a test\"";
        assert_eq!("this is a test", value.strip_quotes());
        let value = "'this is a test\"";
        assert_eq!("'this is a test\"", value.strip_quotes());
        let value = "'this is a test";
        assert_eq!("'this is a test", value.strip_quotes());
        let value = "this is a test'";
        assert_eq!("this is a test'", value.strip_quotes());
        let value = "this is a test";
        assert_eq!("this is a test", value.strip_quotes());
        let value = "";
        assert_eq!("", value.strip_quotes());
        let value = "'";
        assert_eq!("'", value.strip_quotes());
        let value = "''";
        assert_eq!("", value.strip_quotes());
    }

    #[test]
    fn expand_home() {
        let value = "~/some/folder".expand_home().expect("expand_home");
        assert_eq!(
            format!(
                "{}{}",
                home::home_dir().expect("homedir").to_str().expect("to_str"),
                "/some/folder"
            ),
            value.to_str().unwrap()
        );
    }

    #[test]
    fn basic_config() {
        let value = r"#
Host test_host
  IdentityFile '~/.ssh/id_ed25519'
  User trinity
  Hostname foo.com
  Port 23
  IdentityAgent SSH_AUTH_SOCK
  AddKeysToAgent confirm
  UserKnownHostsFile /some/special/host_file
  StrictHostKeyChecking no
#";
        let identity_file = PathBuf::from(format!(
            "{}{}",
            home::home_dir().expect("homedir").to_str().expect("to_str"),
            "/.ssh/id_ed25519"
        ));
        let config = SshConfig::parse(value).expect("parse").query("test_host");
        assert_eq!("trinity", config.user.as_ref().expect("user"));
        assert_eq!("foo.com", config.host());
        assert_eq!(23, config.port());
        assert_eq!(
            Some(IdentityAgent::Var("SSH_AUTH_SOCK".to_string())),
            config.identity_agent
        );
        assert_eq!(Some(vec![identity_file,]), config.identity_file);
        assert_eq!(None, config.proxy_command);
        assert_eq!(None, config.proxy_jump);
        assert_eq!(Some(AddKeysToAgent::Confirm), config.add_keys_to_agent);
        assert_eq!(
            Some(Path::new("/some/special/host_file")),
            config.user_known_hosts_file.as_deref()
        );
        assert_eq!(Some(false), config.strict_host_key_checking);
    }

    #[test]
    fn multiple_patterns() {
        let config = SshConfig::parse(
            r#"
Host a.test_host
    Port 42
    IdentityFile '/path/to/id_ed25519'
Host b.test_host
    User invalid
Host *.test_host
    Hostname foo.com
Host *.test_host !a.test_host
    User invalid
Host *
    User trinity
    Hostname invalid
    IdentityFile '/path/to/id_rsa'
        "#,
        )
        .expect("config is valid")
        .query("a.test_host");

        assert_eq!("trinity", config.user.as_ref().expect("user"));
        assert_eq!("foo.com", config.host());
        assert_eq!(42, config.port());
        assert_eq!(
            Some(vec![
                PathBuf::from("/path/to/id_ed25519"),
                PathBuf::from("/path/to/id_rsa")
            ]),
            config.identity_file
        )
    }

    #[test]
    fn empty_ssh_config() {
        let ssh_config = SshConfig::parse("\n\n\n")
            .expect("parse")
            .query("test_host");
        assert_eq!(ssh_config.host(), "test_host");
        assert_eq!(ssh_config.port(), 22);
    }

    #[test]
    fn malformed() {
        assert!(matches!(
            SshConfig::parse("Hostname foo.com"),
            Err(Error::HostNotFound)
        ));
        assert!(matches!(
            SshConfig::parse("Hostname foo.com\nHost foo"),
            Err(Error::HostNotFound)
        ))
    }

    #[test]
    fn is_clone() {
        let config = SshConfig::parse("").expect("empty config");
        let _ = config.clone();
    }
}
