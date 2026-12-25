//! What the commands of the sync and its thread share: files in the directory of one store. Both run as
//! the user, and so does everything that could change them.

use super::remote::Stop;

use crate::util::{atomic_write_in_dir, create_secure_dir_all};

use passless_core::config::SyncConfig;
use passless_core::sync::PublicKey;

use std::fs::File;
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};

use nix::fcntl::{Flock, FlockArg};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroizing;

const SERVER: &str = "server.json";
const TOKEN: &str = "token.json";
const LOST: &str = "login.json";
const REQUEST: &str = "request.json";
const ANSWER: &str = "answer.json";
const MAX_FILE_LEN: u64 = 256 * 1024;

/// A token of the login provider. It is never printed.
#[derive(Clone)]
pub struct Secret(Zeroizing<String>);

impl Secret {
    #[cfg(test)]
    pub fn new(text: String) -> Self {
        Self(Zeroizing::new(text))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(..)")
    }
}

impl Serialize for Secret {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for Secret {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer).map(|text| Self(Zeroizing::new(text)))
    }
}

/// `server.json`: what the user agreed to at the login. Nothing is sent to anybody else.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pins {
    pub server: String,
    pub issuer: String,
    pub client_id: String,
    /// The user's store at the server.
    pub store: String,
    pub key: PublicKey,
    pub endpoints: Endpoints,
}

/// Where the login provider answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Endpoints {
    #[serde(rename = "authorization_endpoint")]
    pub authorization: String,
    #[serde(rename = "token_endpoint")]
    pub token: String,
    #[serde(
        rename = "revocation_endpoint",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub revocation: Option<String>,
    #[serde(
        rename = "userinfo_endpoint",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub userinfo: Option<String>,
}

/// `token.json`: the login of this machine.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Token {
    /// Another one for each login, and the same when the provider replaces the token.
    pub login: String,
    pub refresh: Secret,
}

/// `login.json`: a login that the provider ended.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LostLogin {
    /// [`Token::login`]
    pub login: String,
    /// Whether a page was opened for it, by itself or by the user.
    pub page_opened: bool,
    /// When the last page opened by itself, for this lost login or an earlier one, in unix seconds.
    pub last_page: Option<u64>,
}

/// `request.json`: what a command asks the thread for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Request {
    pub id: String,
    pub action: Action,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Hello {
        /// Read the passkeys, to tell more about them. It takes a while.
        read: bool,
    },
    /// Compare and send now.
    Now {
        confirmed: Confirmed,
    },
    /// Send again what the server lacks, for one site or for all.
    Resend {
        site: Option<String>,
    },
    Logout {
        delete_copies: bool,
    },
}

/// The credential IDs that the user was shown and agreed to, for each question.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Confirmed {
    /// Deleted at the server on purpose: they are not sent again.
    pub lost: Vec<String>,
    /// Their copies are deleted.
    pub held: Vec<String>,
}

/// `answer.json`: how far it is.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Answer {
    pub id: String,
    pub done: bool,
    #[serde(default)]
    pub error: Option<String>,
    /// Passkeys sent or deleted for the request, and those that are left.
    pub finished: usize,
    pub left: usize,
    /// So many copies of the server's list are known by now.
    #[serde(default)]
    pub listed: usize,
    /// Copies that the server does not delete.
    #[serde(default)]
    pub kept: usize,
    /// Why the provider did not end the login at a logout.
    #[serde(default)]
    pub not_ended: Option<String>,
    #[serde(default)]
    pub hello: Option<Hello>,
}

/// What the running daemon does, which can have another configuration than the command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hello {
    pub config: SyncConfig,
    /// The passkeys of the listed sites. If they were read, also those of them that say "single device",
    /// and those that could not be read now.
    pub passkeys: usize,
    pub single_device: usize,
    pub unread: usize,
    /// An encrypted file of a passkey that is to be sent. Its key may have to be unlocked.
    pub locked: Option<PathBuf>,
    pub stopped: Option<Stop>,
}

#[derive(Debug, Clone)]
pub struct Files(PathBuf);

impl Files {
    pub fn new(dir: PathBuf) -> Self {
        Self(dir)
    }

    pub fn dir(&self) -> &Path {
        &self.0
    }

    /// Hold this while reading and replacing the token, so that a new login is not overwritten.
    pub fn lock(&self) -> Result<impl Drop + use<>, String> {
        create_secure_dir_all(&self.0).map_err(|e| self.error("lock", &e))?;
        let file = File::create(self.0.join("lock")).map_err(|e| self.error("lock", &e))?;
        Flock::lock(file, FlockArg::LockExclusive).map_err(|(_, e)| self.error("lock", &e))
    }

    fn error(&self, name: &str, e: &dyn std::fmt::Display) -> String {
        format!("{}: {e}", self.0.join(name).display())
    }

    /// `None` if there is none.
    fn read<T: DeserializeOwned>(&self, name: &str) -> Result<Option<T>, String> {
        let file = match File::open(self.0.join(name)) {
            Ok(file) => file,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(self.error(name, &e)),
        };
        // It can hold a token.
        let mut text = Zeroizing::new(Vec::with_capacity(16 * 1024));
        file.take(MAX_FILE_LEN)
            .read_to_end(&mut text)
            .map_err(|e| self.error(name, &e))?;
        // The error of a parser can quote the text.
        serde_json::from_slice(&text)
            .map(Some)
            .map_err(|e| self.error(name, &format!("damaged in line {}", e.line())))
    }

    fn write(&self, name: &str, content: &impl Serialize) -> Result<(), String> {
        let text = serde_json::to_vec_pretty(content).map(Zeroizing::new);
        let text = text.map_err(|e| self.error(name, &e))?;
        atomic_write_in_dir(&self.0, name, &text).map_err(|e| self.error(name, &e))
    }

    fn remove(&self, name: &str) -> Result<(), String> {
        match std::fs::remove_file(self.0.join(name)) {
            Err(e) if e.kind() != ErrorKind::NotFound => Err(self.error(name, &e)),
            _ => Ok(()),
        }
    }

    pub fn pins(&self) -> Result<Option<Pins>, String> {
        self.read(SERVER)
    }

    pub fn token(&self) -> Result<Option<Token>, String> {
        self.read(TOKEN)
    }

    /// Under [`Self::lock`].
    pub fn save_token(&self, token: &Token) -> Result<(), String> {
        self.write(TOKEN, token)
    }

    /// Under [`Self::lock`].
    pub fn save_login(&self, pins: &Pins, token: &Token) -> Result<(), String> {
        // The old token never belongs to the new server.
        self.remove(TOKEN)?;
        self.write(SERVER, pins)?;
        self.write(TOKEN, token)
    }

    pub fn lost_login(&self) -> Result<Option<LostLogin>, String> {
        self.read(LOST)
    }

    pub fn save_lost_login(&self, lost: &LostLogin) -> Result<(), String> {
        self.write(LOST, lost)
    }

    pub fn ask(&self, request: &Request) -> Result<(), String> {
        self.write(REQUEST, request)
    }

    /// The request that waits, which is taken.
    pub fn take_request(&self) -> Option<Request> {
        let request = self.read(REQUEST).transpose()?;
        if let Err(e) = self.remove(REQUEST) {
            log::warn!("Sync: {e}");
            return None;
        }
        request
            .inspect_err(|e| log::warn!("Sync: a request is ignored: {e}"))
            .ok()
    }

    pub fn answer(&self) -> Option<Answer> {
        self.read(ANSWER).ok().flatten()
    }

    pub fn save_answer(&self, answer: &Answer) -> Result<(), String> {
        self.write(ANSWER, answer)
    }

    pub fn remove_answer(&self) {
        let _ = self.remove(ANSWER);
    }

    /// After a logout.
    pub fn remove_login(&self) -> Result<(), String> {
        [TOKEN, SERVER, LOST]
            .into_iter()
            .try_for_each(|name| self.remove(name))
    }
}
