//! A notification whose answer can only come from the notification server that shows it.
//!
//! Every program on the session bus can send a signal that looks like a click. So the server is one bus
//! connection for the whole life of a notification: the unique name that owned
//! `org.freedesktop.Notifications` before the notification was sent. Signals of others are ignored, and
//! when another program takes over the name, nobody answers any more.

use std::collections::HashMap;
use std::num::NonZeroUsize;
use std::sync::mpsc::{RecvTimeoutError, channel};
use std::time::Duration;

use futures_lite::StreamExt;
use log::{debug, warn};
use notify_rust::{Notification, Urgency};
use serde::Serialize;
use zbus::message::Type;
use zbus::{Connection, MatchRule, Message, MessageStream};

const NAME: &str = "org.freedesktop.Notifications";
const PATH: &str = "/org/freedesktop/Notifications";
const BUS: &str = "org.freedesktop.DBus";
const BUS_PATH: &str = "/org/freedesktop/DBus";
/// A server that the bus has to start first takes some time.
const CALL_LIMIT: Duration = Duration::from_secs(25);
const CLOSE_LIMIT: Duration = Duration::from_secs(5);
const MAX_QUEUED_SIGNALS: usize = 64;

/// The server that shows the notifications now.
pub struct Server {
    connection: Connection,
    owner: String,
    pub name: String,
    pub version: String,
    /// `None`: it did not tell them.
    pub capabilities: Option<Vec<String>>,
}

/// A notification that `server` shows.
pub struct Shown {
    server: Server,
    id: u32,
    signals: MessageStream,
    owners: MessageStream,
}

#[derive(Debug, PartialEq)]
enum Signal {
    Action(String),
    Closed,
    ServerLost,
}

impl Server {
    pub fn find() -> Result<Self, String> {
        zbus::block_on(Self::find_it()).map_err(|e| format!("No notification server: {e}"))
    }

    async fn find_it() -> zbus::Result<Self> {
        let connection = zbus::connection::Builder::session()
            .method_timeout(CALL_LIMIT)
            .build()
            .await?;
        // Only a name that is called is started by the bus, and the owner is asked for here.
        let start = (NAME, 0u32);
        if let Err(e) = call_bus(&connection, "StartServiceByName", &start).await {
            debug!("The bus does not start a notification server: {e}");
        }
        let owner = owner(&connection).await?;
        let mut server = Self {
            connection,
            owner,
            name: String::new(),
            version: String::new(),
            capabilities: None,
        };
        match server.call("GetServerInformation", &()).await {
            Ok(reply) => {
                let (name, _vendor, version, _spec): (String, String, String, String) =
                    reply.body().deserialize()?;
                (server.name, server.version) = (name, version);
            }
            Err(e) => warn!("Failed to get notification server info: {e}"),
        }
        match server.call("GetCapabilities", &()).await {
            Ok(reply) => server.capabilities = Some(reply.body().deserialize()?),
            Err(e) => warn!("Failed to get the capabilities of the notification server: {e}"),
        }
        Ok(server)
    }

    async fn call<B>(&self, method: &str, body: &B) -> zbus::Result<Message>
    where
        B: Serialize + zbus::zvariant::DynamicType,
    {
        self.connection
            .call_method(Some(self.owner.as_str()), PATH, Some(NAME), method, body)
            .await
    }

    pub fn show(
        self,
        notification: &Notification,
        urgency: Option<Urgency>,
    ) -> Result<Shown, String> {
        zbus::block_on(self.show_it(notification, urgency))
            .map_err(|e| format!("Failed to show notification: {e}"))
    }

    /// Close the notification `id` and the connection, which ends everything that listens on it. A server
    /// that does not answer holds up the caller for [`CLOSE_LIMIT`] only.
    ///
    /// notify-osd cannot close its dialogs, which all have the id 0, so an old one stays. It answers nothing:
    /// notify-osd sends the signals of a dialog, also the one that it was closed, only to the connection that
    /// opened it. So each notification needs a connection of its own.
    fn close(self, id: u32) -> Result<(), String> {
        let (sender, closed) = channel();
        std::thread::Builder::new()
            .name("close notice".to_string())
            .spawn(move || {
                if id != 0
                    && let Err(e) = zbus::block_on(self.call("CloseNotification", &id))
                {
                    debug!("Failed to close a notification: {e}");
                }
                if let Err(e) = zbus::block_on(self.connection.close()) {
                    debug!("Failed to close the connection of a notification: {e}");
                }
                let _ = sender.send(());
            })
            .map_err(|e| e.to_string())?;
        let _ = closed.recv_timeout(CLOSE_LIMIT);
        Ok(())
    }

    async fn show_it(
        self,
        notification: &Notification,
        urgency: Option<Urgency>,
    ) -> zbus::Result<Shown> {
        let queue = NonZeroUsize::new(MAX_QUEUED_SIGNALS);
        let signals = MatchRule::builder()
            .msg_type(Type::Signal)
            .sender(self.owner.as_str())
            .interface(NAME)
            .path(PATH)
            .build()?;
        let owners = MatchRule::builder()
            .msg_type(Type::Signal)
            .sender(BUS)
            .interface(BUS)
            .member("NameOwnerChanged")
            .arg(0, NAME)
            .build()?;
        // Before the notification, so that no answer is missed.
        let signals = MessageStream::for_match_rule(signals, &self.connection, queue).await?;
        let owners = MessageStream::for_match_rule(owners, &self.connection, queue).await?;
        if owner(&self.connection).await? != self.owner {
            return Err(zbus::Error::Failure("the server changed".to_string()));
        }
        let mut hints: HashMap<&str, zbus::Variant<'_>> = HashMap::new();
        if let Some(urgency) = urgency {
            hints.insert("urgency", zbus::Variant::U8(urgency as u8));
        }
        let body = (
            &notification.appname,
            0u32,
            &notification.icon,
            &notification.summary,
            &notification.body,
            &notification.actions,
            hints,
            i32::from(notification.timeout),
        );
        let id = self.call("Notify", &body).await?.body().deserialize()?;
        Ok(Shown {
            server: self,
            id,
            signals,
            owners,
        })
    }
}

impl Shown {
    /// Wait until the user chooses one of `actions`, and return it. `None`: the notification is closed, or
    /// its server is gone. It is closed when it makes no sense any more, which is asked every `look_again`.
    pub fn wait_while(
        self,
        actions: Vec<String>,
        look_again: Duration,
        makes_sense: &dyn Fn() -> bool,
    ) -> Result<Option<String>, String> {
        let Self {
            server,
            id,
            signals,
            owners,
        } = self;
        let owner = server.owner.clone();
        let (sender, answer) = channel();
        std::thread::Builder::new()
            .name("notice".to_string())
            .spawn(move || {
                let chosen = zbus::block_on(chosen(signals, owners, &owner, id, &actions));
                let _ = sender.send(chosen);
            })
            .map_err(|e| e.to_string())?;
        loop {
            match answer.recv_timeout(look_again) {
                Ok(action) => return Ok(action),
                Err(RecvTimeoutError::Timeout) if makes_sense() => {}
                Err(RecvTimeoutError::Timeout) => {
                    server.close(id)?;
                    return Ok(None);
                }
                Err(RecvTimeoutError::Disconnected) => return Ok(None),
            }
        }
    }
}

async fn call_bus<B>(connection: &Connection, method: &str, body: &B) -> zbus::Result<Message>
where
    B: Serialize + zbus::zvariant::DynamicType,
{
    connection
        .call_method(Some(BUS), BUS_PATH, Some(BUS), method, body)
        .await
}

async fn owner(connection: &Connection) -> zbus::Result<String> {
    let reply = call_bus(connection, "GetNameOwner", &NAME).await?;
    reply.body().deserialize()
}

async fn chosen(
    signals: MessageStream,
    owners: MessageStream,
    owner: &str,
    id: u32,
    actions: &[String],
) -> Option<String> {
    let mut messages = std::pin::pin!(futures_lite::stream::race(signals, owners));
    while let Some(message) = messages.next().await {
        let Ok(message) = message else { continue };
        match signal(&message, owner, id) {
            Some(Signal::Action(action)) if actions.contains(&action) => return Some(action),
            Some(Signal::Action(_)) => debug!("Ignored an action that was not offered"),
            Some(Signal::Closed) => return None,
            Some(Signal::ServerLost) => {
                warn!("The notification server is gone, so nobody answers");
                return None;
            }
            None => {}
        }
    }
    None
}

/// What `message` says about the notification `id` of the server `owner`.
fn signal(message: &Message, owner: &str, id: u32) -> Option<Signal> {
    let header = message.header();
    let (sender, interface) = (header.sender()?.as_str(), header.interface()?.as_str());
    let body = message.body();
    match (interface, header.member()?.as_str()) {
        (NAME, "ActionInvoked") if sender == owner => {
            let (of, action): (u32, String) = body.deserialize().ok()?;
            (of == id).then_some(Signal::Action(action))
        }
        (NAME, "NotificationClosed") if sender == owner => {
            let (of, _reason): (u32, u32) = body.deserialize().ok()?;
            (of == id).then_some(Signal::Closed)
        }
        (BUS, "NameOwnerChanged") if sender == BUS => {
            let (name, old, _new): (String, String, String) = body.deserialize().ok()?;
            (name == NAME && old == owner).then_some(Signal::ServerLost)
        }
        _ => None,
    }
}
