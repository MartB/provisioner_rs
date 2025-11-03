//! # Copy of upstreams unreleased dbus_tokio::Connection
use dbus::channel::{BusType, Channel};
use dbus::nonblock::{Connection, LocalConnection, Process, SyncConnection};
use dbus::Error;

use std::sync::Arc;
use std::{future::Future, pin::Pin, task::{Context, Poll}};

use tokio::io::unix::AsyncFd;
use std::os::unix::io::RawFd;
use crate::CaptivePortalError;

/// The I/O Resource should be spawned onto a Tokio compatible reactor.
///
/// If you need to ever cancel this resource (i e disconnect from D-Bus),
/// you need to make this future abortable. If it finishes, you probably lost
/// contact with the D-Bus server.
pub struct IOResource<C> {
    connection: Arc<C>,
    async_fd: AsyncFd<RawFd>,
}

impl<C: AsRef<Channel> + Process> Future for IOResource<C> {
    type Output = Box<dyn std::error::Error + Send + Sync>;
    
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let c: &Channel = (*this.connection).as_ref();
        
        // Process read/write
        if let Err(_) = c.read_write(Some(Default::default())) {
            return Poll::Ready(Box::new(Error::new_failed("Read/write failed")));
        }
        this.connection.process_all();
        
        let w = c.watch();
        let mut ready = false;
        
        // Check read readiness
        if w.read {
            match this.async_fd.poll_read_ready(cx) {
                Poll::Ready(Ok(mut guard)) => {
                    guard.clear_ready();
                    ready = true;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Box::new(e)),
                Poll::Pending => {}
            }
        }
        
        // Check write readiness
        if w.write {
            match this.async_fd.poll_write_ready(cx) {
                Poll::Ready(Ok(mut guard)) => {
                    guard.clear_ready();
                    ready = true;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Box::new(e)),
                Poll::Pending => {}
            }
        }
        
        // If we processed something, wake up to check again
        if ready {
            cx.waker().wake_by_ref();
        }
        
        Poll::Pending
    }
}

/// Generic connection creator, you might want to use e g `new_session_local`, `new_system_sync` etc for convenience.
pub fn new<C: From<Channel>>(b: BusType) -> Result<(IOResource<C>, Arc<C>), CaptivePortalError> {
    let mut channel = Channel::get_private(b)?;
    channel.set_watch_enabled(true);

    let w = channel.watch();
    let conn = Arc::new(C::from(channel));
    let res = IOResource {
        connection: conn.clone(),
        async_fd: AsyncFd::new(w.fd)?,
    };
    Ok((res, conn))
}

pub fn new_session_local() -> Result<(IOResource<LocalConnection>, Arc<LocalConnection>), CaptivePortalError> {
    new(BusType::Session)
}

pub fn new_system_local() -> Result<(IOResource<LocalConnection>, Arc<LocalConnection>), CaptivePortalError> {
    new(BusType::System)
}

pub fn new_session_sync() -> Result<(IOResource<SyncConnection>, Arc<SyncConnection>), CaptivePortalError> {
    new(BusType::Session)
}

pub fn new_system_sync() -> Result<(IOResource<SyncConnection>, Arc<SyncConnection>), CaptivePortalError> {
    new(BusType::System)
}

pub fn new_session() -> Result<(IOResource<Connection>, Arc<Connection>), CaptivePortalError> {
    new(BusType::Session)
}

pub fn new_system() -> Result<(IOResource<Connection>, Arc<Connection>), CaptivePortalError> {
    new(BusType::System)
}

#[tokio::test(flavor = "current_thread")]
async fn method_call() {
    use std::time::Duration;
    
    let local = tokio::task::LocalSet::new();
    local.run_until(async move {
        let (res, conn) = new_session_local().unwrap();
        tokio::task::spawn_local(async move {
            // The IOResource future's Output *is* the error, not a Result.
            // If this future ever completes, it's because an error occurred.
            let err = res.await;
            // Use panic! for test failures
            panic!("IOResource future failed: {:?}", err);
        });
        
        let proxy = dbus::nonblock::Proxy::new(
            "org.freedesktop.DBus",
            "/",
            Duration::from_secs(5),
            conn
        );
        
        let (has_owner,): (bool,) = proxy
            .method_call("org.freedesktop.DBus", "NameHasOwner", ("dummy.name.without.owner",))
            .await
            .unwrap();

        assert_eq!(has_owner, false);
    }).await; // .await the future returned by run_until
}