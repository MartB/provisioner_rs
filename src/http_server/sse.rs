//! Server-Sent Events (SSE).
//!
//! SSE allow pushing events to browsers over HTTP without polling.
//! This library uses async hyper to support many concurrent push
//! connections. It supports multiple parallel channels.
use hyper::Response;
use hyper::body::Bytes;
use tokio::sync::mpsc;
use hyper::body::Frame;
use std::convert::Infallible;
use http_body_util::StreamBody;
use tokio_stream::wrappers::ReceiverStream;
use std::net::IpAddr;
use crate::network_interface::WifiConnectionEvent;
use std::collections::LinkedList;

pub type Clients = LinkedList<Client>;

#[derive(Debug)]
pub struct Client {
    tx: mpsc::Sender<Result<Frame<Bytes>, Infallible>>,
    dest: IpAddr,
}

pub fn new() -> Clients {
    LinkedList::new()
}

pub fn ping(clients: &mut Clients) {
    push_to_all_clients(clients, "retry: 3000\nevent: ping\ndata: {}\n\n".to_owned());
}

pub fn close_all(_clients: &mut Clients) {
    // Clients are automatically dropped when the LinkedList is cleared or goes out of scope
    // The channel senders will close automatically
}

pub fn send_wifi_connection(
    clients: &mut Clients,
    message: &WifiConnectionEvent,
) -> Result<(), serde_json::error::Error> {
    let message = format!(
        "retry: 3000\nevent: {}\ndata: {}\n\n",
        message.event.to_string(),
        serde_json::to_string(&message.access_point)?
    );
    push_to_all_clients(clients, message);
    Ok(())
}

/// Push a message for the event to all clients registered on the channel.
///
/// The message is first serialized and then send to all registered
/// clients on the given channel, if any.
///
/// Returns an error if the serialization fails.
fn push_to_all_clients(clients: &mut Clients, chunk: String) {
    let data = Bytes::from(chunk);
    // Clean up non reachable clients
    let drained = clients.extract_if(|client| {
        let frame = Frame::data(data.clone());
        let result = client.tx.try_send(Ok(frame));
        result.is_err()
    });
    for client in drained {
        info!("SSE Client drop: {:?}", &client.dest);
        // No need to abort - dropping the sender closes the channel
    }
}

/// Initiate a new SSE stream for the given request and request IP.
/// Each IP can only have one stream. If there is already an existing one,
/// the old one will be closed and overwritten.
pub fn create_stream(
    clients: &mut Clients,
    src: IpAddr,
) -> Response<StreamBody<ReceiverStream<Result<Frame<Bytes>, Infallible>>>> {
    let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, Infallible>>(100);
    
    // Remove existing client for this IP
    let drained = clients.extract_if(|client| client.dest == src);
    for client in drained {
        // Dropping tx closes the channel, no need to abort
        drop(client.tx);
    }
    
    clients.push_back(Client { tx, dest: src });
    info!("SSE Client added: {:?}. Clients: {}", src, clients.len());
    
    let stream = ReceiverStream::new(rx);
    let body = StreamBody::new(stream);
    
    Response::builder()
        .header("connection", "keep-alive")
        .header("cache-control", "no-cache")
        .header("x-accel-buffering", "no")
        .header("content-type", "text/event-stream")
        .header("access-control-allow-origin", "*")
        .body(body)
        .expect("Could not create response")
}