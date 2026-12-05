use crate::base::{Parser, ParseErr};
use crate::stream::{PktStreamProcessor, PktStreamParser};
use crate::packet::PktTime;
use std::net::IpAddr;
use crate::conntrack::{ConntrackDirection, ConntrackFlow};
use crate::event::{Event, EventPayload, EventStr, EventKind};
use crate::messagebus::MessageBus;
use crate::base::{atoi, htoi, UniqueId};
use crate::blob::Blob;
use crate::decoder::DecoderKind;
use crate::config::Config;

use memchr::memchr;
use tracing::trace;
use serde::{Deserialize, Serialize};
use std::cmp;
use std::collections::VecDeque;

#[derive(Debug, Clone, Serialize)]
pub struct NetHttpRequest {
    pub conn_id: UniqueId,
    pub client_addr: IpAddr,
    pub client_port: u16,
    pub server_addr: IpAddr,
    pub server_port: u16,
    pub ts: PktTime,
    pub method: String,
    pub version: String,
    pub uri: EventStr,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<EventStr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<EventStr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub referrer: Option<EventStr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub origin: Option<EventStr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_length: Option<u64>,
    pub body_len: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct NetHttpResponse {
    pub conn_id: UniqueId,
    pub client_addr: IpAddr,
    pub client_port: u16,
    pub server_addr: IpAddr,
    pub server_port: u16,
    pub ts: PktTime,
    pub status: u16,
    pub version: String,
    pub reason: EventStr,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server: Option<EventStr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_type: Option<EventStr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub location: Option<EventStr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_length: Option<u64>,
    pub body_len: u64,
}

#[derive(Debug, Serialize)]
pub struct NetHttpTransaction {
    pub request: NetHttpRequest,
    pub response: NetHttpResponse,
}

#[derive(Debug)]
enum ProtoHttpState {
    FirstLine,
    Headers,
    Body,
}

#[derive(Debug)]
enum ProtoHttpPendingEvent {
    Request(NetHttpRequest),
    Response(NetHttpResponse),
}

#[derive(Debug)]
struct ProtoHttpStateInfo {

    state: ProtoHttpState,
    content_len: Option<u64>, // Either full Content-Length or chunk length
    content_pos: u64,
    accumulated_body_len: u64,
    chunked: bool,
    pending_event: Option<ProtoHttpPendingEvent>,
    blob: Option<Blob>,
    content_decoder: Option<DecoderKind>,
}

impl ProtoHttpStateInfo {

    fn reset(&mut self) {
        self.state = ProtoHttpState::FirstLine;
        self.content_len = None;
        self.content_pos = 0;
        self.accumulated_body_len = 0;
        self.chunked = false;
        self.pending_event = None;
        self.blob = None;
        self.content_decoder = None;
    }
}

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HttpConfig {
    pub max_line_len: u32,
}

impl Default for HttpConfig {
    fn default() -> Self {
        Self {
            max_line_len: 16384,
        }
    }
}

#[derive(Debug)]
pub struct ProtoHttp {

    info: [ProtoHttpStateInfo;2],
    last_status: u16,
    request_queue: VecDeque<NetHttpRequest>,
    max_line_len: u32,
}

impl ProtoHttp {

    fn parse_first_line(&mut self, dir: ConntrackDirection, mut parser: PktStreamParser, flow: &mut ConntrackFlow) -> Result<(), ParseErr> {

        // Check if there is any reason to parse Http stuff first
        if ! (MessageBus::event_has_subscribers(EventKind::NetHttpRequest)
            || MessageBus::event_has_subscribers(EventKind::NetHttpResponse)
            || MessageBus::event_has_subscribers(EventKind::NetHttpTransaction)
            || MessageBus::blob_has_subscribers()) {
            return Err(ParseErr::Stop);
        }


        let ts = parser.timestamp();

        let line = parser.readline(self.max_line_len)?;

        trace!("Parsing first line : {}", String::from_utf8_lossy(&line));

        // Both query and response have 3 tokens
        // FIXME add HTTP/0.9 suppport
        let end1 = match memchr(b' ', &line) {
            Some(o) => o,
            None => return Err(ParseErr::Invalid("Not enough words in HTTP query")),
        };


        let tok1 = &line[..end1];

        let mut start2 = end1 + 1;
        while start2 < line.len() {
            if line[start2] == b' ' {
                start2 += 1;
            } else {
                break;
            }
        }

        let end2 = match memchr(b' ', &line[start2..]) {
            Some(o) => o + start2,
            None => return Err(ParseErr::Invalid("Could not find second word in HTTP first line")),
        };

        let tok2 = &line[start2..end2];

        let mut start3 = end2 + 1;
        while start3 < line.len() {
            if line[start3] == b' ' {
                start3 += 1;
            } else {
                break;
            }
        }

        let tok3 = &line[start3..];

        // We got a slice with the first 3 tokens
        // Let's see if we have a query or a response



        match tok1.len() > 5 && tok1[..5].eq_ignore_ascii_case(b"HTTP/") {
            false => {
                // We got a request, it comes from the client
                flow.set_client_dir(dir);
                self.parse_request(tok1, tok2, tok3, dir, ts, flow)
            },
            true => {
                // We got a response, it comes from the server
                flow.set_client_dir(dir.opposite());
                self.parse_response(tok1, tok2, tok3, dir, ts, flow)
            }
        }

    }

    fn parse_request(&mut self, method: &[u8], uri: &[u8], version: &[u8], dir: ConntrackDirection, ts: PktTime, flow: &ConntrackFlow) -> Result<(), ParseErr> {

        // Make sure we got something that looks like a method
        for &b in method {
            // Method are supposed to be [a-zA-Z]*
            if b < b'A' || (b > b'Z' && b < b'a') || b > b'z' {
                return Err(ParseErr::Invalid("HTTP method contains other characters than letters"));
            }
        }

        // Check that the version is valid
        if ! version.starts_with(b"HTTP/") { // Case sensitive check
            if version.len() < 8 || ! version[0..5].eq_ignore_ascii_case(b"HTTP/") {
                // Version is not valid
                return Err(ParseErr::Invalid("Invalid HTTP version received"));
            } else {
                // Version matched but it's not uppercase
                // WEIRD
            }
        }
        self.info[dir as usize].state = ProtoHttpState::Headers;

        if ! (MessageBus::event_has_subscribers(EventKind::NetHttpRequest)
            || MessageBus::event_has_subscribers(EventKind::NetHttpTransaction)) {
            return Ok(());
        }

        let (client_addr, client_port) = flow.client();
        let (server_addr, server_port) = flow.server();
        let evt = NetHttpRequest {
            conn_id: flow.conn_id.clone(),
            client_addr,
            client_port,
            server_addr,
            server_port,
            ts,
            method: String::from_utf8_lossy(method).into_owned(),
            version: String::from_utf8_lossy(version).into_owned(),
            uri: uri.into(),
            host: None,
            user_agent: None,
            referrer: None,
            origin: None,
            content_length: None,
            body_len: 0,
        };

        trace!("HTTP Method: {}", evt.method);
        trace!("HTTP URI: {}", String::from_utf8_lossy(&evt.uri));
        trace!("HTTP Version: {}", evt.version);

        self.info[dir as usize].pending_event = Some(ProtoHttpPendingEvent::Request(evt));

        Ok(())
    }

    fn parse_response(&mut self, version: &[u8], status: &[u8], reason: &[u8], dir: ConntrackDirection, ts: PktTime, flow: &ConntrackFlow) -> Result<(), ParseErr> {

        // Parse status code

        let Some(status_code) = atoi(status) else {
            return Err(ParseErr::Invalid("Could not parse status code"));
        };

        self.info[dir as usize].state = ProtoHttpState::Headers;
        self.last_status = status_code as u16;

        if ! (MessageBus::event_has_subscribers(EventKind::NetHttpResponse)
            || MessageBus::event_has_subscribers(EventKind::NetHttpTransaction)) {
            return Ok(());
        }

        trace!("HTTP Status code: {}", status_code);

        let (client_addr, client_port) = flow.client();
        let (server_addr, server_port) = flow.server();
        let evt = NetHttpResponse {
            conn_id: flow.conn_id.clone(),
            client_addr,
            client_port,
            server_addr,
            server_port,
            ts,
            version: String::from_utf8_lossy(version).into_owned(),
            status: status_code as u16,
            reason: reason.into(),
            server: None,
            content_type: None,
            location: None,
            content_length: None,
            body_len: 0,
        };

        self.info[dir as usize].pending_event = Some(ProtoHttpPendingEvent::Response(evt));

        Ok(())
    }

    fn parse_headers(&mut self, dir: ConntrackDirection, mut parser: PktStreamParser, flow: &ConntrackFlow) -> Result<(), ParseErr> {
        let line = parser.readline(self.max_line_len)?;

        if line.len() == 0 {
            // All headers are processed

            // Resolve chunked vs Content-Length
            if self.info[dir as usize].chunked && self.info[dir as usize].content_len.is_some() {
                self.info[dir as usize].content_len = None;
            }

            // Store the resolved content_length in the pending event
            let content_len = self.info[dir as usize].content_len;
            match &mut self.info[dir as usize].pending_event {
                Some(ProtoHttpPendingEvent::Request(p)) => p.content_length = content_len,
                Some(ProtoHttpPendingEvent::Response(p)) => p.content_length = content_len,
                None => {}
            }

            // Handle no-body cases: emit immediately with body_len = 0
            if let Some(clen) = content_len {
                if clen == 0 {
                    self.on_body_done(dir);
                    return Ok(());
                }
            } else if dir == flow.client_dir() && !self.info[dir as usize].chunked {
                // Request with no Content-Length and not chunked: no body
                self.on_body_done(dir);
                return Ok(());
            }

            // Some status codes must not contain a body
            if dir.opposite() == flow.client_dir() && ((self.last_status >= 100 && self.last_status < 200) || self.last_status == 204 || self.last_status == 304) {
                self.on_body_done(dir);
                return Ok(());
            }

            self.info[dir as usize].state = ProtoHttpState::Body;
            return Ok(());
        }

        let colon = match memchr(b':', &line) {
            Some(o) => o,
            None => return Err(ParseErr::Invalid("Could not find ':' in header line"))
        };

        let name = &line[..colon];


        let mut value = colon + 1;
        while value < line.len() {
            if line[value] == b' ' {
                value += 1;
            } else {
                break;
            }
        }

        let value = &line[value..];

        if self.info[dir as usize].content_len.is_none() {
            if name.eq_ignore_ascii_case(b"Content-Length") {
                self.info[dir as usize].content_len = atoi(value);
                if self.info[dir as usize].content_len.is_none() {
                    return Err(ParseErr::Invalid("Could not parse Content-Length header"));
                }
            }
        }

        if ! self.info[dir as usize].chunked {
            if name.eq_ignore_ascii_case(b"Transfer-Encoding") && value.eq_ignore_ascii_case(b"chunked") {
                self.info[dir as usize].chunked = true;
            }
        }

        if self.info[dir as usize].content_decoder.is_none() {
            if name.eq_ignore_ascii_case(b"Content-Encoding") {
                self.info[dir as usize].content_decoder = DecoderKind::from_str(&String::from_utf8_lossy(value));
            }
        }

        trace!("HTTP header: \"{}: {}\"",  String::from_utf8_lossy(name), String::from_utf8_lossy(value));

        match &mut self.info[dir as usize].pending_event {
            Some(ProtoHttpPendingEvent::Request(p)) => {
                if      name.eq_ignore_ascii_case(b"Host")       { p.host       = Some(value.into()); }
                else if name.eq_ignore_ascii_case(b"User-Agent") { p.user_agent = Some(value.into()); }
                else if name.eq_ignore_ascii_case(b"Referer")    { p.referrer   = Some(value.into()); }
                else if name.eq_ignore_ascii_case(b"Origin")     { p.origin     = Some(value.into()); }
            }
            Some(ProtoHttpPendingEvent::Response(p)) => {
                if      name.eq_ignore_ascii_case(b"Server")       { p.server       = Some(value.into()); }
                else if name.eq_ignore_ascii_case(b"Content-Type") { p.content_type = Some(value.into()); }
                else if name.eq_ignore_ascii_case(b"Location")     { p.location     = Some(value.into()); }
            }
            None => {}
        }

        Ok(())
    }

    // Feed the body to its blob, only if someone listens to blobs
    fn body_data(&mut self, dir: ConntrackDirection, parser: &mut PktStreamParser, data_len: u32) -> Result<(), ParseErr> {

        if ! MessageBus::blob_has_subscribers() {
            return parser.skip(data_len);
        }

        let info = &mut self.info[dir as usize];
        let blob = info.blob.get_or_insert_with(|| {
            let blob = Blob::new(parser.timestamp(), None).set_decoder(&info.content_decoder);
            match info.content_len {
                Some(len) => blob.set_size(len),
                None => blob,
            }
        });
        blob.data(info.content_pos, parser.sub_packet(data_len)?);
        Ok(())
    }

    fn parse_body(&mut self, dir: ConntrackDirection, mut parser: PktStreamParser) -> Result<(), ParseErr> {

        if let Some(content_len) = self.info[dir as usize].content_len {
            let mut remaining_len = content_len - self.info[dir as usize].content_pos;

            let data_len = cmp::min(remaining_len as u32, parser.remaining_len());
            self.body_data(dir, &mut parser, data_len)?;

            self.info[dir as usize].content_pos += data_len as u64;
            self.info[dir as usize].accumulated_body_len += data_len as u64;
            trace!("Got {} bytes of payload ({}/{})", data_len, self.info[dir as usize].content_pos, content_len);
            remaining_len -= data_len as u64;

            if remaining_len == 0 {
                trace!("Payload complete");
                self.on_body_done(dir);
            }
        } else {
            // No Content-Length, must be a HTTP/1.0 response containing the whole body

            let data_len = parser.remaining_len();
            self.body_data(dir, &mut parser, data_len)?;
            trace!("Got {} bytes of payload", data_len);
            self.info[dir as usize].content_pos += data_len as u64;
            self.info[dir as usize].accumulated_body_len += data_len as u64;

        }

        Ok(())
    }

    fn parse_body_chunked(&mut self, dir: ConntrackDirection, mut parser: PktStreamParser) -> Result<(), ParseErr> {


        if let Some(chunk_len) = self.info[dir as usize].content_len {

            // We already have a chunk len, let's see what remains to be parsed

            let remaining_len = chunk_len - self.info[dir as usize].content_pos;

            if remaining_len > 0 {
                // remaining_len will be 0 if we go the content but not the CRLF
                // FIXME actually use the data
                let data_len = cmp::min(remaining_len as u32, parser.remaining_len());
                parser.skip(data_len)?;
                self.info[dir as usize].content_pos += data_len as u64;
                self.info[dir as usize].accumulated_body_len += data_len as u64;
                trace!("Got {} of chunked payload ({}/{})", data_len, self.info[dir as usize].content_pos, chunk_len);
            }

            let line = parser.readline(self.max_line_len)?;

            if line.len() > 0 {
                // Line is supposed to be empty
                return Err(ParseErr::Invalid("Non-empty line after chunked size"));
            }

            self.info[dir as usize].content_len = None;
            if chunk_len == 0 {
                self.on_body_done(dir);
                trace!("End of chunked content");
            } else {
                trace!("End of chunk");
            }

        } else {

            // First, read the chunk length

            let line = parser.readline(self.max_line_len)?;

            if line.len() > 10 {
                // Chunk is wayy too big
                return Err(ParseErr::Invalid("Chunk size too big"));
            }

            self.info[dir as usize].content_len = htoi(&line);
            if self.info[dir as usize].content_len.is_none() {
                // Unable to parse chunk length
                return Err(ParseErr::Invalid("Unable to parse chunk length"));
            }

            trace!("Got chunk of {} bytes", self.info[dir as usize].content_len.unwrap());
            self.info[dir as usize].content_pos = 0;

        }

        Ok(())
    }

    fn on_body_done(&mut self, dir: ConntrackDirection) {
        let body_len = self.info[dir as usize].accumulated_body_len;
        let pending  = self.info[dir as usize].pending_event.take();
        self.info[dir as usize].reset();

        let need_request     = MessageBus::event_has_subscribers(EventKind::NetHttpRequest);
        let need_response    = MessageBus::event_has_subscribers(EventKind::NetHttpResponse);
        let need_transaction = MessageBus::event_has_subscribers(EventKind::NetHttpTransaction);

        match pending {
            Some(ProtoHttpPendingEvent::Request(mut req)) => {
                req.body_len = body_len;
                if need_request && need_transaction {
                    self.request_queue.push_back(req.clone());
                    MessageBus::publish_event(Event::new(req.ts, EventPayload::NetHttpRequest(req)));
                } else if need_request {
                    MessageBus::publish_event(Event::new(req.ts, EventPayload::NetHttpRequest(req)));
                } else if need_transaction {
                    self.request_queue.push_back(req);
                }
            }
            Some(ProtoHttpPendingEvent::Response(mut resp)) => {
                resp.body_len = body_len;
                let req = if need_transaction { self.request_queue.pop_front() } else { None };
                if need_response && need_transaction {
                    if let Some(req) = req {
                        let ts = req.ts;
                        MessageBus::publish_event(Event::new(resp.ts, EventPayload::NetHttpResponse(resp.clone())));
                        MessageBus::publish_event(Event::new(ts, EventPayload::NetHttpTransaction(NetHttpTransaction { request: req, response: resp })));
                    } else {
                        MessageBus::publish_event(Event::new(resp.ts, EventPayload::NetHttpResponse(resp)));
                    }
                } else if need_response {
                    MessageBus::publish_event(Event::new(resp.ts, EventPayload::NetHttpResponse(resp)));
                } else if need_transaction {
                    if let Some(req) = req {
                        let ts = req.ts;
                        MessageBus::publish_event(Event::new(ts, EventPayload::NetHttpTransaction(NetHttpTransaction { request: req, response: resp })));
                    }
                }
            }
            None => {}
        }
    }
}

impl Drop for ProtoHttp {
    fn drop(&mut self) {
        // Flush the request first so it lands in the queue before the response is processed
        let dirs = [ConntrackDirection::Forward, ConntrackDirection::Reverse];
        for dir in dirs {
            if let Some(ProtoHttpPendingEvent::Request(_)) = self.info[dir as usize].pending_event {
                self.on_body_done(dir);
            }
        }
        for dir in dirs {
            if self.info[dir as usize].pending_event.is_some() {
                self.on_body_done(dir);
            }
        }
    }
}

impl PktStreamProcessor for ProtoHttp {

    fn new() -> Self {


        ProtoHttp {
            info:  [ ProtoHttpStateInfo {
                state: ProtoHttpState::FirstLine,
                content_len: None,
                content_pos: 0,
                accumulated_body_len: 0,
                chunked: false,
                pending_event: None,
                blob: None,
                content_decoder: None,
            },
             ProtoHttpStateInfo {
                state: ProtoHttpState::FirstLine,
                content_len: None,
                content_pos: 0,
                accumulated_body_len: 0,
                chunked: false,
                pending_event: None,
                blob: None,
                content_decoder: None,
            } ],
            last_status: 0,
            request_queue: VecDeque::new(),
            max_line_len: Config::get().proto.http.max_line_len,
        }
    }

    fn process(&mut self, dir: ConntrackDirection, parser: PktStreamParser, flow: &mut ConntrackFlow) -> Result<(), ParseErr> {

        match self.info[dir as usize].state {
            ProtoHttpState::FirstLine => self.parse_first_line(dir, parser, flow),
            ProtoHttpState::Headers => self.parse_headers(dir, parser, flow),
            ProtoHttpState::Body => {

                if dir.opposite() == flow.client_dir() && self.info[dir as usize].content_pos == 0 {
                    // We need to check if the body looks like a reply
                    // If it does, then we assume it's a reply to a HEAD request
                    let data = parser.peek(5)?;
                    if data[0..5].eq_ignore_ascii_case(b"HTTP/") {
                        trace!("Found reply to HEAD request");
                        self.info[dir as usize].reset();
                        return Ok(())
                    }
                }

                match self.info[dir as usize].chunked {
                    false => self.parse_body(dir, parser),
                    true => self.parse_body_chunked(dir, parser),
                }
            }
        }
    }

}
#[cfg(test)]
mod tests {

    use crate::packet::{Packet, PktInfoStack, PktTime};
    use crate::proto::{Protocols, ProtoInfo};
    use crate::stream::PktStream;
    use crate::conntrack::{ConntrackDirection, ConntrackFlow};
    use crate::proto::ipv4::ProtoIpv4Info;
    use crate::proto::tcp::ProtoTcpInfo;
    use crate::base::UniqueId;
    use std::net::Ipv4Addr;


    #[test]
    fn http_parse_basic() {

        let mut infos = PktInfoStack::new(Protocols::Ipv4);
        infos.set_conn_id(UniqueId::new(PktTime::from_micros(0)));

        let mut info = infos.proto_last_mut();

        info.proto_info = Some(ProtoInfo::Ipv4(ProtoIpv4Info {
            src: Ipv4Addr::new(10, 0, 0, 1),
            dst: Ipv4Addr::new(10, 0, 0, 2),
            id: 0,
            hdr_len: 0,
            ttl: 0,
            proto: 17,
        }));

        infos.proto_push(Protocols::Tcp, None);

        info = infos.proto_last_mut();

        info.proto_info = Some(ProtoInfo::Tcp(ProtoTcpInfo {
            sport: 1234,
            dport: 80,
            seq: 0,
            ack: 0,
            window: 0,
            flags: 0,
        }));

        infos.proto_push(Protocols::Http, None);

        let mut stream = PktStream::new(Protocols::Http).unwrap();
        let mut flow = ConntrackFlow::new(UniqueId::new(PktTime::from_micros(0)), &infos, ConntrackDirection::Forward);

        let mut pkt = Packet::from_slice(PktTime::from_micros(0), b"GET / HTTP/1.1\r\n");
        stream.process_packet(ConntrackDirection::Forward, &mut pkt, &mut flow);

    }


}
