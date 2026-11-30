pub mod xdr;
pub mod portmap;
pub mod nfsv3;
pub mod nfsv4;
pub mod mount;

use crate::base::{Parser, ParseErr};
use crate::proto::ProtoPktProcessor;
use crate::stream::{PktStreamProcessor, PktStreamParser};
use crate::packet::{Packet, PktInfoStack};
use crate::conntrack::{ConntrackDirection, ConntrackTableUnique, ConntrackData, ConntrackFlow};
use crate::proto::sunrpc::nfsv3::ProtoNfsV3;
use crate::proto::sunrpc::nfsv4::ProtoNfsV4;
use crate::proto::sunrpc::portmap::ProtoPortmap;
use crate::proto::sunrpc::mount::ProtoMount;
use crate::config::Config;
use crate::event::EventRef;


use serde::Deserialize;
use tracing::{debug, trace};
use smallvec::SmallVec;

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SunRpcConfig {
    pub max_call_queue: usize,
}

impl Default for SunRpcConfig {
    fn default() -> Self {
        Self {
            max_call_queue: 8,
        }
    }
}

struct ProtoSunRpcCall {
    xid: u32,
    proc: u32,
    data: ProtoSunRpcCallData,
}

enum ProtoSunRpcCallData {
    None,
    Portmap(Option<EventRef>),
    Mount(Option<EventRef>),
    NfsV3(Option<EventRef>),
    NfsV4(Option<Vec<EventRef>>),
}

#[derive(PartialEq)]
enum ProtoSunRpcTcpState {
    Header,
    Body,
}

pub struct ConntrackSunRpc {

    prog: Option<ProtoSunRpcProg>,
    version: Option<u32>,
    calls: SmallVec<[ProtoSunRpcCall; 2]>,
    prog_id: u32,
}

impl ConntrackData for ConntrackSunRpc {}

enum ProtoSunRpcProg {
    NfsV3(ProtoNfsV3),
    NfsV4(ProtoNfsV4),
    Portmap(ProtoPortmap),
    Mount(ProtoMount),
}

impl ConntrackSunRpc {

    pub fn new() -> Self {
        Self {
            prog: None,
            version: None,
            calls: SmallVec::new(),
            prog_id: 0,
        }
    }

    fn parse_call<T: Parser>(&mut self, xid: u32, mut parser: T, dir: ConntrackDirection, flow: &mut ConntrackFlow) -> Result<(), ParseErr> {
        
        // We must parse starting the RPC version

        let version = parser.read_u32_be()?;

        if version != 2 {
            return Err(ParseErr::Invalid("Invalid RPC version"));
        }

        // Calls come from the client
        flow.set_client_dir(dir);

        let program = parser.read_u32_be()?;
        let prog_version = parser.read_u32_be()?;


        // First time
        if self.prog_id == 0 {
            self.prog_id = program;
            self.prog = match program {
                100000 => match ProtoPortmap::new(prog_version) {
                    Some(p) => Some(ProtoSunRpcProg::Portmap(p)),
                    None => None,
                },
                100003 => match prog_version {
                    3 => Some(ProtoSunRpcProg::NfsV3(ProtoNfsV3::new())),
                    4 => Some(ProtoSunRpcProg::NfsV4(ProtoNfsV4::new())),
                    _ => return Err(ParseErr::Invalid("Invalid NFS version")),
                },

                100005 => match ProtoMount::new(prog_version) {
                    Some(p) => Some(ProtoSunRpcProg::Mount(p)),
                    None => None,
                }
                _ => {
                    debug!("RPC program not supported");
                    return Err(ParseErr::Stop);
                }
            }
        }
        let mut prog = match &mut self.prog {
            Some(p) => p,
            None => return Err(ParseErr::Stop)
        };

        let prog_version = match self.version {
            Some(old_ver) => {
                if old_ver != prog_version {
                    return Err(ParseErr::Invalid("Program version different than earlier version"));
                }
                old_ver
            },
            None => {
                self.version = Some(prog_version);
                prog_version
            }
        };

        let proc = parser.read_u32_be()?;

        parser.skip_u32()?; // auth_type
        let auth_len = parser.read_u32_be()?;
        parser.skip(auth_len)?; // auth_pload

        parser.skip_u32()?; // verif_type
        let verif_len = parser.read_u32_be()?;
        parser.skip(verif_len)?;

        let mut call = ProtoSunRpcCall {
            xid,
            proc,
            data: ProtoSunRpcCallData::None,
        };

        trace!("Call with {} payload for XID {:x}, prog {}, version {}, proc {}", parser.remaining_len(), xid, program, prog_version, proc);

        let ret = if parser.remaining_len() > 0 {
            match &mut prog {
                ProtoSunRpcProg::Portmap(p) => match p.parse_call(xid, proc, flow, &mut parser) {
                    Ok(evt) => {
                        call.data = ProtoSunRpcCallData::Portmap(evt);
                        Ok(())
                    },
                    Err(e) => Err(e),
                },
                ProtoSunRpcProg::NfsV3(p) => match p.parse_call(xid, proc, flow, &mut parser) {
                    Ok(evt) => {
                        call.data = ProtoSunRpcCallData::NfsV3(evt);
                        Ok(())
                    },
                    Err(e) => Err(e),
                },
                ProtoSunRpcProg::NfsV4(p) => p.parse_call(xid, proc, flow, &mut parser),
                ProtoSunRpcProg::Mount(p) => match p.parse_call(xid, proc, flow, &mut parser) {
                    Ok(evt) => {
                        call.data = ProtoSunRpcCallData::Mount(evt);
                        Ok(())
                    },
                    Err(e) => Err(e),
                }
            }
        } else {
            Ok(())
        };

        self.calls.push(call);

        let cfg = Config::get();
        if self.calls.len() > cfg.proto.sunrpc.max_call_queue {
            debug!("RPC call queue length bigger than  {}. Dropping last call.", cfg.proto.sunrpc.max_call_queue);
            self.calls.pop();
        }

        ret

    }


    fn parse_reply<T: Parser>(&mut self, xid: u32, mut parser: T, dir: ConntrackDirection, flow: &mut ConntrackFlow) -> Result<(), ParseErr> {

        let call;

        // Find corresponding RPC call
        if let Some(pos) = self.calls.iter().position(|c| c.xid == xid) {
            call = self.calls.swap_remove(pos);
        } else {
            debug!("XID {:x} for RPC call not found", xid);
            return Err(ParseErr::Invalid("Matching RPC call not found base on XID"));
        }

        // Replies come from the server
        flow.set_client_dir(dir.opposite());

        let mut prog = match &mut self.prog {
            Some(p) => p,
            None => return Err(ParseErr::Stop),
        };


        let state = parser.read_u32_be()?;

        match state {
            0 => { // ACCEPTED
                parser.skip_u32()?; // verif
                let verif_len = parser.read_u32_be()?;
                parser.skip(verif_len)?;
                let accept_state = parser.read_u32_be()?;

                match accept_state {
                    0 => {}, // SUCCESS
                    _ => { return Err(ParseErr::Stop); } // Stop parsing for now
                }
                trace!("Reply accepted for XID {:x}", xid);


                if parser.remaining_len() > 0 {
                    match &mut prog {
                        ProtoSunRpcProg::Portmap(p) => {
                            let ProtoSunRpcCallData::Portmap(data) = call.data else { unreachable!(); };
                            p.parse_reply(xid, call.proc, flow, &mut parser, data)
                        },
                        ProtoSunRpcProg::NfsV3(p) => {
                            let ProtoSunRpcCallData::NfsV3(data) = call.data else { unreachable!(); };
                            p.parse_reply(xid, call.proc, flow, &mut parser, data)
                        }
                        ProtoSunRpcProg::NfsV4(p) => p.parse_reply(xid, call.proc, flow, &mut parser),
                        ProtoSunRpcProg::Mount(p) => {
                            let ProtoSunRpcCallData::Mount(data) = call.data else { unreachable!(); };
                            p.parse_reply(xid, call.proc, &mut parser, data)
                        }
                    }
                } else {
                    return Ok(());
                }

            },
            1 => { // DENIED
                Err(ParseErr::Stop)
            },
            _ => {
                Err(ParseErr::Invalid("Invalid RPC reply state"))
            },
        }
        
    }


    pub fn process_message<T: Parser>(&mut self, mut parser: T, dir: ConntrackDirection, flow: &mut ConntrackFlow) -> Result<(), ParseErr> {

        let xid = parser.read_u32_be()?;
        let msg_type = parser.read_u32_be()?;


        // This should not fail since we checked with has_len() earlier
        match msg_type {
            0 => { self.parse_call(xid, parser, dir, flow) },
            1 => { self.parse_reply(xid, parser, dir, flow) },
            _ => {
                Err(ParseErr::Invalid("Unknown RPC message type"))
            }
        }
    }
}

pub struct ProtoSunRpcUdp {

    ct: ConntrackTableUnique<ConntrackSunRpc>,
}

impl ProtoPktProcessor for ProtoSunRpcUdp {

    fn new() -> Self {
        Self {
            ct: ConntrackTableUnique::new()
        }
    }

    // SunRPC over UDP
    fn process(&mut self, pkt: &mut Packet, infos: &mut PktInfoStack) -> Result<(), ParseErr> {

        let (parent, dir) = infos.proto_last().parent_ce_ref().unwrap();
        // Getting our conntrack may lock the parent to add it as a child
        let ce = self.ct.get(parent);

        // Lock the parent first, like when the parent removes its children
        let mut parent_locked = parent.lock().unwrap();
        let mut ce_locked = ce.lock().unwrap();
        let rpc = ce_locked.get_or_insert_with(ConntrackSunRpc::new);

        rpc.process_message(pkt.to_parser(), dir, parent_locked.flow().unwrap())

    }

}

pub struct ProtoSunRpcTcp {
    rpc: ConntrackSunRpc,
    state: [ProtoSunRpcTcpState;2],
    frag_len: [u32;2],
}

impl PktStreamProcessor for ProtoSunRpcTcp {


    fn new() -> Self {
        Self {
            rpc: ConntrackSunRpc::new(),
            state: [ProtoSunRpcTcpState::Header, ProtoSunRpcTcpState::Header],
            frag_len: [0, 0],
        }
    }


    // SUN RPC over TCP
    fn process(&mut self, dir: ConntrackDirection, mut parser: PktStreamParser, flow: &mut ConntrackFlow) -> Result<(), ParseErr> {

        trace!("Processing packet at {:?}", parser.timestamp());

        if self.state[dir as usize] == ProtoSunRpcTcpState::Header {
            self.frag_len[dir as usize] = parser.read_u32_be()? & 0x7fffffff;
            self.state[dir as usize] = ProtoSunRpcTcpState::Body;
        }

        if self.frag_len[dir as usize] < 24 {
            return Err(ParseErr::Invalid("Fragment length too small"));
        }

        // Make sure the fragment is complete
        let msg_parser = parser.sub_packet(self.frag_len[dir as usize])?;

        self.state[dir as usize] = ProtoSunRpcTcpState::Header;
        self.frag_len[dir as usize] = 0;

        self.rpc.process_message(msg_parser, dir, flow)

    }
}

