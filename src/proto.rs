pub mod test;
pub mod ethernet;
pub mod sll2;
pub mod ipv4;
pub mod ipv6;
pub mod udp;
pub mod tcp;
pub mod http;
pub mod arp;
pub mod vlan;
pub mod icmp;
pub mod icmpv6;
pub mod dns;
pub mod tls;
pub mod sunrpc;
pub mod dhcp;
pub mod ssh;

use crate::proto::test::ProtoTest;
use crate::proto::ethernet::{ProtoEthernet, ProtoEthernetInfo};
use crate::proto::sll2::{ProtoSll2, ProtoSll2Info};
use crate::proto::ipv4::{ProtoIpv4, ProtoIpv4Info, Ipv4Config};
use crate::proto::ipv6::{ProtoIpv6, ProtoIpv6Info, Ipv6Config};
use crate::proto::udp::{ProtoUdp, ProtoUdpInfo, UdpConfig};
use crate::proto::tcp::{ProtoTcp, ProtoTcpInfo, TcpConfig};
use crate::proto::arp::{ProtoArp, ProtoArpInfo};
use crate::proto::vlan::{ProtoVlan, ProtoVlanInfo};
use crate::proto::icmp::{ProtoIcmp, ProtoIcmpInfo};
use crate::proto::icmpv6::{ProtoIcmpv6, ProtoIcmpv6Info};
use crate::proto::dns::ProtoDnsUdp;
use crate::proto::sunrpc::{ProtoSunRpcUdp, SunRpcConfig};
use crate::proto::dhcp::{ProtoDhcp, ProtoDhcpInfo, DhcpConfig};
use crate::proto::http::HttpConfig;
use crate::packet::{Packet, PktInfoStack};
use crate::timer::TimerManager;
use crate::config::Config;
use crate::base::{Parser, ParseErr};

use std::time::Instant;
use serde::Deserialize;
use std::mem;

#[derive(Debug, Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
pub struct ProtoConfig {
    #[serde(default)]
    core: CoreConfig,
    #[serde(default)]
    ipv4: Ipv4Config,
    #[serde(default)]
    ipv6: Ipv6Config,
    #[serde(default)]
    tcp: TcpConfig,
    #[serde(default)]
    udp: UdpConfig,
    #[serde(default)]
    sunrpc: SunRpcConfig,
    #[serde(default)]
    dhcp: DhcpConfig,
    #[serde(default)]
    http: HttpConfig,
}

impl Default for ProtoConfig {
    fn default() -> Self {
        Self {
            core: CoreConfig::default(),
            ipv4: Ipv4Config::default(),
            ipv6: Ipv6Config::default(),
            tcp: TcpConfig::default(),
            udp: UdpConfig::default(),
            sunrpc: SunRpcConfig::default(),
            dhcp: DhcpConfig::default(),
            http: HttpConfig::default(),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(default)]
pub struct CoreConfig {
    debug: bool,
    /// Length of a flow reporting interval, in seconds.
    flow_interval: u64,
}

impl Default for CoreConfig {
    fn default() -> Self {
        Self {
            debug: false,
            flow_interval: 60,
        }
    }
}


// List of implemented protocols
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocols {
    None,
    Test,
    Ethernet,
    Sll2,
    Ipv4,
    Ipv6,
    Udp,
    Tcp,
    Http,
    Arp,
    Vlan,
    Icmp,
    Icmpv6,
    Dns,
    Tls,
    SunRpc,
    Dhcp,
    Ssh,
}

#[derive(Debug, PartialEq)]
pub enum ProtoInfo {
    Ethernet(ProtoEthernetInfo),
    Sll2(ProtoSll2Info),
    Ipv4(ProtoIpv4Info),
    Ipv6(ProtoIpv6Info),
    Udp(ProtoUdpInfo),
    Tcp(ProtoTcpInfo),
    Arp(ProtoArpInfo),
    Vlan(ProtoVlanInfo),
    Icmp(ProtoIcmpInfo),
    Icmpv6(ProtoIcmpv6Info),
    Dhcp(ProtoDhcpInfo),
}


pub trait ProtoPktProcessor {
    fn new() -> Self;
    fn process(&mut self, pkt: &mut Packet, stack: &mut PktInfoStack) -> Result<(), ParseErr>;
}


pub struct Proto {
    test: ProtoTest,
    ethernet: ProtoEthernet,
    sll2: ProtoSll2,
    ipv4: ProtoIpv4,
    ipv6: ProtoIpv6,
    udp: ProtoUdp,
    tcp: ProtoTcp,
    arp: ProtoArp,
    vlan: ProtoVlan,
    icmp: ProtoIcmp,
    icmpv6: ProtoIcmpv6,
    dns: ProtoDnsUdp,
    sunrpc: ProtoSunRpcUdp,
    dhcp: ProtoDhcp,

    debug: bool,
}

impl Proto {

    pub fn new() -> Self {
        let cfg = Config::get();
        Self {
            test: ProtoTest::new(),
            ethernet: ProtoEthernet::new(),
            sll2: ProtoSll2::new(),
            ipv4: ProtoIpv4::new(),
            ipv6: ProtoIpv6::new(),
            tcp: ProtoTcp::new(),
            udp: ProtoUdp::new(),
            arp: ProtoArp::new(),
            vlan: ProtoVlan::new(),
            icmp: ProtoIcmp::new(),
            icmpv6: ProtoIcmpv6::new(),
            dns: ProtoDnsUdp::new(),
            sunrpc: ProtoSunRpcUdp::new(),
            dhcp: ProtoDhcp::new(),

            debug: cfg.proto.core.debug,
        }
    }

    pub fn process_packet<'a>(&mut self, orig_pkt: &mut Packet, infos: &mut PktInfoStack) {

        let start = Instant::now();

        TimerManager::update_time(orig_pkt.timestamp());

        let mut ret = Err(ParseErr::Unknown);
        let mut pkt_holder: Option<Packet> = None;
        let mut stack_index: usize = 0;

        loop {

            let pkt = match pkt_holder.as_mut() {
                Some(p) => p,
                None => orig_pkt,
            };

            let info = match infos.proto_id(stack_index) {
                Some(i) => i,
                None => break,
            };
            info.tot_len = pkt.remaining_len();
            stack_index += 1;

            ret = match info.proto {
                Protocols::Test => self.test.process(pkt, infos),
                Protocols::Ethernet => self.ethernet.process(pkt, infos),
                Protocols::Sll2 => self.sll2.process(pkt, infos),
                Protocols::Ipv4 => self.ipv4.process(pkt, infos),
                Protocols::Ipv6 => self.ipv6.process(pkt, infos),
                Protocols::Udp => self.udp.process(pkt, infos),
                Protocols::Tcp => self.tcp.process(pkt, infos),
                Protocols::Arp => self.arp.process(pkt, infos),
                Protocols::Vlan => self.vlan.process(pkt, infos),
                Protocols::Icmp => self.icmp.process(pkt, infos),
                Protocols::Icmpv6 => self.icmpv6.process(pkt, infos),
                Protocols::Dns => self.dns.process(pkt, infos),
                Protocols::SunRpc => self.sunrpc.process(pkt, infos),
                Protocols::Dhcp => self.dhcp.process(pkt, infos),
                _ => break,
            };

            let info = match infos.proto_id(stack_index) {
                Some(i) => i,
                None => break,
            };

            if info.data_len != 0 {
                // data_len hasn't been set by the previous proto, let's set it now
                info.data_len = pkt.remaining_len();
            }

            if let Err(ParseErr::New(_)) = ret {
                let Err(ParseErr::New(new_pkt)) = mem::replace(&mut ret, Err(ParseErr::Stop)) else {
                    unreachable!();
                };
                pkt_holder = Some(new_pkt);
                continue;
            }

            if ret.is_err() {
                break;
            }


        }

        if self.debug {
            let processing_time = start.elapsed();

            print!("{} ", orig_pkt.timestamp());
            for i in infos.iter() {
                if i.proto == Protocols::None {
                    break;
                }
                print!("{:?} {{ {:?} }}; ", i.proto, i.proto_info );
            }

            println!("[{:?} {}ns]", ret, processing_time.as_nanos());
        }
    }

}
