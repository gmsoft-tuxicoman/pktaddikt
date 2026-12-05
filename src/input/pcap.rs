use crate::packet::{Packet, PktTime, PktInfoStack};
use crate::proto::{Proto, Protocols};
use crate::config::Config;
use crate::input::InputConfig;

use serde::Deserialize;
use pcap::{Capture, Linktype, Offline, Active};
use regex::Regex;
use tracing::{debug, warn};
use std::collections::{BTreeSet, HashSet};
use std::path::PathBuf;


#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PcapInterfaceConfig {
    pub iface: String,
    pub promisc: bool,
    pub snaplen: i32,
    pub buffer_size: i32,
    pub filter: Option<String>,
}

impl Default for PcapInterfaceConfig {
    fn default() -> Self {
        Self {
            iface: "eth0".to_string(),
            promisc: true,
            snaplen: 65535,
            buffer_size: 16777216,
            filter: None,
        }
    }
}


#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PcapFileConfig {
    pub file: String,
}

impl Default for PcapFileConfig {
   fn default() -> Self {
        Self {
            file: "file.cap".to_string(),
        }
   }
}


#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PcapDirConfig {
    pub directory: String,
    #[serde(rename = "match")]
    pub pattern: String,
}

impl Default for PcapDirConfig {
   fn default() -> Self {
        Self {
            directory: "/tmp".to_string(),
            pattern: r"\.p?cap[0-9]*$".to_string(),
        }
   }
}


// Files of a directory, read in the order of their first packet
struct PcapDir {
    path: PathBuf,
    pattern: Regex,
    known: HashSet<PathBuf>,
    pending: BTreeSet<(PktTime, PathBuf)>,
}

impl PcapDir {

    fn new(c: &PcapDirConfig) -> PcapDir {
        PcapDir {
            path: PathBuf::from(&c.directory),
            pattern: Regex::new(&c.pattern).unwrap(),
            known: HashSet::new(),
            pending: BTreeSet::new(),
        }
    }

    // Add the new matching files to the pending list, return how many were added
    fn scan(&mut self) -> usize {

        println!("Scanning directory {} for pcap files ...", self.path.display());

        let entries = match std::fs::read_dir(&self.path) {
            Ok(e) => e,
            Err(e) => {
                warn!("Error while opening directory {} : {}", self.path.display(), e);
                return 0;
            }
        };

        let mut found = 0;
        for entry in entries.flatten() {

            let name = entry.file_name();
            if !name.to_str().is_some_and(|n| self.pattern.is_match(n)) {
                debug!("Discarding file {:?}, regular expression not matched", name);
                continue;
            }

            // Only consider each file once, even if it can't be read
            let path = entry.path();
            if !self.known.insert(path.clone()) {
                continue;
            }

            let mut cap = match Capture::from_file(&path) {
                Ok(c) => c,
                Err(e) => {
                    warn!("Unable to open file {} : {}", path.display(), e);
                    continue;
                }
            };

            let first_pkt = match cap.next_packet() {
                Ok(p) => PktTime::from_timeval(p.header.ts.tv_sec, p.header.ts.tv_usec),
                Err(e) => {
                    warn!("Could not read first packet from file {} : {}", path.display(), e);
                    continue;
                }
            };

            debug!("Added file {} to the list", path.display());
            self.pending.insert((first_pkt, path));
            found += 1;
        }

        println!("Found {} new files", found);
        found
    }

    // Open the next file with the given datalink, rescanning the directory when no file is left
    fn next_capture(&mut self, datalink: Option<Linktype>) -> Option<Capture<Offline>> {

        loop {
            if self.pending.is_empty() && self.scan() == 0 {
                return None;
            }

            let (_, path) = self.pending.pop_first().unwrap();

            let cap = match Capture::from_file(&path) {
                Ok(c) => c,
                Err(e) => {
                    warn!("Error while opening next file {} : {}. Skipping", path.display(), e);
                    continue;
                }
            };

            if datalink.is_some_and(|d| d != cap.get_datalink()) {
                warn!("Skipping file {} as it doesn't have the same datalink type as the previous ones", path.display());
                continue;
            }

            println!("Reading file {}", path.display());
            return Some(cap);
        }
    }
}


enum PcapCapture {
    File(Capture<Offline>),
    Interface(Capture<Active>),
    Dir(Capture<Offline>, PcapDir),
}

pub struct InputPcap {

    capture: PcapCapture,
    truncated_warning: bool,

}

impl InputPcap {

    pub fn new_file() -> InputPcap {
        let cfg = Config::get();
        let InputConfig::PcapFile(ref c) = cfg.input else {
            panic!("Unexpected config");
        };

        InputPcap {
            capture: PcapCapture::File(Capture::from_file(&c.file).unwrap()),
            truncated_warning: false,
        }
    }

    pub fn new_interface() -> InputPcap {

        let cfg = Config::get();
        let InputConfig::PcapInterface(ref c) = cfg.input else {
            panic!("Unexpected config");
        };

        let mut capture = Capture::from_device(&*c.iface).unwrap()
            .timeout(1)
            .promisc(c.promisc)
            .snaplen(c.snaplen)
            .buffer_size(c.buffer_size)
            .open().unwrap();

        if c.filter.is_some() {
            capture.filter(c.filter.as_ref().unwrap(), true).unwrap();
        }

        InputPcap {
            capture: PcapCapture::Interface(capture),
            truncated_warning: false,
        }
    }

    pub fn new_dir() -> InputPcap {
        let cfg = Config::get();
        let InputConfig::PcapDir(ref c) = cfg.input else {
            panic!("Unexpected config");
        };

        let mut dir = PcapDir::new(c);
        let Some(capture) = dir.next_capture(None) else {
            panic!("No useable pcap file found in directory {}", c.directory);
        };

        InputPcap {
            capture: PcapCapture::Dir(capture, dir),
            truncated_warning: false,
        }
    }

    pub fn main_loop(&mut self) {

        let datalink = match &mut self.capture {
            PcapCapture::File(cap) | PcapCapture::Dir(cap, _) => cap.get_datalink(),
            PcapCapture::Interface(cap) => cap.get_datalink(),
        };
        println!("Capture datalink : {:?}", datalink);

        let proto = match datalink {
            Linktype::ETHERNET => Protocols::Ethernet,
            Linktype(12) => Protocols::Ipv4,
            Linktype::LINUX_SLL2 => Protocols::Sll2,
            Linktype::RAW => Protocols::Ipv4,
            _ => panic!("Unsupported protocol !"),
        };

        let mut proto_parser = Proto::new();

        loop {

            let res = match &mut self.capture {
                PcapCapture::File(cap) | PcapCapture::Dir(cap, _) => cap.next_packet(),
                PcapCapture::Interface(cap) => cap.next_packet(),
            };

            let pcap_pkt = match res {
                Ok(p) => p,
                Err(e) => {
                    let PcapCapture::Dir(cap, dir) = &mut self.capture else {
                        break;
                    };

                    if !matches!(e, pcap::Error::NoMorePackets) {
                        warn!("Error while reading packet from file : {}. Moving on to the next file ...", e);
                    }

                    let Some(next) = dir.next_capture(Some(datalink)) else {
                        break;
                    };
                    *cap = next;
                    self.truncated_warning = false;
                    continue;
                }
            };

            if pcap_pkt.header.caplen < pcap_pkt.header.len && self.truncated_warning == false {
                warn!("Some packets were truncated during capture !");
                self.truncated_warning = true;
            }

            let ts = PktTime::from_timeval(pcap_pkt.header.ts.tv_sec, pcap_pkt.header.ts.tv_usec);

            let mut pkt = Packet::from_slice(ts, pcap_pkt.data);
            let mut infos = PktInfoStack::new(proto);



            proto_parser.process_packet(&mut pkt, &mut infos);
        }
    }
}


