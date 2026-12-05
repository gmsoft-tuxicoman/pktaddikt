use crate::input::pcap::{InputPcap, PcapDirConfig, PcapFileConfig, PcapInterfaceConfig};
use crate::config::Config;

use serde::Deserialize;
pub mod pcap;

#[derive(Debug, Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
pub enum InputConfig {
    #[serde(rename = "pcap_file")]
    PcapFile(PcapFileConfig),
    #[serde(rename = "pcap_interface")]
    PcapInterface(PcapInterfaceConfig),
    #[serde(rename = "pcap_dir")]
    PcapDir(PcapDirConfig),
}

impl Default for InputConfig {
    fn default() -> Self {
        InputConfig::PcapInterface(PcapInterfaceConfig::default())
    }
}

pub enum Input {

    Pcap(InputPcap),
}


impl Input {

    pub fn new() -> Input {

        let cfg = Config::get();

        match &cfg.input {
            InputConfig::PcapInterface(c) => {
                println!("Using pcap interface with iface {}", c.iface);
                Input::Pcap(InputPcap::new_interface())
            },
            InputConfig::PcapFile(c) => {
                println!("Using pcap file with file {}", c.file);
                Input::Pcap(InputPcap::new_file())
            },
            InputConfig::PcapDir(c) => {
                println!("Using pcap dir with directory {}", c.directory);
                Input::Pcap(InputPcap::new_dir())
            }
        }
   }

   pub fn main_loop(&mut self) {
        match self {
            Input::Pcap(i) => i.main_loop()
        }
   }

}
