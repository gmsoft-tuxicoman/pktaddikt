use crate::config::Config;
use crate::input::{Input, InputConfig};
use crate::input::pcap::{PcapDirConfig, PcapFileConfig, PcapInterfaceConfig};
use crate::output::OutputBuilder;
use crate::messagebus::MessageBus;
use crate::intel::Intel;
use clap::Parser;
use tracing_subscriber::{EnvFilter, fmt, prelude::*};
use tracing::trace;

pub mod proto;
pub mod conntrack;
pub mod packet;
pub mod timer;
pub mod stream;
pub mod event;
pub mod config;
pub mod input;
pub mod output;
pub mod base;
pub mod expectation;
pub mod blob;
pub mod messagebus;
pub mod decoder;
pub mod intel;


#[derive(Parser, Debug)]
struct CliOpts {

    #[arg(short = 'c', long = "config", default_value = "config.yaml")]
    config: String,

    #[arg(short = 'r', long = "read", conflicts_with_all = ["pcap_interface", "pcap_dir"])]
    pcap_file: Option<String>,

    #[arg(short = 'i', long = "interface", conflicts_with_all = ["pcap_file", "pcap_dir"])]
    pcap_interface: Option<String>,

    #[arg(short = 'd', long = "dir", conflicts_with_all = ["pcap_file", "pcap_interface"])]
    pcap_dir: Option<String>,

}


fn logging_init() {

    let subscriber = tracing_subscriber::registry()
        .with(fmt::layer())
        .with(EnvFilter::from_default_env());

    tracing::subscriber::set_global_default(subscriber)
            .expect("Failed to set global subscriber");


}


fn main() {

    logging_init();

    let cli_cfg = CliOpts::parse();

    let mut cfg = Config::load_file(&cli_cfg.config).unwrap();


    if cli_cfg.pcap_file.is_some() {
        cfg.input = InputConfig::PcapFile(PcapFileConfig {
            file: cli_cfg.pcap_file.unwrap().clone(),
        });
    } else if cli_cfg.pcap_dir.is_some() {
        cfg.input = InputConfig::PcapDir(PcapDirConfig {
            directory: cli_cfg.pcap_dir.unwrap().clone(),
            ..Default::default()
        });
    } else if cli_cfg.pcap_interface.is_some() {
        match cfg.input {
            InputConfig::PcapFile(_) | InputConfig::PcapDir(_) => {
                cfg.input = InputConfig::PcapInterface(PcapInterfaceConfig {
                    iface: cli_cfg.pcap_interface.unwrap().clone(),
                    buffer_size: 65535,
                    promisc: true,
                    snaplen: 1550,
                    filter: None,
                })
            },
            InputConfig::PcapInterface(ref mut c) => {
                    c.iface = cli_cfg.pcap_interface.unwrap().clone();
            }
        };
    }

    Config::init(cfg);

    MessageBus::new().init();

    let mut outputs = OutputBuilder::build_all();

    // After the outputs: Intel only runs if they subscribe to its events.
    Intel::init();

    let mut input = Input::new();


    input.main_loop();

    // Intel first: it drains its queue and publishes the last activity
    // buckets, which the outputs must still be there to receive.
    trace!("Shutting down intel ...");

    Intel::shutdown();

    trace!("Joining outputs ...");

    outputs.join();

    trace!("Finished");
}


