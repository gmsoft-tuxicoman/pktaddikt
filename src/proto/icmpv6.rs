use crate::base::{Parser, ParseErr};
use crate::proto::{ProtoPktProcessor, ProtoInfo};
use crate::packet::{Packet, PktInfoStack};


#[derive(Debug, PartialEq)]
pub struct ProtoIcmpv6Info {
    r#type: u8,
    code: u8,
    msg: Option<ProtoIcmpv6Msg>,
}

pub struct ProtoIcmpv6 {}

#[derive(PartialEq, Debug)]
pub enum ProtoIcmpv6Msg {

    EchoRequest { id: u16, seq: u16 },
    EchoReply { id: u16, seq: u16 },
}

impl ProtoPktProcessor for ProtoIcmpv6 {

    fn new() -> Self {
        Self {}
    }

    fn process(&mut self, pkt: &mut Packet, infos: &mut PktInfoStack) -> Result<(), ParseErr> {


        let icmpv6_type = pkt.read_u8()?;
        let icmpv6_code = pkt.read_u8()?;
        pkt.skip_u16()?; // checksum

        let info = infos.proto_last_mut();

        let proto_info = ProtoIcmpv6Info {
            r#type: icmpv6_type,
            code: icmpv6_code,
            msg: match icmpv6_type {
                128 => Some(ProtoIcmpv6::process_echorequest(icmpv6_code, pkt)?),
                129 => Some(ProtoIcmpv6::process_echoreply(icmpv6_code, pkt)?),
                _ => None,
            }
        };

        info.proto_info = Some(ProtoInfo::Icmpv6(proto_info));

        Ok(())
    }
}

impl ProtoIcmpv6 {

    fn process_echorequest(code: u8, pkt: &mut Packet) -> Result<ProtoIcmpv6Msg, ParseErr> {
        if code != 0 {
            return Err(ParseErr::Invalid("Code not 0 in IcmpV6 echo request"));
        }

        Ok(ProtoIcmpv6Msg::EchoRequest {
            id: pkt.read_u16_be()?,
            seq: pkt.read_u16_be()?
        })
    }

    fn process_echoreply(code: u8, pkt: &mut Packet) -> Result<ProtoIcmpv6Msg, ParseErr> {
        if code != 0 {
            return Err(ParseErr::Invalid("Code not 0 in IcmpV6 echo reply"));
        }

        Ok(ProtoIcmpv6Msg::EchoReply {
            id: pkt.read_u16_be()?,
            seq: pkt.read_u16_be()?
        })
    }
}

#[cfg(test)]
mod tests {

    use super::*;
    use crate::packet::PktTime;
    use crate::proto::Protocols;

    #[test]
    fn icmpv6_parse_basic() {
        let data = vec![0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        let mut pkt = Packet::from_slice(PktTime::from_micros(0), &data);
        let mut infos = PktInfoStack::new(Protocols::Icmpv6);

        let ret = ProtoIcmpv6::new().process(&mut pkt, &mut infos);
        assert_eq!(ret, Ok(()));

        let info = infos.iter().next().unwrap();

        let expected = ProtoInfo::Icmpv6(ProtoIcmpv6Info {
            r#type: 0x01,
            code: 0x02,
            msg: None,
        });

        assert_eq!(info.proto_info, Some(expected));
    }

    fn parse(data: &[u8]) -> (Result<(), ParseErr>, Option<ProtoInfo>) {
        let mut pkt = Packet::from_slice(PktTime::from_micros(0), data);
        let mut infos = PktInfoStack::new(Protocols::Icmpv6);
        let ret = ProtoIcmpv6::new().process(&mut pkt, &mut infos);
        let info = infos.proto_last_mut().proto_info.take();
        (ret, info)
    }

    #[test]
    fn icmpv6_parse_echo_request() {
        // type 128, code 0, checksum 0xabcd, id 0x1234, seq 0x0001, payload
        let data = [0x80, 0x00, 0xab, 0xcd, 0x12, 0x34, 0x00, 0x01, 0xde, 0xad, 0xbe, 0xef];
        let (ret, info) = parse(&data);
        assert_eq!(ret, Ok(()));
        assert_eq!(info, Some(ProtoInfo::Icmpv6(ProtoIcmpv6Info {
            r#type: 128,
            code: 0,
            msg: Some(ProtoIcmpv6Msg::EchoRequest { id: 0x1234, seq: 0x0001 }),
        })));
    }

    #[test]
    fn icmpv6_parse_echo_reply() {
        let data = [0x81, 0x00, 0xab, 0xcd, 0x12, 0x34, 0x00, 0x02, 0xde, 0xad, 0xbe, 0xef];
        let (ret, info) = parse(&data);
        assert_eq!(ret, Ok(()));
        assert_eq!(info, Some(ProtoInfo::Icmpv6(ProtoIcmpv6Info {
            r#type: 129,
            code: 0,
            msg: Some(ProtoIcmpv6Msg::EchoReply { id: 0x1234, seq: 0x0002 }),
        })));
    }

    #[test]
    fn icmpv6_parse_echo_bad_code() {
        let data = [0x81, 0x01, 0xab, 0xcd, 0x12, 0x34, 0x00, 0x02];
        let (ret, _) = parse(&data);
        assert!(ret.is_err());
    }

    #[test]
    fn icmpv6_parse_echo_truncated() {
        let data = [0x80, 0x00, 0xab, 0xcd, 0x12, 0x34];
        let (ret, _) = parse(&data);
        assert!(ret.is_err());
    }
}
