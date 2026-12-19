use std::net::{IpAddr, Ipv6Addr};
#[derive(Default, Debug)]
pub struct Packet {
    pub tags: Vec<u16>,
    pub hosts: Option<(IpAddr, IpAddr)>,
    pub ports: Option<(u16, u16)>,
    pub kind: &'static str,
}
fn need(data: &[u8], n: usize) -> Result<&[u8], String> {
    data.get(..n).ok_or_else(|| {
        format!(
            "truncated header or payload (need {n}, have {})",
            data.len()
        )
    })
}
fn word(d: &[u8], i: usize) -> u16 {
    u16::from_be_bytes([d[i], d[i + 1]])
}
fn v6(a: &[u8]) -> IpAddr {
    Ipv6Addr::from(<[u8; 16]>::try_from(a).unwrap()).into()
}
pub fn decode(frame: &[u8]) -> Result<Packet, String> {
    let mut p = Packet::default();
    let mut typ = word(need(frame, 14)?, 12);
    let mut d = &frame[14..];
    while matches!(typ, 0x8100 | 0x88a8 | 0x9100) {
        if p.tags.len() == 8 {
            return Err("too many VLAN tags".into());
        }
        need(d, 4)?;
        p.tags.push(word(d, 0) & 4095);
        typ = word(d, 2);
        d = &d[4..];
    }
    let proto = match typ {
        0x800 => {
            need(d, 20)?;
            let h = usize::from(d[0] & 15) * 4;
            let len = word(d, 2) as usize;
            if d[0] >> 4 != 4 || h < 20 || len < h {
                return Err("invalid IPv4 header or total length".into());
            }
            d = need(d, len)?;
            p.hosts = Some((
                [d[12], d[13], d[14], d[15]].into(),
                [d[16], d[17], d[18], d[19]].into(),
            ));
            if word(d, 6) & 0x3fff != 0 {
                p.kind = "fragment";
                return Ok(p);
            }
            let next = d[9];
            d = &d[h..];
            next
        }
        0x86dd => {
            need(d, 40)?;
            if d[0] >> 4 != 6 {
                return Err("invalid IPv6 version".into());
            }
            p.hosts = Some((v6(&d[8..24]), v6(&d[24..40])));
            let mut next = d[6];
            d = &need(d, 40 + word(d, 4) as usize)?[40..];
            let mut depth = 0;
            while matches!(next, 0 | 43 | 44 | 51 | 60) {
                depth += 1;
                if depth > 16 {
                    return Err("too many IPv6 extensions".into());
                }
                need(d, 2)?;
                let n = match next {
                    44 => {
                        need(d, 8)?;
                        if word(d, 2) & 0xfff9 != 0 {
                            p.kind = "fragment";
                            return Ok(p);
                        }
                        8
                    }
                    51 => {
                        if d[1] == 0 {
                            return Err("short AH".into());
                        }
                        (d[1] as usize + 2) * 4
                    }
                    _ => (d[1] as usize + 1) * 8,
                };
                need(d, n)?;
                next = d[0];
                d = &d[n..];
            }
            next
        }
        _ => {
            p.kind = "non-ip";
            return Ok(p);
        }
    };
    p.kind = match proto {
        6 => {
            need(d, 20)?;
            let h = (d[12] >> 4) as usize * 4;
            if h < 20 {
                return Err("invalid TCP data offset".into());
            }
            need(d, h)?;
            "tcp"
        }
        17 => {
            need(d, 8)?;
            if word(d, 4) as usize != d.len() {
                return Err("inconsistent UDP length".into());
            }
            "udp"
        }
        _ => "other-ip",
    };
    if matches!(proto, 6 | 17) {
        p.ports = Some((word(d, 0), word(d, 2)))
    }
    Ok(p)
}
