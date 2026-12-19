#![forbid(unsafe_code)]
mod decode;
use decode::Packet;
use std::{
    collections::BTreeMap,
    fs::File,
    io::{self, BufReader, Read, Write},
    net::{IpAddr, SocketAddr},
};

const HELP: &str = "tidepcap 1.0.0 | offline classic PCAP summary
Usage: tidepcap FILE [--json] [--proto tcp|udp|ipv4|ipv6|fragment|other-ip|non-ip]
                     [--host IP] [--port N] [--vlan ID] [--top N]
Use - for stdin. Filters combine with AND and match either direction.
--top limits endpoints and flows separately, ranked by frame bytes.
All records are checked before output. Exit 2 indicates an error.";

#[derive(Default)]
struct Options {
    json: bool,
    proto: Option<String>,
    host: Option<IpAddr>,
    port: Option<u16>,
    vlan: Option<u16>,
    top: Option<usize>,
}
impl Options {
    fn matches(&self, p: &Packet) -> bool {
        self.proto
            .as_ref()
            .map_or(true, |pr| pr == p.kind || pr == family(p))
            && self
                .host
                .map_or(true, |h| p.hosts.is_some_and(|(a, b)| h == a || h == b))
            && self
                .port
                .map_or(true, |n| p.ports.is_some_and(|(a, b)| n == a || n == b))
            && self.vlan.map_or(true, |v| p.tags.contains(&v))
    }
}
fn family(p: &Packet) -> &'static str {
    match p.hosts {
        Some((IpAddr::V4(_), _)) => "ipv4",
        Some(_) => "ipv6",
        None => "",
    }
}
#[derive(Default)]
struct Counts {
    packets: u64,
    bytes: u64,
}
type Table = BTreeMap<String, Counts>;
fn bump(t: &mut Table, key: String, n: u64) {
    let c = t.entry(key).or_default();
    c.packets += 1;
    c.bytes += n;
}
#[derive(Default)]
struct Report {
    seen: u64,
    total: Counts,
    protocols: Table,
    endpoints: Table,
    flows: Table,
}
impl Report {
    fn add(&mut self, p: Packet, n: u64) {
        self.total.packets += 1;
        self.total.bytes += n;
        for name in [
            "ethernet",
            if p.tags.is_empty() { "" } else { "vlan" },
            family(&p),
            p.kind,
        ] {
            if !name.is_empty() {
                bump(&mut self.protocols, name.into(), n)
            }
        }
        if let Some((a, b)) = p.hosts {
            bump(&mut self.endpoints, a.to_string(), n);
            if a != b {
                bump(&mut self.endpoints, b.to_string(), n)
            }
            if let Some((x, y)) = p.ports {
                let mut pair = [SocketAddr::new(a, x), SocketAddr::new(b, y)];
                pair.sort();
                bump(
                    &mut self.flows,
                    format!("{} {:?} {} <-> {}", p.kind, p.tags, pair[0], pair[1]),
                    n,
                );
            }
        }
    }
    fn render(self, o: &Options) -> String {
        use std::fmt::Write;
        let mut out = String::new();
        if o.json {
            write!(
                out,
                r#"{{"records":{},"matched":{},"bytes":{}"#,
                self.seen, self.total.packets, self.total.bytes
            )
            .unwrap()
        } else {
            writeln!(
                out,
                "{} of {} frames matched | {} bytes",
                self.total.packets, self.seen, self.total.bytes
            )
            .unwrap()
        }
        for (name, table) in [
            ("protocols", self.protocols),
            ("endpoints", self.endpoints),
            ("flows", self.flows),
        ] {
            let mut rows: Vec<_> = table.into_iter().collect();
            rows.sort_by_key(|(_, c)| std::cmp::Reverse(c.bytes));
            let limit = if name == "protocols" {
                rows.len()
            } else {
                o.top.unwrap_or(rows.len())
            };
            if o.json {
                write!(out, r#","{name}_count":{},"{name}":["#, rows.len()).unwrap()
            } else {
                writeln!(
                    out,
                    "\n{name} ({})\n  {:>9} {:>12}  name",
                    rows.len(),
                    "frames",
                    "bytes"
                )
                .unwrap()
            }
            for (i, (key, c)) in rows.into_iter().take(limit).enumerate() {
                // Keys only contain fixed protocol labels and numeric addresses, tags and ports.
                if o.json {
                    if i > 0 {
                        out.push(',')
                    }
                    write!(
                        out,
                        r#"{{"name":"{key}","frames":{},"bytes":{}}}"#,
                        c.packets, c.bytes
                    )
                    .unwrap()
                } else {
                    writeln!(out, "  {:>9} {:>12}  {key}", c.packets, c.bytes).unwrap()
                }
            }
            if o.json {
                out.push(']')
            }
        }
        if o.json {
            out.push_str("}\n")
        }
        out
    }
}
fn scan(mut r: impl Read, o: &Options) -> Result<Report, String> {
    let mut h = [0; 24];
    r.read_exact(&mut h)
        .map_err(|e| format!("global header: {e}"))?;
    let (le, scale) = match &h[..4] {
        [212, 195, 178, 161] => (true, 1000000),
        [161, 178, 195, 212] => (false, 1000000),
        [77, 60, 178, 161] => (true, 1000000000),
        [161, 178, 60, 77] => (false, 1000000000),
        _ => return Err("expected classic PCAP magic".into()),
    };
    let number = |s: &[u8]| {
        let x = s[..4].try_into().unwrap();
        if le {
            u32::from_le_bytes(x)
        } else {
            u32::from_be_bytes(x)
        }
    };
    if number(&h[4..]) != if le { 0x40002 } else { 0x20004 } {
        return Err("expected version 2.4".into());
    }
    if number(&h[20..]) != 1 {
        return Err("expected Ethernet link type 1".into());
    }
    let snap = number(&h[16..]);
    if snap == 0 {
        return Err("zero snaplen".into());
    }
    let mut rep = Report::default();
    let mut buf = Vec::new();
    loop {
        let mut rec = [0; 16];
        match r.read(&mut rec[..1]) {
            Ok(0) => break,
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.to_string()),
        }
        rep.seen += 1;
        let err = |msg: String| format!("record {}: {msg}", rep.seen);
        r.read_exact(&mut rec[1..])
            .map_err(|e| err(format!("record header: {e}")))?;
        let n = number(&rec[8..]);
        if number(&rec[4..]) >= scale {
            return Err(err("invalid timestamp fraction".into()));
        }
        if n != number(&rec[12..]) || n > snap || n > 1048576 {
            return Err(err("truncated or invalid frame length".into()));
        }
        buf.resize(n as usize, 0);
        r.read_exact(&mut buf)
            .map_err(|e| err(format!("frame data: {e}")))?;
        let p = decode::decode(&buf).map_err(err)?;
        if o.matches(&p) {
            rep.add(p, n.into())
        }
    }
    Ok(rep)
}
fn run() -> Result<(), String> {
    let mut args = std::env::args().skip(1);
    let mut file = None;
    let mut o = Options::default();
    while let Some(a) = args.next() {
        let mut value = || args.next().ok_or_else(|| format!("missing value for {a}"));
        match a.as_str() {
            "-h" | "--help" => {
                println!("{HELP}");
                return Ok(());
            }
            "--json" => o.json = true,
            "--proto" => {
                let v = value()?;
                if !matches!(
                    v.as_str(),
                    "tcp" | "udp" | "ipv4" | "ipv6" | "fragment" | "other-ip" | "non-ip"
                ) {
                    return Err("invalid protocol".into());
                }
                o.proto = Some(v)
            }
            "--host" => o.host = Some(value()?.parse().map_err(|_| "invalid IP")?),
            "--port" => o.port = Some(value()?.parse().map_err(|_| "invalid port")?),
            "--vlan" => {
                o.vlan = Some(
                    value()?
                        .parse()
                        .ok()
                        .filter(|&v| v < 4095)
                        .ok_or("invalid VLAN")?,
                )
            }
            "--top" => {
                o.top = Some(
                    value()?
                        .parse()
                        .ok()
                        .filter(|&v| v > 0)
                        .ok_or("invalid top count")?,
                )
            }
            _ if file.is_none() && (!a.starts_with('-') || a == "-") => file = Some(a),
            _ => return Err(format!("unexpected argument {a}, see --help")),
        }
    }
    let path = file.ok_or(HELP)?;
    let r: Box<dyn Read> = if path == "-" {
        Box::new(io::stdin())
    } else {
        Box::new(File::open(&path).map_err(|e| format!("{path}: {e}"))?)
    };
    let report = scan(BufReader::new(r), &o)?;
    match io::stdout().lock().write_all(report.render(&o).as_bytes()) {
        Err(e) if e.kind() != io::ErrorKind::BrokenPipe => Err(e.to_string()),
        _ => Ok(()),
    }
}
fn main() {
    if let Err(e) = run() {
        eprintln!("tidepcap: {e}");
        std::process::exit(2)
    }
}
