//! Single-peer WireGuard endpoint shared by the console test port and OS TUN.
use crate::{keys, Failure};
use rust_vpn::{parse_ip, wireguard_node, Config, Engine, Input, Output, Protocol, Routes};
use std::io::{self, BufRead, Write};
use std::net::Ipv4Addr;
use std::path::Path;
use std::time::Duration;
use tokio::{net::UdpSocket, sync::mpsc, time};
use tun_rs::AsyncDevice;

const MAX_LINE: usize = 4096;
const MAX_PACKET: usize = 65535;
const QUEUE: usize = 128;

pub fn command(args: &[String]) -> Result<(), Failure> {
    match args {
        [op, path] if op == "keygen" => println!("PUBLIC {}", keys::generate(Path::new(path))?),
        [op, path] if op == "check" => {
            keys::load(Path::new(path))?;
            println!("OK");
        }
        [op, path, mode] if op == "run" && matches!(mode.as_str(), "pipe" | "tun") => {
            let (cfg, key, peer) = keys::load(Path::new(path))?;
            let protocol = wireguard_node(key, peer);
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .and_then(|rt| rt.block_on(run(cfg, protocol, mode == "tun")))
                .map_err(|e| Failure::Runtime(e.to_string()))?;
        }
        _ => return Err(Failure::Usage),
    }
    Ok(())
}

#[derive(Debug, PartialEq)]
enum Command {
    Packet(Vec<u8>),
    Stats,
    Stop,
    Invalid,
}

fn parse_line(line: &[u8]) -> Command {
    match line {
        b"STATS" => Command::Stats,
        b"STOP" => Command::Stop,
        _ => line
            .strip_prefix(b"SEND ")
            .filter(|s| !s.iter().any(u8::is_ascii_uppercase))
            .and_then(|s| hex::decode(s).ok())
            .map(Command::Packet)
            .unwrap_or(Command::Invalid),
    }
}

// Read at most MAX_LINE+1 bytes into memory, draining excess up to the next LF.
fn next_command(r: &mut impl BufRead) -> io::Result<Command> {
    let mut line = Vec::new();
    loop {
        let buf = r.fill_buf()?;
        if buf.is_empty() {
            return Ok(if line.is_empty() {
                Command::Stop
            } else {
                Command::Invalid
            });
        }
        let end = buf.iter().position(|&b| b == b'\n');
        let n = end.unwrap_or(buf.len());
        let keep = n.min(MAX_LINE + 1 - line.len());
        line.extend_from_slice(&buf[..keep]);
        r.consume(n + usize::from(end.is_some()));
        if end.is_some() {
            let line = line.strip_suffix(b"\r").unwrap_or(&line);
            return Ok(if line.len() > MAX_LINE {
                Command::Invalid
            } else {
                parse_line(line)
            });
        }
    }
}

fn console() -> io::Result<mpsc::Receiver<io::Result<Command>>> {
    let (tx, rx) = mpsc::channel(QUEUE);
    // Stdin can block forever on Windows. The reader owns no network resources.
    std::thread::Builder::new()
        .name("commands".into())
        .spawn(move || {
            let mut r = io::stdin().lock();
            loop {
                let cmd = next_command(&mut r);
                let stop = matches!(cmd, Err(_) | Ok(Command::Stop));
                if tx.blocking_send(cmd).is_err() || stop {
                    break;
                }
            }
        })?;
    Ok(rx)
}

fn line(s: &str) -> io::Result<()> {
    let mut out = io::stdout().lock();
    writeln!(out, "{s}")?;
    out.flush()
}

fn device(cfg: &Config) -> io::Result<AsyncDevice> {
    #[cfg(not(any(windows, target_os = "linux")))]
    return Err(io::Error::other("TUN requires Linux or Windows"));
    #[cfg(any(windows, target_os = "linux"))]
    {
        let mut interfaces = getifaddrs::getifaddrs()?;
        if interfaces.any(|iface| {
            #[cfg(windows)]
            if iface.description.eq_ignore_ascii_case(&cfg.name) {
                return true;
            }
            iface.name.eq_ignore_ascii_case(&cfg.name)
        }) {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "interface already exists",
            ));
        }
        let builder = tun_rs::DeviceBuilder::new()
            .mtu(cfg.mtu)
            .ipv4(cfg.local, 30, None);
        #[cfg(windows)]
        let dev = {
            // Never use the working directory or a bare DLL name.
            let dll = std::env::current_exe()?.with_file_name("wintun.dll");
            if !std::fs::symlink_metadata(&dll).is_ok_and(|m| m.is_file()) {
                return Err(io::Error::other(
                    "install the signed x64 wintun.dll beside rust-vpn.exe",
                ));
            }
            let path = dll
                .to_str()
                .ok_or_else(|| io::Error::other("invalid DLL path"))?;
            builder
                .with(|opts| {
                    opts.wintun_file(path.to_owned());
                })
                .name(cfg.name.clone())
                .enable(true)
                .build_async()?
        };
        #[cfg(target_os = "linux")]
        let dev = {
            if !Path::new("/dev/net/tun").try_exists()? {
                return Err(io::Error::other("/dev/net/tun unavailable"));
            }
            // Kernel allocates a fresh unnamed TUN. Renaming a down link fails on collision.
            let d = builder.enable(false).build_async()?;
            if d.name()? != cfg.name {
                d.set_name(&cfg.name)?;
            }
            d.enabled(true)?;
            d
        };
        if dev.name()? != cfg.name {
            return Err(io::Error::other("unexpected interface name"));
        }
        Ok(dev)
    }
}

struct Endpoint {
    engine: Engine,
    cfg: Config,
    rx: u64,
    dropped: u64,
}
fn directed(bytes: &[u8], from: Ipv4Addr, to: Ipv4Addr) -> bool {
    parse_ip(bytes).is_ok_and(|p| p.src == from && p.dst == to)
}
impl Endpoint {
    fn new(cfg: Config, protocol: Box<dyn Protocol>) -> io::Result<Self> {
        let mut routes = Routes::default();
        routes
            .insert(&format!("{}/32", cfg.peer), 1)
            .map_err(|_| io::Error::other("bad route"))?;
        let mut engine = Engine::new(1, routes, protocol, cfg.mtu as usize)
            .map_err(|_| io::Error::other("bad MTU"))?;
        engine
            .handle(Input::Start)
            .map_err(|_| io::Error::other("protocol start failed"))?;
        Ok(Self {
            engine,
            cfg,
            rx: 0,
            dropped: 0,
        })
    }
    fn reject(&mut self) {
        self.dropped = self.dropped.saturating_add(1)
    }
    fn handle(&mut self, event: Input<'_>) -> Vec<Output> {
        if let Input::Ip(ip) = event {
            if !directed(ip, self.cfg.local, self.cfg.peer) {
                self.reject();
                return vec![];
            }
        }
        match self.engine.handle(event) {
            Ok(outputs) => outputs,
            Err(_) => {
                self.reject();
                vec![]
            }
        }
    }
    fn stats(&self) -> String {
        format!(
            "STATS tx={} rx={} dropped={}",
            self.engine.stats().tx,
            self.rx,
            self.dropped
        )
    }
}
impl Drop for Endpoint {
    fn drop(&mut self) {
        let _ = self.engine.handle(Input::Stop);
    }
}

trait Port {
    async fn read(&self, buf: &mut [u8]) -> io::Result<usize>;
    fn write_packet(&self, ip: &[u8]) -> io::Result<usize>;
}
impl Port for AsyncDevice {
    async fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.recv(buf).await
    }
    fn write_packet(&self, ip: &[u8]) -> io::Result<usize> {
        self.try_send(ip)
    }
}
async fn read_device(dev: Option<&impl Port>, buf: &mut [u8]) -> io::Result<usize> {
    match dev {
        Some(d) => d.read(buf).await,
        None => std::future::pending().await,
    }
}
fn deliver(node: &mut Endpoint, port: Option<&impl Port>, ip: &[u8]) -> io::Result<()> {
    if !directed(ip, node.cfg.peer, node.cfg.local) {
        node.reject();
        return Ok(());
    }
    if let Some(port) = port {
        match port.write_packet(ip) {
            Ok(n) if n == ip.len() => {}
            Ok(_) => return Err(io::Error::new(io::ErrorKind::WriteZero, "short TUN write")),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                node.reject();
                return Ok(());
            }
            Err(e) => return Err(e),
        }
    } else {
        line(&format!("RECV {}", hex::encode(ip)))?;
    }
    node.rx = node.rx.saturating_add(1);
    Ok(())
}

async fn run(cfg: Config, protocol: Box<dyn Protocol>, tun: bool) -> io::Result<()> {
    let socket = UdpSocket::bind(cfg.bind).await?;
    socket.connect(cfg.endpoint).await?;
    let dev = if tun { Some(device(&cfg)?) } else { None };
    let mut node = Endpoint::new(cfg, protocol)?;
    let mut commands = console()?;
    let mut packet = vec![0; MAX_PACKET];
    let mut wire = vec![0; MAX_PACKET];
    let mut ticks = time::interval(Duration::from_millis(250));
    ticks.set_missed_tick_behavior(time::MissedTickBehavior::Skip);
    let interrupt = tokio::signal::ctrl_c();
    tokio::pin!(interrupt);
    line("READY")?;
    loop {
        let outputs = tokio::select! {
            result=&mut interrupt=>{result?;break}
            _=ticks.tick()=>node.handle(Input::Tick),
            cmd=commands.recv()=>match cmd.transpose()?.unwrap_or(Command::Stop){
                Command::Stats=>{line(&node.stats())?;continue}
                Command::Stop=>break,
                Command::Packet(ip) if !tun=>node.handle(Input::Ip(&ip)),
                _=>{node.reject();continue}
            },
            result=read_device(dev.as_ref(),&mut packet)=>{
                let n=result?;
                if n==0{return Err(io::Error::other("TUN closed"))}
                node.handle(Input::Ip(&packet[..n]))
            }
            result=socket.recv(&mut wire)=>{
                match result{
                    Ok(n)=>node.handle(Input::Wire(&wire[..n])),
                    Err(e) if matches!(e.kind(),io::ErrorKind::ConnectionReset|io::ErrorKind::ConnectionRefused)=>{node.reject();continue}
                    Err(e)=>return Err(e)
                }
            }
        };
        for output in outputs {
            match output {
                Output::Ip(ip) => deliver(&mut node, dev.as_ref(), &ip)?,
                Output::Wire(frame) => {
                    match time::timeout(Duration::from_millis(10), socket.send(&frame)).await {
                        Ok(Ok(n)) if n == frame.len() => {}
                        Ok(Err(e))
                            if !matches!(
                                e.kind(),
                                io::ErrorKind::ConnectionReset
                                    | io::ErrorKind::ConnectionRefused
                                    | io::ErrorKind::WouldBlock
                            ) =>
                        {
                            return Err(e)
                        }
                        _ => node.reject(),
                    }
                }
            }
        }
    }
    drop(node);
    drop(dev);
    drop(socket);
    line("STOPPED")
}

#[cfg(test)]
mod tests;
