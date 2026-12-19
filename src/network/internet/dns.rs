use super::{Grant, Mode, dns_name, firewall::DNS_PORT};
use hickory_proto::{
    op::{Message, MessageType, OpCode, Query, ResponseCode},
    rr::{DNSClass, Name, RData, RecordType},
};
use std::collections::BTreeSet;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Semaphore;

const TIMEOUT: Duration = Duration::from_secs(2);

async fn exchange_tcp(address: SocketAddr, packet: &[u8]) -> io::Result<Vec<u8>> {
    let mut socket = TcpStream::connect(address).await?;
    socket.write_u16(packet.len() as u16).await?;
    socket.write_all(packet).await?;
    let size = socket.read_u16().await?;
    let mut reply = vec![0; usize::from(size)];
    socket.read_exact(&mut reply).await?;
    Ok(reply)
}

async fn exchange_udp(address: SocketAddr, packet: &[u8]) -> io::Result<Vec<u8>> {
    let bind = if address.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = UdpSocket::bind(bind).await?;
    socket.connect(address).await?;
    socket.send(packet).await?;
    let mut reply = vec![0; 65535];
    let size = socket.recv(&mut reply).await?;
    reply.truncate(size);
    Ok(reply)
}

async fn lookup(query: &Query) -> io::Result<Message> {
    let mut id = [0; 2];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut id)
        .map_err(|_| io::Error::other("DNS transaction ID generation failed"))?;
    let id = u16::from_be_bytes(id);
    let mut request = Message::new(id, MessageType::Query, OpCode::Query);
    request.metadata.recursion_desired = true;
    request.add_query(query.clone());
    let request = request.to_vec().map_err(io::Error::other)?;
    // Read the host's configured resolvers again when DHCP or resolved changes them.
    let config = std::fs::read_to_string("/etc/resolv.conf")?;
    let servers = config.lines().filter_map(|line| {
        let mut words = line.split_whitespace();
        (words.next() == Some("nameserver")).then_some(())?;
        words.next()?.parse::<IpAddr>().ok()
    });
    let matched = |bytes: Vec<u8>| {
        Message::from_vec(&bytes).ok().filter(|reply| {
            reply.metadata.id == id
                && reply.metadata.message_type == MessageType::Response
                && reply.metadata.op_code == OpCode::Query
                && reply.queries.as_slice() == std::slice::from_ref(query)
        })
    };
    for server in servers.take(3) {
        let address = SocketAddr::new(server, 53);
        let response = tokio::time::timeout(TIMEOUT, async {
            let response = matched(exchange_udp(address, &request).await?)
                .ok_or_else(|| io::Error::other("Unexpected DNS response"))?;
            if !response.metadata.truncation {
                return Ok(response);
            }
            matched(exchange_tcp(address, &request).await?)
                .filter(|reply| !reply.metadata.truncation)
                .ok_or_else(|| io::Error::other("Unexpected DNS response over TCP"))
        })
        .await;
        if let Ok(Ok(response)) = response
            && matches!(
                response.metadata.response_code,
                ResponseCode::NoError | ResponseCode::NXDomain
            )
        {
            return Ok(response);
        }
    }
    Err(io::Error::other(
        "Host DNS did not return a usable response",
    ))
}

pub async fn ipv4(host: &str) -> io::Result<(BTreeSet<Ipv4Addr>, Instant)> {
    let mut name = Name::from_ascii(format!("{host}.")).map_err(io::Error::other)?;
    let mut seen = BTreeSet::new();
    let mut deadline = None;
    loop {
        let requested = Instant::now();
        let reply = lookup(&Query::query(name.clone(), RecordType::A)).await?;
        if reply.metadata.response_code != ResponseCode::NoError {
            return Err(io::Error::other("Host DNS did not return IPv4 records"));
        }
        loop {
            if seen.len() >= 16 || !seen.insert(name.clone()) {
                return Err(io::Error::other("Invalid DNS CNAME chain"));
            }
            let mut addresses = BTreeSet::new();
            let mut alias = None;
            for rr in reply
                .answers
                .iter()
                .filter(|rr| rr.name == name && rr.dns_class == DNSClass::IN)
            {
                match &rr.data {
                    RData::A(address) => {
                        addresses.insert(address.0);
                    }
                    RData::CNAME(target) if alias.is_none() => alias = Some(target.0.clone()),
                    RData::CNAME(_) => return Err(io::Error::other("Multiple DNS CNAME targets")),
                    _ => continue,
                }
                let expires = requested + Duration::from_secs(u64::from(rr.ttl));
                deadline =
                    Some(deadline.map_or(expires, |previous: Instant| previous.min(expires)));
            }
            match alias {
                Some(target) if addresses.is_empty() => {
                    name = target;
                    if !reply.answers.iter().any(|rr| rr.name == name) {
                        break;
                    }
                }
                None if !addresses.is_empty() => return Ok((addresses, deadline.unwrap())),
                _ => {
                    return Err(io::Error::other(
                        "Host DNS did not return a complete IPv4 answer",
                    ));
                }
            }
        }
    }
}

pub async fn blocked(names: &[String]) -> io::Result<(BTreeSet<Ipv4Addr>, Instant)> {
    let lookups = futures_util::future::try_join_all(names.iter().map(|name| ipv4(name))).await?;
    let deadline = lookups
        .iter()
        .map(|(_, time)| *time)
        .min()
        .ok_or_else(|| io::Error::other("Missing excluded DNS names"))?;
    let addresses = lookups
        .into_iter()
        .flat_map(|(addresses, _)| addresses)
        .collect();
    Ok((addresses, deadline))
}

async fn answer(raw: &[u8], grant: &Grant, tcp: bool) -> Option<Vec<u8>> {
    let message = Message::from_vec(raw).ok()?;
    let [query] = message.queries.as_slice() else {
        return None;
    };
    if message.metadata.message_type != MessageType::Query
        || message.metadata.op_code != OpCode::Query
    {
        return None;
    }
    let mut response = Message::new(message.metadata.id, MessageType::Response, OpCode::Query);
    response.metadata.recursion_desired = message.metadata.recursion_desired;
    response.metadata.recursion_available = true;
    response.add_query(query.clone());
    let permitted = query.query_class() == DNSClass::IN
        && !matches!(
            query.query_type(),
            RecordType::AXFR | RecordType::IXFR | RecordType::OPT
        )
        && (grant.mode != Mode::Only
            || matches!(query.query_type(), RecordType::A | RecordType::AAAA)
                && dns_name(&query.name().to_ascii())
                    .is_ok_and(|name| grant.names.contains(&name)));
    if permitted {
        match lookup(query).await {
            Ok(reply) => {
                response.metadata.response_code = reply.metadata.response_code;
                response.answers = reply.answers;
                response.authorities = reply.authorities;
                response.additionals = reply.additionals;
            }
            Err(_) => response.metadata.response_code = ResponseCode::ServFail,
        }
    } else {
        response.metadata.response_code = ResponseCode::Refused;
    }
    let bytes = response.to_vec().ok()?;
    if !tcp && bytes.len() > 512 {
        response.answers.clear();
        response.authorities.clear();
        response.additionals.clear();
        response.metadata.truncation = true;
        return response.to_vec().ok();
    }
    Some(bytes)
}

pub async fn bind(gateway: Ipv4Addr, guest: Ipv4Addr, grant: Arc<Grant>) -> io::Result<()> {
    let udp = Arc::new(UdpSocket::bind((gateway, DNS_PORT)).await?);
    let tcp = TcpListener::bind((gateway, DNS_PORT)).await?;
    let limit = Arc::new(Semaphore::new(64));
    tokio::spawn(async move {
        let mut packet = vec![0; 4096];
        loop {
            tokio::select! {
                received = udp.recv_from(&mut packet) => {
                    let Ok((size, peer)) = received else { break };
                    if peer.ip() == guest && let Ok(permit) = limit.clone().try_acquire_owned() {
                        let socket = udp.clone();
                        let grant = grant.clone();
                        let request = packet[..size].to_vec();
                        tokio::spawn(async move {
                            let _permit = permit;
                            if let Some(reply) = answer(&request, &grant, false).await {
                                let _ = socket.send_to(&reply, peer).await;
                            }
                        });
                    }
                }
                connection = tcp.accept() => {
                    let Ok((mut stream, peer)) = connection else { break };
                    if peer.ip() == guest && let Ok(permit) = limit.clone().try_acquire_owned() {
                        let grant = grant.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            let _ = tokio::time::timeout(Duration::from_secs(10), async {
                                let size = stream.read_u16().await?;
                                let mut request = vec![0; usize::from(size)];
                                stream.read_exact(&mut request).await?;
                                if let Some(reply) = answer(&request, &grant, true).await
                                    && let Ok(size) = u16::try_from(reply.len())
                                {
                                    stream.write_u16(size).await?;
                                    stream.write_all(&reply).await?;
                                }
                                Ok::<_, io::Error>(())
                            }).await;
                        });
                    }
                }
            }
        }
    });
    Ok(())
}
