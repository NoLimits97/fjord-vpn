//! Change only the FJORD selector of the current core. Only the read-only
//! probe may be superseded. Finish the write and readback before another change.
use super::{clash_api, verify_node, RouteMode};
use std::collections::HashSet;
use std::future::Future;
use std::pin::Pin;
use std::time::Duration;
use tokio::task::JoinSet;
use tokio::time;

#[derive(Debug)]
pub struct SwitchTarget {
    pub request: u64,
    pub server_id: String,
    pub name: String,
    pub endpoint: String,
    pub mtu: u16,
    pub keep_connections: bool,
}

pub(super) type Job<T> = Pin<Box<dyn Future<Output = T> + Send>>;

pub(super) enum Step {
    Checked(SwitchTarget, RouteMode, Result<Option<u32>, String>),
    Applied(SwitchTarget, Option<u32>),
    Rejected(SwitchTarget, String),
    Unconfirmed(String),
}

pub(super) fn probe(port: u16, secret: &str, target: SwitchTarget, mode: RouteMode) -> Job<Step> {
    let secret = secret.to_owned();
    Box::pin(async move {
        // Coalesce rapid clicks before asking the core to start a new HTTPS probe.
        time::sleep(Duration::from_millis(120)).await;
        let result = verify_node(port, &secret, &target.name, mode).await;
        Step::Checked(target, mode, result)
    })
}

pub(super) fn commit(
    port: u16,
    secret: &str,
    target: SwitchTarget,
    previous: String,
    delay: Option<u32>,
) -> Job<Step> {
    let secret = secret.to_owned();
    Box::pin(async move {
        match clash_api::select_checked(port, &secret, "FJORD", &target.name).await {
            Ok(()) => Step::Applied(target, delay),
            Err(error) => {
                // A missing acknowledgement can still mean the write succeeded.
                match clash_api::select_checked(port, &secret, "FJORD", &previous).await {
                    Ok(()) => Step::Rejected(target, error),
                    Err(rollback) => Step::Unconfirmed(format!(
                        "{error}. Не удалось восстановить выбор узла: {rollback}"
                    )),
                }
            }
        }
    })
}

// Use the controller's full table, not the 30 rows visible in the UI.
// Retired names include peers kept alive during earlier seamless switches.
fn old_flow(flow: &clash_api::RawConnection, retired: &HashSet<String>, active: &str) -> bool {
    !flow
        .chains
        .iter()
        .any(|name| name == active || name == "DIRECT")
        && flow.chains.iter().any(|name| retired.contains(name))
}

async fn remaining(
    port: u16,
    secret: &str,
    retired: &HashSet<String>,
    active: &str,
) -> Result<HashSet<String>, String> {
    let table = clash_api::get_connections(port, secret).await?;
    Ok(table
        .connections
        .unwrap_or_default()
        .into_iter()
        .filter(|flow| old_flow(flow, retired, active))
        .map(|flow| flow.id)
        .collect())
}

pub(super) fn close_old(
    port: u16,
    secret: &str,
    retired: HashSet<String>,
    active: String,
) -> Job<Result<usize, String>> {
    let secret = secret.to_owned();
    Box::pin(async move {
        let cleanup = async {
            let mut ids = remaining(port, &secret, &retired, &active).await?;
            let mut requested = HashSet::new();
            // A TCP dial through the retired peer may enter the table several
            // seconds after selection. Keep watching even after empty samples.
            let watch_until = time::Instant::now() + Duration::from_secs(5);
            loop {
                let final_pass = time::Instant::now() >= watch_until;
                let mut tasks = JoinSet::new();
                for id in ids {
                    if tasks.len() >= 8 {
                        let _ = tasks.join_next().await;
                    }
                    requested.insert(id.clone());
                    let token = secret.clone();
                    tasks
                        .spawn(async move { clash_api::close_connection(port, &token, &id).await });
                }
                while tasks.join_next().await.is_some() {}
                // Re-read the table: a socket can close on its own or finish
                // dialing via the old peer just after the selector changed.
                time::sleep(Duration::from_millis(if final_pass { 100 } else { 500 })).await;
                ids = remaining(port, &secret, &retired, &active).await?;
                if final_pass {
                    return if ids.is_empty() {
                        Ok(requested.len())
                    } else {
                        Err(format!("Осталось старых соединений: {}", ids.len()))
                    };
                }
            }
        };
        time::timeout(Duration::from_secs(8), cleanup)
            .await
            .map_err(|_| "Истекло время закрытия старых соединений".to_string())?
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    #[tokio::test]
    async fn cleanup_catches_late_connections_and_spares_active_and_direct() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let mut reads = 0;
            let mut closed = false;
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let mut stream = BufReader::new(stream);
                let mut line = String::new();
                stream.read_line(&mut line).await.unwrap();
                let delete = line.starts_with("DELETE ");
                if delete {
                    assert_eq!(line, "DELETE /connections/late HTTP/1.1\r\n");
                    assert!(!closed);
                    closed = true;
                } else {
                    assert!(line.starts_with("GET /connections "));
                    reads += 1;
                }
                loop {
                    line.clear();
                    assert!(stream.read_line(&mut line).await.unwrap() > 0);
                    if line == "\r\n" {
                        break;
                    }
                }
                let body = if reads >= 3 && !closed {
                    r#"{"connections":[{"id":"late","chains":["A"]},{"id":"live","chains":["A","B"]},{"id":"local","chains":["A","DIRECT"]}]}"#
                } else {
                    r#"{"connections":[]}"#
                };
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(response.as_bytes()).await.unwrap();
            }
        });
        let result = close_old(port, "", HashSet::from(["A".into()]), "B".into()).await;
        server.abort();
        assert_eq!(result, Ok(1));
    }
}
