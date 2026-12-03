use crate::{detector::Detector, ui};
use anyhow::{Context, Result};
use serde_json::{json, Value};
use std::process::Stdio;
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    process::Command,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnDetect {
    Block,
    Warn,
}

pub async fn run(
    program: &str,
    args: &[String],
    detector: Detector,
    on_detect: OnDetect,
    json_log: bool,
) -> Result<()> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .with_context(|| format!("failed to start MCP server `{program}`"))?;

    let mut child_stdin = Some(child.stdin.take().context("child stdin was not piped")?);
    let child_stdout = child.stdout.take().context("child stdout was not piped")?;
    let child_stderr = child.stderr.take().context("child stderr was not piped")?;
    let stderr_task = tokio::spawn(async move {
        let mut child_stderr = child_stderr;
        tokio::io::copy(&mut child_stderr, &mut tokio::io::stderr()).await
    });

    let mut server_lines = BufReader::new(child_stdout).lines();
    let mut client_lines = BufReader::new(tokio::io::stdin()).lines();
    let mut stdout = tokio::io::stdout();
    let mut child_done = false;
    let mut client_done = false;

    while !child_done || !client_done {
        tokio::select! {
            line = server_lines.next_line(), if !child_done => {
                match line.context("failed reading MCP server output")? {
                    Some(line) => {
                        inspect_server_line(&line, &detector, json_log);
                        stdout.write_all(line.as_bytes()).await?;
                        stdout.write_all(b"\n").await?;
                        stdout.flush().await?;
                    }
                    None => child_done = true,
                }
            }
            line = client_lines.next_line(), if !client_done => {
                match line.context("failed reading MCP client input")? {
                    Some(line) => {
                        let blocked = inspect_client_line(
                            &line, &detector, on_detect, json_log, &mut stdout
                        ).await?;
                        if !blocked {
                            if let Some(stdin) = child_stdin.as_mut() {
                                stdin.write_all(line.as_bytes()).await?;
                                stdin.write_all(b"\n").await?;
                                stdin.flush().await?;
                            }
                        }
                    }
                    None => {
                        client_done = true;
                        drop(child_stdin.take());
                    }
                }
            }
        }
    }
    let status = child
        .wait()
        .await
        .context("failed waiting for MCP server")?;
    stderr_task
        .await
        .context("MCP server stderr task failed")?
        .context("failed forwarding MCP server stderr")?;
    if !status.success() {
        anyhow::bail!("MCP server `{program}` exited with {status}");
    }
    Ok(())
}

async fn inspect_client_line(
    line: &str,
    detector: &Detector,
    on_detect: OnDetect,
    json_log: bool,
    stdout: &mut tokio::io::Stdout,
) -> Result<bool> {
    let Ok(value) = serde_json::from_str::<Value>(line) else {
        return Ok(false);
    };
    let method = value.get("method").and_then(Value::as_str);
    if method == Some("tools/call") {
        let findings = detector.inspect_json(&value, "tools/call arguments");
        for finding in &findings {
            ui::report(finding, json_log);
        }
        if !findings.is_empty() && on_detect == OnDetect::Block {
            let id = value.get("id").unwrap_or(&Value::Null);
            let response = json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": {
                    "code": -32001,
                    "message": "Request blocked by ChachaWall"
                }
            });
            stdout
                .write_all(serde_json::to_string(&response)?.as_bytes())
                .await?;
            stdout.write_all(b"\n").await?;
            stdout.flush().await?;
            return Ok(true);
        }
    }
    Ok(false)
}

fn inspect_server_line(line: &str, detector: &Detector, json_log: bool) {
    let Ok(value) = serde_json::from_str::<Value>(line) else {
        return;
    };
    if value
        .get("result")
        .and_then(|result| result.get("tools"))
        .is_some()
    {
        for finding in detector.inspect_json(&value, "tools/list schema") {
            ui::report(&finding, json_log);
        }
    }
}
