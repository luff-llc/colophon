use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};

pub struct Proxy(Child);

impl Proxy {
    pub fn start(port: u16) -> (Self, u16) {
        let script = concat!(env!("CARGO_MANIFEST_DIR"), "/../../relay/hostile/proxy.js");
        let child = Command::new("bun")
            .arg(script)
            .arg(port.to_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("start the HTTP proxy");
        let mut proxy = Self(child);
        let mut line = String::new();
        BufReader::new(proxy.0.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        let ready: serde_json::Value = serde_json::from_str(&line).expect("proxy listening ports");
        let port = u16::try_from(ready["port"].as_u64().unwrap()).unwrap();
        (proxy, port)
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        drop(self.0.stdin.take());
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
