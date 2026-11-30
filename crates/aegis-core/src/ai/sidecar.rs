use crate::error::{AppError, AppResult};
use serde::{Deserialize, Serialize};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SidecarStatus {
    pub running: bool,
    pub host: String,
    pub port: Option<u16>,
    pub backend: String,
    pub binary_path: Option<String>,
    pub model_path: Option<String>,
}

/// Manages a loopback-only (`127.0.0.1`) `llama-server` child process.
pub struct LlamaSidecarManager {
    child: Option<Child>,
    port: Option<u16>,
    backend: String,
    binary_path: Option<PathBuf>,
    model_path: Option<PathBuf>,
}

impl Default for LlamaSidecarManager {
    fn default() -> Self {
        Self::new()
    }
}

impl LlamaSidecarManager {
    pub fn new() -> Self {
        Self {
            child: None,
            port: None,
            backend: detect_preferred_gpu_backend().to_string(),
            binary_path: None,
            model_path: None,
        }
    }

    pub fn status(&mut self) -> SidecarStatus {
        let running = if let Some(ref mut c) = self.child {
            matches!(c.try_wait(), Ok(None))
        } else {
            false
        };
        if !running {
            self.child = None;
            self.port = None;
        }
        SidecarStatus {
            running,
            host: "127.0.0.1".to_string(),
            port: self.port,
            backend: self.backend.clone(),
            binary_path: self
                .binary_path
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned()),
            model_path: self
                .model_path
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned()),
        }
    }

    pub fn endpoint_url(&self) -> Option<String> {
        self.port.map(|p| format!("http://127.0.0.1:{p}"))
    }

    /// Build the hardened loopback-only `llama-server` argument list.
    pub fn build_launch_args(model_path: &str, port: u16, use_gpu: bool) -> Vec<String> {
        let mut args = vec![
            "--host".to_string(),
            "127.0.0.1".to_string(),
            "--port".to_string(),
            port.to_string(),
            "-m".to_string(),
            model_path.to_string(),
            "--ctx-size".to_string(),
            "4096".to_string(),
        ];
        if use_gpu {
            args.push("--n-gpu-layers".to_string());
            args.push("99".to_string());
        } else {
            args.push("--n-gpu-layers".to_string());
            args.push("0".to_string());
        }
        args
    }

    /// Spawn `llama-server` strictly bound to `127.0.0.1` on an ephemeral port.
    pub async fn start(
        &mut self,
        binary_path: PathBuf,
        model_path: PathBuf,
        use_gpu: bool,
    ) -> AppResult<SidecarStatus> {
        if !binary_path.is_file() {
            return Err(AppError::NotFound(format!(
                "llama-server binary not found at {}",
                binary_path.display()
            )));
        }
        if !model_path.is_file() {
            return Err(AppError::NotFound(format!(
                "GGUF model file not found at {}",
                model_path.display()
            )));
        }

        self.stop();

        let port = allocate_loopback_port()?;
        let args = Self::build_launch_args(&model_path.to_string_lossy(), port, use_gpu);

        let child = Command::new(&binary_path)
            .args(&args)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;

        self.child = Some(child);
        self.port = Some(port);
        self.binary_path = Some(binary_path);
        self.model_path = Some(model_path);

        // Wait briefly for /health readiness with strict 500ms connect + read timeout
        if check_local_health_with_retries(port, 10).await {
            return Ok(self.status());
        }

        Ok(self.status())
    }

    pub fn stop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        self.port = None;
    }
}

/// Probe loopback `llama-server /health` with strict 500ms connect + total request timeout.
pub async fn check_local_health(port: u16) -> bool {
    let Ok(client) = reqwest::Client::builder()
        .connect_timeout(Duration::from_millis(500))
        .timeout(Duration::from_millis(500))
        .build()
    else {
        return false;
    };
    let health_url = format!("http://127.0.0.1:{port}/health");
    matches!(client.get(&health_url).send().await, Ok(resp) if resp.status().is_success())
}

async fn check_local_health_with_retries(port: u16, attempts: usize) -> bool {
    for _ in 0..attempts {
        if check_local_health(port).await {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    false
}

impl Drop for LlamaSidecarManager {
    fn drop(&mut self) {
        self.stop();
    }
}

pub fn allocate_loopback_port() -> AppResult<u16> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    Ok(listener.local_addr()?.port())
}

pub fn detect_preferred_gpu_backend() -> &'static str {
    #[cfg(target_os = "macos")]
    {
        "Metal (fallback CPU)"
    }
    #[cfg(not(target_os = "macos"))]
    {
        "Vulkan (fallback CPU)"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sidecar_launch_args_enforce_loopback_only() {
        let port = allocate_loopback_port().expect("ephemeral port");
        assert!(port > 0);
        let args = LlamaSidecarManager::build_launch_args("qwen2.5-3b.gguf", port, true);
        let host_idx = args.iter().position(|a| a == "--host").expect("--host");
        assert_eq!(args[host_idx + 1], "127.0.0.1");
        assert!(!args.contains(&"0.0.0.0".to_string()));
    }

    #[tokio::test]
    async fn test_local_health_check_fails_fast_within_timeout() {
        let port = allocate_loopback_port().expect("free port");
        let start = std::time::Instant::now();
        let ok = check_local_health(port).await;
        assert!(!ok);
        assert!(start.elapsed() < Duration::from_secs(2));
    }
}
