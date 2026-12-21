//! Capability model for tool execution.
//!
//! A tool declares the capabilities it needs in its definition
//! ([`RuntimeCapability`]). Command execution itself goes through
//! [`crate::runtime::RuntimeAdapter`].

use std::time::Duration;

use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// Capability model
// ---------------------------------------------------------------------------

/// Complete capability requirements for a tool execution.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RuntimeCapability {
    pub network: NetworkCapability,
    pub filesystem: FilesystemCapability,
    pub container: ContainerCapability,
    pub process: ProcessCapability,
}

/// Network access requirements.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "type")]
pub enum NetworkCapability {
    /// No network access (default, safest).
    #[default]
    None,
    /// Internal network only (specified CIDRs).
    Internal { cidrs: Vec<String> },
    /// External access to specific domains.
    External { domains: Vec<String> },
    /// Unrestricted network access.
    Full,
}

/// Filesystem access requirements.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FilesystemCapability {
    /// Allowed filesystem mounts.
    #[serde(default)]
    pub mounts: Vec<MountSpec>,
    /// Whether host filesystem access is permitted at all.
    #[serde(default)]
    pub host_access: bool,
}

/// A single filesystem mount specification.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MountSpec {
    /// Path on the host (or virtual path).
    pub host_path: String,
    /// Path inside the execution environment.
    pub container_path: String,
    /// Access mode.
    pub mode: MountMode,
}

/// Filesystem mount access mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MountMode {
    ReadOnly,
    ReadWrite,
    WriteOnly,
}

/// Container-specific requirements.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ContainerCapability {
    /// Allowed container images.
    #[serde(default)]
    pub allowed_images: Vec<String>,
    /// Whether to allow pulling new images.
    #[serde(default)]
    pub allow_pull: bool,
    /// Resource limits.
    #[serde(default)]
    pub resources: ResourceLimits,
}

/// Resource limits for execution environments.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourceLimits {
    /// Memory limit in bytes.
    pub memory_bytes: Option<u64>,
    /// CPU quota (e.g., 1.0 = 1 CPU core).
    pub cpu_quota: Option<f64>,
    /// Maximum execution time.
    pub timeout: Option<Duration>,
    /// Maximum output size in bytes.
    pub max_output_bytes: Option<u64>,
}

impl Default for ResourceLimits {
    fn default() -> Self {
        Self {
            memory_bytes: Some(512 * 1024 * 1024), // 512 MB
            cpu_quota: Some(1.0),
            timeout: Some(Duration::from_mins(5)),
            max_output_bytes: Some(10 * 1024 * 1024), // 10 MB
        }
    }
}

/// Process execution requirements.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProcessCapability {
    /// Whether shell execution is allowed.
    #[serde(default)]
    pub shell: bool,
    /// Allowed command prefixes (empty = no restriction beyond shell flag).
    #[serde(default)]
    pub allowed_commands: Vec<String>,
    /// Whether background processes are allowed.
    #[serde(default)]
    pub background: bool,
}
