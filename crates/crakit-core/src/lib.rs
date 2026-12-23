#![forbid(unsafe_code)]
//! The library behind `crakit`: reads `Cargo.lock`, writes SBOMs, checks a project for the
//! EU Cyber Resilience Act, and signs and verifies release bundles.
//!
//! # Example
//!
//! ```
//! use crakit_core::lockfile::DependencyGraph;
//! use crakit_core::sbom::{render_sbom, SbomFormat, SbomOptions};
//!
//! let lock = r#"
//! version = 4
//!
//! [[package]]
//! name = "demo-fw"
//! version = "0.1.0"
//! "#;
//! let graph = DependencyGraph::from_lock_str(lock).unwrap();
//! let sbom = render_sbom(&graph, SbomFormat::CycloneDx, &SbomOptions::default());
//! assert_eq!(sbom["bomFormat"], "CycloneDX");
//! ```

pub mod advisory;
pub mod bundle;
pub mod lockfile;
pub mod policy;
pub mod report;
pub mod sbom;
pub mod tgwpkg;
pub mod vex;
