//! Configuration file loading, profiles and CLI override resolution.
//!
//! Precedence is: built-in profile < custom profile < base `rcheck.toml` <
//! environment-specific overrides < CLI flags. The loader never interprets
//! paths or commands from the scanned project as configuration unless they are
//! explicitly supplied by the user.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::errors::{RcheckError, Result};

/// Default configuration file name searched in the working directory.
pub const CONFIG_FILE_NAME: &str = "rcheck.toml";
/// Environment variable that may point to a configuration file.
pub const CONFIG_ENV: &str = "RCHECK_CONFIG";
/// Environment variable selecting a profile.
pub const PROFILE_ENV: &str = "RCHECK_PROFILE";
/// Environment variable selecting an environment-specific override table.
pub const ENVIRONMENT_ENV: &str = "RCHECK_ENV";

macro_rules! overlay {
    ($target:expr, $source:expr, $($field:ident),+ $(,)?) => {
        $(
            if let Some(value) = &$source.$field {
                $target.$field = Some(value.clone());
            }
        )+
    };
}

/// A reusable set of settings used by profiles and environment overrides.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConfigProfile {
    /// Cache directory override.
    pub cache_dir: Option<PathBuf>,
    /// Use only cached responses.
    pub offline: Option<bool>,
    /// Disable caching.
    pub no_cache: Option<bool>,
    /// Maximum dependency depth.
    pub max_depth: Option<usize>,
    /// Maximum package count.
    pub max_packages: Option<usize>,
    /// Maximum concurrent requests.
    pub concurrency: Option<usize>,
    /// Request timeout in seconds.
    pub timeout: Option<u64>,
    /// Retry count.
    pub retries: Option<usize>,
    /// Include development dependencies.
    pub include_dev: Option<bool>,
    /// Include optional dependencies.
    pub include_optional: Option<bool>,
    /// Include peer dependencies.
    pub include_peer: Option<bool>,
    /// Run source import analysis by default.
    pub source_analysis: Option<bool>,
    /// Run static reachability triage by default.
    pub reachability: Option<bool>,
    /// Disable in-flight duplicate request coalescing.
    pub no_coalesce: Option<bool>,
    /// Minimum severity that fails a scan.
    pub fail_on: Option<String>,
    /// PyPI JSON API base URL (HTTPS required).
    pub pypi_base: Option<String>,
    /// npm registry base URL (HTTPS required).
    pub npm_base: Option<String>,
    /// OSV API base URL (HTTPS required).
    pub osv_base: Option<String>,
}

impl ConfigProfile {
    fn apply_to(&self, target: &mut ConfigFile) {
        overlay!(
            target,
            self,
            cache_dir,
            offline,
            no_cache,
            max_depth,
            max_packages,
            concurrency,
            timeout,
            retries,
            include_dev,
            include_optional,
            include_peer,
            source_analysis,
            reachability,
            no_coalesce,
            fail_on,
            pypi_base,
            npm_base,
            osv_base,
        );
    }

    fn validate(&self) -> Result<()> {
        for (name, value) in [
            ("pypi_base", &self.pypi_base),
            ("npm_base", &self.npm_base),
            ("osv_base", &self.osv_base),
        ] {
            if value
                .as_deref()
                .is_some_and(|url| !url.starts_with("https://"))
            {
                return Err(RcheckError::Config(format!("{name} must use HTTPS")));
            }
        }
        for (name, value) in [
            ("max_depth", self.max_depth),
            ("max_packages", self.max_packages),
            ("concurrency", self.concurrency),
            ("timeout", self.timeout.map(|value| value as usize)),
            ("retries", self.retries),
        ] {
            if value == Some(0) {
                return Err(RcheckError::Config(format!(
                    "{name} must be greater than zero"
                )));
            }
        }
        Ok(())
    }
}

/// File configuration. Every field is optional so partial files are valid.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConfigFile {
    /// Cache directory override.
    pub cache_dir: Option<PathBuf>,
    /// Use only cached responses.
    pub offline: Option<bool>,
    /// Disable caching.
    pub no_cache: Option<bool>,
    /// Maximum dependency depth.
    pub max_depth: Option<usize>,
    /// Maximum package count.
    pub max_packages: Option<usize>,
    /// Maximum concurrent requests.
    pub concurrency: Option<usize>,
    /// Request timeout in seconds.
    pub timeout: Option<u64>,
    /// Retry count.
    pub retries: Option<usize>,
    /// Include development dependencies.
    pub include_dev: Option<bool>,
    /// Include optional dependencies.
    pub include_optional: Option<bool>,
    /// Include peer dependencies.
    pub include_peer: Option<bool>,
    /// Run source import analysis by default.
    pub source_analysis: Option<bool>,
    /// Run static reachability triage by default.
    pub reachability: Option<bool>,
    /// Disable in-flight duplicate request coalescing.
    pub no_coalesce: Option<bool>,
    /// Minimum severity that fails a scan.
    pub fail_on: Option<String>,
    /// PyPI JSON API base URL (HTTPS required).
    pub pypi_base: Option<String>,
    /// npm registry base URL (HTTPS required).
    pub npm_base: Option<String>,
    /// OSV API base URL (HTTPS required).
    pub osv_base: Option<String>,
    /// Profile selected in the file, if any.
    pub profile: Option<String>,
    /// Environment selected in the file, if any.
    pub environment: Option<String>,
    /// Custom named profiles.
    pub profiles: BTreeMap<String, ConfigProfile>,
    /// Environment-specific override profiles.
    pub environments: BTreeMap<String, ConfigProfile>,
}

impl ConfigFile {
    /// Parse a TOML configuration document.
    pub fn parse(text: &str) -> Result<Self> {
        toml::from_str(text)
            .map_err(|error| RcheckError::Config(format!("invalid config: {error}")))
    }

    /// Read a configuration file from disk.
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path).map_err(|error| RcheckError::io(path, error))?;
        Self::parse(&text)
    }

    /// Discover a configuration file from an explicit path, the
    /// `RCHECK_CONFIG` environment variable, or the current directory.
    pub fn discover(explicit: Option<&Path>) -> Result<Option<Self>> {
        let path = explicit
            .map(Path::to_path_buf)
            .or_else(|| std::env::var_os(CONFIG_ENV).map(PathBuf::from))
            .or_else(|| {
                let candidate = PathBuf::from(CONFIG_FILE_NAME);
                candidate.exists().then_some(candidate)
            });
        match path {
            Some(path) => Ok(Some(Self::load(&path)?)),
            None => Ok(None),
        }
    }

    /// Discover and resolve a configuration file with CLI profile/environment
    /// selection applied.
    pub fn discover_selected(
        explicit: Option<&Path>,
        cli_profile: Option<&str>,
        cli_environment: Option<&str>,
    ) -> Result<Self> {
        Self::discover(explicit)?
            .unwrap_or_default()
            .with_selections(cli_profile, cli_environment)
    }

    /// Resolve profile and environment layers into an effective configuration.
    pub fn with_selections(
        &self,
        cli_profile: Option<&str>,
        cli_environment: Option<&str>,
    ) -> Result<Self> {
        let profile_name = cli_profile
            .map(str::to_string)
            .or_else(|| std::env::var(PROFILE_ENV).ok())
            .or_else(|| self.profile.clone())
            .unwrap_or_else(|| "default".to_string());
        let built_in = built_in_profile(&profile_name).unwrap_or_default();
        if built_in_profile(&profile_name).is_none() && !self.profiles.contains_key(&profile_name) {
            return Err(RcheckError::Config(format!(
                "unknown profile '{profile_name}'; built-in profiles are default, fast, safe, ci, full and offline"
            )));
        }
        let custom = self
            .profiles
            .get(&profile_name)
            .cloned()
            .unwrap_or_default();
        built_in.validate()?;
        custom.validate()?;
        self.validate()?;

        let mut effective = ConfigFile::default();
        built_in.apply_to(&mut effective);
        custom.apply_to(&mut effective);
        overlay!(
            effective,
            self,
            cache_dir,
            offline,
            no_cache,
            max_depth,
            max_packages,
            concurrency,
            timeout,
            retries,
            include_dev,
            include_optional,
            include_peer,
            source_analysis,
            reachability,
            no_coalesce,
            fail_on,
            pypi_base,
            npm_base,
            osv_base,
        );
        effective.profile = Some(profile_name);

        let environment_name = cli_environment
            .map(str::to_string)
            .or_else(|| std::env::var(ENVIRONMENT_ENV).ok())
            .or_else(|| self.environment.clone());
        if let Some(name) = environment_name {
            let environment = self
                .environments
                .get(&name)
                .ok_or_else(|| RcheckError::Config(format!("unknown environment '{name}'")))?;
            environment.validate()?;
            environment.apply_to(&mut effective);
            effective.environment = Some(name);
        }

        effective.validate()?;
        Ok(effective)
    }

    /// Resolve a value, preferring the explicit CLI option.
    pub fn value<T: Clone>(cli: Option<T>, file: Option<T>, default: T) -> T {
        cli.or(file).unwrap_or(default)
    }

    /// Validate HTTPS-only base URL overrides and non-zero limits.
    pub fn validate(&self) -> Result<()> {
        for (name, value) in [
            ("pypi_base", &self.pypi_base),
            ("npm_base", &self.npm_base),
            ("osv_base", &self.osv_base),
        ] {
            if value
                .as_deref()
                .is_some_and(|url| !url.starts_with("https://"))
            {
                return Err(RcheckError::Config(format!("{name} must use HTTPS")));
            }
        }
        for (name, value) in [
            ("max_depth", self.max_depth),
            ("max_packages", self.max_packages),
            ("concurrency", self.concurrency),
            ("timeout", self.timeout.map(|value| value as usize)),
            ("retries", self.retries),
        ] {
            if value == Some(0) {
                return Err(RcheckError::Config(format!(
                    "{name} must be greater than zero"
                )));
            }
        }
        Ok(())
    }
}

/// Well-known profiles. Custom profiles with the same name override them.
pub fn built_in_profile(name: &str) -> Option<ConfigProfile> {
    let profile = match name {
        "default" => ConfigProfile::default(),
        "fast" => ConfigProfile {
            max_depth: Some(12),
            max_packages: Some(5_000),
            concurrency: Some(24),
            timeout: Some(15),
            retries: Some(2),
            ..ConfigProfile::default()
        },
        "safe" => ConfigProfile {
            max_depth: Some(50),
            max_packages: Some(20_000),
            concurrency: Some(4),
            timeout: Some(60),
            retries: Some(5),
            ..ConfigProfile::default()
        },
        "ci" => ConfigProfile {
            fail_on: Some("high".to_string()),
            include_dev: Some(true),
            max_depth: Some(40),
            reachability: Some(true),
            ..ConfigProfile::default()
        },
        "full" => ConfigProfile {
            include_dev: Some(true),
            include_optional: Some(true),
            include_peer: Some(true),
            source_analysis: Some(true),
            reachability: Some(true),
            max_depth: Some(60),
            max_packages: Some(20_000),
            ..ConfigProfile::default()
        },
        "offline" => ConfigProfile {
            offline: Some(true),
            ..ConfigProfile::default()
        },
        _ => return None,
    };
    Some(profile)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_partial_config() {
        let config = ConfigFile::parse("max_depth = 12\n offline = true\n").unwrap();
        assert_eq!(config.max_depth, Some(12));
        assert_eq!(config.offline, Some(true));
        assert_eq!(config.timeout, None);
    }

    #[test]
    fn rejects_non_https_base_urls() {
        let config = ConfigFile::parse("pypi_base = \"http://example.test\"").unwrap();
        assert!(config.validate().is_err());
    }

    #[test]
    fn rejects_zero_limits() {
        let config = ConfigFile::parse("concurrency = 0").unwrap();
        assert!(config.validate().is_err());
    }

    #[test]
    fn resolves_profile_environment_and_base_precedence() {
        let config = ConfigFile::parse(
            r#"
            max_depth = 8
            concurrency = 7
            reachability = false

            [profiles.ci]
            max_depth = 40
            concurrency = 20
            fail_on = "high"

            [environments.local]
            max_depth = 15
            reachability = true
            "#,
        )
        .unwrap();
        let effective = config
            .with_selections(Some("ci"), Some("local"))
            .expect("effective config");
        // Built-in profile < custom profile < file < environment.
        assert_eq!(effective.max_depth, Some(15));
        assert_eq!(effective.concurrency, Some(7));
        assert_eq!(effective.fail_on.as_deref(), Some("high"));
        assert_eq!(effective.reachability, Some(true));
        assert_eq!(effective.profile.as_deref(), Some("ci"));
        assert_eq!(effective.environment.as_deref(), Some("local"));
    }

    #[test]
    fn built_in_profile_changes_defaults() {
        let config = ConfigFile::default()
            .with_selections(Some("fast"), None)
            .expect("fast profile");
        assert_eq!(config.max_depth, Some(12));
        assert_eq!(config.concurrency, Some(24));
    }

    #[test]
    fn rejects_unknown_profile_and_environment() {
        assert!(ConfigFile::default()
            .with_selections(Some("nope"), None)
            .is_err());
        assert!(ConfigFile::parse("[environments.dev]\noffline = true\n")
            .unwrap()
            .with_selections(None, Some("prod"))
            .is_err());
    }
}
