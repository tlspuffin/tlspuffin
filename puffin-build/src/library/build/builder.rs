use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::Options;
use crate::catalogue::{self, BuildPlan, Catalogue};
use crate::error::{Error, Result};
use crate::utils::cmake;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type")]
#[serde(rename_all = "lowercase")]
pub enum Builder {
    BuiltIn { name: String },
    CMake { path: PathBuf },
}

impl Builder {
    pub fn build(
        &self,
        sources: impl AsRef<Path>,
        out_dir: impl AsRef<Path>,
        version: impl AsRef<str>,
        options: impl AsRef<Options>,
        cput: bool,
    ) -> Result<()> {
        let failed = |reason: io::Error| Error::LibraryBuilderFailed {
            builder: self.clone(),
            sources: sources.as_ref().to_path_buf(),
            options: options.as_ref().clone(),
            reason,
        };

        // known vulnerabilities and fix patches come from the vendor's catalogue
        let plan = match self {
            Self::BuiltIn { name } => catalogue_plan(name, version.as_ref(), options.as_ref())
                .map_err(|e| failed(io::Error::other(e)))?,
            Self::CMake { .. } => None,
        };

        match self {
            Self::BuiltIn { .. } | Self::CMake { .. } => {
                let mut cmake_conf = match self {
                    Self::BuiltIn { .. } => cmake::command("builder", out_dir),
                    Self::CMake { path, .. } => cmake::Config {
                        src_dir: path.clone(),
                        out_dir: out_dir.as_ref().to_path_buf(),
                        bld_dir: out_dir.as_ref().join("build"),
                        cfg_args: vec![],
                    },
                };

                if let Self::BuiltIn { name, .. } = self {
                    cmake_conf.cfg_args.push(format!("-DBUILDER={}", name));

                    // the patches of presets.toml for this version (instrumentation, build fixes);
                    // a presets.toml that cannot be read fails the build rather
                    // than build without them
                    let library_patches = library_patches(name, version.as_ref())
                        .map_err(|e| failed(io::Error::other(e)))?;
                    if !library_patches.is_empty() {
                        cmake_conf.cfg_args.push(format!(
                            "-DLIBRARY_PATCHES={}",
                            library_patches
                                .iter()
                                .map(|p| p.display().to_string())
                                .collect::<Vec<_>>()
                                .join(",")
                        ));
                    }

                    if let Some(plan) = plan {
                        let join = |items: Vec<String>| items.join(",");
                        cmake_conf.cfg_args.push("-DCATALOGUE=ON".into());
                        cmake_conf
                            .cfg_args
                            .push(format!("-DCATALOGUE_KNOWN={}", join(plan.known)));
                        cmake_conf
                            .cfg_args
                            .push(format!("-DCATALOGUE_FIXED={}", join(plan.fixed)));
                        cmake_conf.cfg_args.push(format!(
                            "-DCATALOGUE_PATCHES={}",
                            join(
                                plan.patches
                                    .iter()
                                    .map(|p| p.display().to_string())
                                    .collect()
                            )
                        ));
                    }
                }

                cmake_conf
                    .cfg_args
                    .push(format!("-DSOURCES={}", sources.as_ref().display()));
                cmake_conf
                    .cfg_args
                    .push(format!("-DVENDOR_VERSION={}", version.as_ref()));

                cmake_conf
                    .cfg_args
                    .push(format!("-DCPUT={}", if cput { "1" } else { "0" }));

                for (name, value) in options.as_ref().into_iter() {
                    cmake_conf
                        .cfg_args
                        .push(format!("-D{}={}", name, value.to_cmake_value()));
                }

                cmake_conf.build()
            }
        }
        .map_err(failed)
    }
}

/// The patches of `vendor`'s presets.toml for `version` (format 2 `[[patches]]`): none without
/// presets.toml; an error when it cannot be read, or the version is not one
pub fn library_patches(
    vendor: &str,
    version: &str,
) -> std::result::Result<Vec<std::path::PathBuf>, String> {
    let dir = catalogue::vendors_dir().join(vendor);
    if !dir.join("presets.toml").exists() {
        return Ok(vec![]);
    }
    let presets = super::presets::load(vendor)?;
    if version.parse::<crate::catalogue::Version>().is_err() {
        return Err(format!(
            "{vendor}: '{version}' is not a version: its patches cannot be chosen"
        ));
    }
    Ok(presets.patches_for(&dir, version))
}

/// The catalogue plan of a build of the builtin vendor `vendor`, or `None` when the vendor has no
/// catalogue file.
pub fn catalogue_plan(
    vendor: &str,
    version: &str,
    options: &Options,
) -> std::result::Result<Option<BuildPlan>, String> {
    if !catalogue::vendors_dir()
        .join(vendor)
        .join(catalogue::FILE_NAME)
        .exists()
    {
        return Ok(None);
    }

    let catalogue = Catalogue::load(vendor).map_err(|e| e.to_string())?;
    catalogue
        .plan(version, &options.booleans(), &options.fix())
        .map(Some)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use crate::catalogue;

    /// The capabilities a builder.cmake sets: its `set(<name> yes|no)` lines.
    fn builder_capabilities(content: &str) -> BTreeSet<String> {
        let re = regex::Regex::new(r"(?m)^\s*set\(\s*([A-Za-z_][A-Za-z0-9_]*)\s+(?:yes|no)\s*\)")
            .expect("invalid regex");
        re.captures_iter(content)
            .map(|c| c[1].to_string())
            .collect()
    }

    #[test]
    fn builder_capabilities_are_the_set_yes_no_lines() {
        let content = "set(tls12 yes)\nif(X)\n  set(tls13 no)\nendif()\n\
                       set(v440_or_later \"$<VERSION_GREATER_EQUAL:${V},4.4.0>\")\n";
        assert_eq!(
            builder_capabilities(content),
            BTreeSet::from(["tls12".to_string(), "tls13".to_string()])
        );
    }

    /// A capability is in a PUT's metadata only if vendorinfo.sh.in lists it: one a builder sets
    /// and the list lacks is dropped without a word (allow_setting_sigalgs was, from BoringSSL).
    #[test]
    fn every_capability_a_builder_sets_is_in_the_whitelist() {
        let vendorinfo = catalogue::build_dir().join("cmake/builder/cmake/vendorinfo.sh.in");
        let whitelist = catalogue::parse_capabilities(
            &std::fs::read_to_string(&vendorinfo).expect("vendorinfo.sh.in is readable"),
        );
        assert!(
            !whitelist.is_empty(),
            "no capability in {}",
            vendorinfo.display()
        );

        let mut checked = 0;
        for vendor in catalogue::vendors() {
            let path = catalogue::vendors_dir().join(&vendor).join("builder.cmake");
            let Ok(content) = std::fs::read_to_string(&path) else {
                continue;
            };
            for capability in builder_capabilities(&content) {
                assert!(
                    whitelist.contains(&capability),
                    "{vendor}: builder.cmake sets the capability '{capability}', which \
                     vendorinfo.sh.in does not list: it never reaches the PUT's metadata"
                );
                checked += 1;
            }
        }
        assert!(checked > 0, "no builder.cmake sets a capability");
    }
}
