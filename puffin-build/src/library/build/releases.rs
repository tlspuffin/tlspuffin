//! The releases of a vendor, read where its presets.toml takes its versions from: the tags of
//! `[library] repo`, a version's tag given by `[library] ref`, or the archives of the directory of
//! `[library] url`. `mk_vendor check-latest` compares the newest of them with `[library] latest`.

use regex::Regex;

use crate::catalogue::{Version, VersionRange};

/// Where a vendor publishes its releases.
#[derive(Debug, Clone, PartialEq)]
pub enum Releases {
    /// The tags of a repository: the tag of a version of each range (`None`: every version)
    Tags {
        repo: String,
        templates: Vec<(Option<VersionRange>, String)>,
    },
    /// The archives of a directory (its URL ends with `/`): the file name of a version
    Archives { dir: String, file: String },
}

/// A release: its version, and the tag or archive it was read from.
#[derive(Debug, Clone, PartialEq)]
pub struct Release {
    pub version: Version,
    pub name: String,
}

impl Releases {
    /// The releases of a presets.toml's `[library]`: archives when it has a `url` template, else
    /// tags when it has a `repo` and a `ref` template.
    pub(super) fn of(
        repo: Option<&str>,
        url: Option<&str>,
        templates: Vec<(Option<VersionRange>, String)>,
    ) -> Option<Releases> {
        match (url, repo) {
            (Some(url), _) => {
                let (dir, file) = url.split_at(url.rfind('/')? + 1);
                Some(Releases::Archives {
                    dir: dir.to_string(),
                    file: file.to_string(),
                })
            }
            (None, Some(repo)) if !templates.is_empty() => Some(Releases::Tags {
                repo: repo.to_string(),
                templates,
            }),
            _ => None,
        }
    }

    /// The newest release among `names` (tags or archive names): a name that a template gives
    /// for a version of its range. A pre-release (`openssl-4.1.0-alpha1`, `v4.4.0rc1`) is not one.
    pub fn newest<S: AsRef<str>>(&self, names: &[S]) -> Result<Option<Release>, String> {
        let templates: Vec<(Option<&VersionRange>, &str)> = match self {
            Releases::Tags { templates, .. } => templates
                .iter()
                .map(|(range, t)| (range.as_ref(), t.as_str()))
                .collect(),
            Releases::Archives { file, .. } => vec![(None, file.as_str())],
        };
        let mut newest: Option<Release> = None;
        for (range, template) in templates {
            let (pattern, underscores) = pattern(template)?;
            for name in names.iter().map(AsRef::as_ref) {
                let Some(found) = pattern.captures(name) else {
                    continue;
                };
                let text = if underscores {
                    found["version"].replace('_', ".")
                } else {
                    found["version"].to_string()
                };
                let Ok(version) = text.parse::<Version>() else {
                    continue;
                };
                if range.is_some_and(|r| !r.contains(&version))
                    || newest.as_ref().is_some_and(|n| n.version >= version)
                {
                    continue;
                }
                newest = Some(Release {
                    version,
                    name: name.to_string(),
                });
            }
        }
        Ok(newest)
    }

    /// The names at the source: the tags of the repository (`git ls-remote`), or the links of the
    /// directory's listing (`curl`).
    pub fn fetch(&self) -> Result<Vec<String>, String> {
        let output = |program: &str, args: &[&str]| {
            let out = std::process::Command::new(program)
                .args(args)
                .output()
                .map_err(|e| format!("cannot run {program}: {e}"))?;
            if !out.status.success() {
                return Err(format!(
                    "{program} {}: {}",
                    args.join(" "),
                    String::from_utf8_lossy(&out.stderr).trim()
                ));
            }
            Ok(String::from_utf8_lossy(&out.stdout).into_owned())
        };
        match self {
            Releases::Tags { repo, .. } => {
                Ok(output("git", &["ls-remote", "--tags", "--refs", repo])?
                    .lines()
                    .filter_map(|line| {
                        line.split_once("refs/tags/")
                            .map(|(_, tag)| tag.to_string())
                    })
                    .collect())
            }
            Releases::Archives { dir, .. } => {
                let links = Regex::new(r#"href="([^"]+)""#).unwrap();
                Ok(links
                    .captures_iter(&output("curl", &["-fsSL", dir])?)
                    .map(|c| c[1].rsplit('/').next().unwrap_or_default().to_string())
                    .collect())
            }
        }
    }

    /// Where the releases are: the repository, or the directory of the archives.
    pub fn source(&self) -> &str {
        match self {
            Releases::Tags { repo, .. } => repo,
            Releases::Archives { dir, .. } => dir,
        }
    }
}

/// The names a template gives (`v{version}-stable`, `OpenSSL_{version_}`): a version is dotted
/// numbers and lowercase letters (`1.1.1w`), with underscores for `{version_}` (true then).
fn pattern(template: &str) -> Result<(Regex, bool), String> {
    let underscores = template.contains("{version_}");
    let (placeholder, separator) = match (template.contains("{version}"), underscores) {
        (true, false) => ("{version}", r"\."),
        (false, true) => ("{version_}", "_"),
        _ => {
            return Err(format!(
            "release name '{template}': one {{version}} or {{version_}} (a version is read back \
                 from it)"
        ))
        }
    };
    if template.matches(placeholder).count() != 1 || template.contains("{compact}") {
        return Err(format!(
            "release name '{template}': one {placeholder}, and no {{compact}}"
        ));
    }
    let (before, after) = template.split_once(placeholder).unwrap();
    let pattern = format!(
        "^{}(?P<version>[0-9]+(?:{separator}[0-9]+)*[a-z]*){}$",
        regex::escape(before),
        regex::escape(after)
    );
    Ok((
        Regex::new(&pattern).map_err(|e| e.to_string())?,
        underscores,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tags(templates: &[(Option<&str>, &str)]) -> Releases {
        Releases::Tags {
            repo: "https://example.org/x.git".into(),
            templates: templates
                .iter()
                .map(|(range, t)| (range.map(|r| r.parse().unwrap()), t.to_string()))
                .collect(),
        }
    }

    fn newest(releases: &Releases, names: &[&str]) -> Option<String> {
        releases
            .newest(names)
            .unwrap()
            .map(|r| format!("{} {}", r.version, r.name))
    }

    #[test]
    fn the_newest_release_is_read_from_the_tags_of_its_template() {
        let wolfssl = tags(&[(None, "v{version}-stable")]);
        assert_eq!(
            newest(
                &wolfssl,
                &[
                    "v5.8.4-stable",
                    "v5.9.4-stable",
                    "v5.9.0-stable",
                    "v5.10.0",
                    "master",
                    "v6.0.0-rc1-stable"
                ]
            ),
            Some("5.9.4 v5.9.4-stable".into())
        );
        // pre-releases and other tags are not releases
        let libressl = tags(&[(None, "v{version}")]);
        assert_eq!(
            newest(&libressl, &["v4.4.0rc1", "v4.3.5", "v4.4.0", "OPENBSD_7_8"]),
            Some("4.4.0 v4.4.0".into())
        );
        assert_eq!(newest(&libressl, &["4.4.0", "master"]), None);
    }

    #[test]
    fn each_range_has_its_template() {
        let openssl = tags(&[
            (Some("< 3.0.0"), "OpenSSL_{version_}"),
            (Some(">= 3.0.0"), "openssl-{version}"),
        ]);
        let names = [
            "OpenSSL_1_1_1w",
            "OpenSSL_1_0_2u",
            "openssl-3.6.5",
            "openssl-4.1.1",
            "openssl-4.1.0-alpha1",
            "openssl-4.2.0-beta1",
            "OpenSSL-fips-2_0_16",
        ];
        assert_eq!(newest(&openssl, &names), Some("4.1.1 openssl-4.1.1".into()));
        assert_eq!(
            newest(&openssl, &names[..2]),
            Some("1.1.1w OpenSSL_1_1_1w".into())
        );
        // a name outside the range of its template is not a release
        assert_eq!(newest(&openssl, &["OpenSSL_3_0_0", "openssl-1.1.1"]), None);
    }

    #[test]
    fn a_bare_version_template_skips_named_tags() {
        let boringssl = tags(&[(None, "{version}")]);
        assert_eq!(
            newest(
                &boringssl,
                &[
                    "fips-20220613",
                    "version_for_cocoapods_10.0",
                    "0.20261105.0",
                    "0.20261208.0"
                ]
            ),
            Some("0.20261208.0 0.20261208.0".into())
        );
    }

    #[test]
    fn the_newest_release_is_read_from_the_archives_of_a_directory() {
        let libressl = Releases::of(
            None,
            Some("https://cdn.example.org/LibreSSL/libressl-{version}.tar.gz"),
            vec![],
        )
        .unwrap();
        assert_eq!(
            libressl,
            Releases::Archives {
                dir: "https://cdn.example.org/LibreSSL/".into(),
                file: "libressl-{version}.tar.gz".into()
            }
        );
        assert_eq!(
            newest(
                &libressl,
                &[
                    "libressl-4.2.1.tar.gz",
                    "libressl-4.4.1.tar.gz",
                    "libressl-4.4.1.tar.gz.asc",
                    "SHA256"
                ]
            ),
            Some("4.4.1 libressl-4.4.1.tar.gz".into())
        );
    }

    #[test]
    fn a_template_gives_one_version_back() {
        assert!(pattern("v{version}-stable").is_ok());
        assert!(pattern("v{compact}").is_err());
        assert!(pattern("{version}-{version}").is_err());
        assert!(pattern("{version}_{version_}").is_err());
        assert!(pattern("stable").is_err());
        assert_eq!(
            Releases::of(Some("https://example.org/x.git"), None, vec![]),
            None
        );
    }
}
