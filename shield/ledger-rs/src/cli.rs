//! Minimal, strict command-line parsing shared by the operational tools.
//! Unknown options, missing values and non-UTF-8 arguments are errors.

use std::collections::BTreeMap;

pub struct Args {
    pub command: String,
    opts: BTreeMap<String, String>,
    flags: Vec<String>,
    pub positional: Vec<String>,
}

impl Args {
    /// Parse `argv[1..]`. `with_value` lists options that take a value,
    /// `switches` lists boolean flags. Everything else starting with `--`
    /// is rejected, so a typo never silently changes behaviour.
    pub fn parse(
        argv: Vec<std::ffi::OsString>,
        with_value: &[&str],
        switches: &[&str],
    ) -> Result<Args, String> {
        let mut it = argv
            .into_iter()
            .skip(1) // program path: never read or trusted
            .map(|a| {
                a.into_string()
                    .map_err(|_| "arguments must be valid UTF-8".to_string())
            });
        let command = it.next().transpose()?.unwrap_or_default();
        let mut a = Args {
            command,
            opts: BTreeMap::new(),
            flags: Vec::new(),
            positional: Vec::new(),
        };
        while let Some(arg) = it.next().transpose()? {
            if let Some(name) = arg.strip_prefix("--") {
                if with_value.contains(&name) {
                    let v = it
                        .next()
                        .transpose()?
                        .ok_or_else(|| format!("--{name} needs a value"))?;
                    if a.opts.insert(name.to_string(), v).is_some() {
                        return Err(format!("--{name} given twice"));
                    }
                } else if switches.contains(&name) {
                    a.flags.push(name.to_string());
                } else {
                    return Err(format!("unknown option --{name}"));
                }
            } else {
                a.positional.push(arg);
            }
        }
        Ok(a)
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        self.opts.get(name).map(String::as_str)
    }

    pub fn req(&self, name: &str) -> Result<&str, String> {
        self.get(name)
            .ok_or_else(|| format!("--{name} is required"))
    }

    pub fn u64_opt(&self, name: &str) -> Result<Option<u64>, String> {
        self.get(name)
            .map(|v| {
                v.parse::<u64>()
                    .map_err(|_| format!("--{name}: not a non-negative integer: {v}"))
            })
            .transpose()
    }

    pub fn flag(&self, name: &str) -> bool {
        self.flags.iter().any(|f| f == name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;

    fn argv(v: &[&str]) -> Vec<OsString> {
        std::iter::once("prog")
            .chain(v.iter().copied())
            .map(OsString::from)
            .collect()
    }

    #[test]
    fn strict_parsing() {
        let a = Args::parse(
            argv(&["prove", "--store", "d", "--x", "f"]),
            &["store"],
            &["x"],
        )
        .unwrap();
        assert_eq!(a.command, "prove");
        assert_eq!(a.get("store"), Some("d"));
        assert!(a.flag("x"));
        assert_eq!(a.positional, vec!["f"]);
        assert!(Args::parse(argv(&["c", "--stor", "d"]), &["store"], &[]).is_err());
        assert!(Args::parse(argv(&["c", "--store"]), &["store"], &[]).is_err());
        assert!(Args::parse(
            argv(&["c", "--store", "a", "--store", "b"]),
            &["store"],
            &[]
        )
        .is_err());
        let a = Args::parse(argv(&["c", "--n", "-1"]), &["n"], &[]).unwrap();
        assert!(a.u64_opt("n").is_err());
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            let bad = vec![OsString::from("p"), OsString::from_vec(vec![0xff])];
            assert!(Args::parse(bad, &[], &[]).is_err());
        }
    }
}
