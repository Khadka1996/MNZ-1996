//! An agent seed sealed by this machine's TPM 2.0 (used by `mnz-agent`).
//!
//! The seed is sealed to a key that never leaves the TPM: the storage
//! primary key, made again the same way from the TPM's owner seed each time.
//! The agent's state file then holds only the sealed object, which no other
//! TPM can unseal, so a copied state file signs nothing. With PCRs given,
//! the seed is also bound to their values (SHA-256 bank) when it was sealed:
//! a changed boot chain cannot unseal it.
//!
//! The TPM is reached through the `tpm2-tools` programs, run as child
//! processes (`TPM2TOOLS_TCTI` set to the TCTI given, else the tools'
//! default: the kernel's resource manager, `/dev/tpmrm0`). The seed goes in
//! on a pipe and comes back on a pipe; the files the tools need hold only
//! the TPM's encrypted objects, in a private directory removed afterwards.
//! After each program, the objects and sessions it left loaded are flushed:
//! a TPM reached directly, not through a resource manager, keeps them, and
//! it then flushes those of anyone else using that TPM directly too.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::bundle::{from_hex, to_hex};

/// A seed sealed by a TPM: what the agent's state file keeps.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Sealed {
    /// The PCRs (SHA-256 bank) the seed is bound to; none: this TPM only.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pcrs: Vec<u8>,
    /// How the tools reach the TPM (`TPM2TOOLS_TCTI`); none: their default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcti: Option<String>,
    /// The sealed object's public and private parts (the private part is
    /// encrypted by the TPM's storage key), hex.
    pub public: String,
    pub private: String,
}

/// The highest PCR index of a PC client TPM.
const MAX_PCR: u8 = 23;

/// A PCR list as given on the command line ("7" or "7,16"): numbers 0 to
/// 23, each once.
pub fn parse_pcrs(s: &str) -> Result<Vec<u8>, String> {
    let bad = || format!("--tpm-pcrs {s:?}: give PCR numbers 0 to {MAX_PCR}, comma separated");
    let mut out = Vec::new();
    for part in s.split(',') {
        let n: u8 = part.trim().parse().map_err(|_| bad())?;
        if n > MAX_PCR || out.contains(&n) {
            return Err(bad());
        }
        out.push(n);
    }
    out.sort_unstable();
    Ok(out)
}

fn pcr_list(pcrs: &[u8]) -> String {
    let nums: Vec<String> = pcrs.iter().map(u8::to_string).collect();
    format!("sha256:{}", nums.join(","))
}

/// A private (0700) directory for the tools' files, removed when dropped.
struct Work(PathBuf);

impl Work {
    fn new() -> Result<Work, String> {
        use std::os::unix::fs::DirBuilderExt;
        let r = crate::fsutil::random32()?;
        let dir = std::env::temp_dir().join(format!("mnz-tpm-{}", to_hex(&r[..8])));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .map_err(|e| format!("{}: {e}", dir.display()))?;
        Ok(Work(dir))
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Work {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Run one tpm2-tools program; `input` goes to its stdin. Returns its
/// stdout, at most `max_out` bytes, in memory wiped when dropped.
fn tool(
    tcti: Option<&str>,
    program: &str,
    args: &[&str],
    input: &[u8],
    max_out: usize,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut c = Command::new(program);
    c.args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(t) = tcti {
        c.env("TPM2TOOLS_TCTI", t);
    }
    let mut child = c
        .spawn()
        .map_err(|e| format!("TPM: cannot run {program} ({e}): install tpm2-tools to use a TPM"))?;
    let mut stdin = child.stdin.take().ok_or("TPM: no stdin")?;
    let fed = stdin.write_all(input);
    drop(stdin);
    // read stdout into a buffer that never grows (no copies left behind)
    let mut out = Zeroizing::new(vec![0u8; max_out + 1]);
    let mut n = 0;
    let mut stdout = child.stdout.take().ok_or("TPM: no stdout")?;
    while n < out.len() {
        match stdout.read(&mut out[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) => return Err(format!("TPM: {program}: {e}")),
        }
    }
    let mut err = String::new();
    if let Some(mut e) = child.stderr.take() {
        let _ = e.by_ref().take(64 << 10).read_to_string(&mut err);
    }
    let status = child.wait().map_err(|e| format!("TPM: {program}: {e}"))?;
    if !status.success() {
        let why = err
            .lines()
            .rev()
            .find(|l| !l.trim().is_empty())
            .unwrap_or("");
        return Err(format!(
            "TPM: {program} failed: {}{}",
            why.trim(),
            hint(why)
        ));
    }
    fed.map_err(|e| format!("TPM: {program}: {e}"))?;
    if n > max_out {
        return Err(format!("TPM: {program} gave more than was asked for"));
    }
    out.truncate(n);
    Ok(out)
}

/// [`tool`], then flush what it left loaded in the TPM. Through the
/// kernel's resource manager the TPM is flushed for each program anyway;
/// reached directly (a raw `/dev/tpm0`, or swtpm) objects stay loaded, and
/// the few slots a TPM has fill up. Flushed when the program failed too.
fn step(
    tcti: Option<&str>,
    program: &str,
    args: &[&str],
    input: &[u8],
    max_out: usize,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let out = tool(tcti, program, args, input, max_out);
    for what in ["-t", "-l", "-s"] {
        let flushed = tool(tcti, "tpm2_flushcontext", &[what], b"", 0);
        if out.is_ok() {
            flushed?;
        }
    }
    out
}

/// What to do about a failure the tools report, when it is a known one.
fn hint(why: &str) -> &'static str {
    if why.contains("Could not load tcti") {
        " (the TPM could not be reached: check --tpm-tcti and that the TPM is \
         there, and that its TCTI library is installed: libtss2-tcti-device0 for \
         /dev/tpmrm0, libtss2-tcti-swtpm0 for swtpm)"
    } else {
        ""
    }
}

/// Make the storage primary key (the same key each time, from the TPM's
/// owner seed) into `primary.ctx`.
fn primary(tcti: Option<&str>, w: &Work) -> Result<PathBuf, String> {
    let ctx = w.path("primary.ctx");
    step(
        tcti,
        "tpm2_createprimary",
        &[
            "-Q",
            "-C",
            "o",
            "-g",
            "sha256",
            "-G",
            "ecc256:aes128cfb",
            "-c",
            s(&ctx)?,
        ],
        b"",
        0,
    )?;
    Ok(ctx)
}

fn s(p: &Path) -> Result<&str, String> {
    p.to_str()
        .ok_or_else(|| "TPM: the temporary directory's name is not UTF-8".into())
}

/// Seal `seed` with this TPM, bound to `pcrs` (SHA-256 bank) if any.
pub fn seal(seed: &[u8; 32], pcrs: &[u8], tcti: Option<&str>) -> Result<Sealed, String> {
    let w = Work::new()?;
    let ctx = primary(tcti, &w)?;
    let (public, private) = (w.path("seal.pub"), w.path("seal.priv"));
    let mut args = vec![
        "-Q",
        "-C",
        s(&ctx)?,
        "-i",
        "-",
        "-u",
        s(&public)?,
        "-r",
        s(&private)?,
    ];
    let policy = w.path("policy.dat");
    let list = pcr_list(pcrs);
    if !pcrs.is_empty() {
        step(
            tcti,
            "tpm2_createpolicy",
            &["-Q", "--policy-pcr", "-l", &list, "-L", s(&policy)?],
            b"",
            0,
        )?;
        // only the PCR policy opens it, not an empty password
        args.extend(["-L", s(&policy)?, "-a", "fixedtpm|fixedparent|noda"]);
    }
    step(tcti, "tpm2_create", &args, seed, 0)?;
    let read = |p: &Path| std::fs::read(p).map_err(|e| format!("TPM: {}: {e}", p.display()));
    let sealed = Sealed {
        pcrs: pcrs.to_vec(),
        tcti: tcti.map(str::to_string),
        public: to_hex(&read(&public)?),
        private: to_hex(&read(&private)?),
    };
    // never keep a seal that does not open
    if *unseal(&sealed)? != *seed {
        return Err("TPM: the sealed seed did not unseal to the same seed".into());
    }
    Ok(sealed)
}

/// Unseal a seed this TPM sealed (with its PCRs as they were then).
pub fn unseal(sealed: &Sealed) -> Result<Zeroizing<[u8; 32]>, String> {
    let tcti = sealed.tcti.as_deref();
    let w = Work::new()?;
    let ctx = primary(tcti, &w)?;
    let (public, private, obj) = (w.path("seal.pub"), w.path("seal.priv"), w.path("seal.ctx"));
    let write = |p: &Path, hex: &str| -> Result<(), String> {
        let b = from_hex(hex).map_err(|e| format!("TPM: sealed seed: {e}"))?;
        std::fs::write(p, b).map_err(|e| format!("TPM: {}: {e}", p.display()))
    };
    write(&public, &sealed.public)?;
    write(&private, &sealed.private)?;
    step(
        tcti,
        "tpm2_load",
        &[
            "-Q",
            "-C",
            s(&ctx)?,
            "-u",
            s(&public)?,
            "-r",
            s(&private)?,
            "-c",
            s(&obj)?,
        ],
        b"",
        0,
    )?;
    let auth = format!("pcr:{}", pcr_list(&sealed.pcrs));
    let mut args = vec!["-Q", "-c", s(&obj)?];
    if !sealed.pcrs.is_empty() {
        args.extend(["-p", auth.as_str()]);
    }
    let out = step(tcti, "tpm2_unseal", &args, b"", 32)?;
    if out.len() != 32 {
        return Err("TPM: the sealed object is not an agent seed".into());
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(&out);
    Ok(seed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pcr_lists_are_pcr_numbers_each_once() {
        assert_eq!(parse_pcrs("7").unwrap(), vec![7]);
        assert_eq!(parse_pcrs("16, 7").unwrap(), vec![7, 16]);
        assert_eq!(parse_pcrs("0,23").unwrap(), vec![0, 23]);
        for bad in ["", "24", "7,x", "7,7", "-1", "7,", "256"] {
            assert!(parse_pcrs(bad).is_err(), "{bad:?}");
        }
        assert_eq!(pcr_list(&[7, 16]), "sha256:7,16");
    }

    #[test]
    fn a_missing_tcti_says_what_to_install() {
        let why = "ERROR: Could not load tcti, got: \"swtpm:host=127.0.0.1,port=1\"";
        assert!(hint(why).contains("libtss2-tcti-swtpm0"));
        assert_eq!(hint("ERROR: something else"), "");
    }

    #[test]
    fn a_missing_tpm_program_is_an_error_not_a_panic() {
        let e = tool(None, "mnz-no-such-tpm2-program", &[], b"", 0).unwrap_err();
        assert!(e.contains("install tpm2-tools"), "{e}");
    }
}
