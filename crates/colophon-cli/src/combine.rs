//! Combine two local member replicas through the shared account API.
use crate::commands::Reply;
use crate::dir::{list_members, select_member, Dir, MemberDir, MEMBER_FILE};
use crate::error::{CliError, CliResult};
use crate::host::{Env, Session};
use crate::owner::{
    approve_request, create_import_destination, library_expiry, link_importer, prepare_device, share_import_epochs,
    split_home, COMBINE_IMPORTER, OWNER,
};
use crate::state::MemberFile;
use colophon_core::imports::ImportBatch;
use colophon_core::v05::account::{
    Account, CombineHost, ImportDestination, LawEvidence, PendingAction,
    Standing,
};
use colophon_core::v05::encoding::{date, digest};
use colophon_core::v05::engine::RecordSource;
use colophon_core::v05::write::format_date;
use serde::Deserialize;
use serde_json::json;

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Options {
    from: String,
    #[serde(default)]
    into: String,
    #[serde(default, rename = "into-new")]
    into_new: bool,
    label: Option<String>,
    expires: Option<String>,
    #[serde(default, rename = "keep-key")]
    keep_key: Vec<String>,
    #[serde(default, rename = "dry-run")]
    dry_run: bool,
}

pub(crate) fn cli(env: &mut Env, rest: &[String]) -> CliResult<Reply> {
    let mut opts = Options::default();
    let mut args = rest.iter();
    while let Some(flag) = args.next() {
        match flag.as_str() {
            "--dry-run" => opts.dry_run = true,
            "--into-new" if !opts.into_new => opts.into_new = true,
            "--from" | "--into" | "--keep-key" | "--label" | "--expires" => {
                let value = args
                    .next()
                    .filter(|v| !v.starts_with("--") && !v.is_empty())
                    .ok_or_else(|| CliError::Usage(format!("{flag} needs a value")))?;
                match flag.as_str() {
                    "--from" if opts.from.is_empty() => opts.from = value.clone(),
                    "--into" if opts.into.is_empty() => opts.into = value.clone(),
                    "--keep-key" => opts.keep_key.push(value.clone()),
                    "--label" if opts.label.is_none() => opts.label = Some(value.clone()),
                    "--expires" if opts.expires.is_none() => opts.expires = Some(value.clone()),
                    _ => return Err(CliError::Usage(format!("{flag} given twice"))),
                }
            }
            _ => return Err(CliError::Usage(format!("unknown combine option {flag}"))),
        }
    }
    run(env, None, opts)
}

pub(crate) fn run(env: &mut Env, serving: Option<&mut Session>, opts: Options) -> CliResult<Reply> {
    if opts.expires.is_some() && !opts.into_new {
        return Err(CliError::Usage("--expires requires --into-new".into()));
    }
    if opts.from.is_empty()
        || (opts.into.is_empty() != opts.into_new)
        || (opts.label.is_some() && !opts.into_new)
    {
        return Err(CliError::Usage(
            "combine needs --from and either --into or --into-new [--label L]".into(),
        ));
    }
    if opts.into_new && serving.is_some() {
        return Err(CliError::Usage("use --into-new from the local CLI".into()));
    }
    let mut dirs = list_members(&env.root)?;
    let (left, preferred) = if dirs.iter().any(|dir| dir.account == opts.from) {
        (opts.from.clone(), None)
    } else {
        let member = select_member(&env.root, Some(&opts.from))?;
        (member.account, Some(member.name))
    };
    dirs.retain(|dir| dir.account == left);
    dirs.sort_by_key(|dir| (preferred.as_ref() != Some(&dir.name), dir.name != OWNER));
    let now = env.now();
    if let Some(duration) = opts.expires.as_deref() {
        for dir in &dirs {
            let member = MemberFile::load(dir)?;
            library_expiry(&member.home, duration, now)?;
        }
    }
    let mut source = Vec::new();
    for dir in dirs {
        let opened = if opts.dry_run {
            Session::open_snapshot(env, dir)
        } else {
            crate::join::open(env, dir)
        };
        match opened {
            Ok(session) => source.push(session),
            Err(error) => env.say(&format!("Skipping a source member: {}", error.detail())),
        }
    }
    if !opts.dry_run
        && !source
            .iter()
            .any(|s| s.engine.account().is_combined_frozen())
    {
        // Publish a previously recorded successor before syncing its readers on a retry.
        source.sort_by_key(|s| s.engine.account().combined_into().is_none());
        source.retain_mut(|session| match session.sync_required(env) {
            Ok(()) => true,
            Err(error) => {
                env.say(&format!("Skipping a source member: {}", error.detail()));
                false
            }
        });
        if source.iter().filter(|s| !s.member.controller).count() > 1 {
            source.retain_mut(|session| {
                session.member.controller
                    || session
                        .sync_required(env)
                        .map_err(|error| {
                            env.say(&format!("Skipping a source reader: {}", error.detail()));
                        })
                        .is_ok()
            });
        }
    }
    source.sort_by_key(|session| {
        let account = session.engine.account();
        (
            std::cmp::Reverse(account.head().0),
            !session.member.controller,
        )
    });
    let newest = source.first().map(|s| s.engine.account().head().0);
    let signer = source
        .iter()
        .position(|session| {
            let account = session.engine.account();
            Some(account.head().0) == newest
                && (account.is_combined_frozen() || account.check_combine_close().is_ok())
        })
        .ok_or_else(|| {
            CliError::refused(
        "unavailable",
        "No available source key satisfies the library's amend rule for an immediate close.",
    )
        })?;
    let from = source.remove(signer);
    let readers = source
        .iter()
        .chain(std::iter::once(&from))
        .filter(|session| !session.member.controller)
        .map(|session| session.engine.account())
        .collect::<Vec<_>>();
    let expires = opts.expires.as_deref()
        .map(|duration| library_expiry(&from.member.home, duration, now)).transpose()?;
    let kept = if opts.into_new {
        let (origin, _) = split_home(&from.member.home)?;
        if !origin.starts_with("https://") {
            return Err(CliError::Usage(
                "the kept library needs an HTTPS home address".into(),
            ));
        }
        let account = from.engine.account();
        if opts.dry_run {
            return Ok(Reply {
                value: account.combine_new_preview(&readers, expires.as_ref())?,
                text: None,
                exit: 0,
            });
        }
        let plan = account.combine_new_plan(&readers, expires.as_ref())?;
        plan.imports.require_clear()?;
        let spaces = plan.counts.keys().cloned().collect::<Vec<_>>();
        let created = create_import_destination(
            env,
            &origin,
            opts.label.as_deref().unwrap_or("Combined library"),
            &spaces,
            &account.declared_namespaces(),
            false,
            expires.clone(),
        )?;
        let id = created.value["account"]
            .as_str()
            .ok_or_else(|| CliError::local("creation returned no library ID"))?;
        env.say(&format!(
            "Created kept library {id}; its keys are in the selected directory."
        ));
        MemberDir::new(&env.root, id, COMBINE_IMPORTER)?
    } else {
        select_member(&env.root, Some(&opts.into))?
    };
    if left == kept.account {
        return Err(CliError::Usage("choose two different libraries".into()));
    }
    let mut opened;
    let into = match serving {
        Some(session) if session.dir.path == kept.path => session,
        Some(_) => {
            return Err(CliError::Usage(
                "into must name the member serving this tool".into(),
            ))
        }
        None => {
            opened = if opts.dry_run {
                Session::open_snapshot(env, kept)?
            } else {
                Session::open(env, kept)?
            };
            &mut opened
        }
    };
    if opts.dry_run {
        let plan = Account::combine_plan(
            from.engine.account(),
            &readers,
            into.engine.account(),
            &opts.keep_key,
        )?;
        Ok(Reply {
            value: json!(plan),
            text: None,
            exit: 0,
        })
    } else {
        let mut owner = None;
        if !from.engine.account().is_combined_frozen() {
            into.sync_required(env)?;
            if !into.member.controller {
                let dir = MemberDir::new(&env.root, &into.member.account, OWNER)?;
                if dir.exists() {
                    let mut session = Session::open(env, dir)?;
                    session.sync_required(env)?;
                    owner = Some(session);
                }
            }
        }
        let mut run = LocalCombine {
            env,
            from,
            readers: source,
            into,
            owner,
        };
        let report = if opts.into_new {
            Account::combine_new_run(&mut run, &opts.keep_key, expires.as_ref())?
        } else {
            Account::combine_run(&mut run, &opts.keep_key)?
        };
        let mut value = json!(report);
        value["ok"] = json!(true);
        if let Some(expiry) = &expires {
            value["expiresAt"] = json!(format_date(expiry.expires_ms() as i64));
        }
        value["combinedInto"] = json!(run.from.engine.account().combined_into());
        Ok(Reply {
            value,
            text: None,
            exit: 0,
        })
    }
}

struct LocalCombine<'a> {
    env: &'a mut Env,
    from: Session,
    readers: Vec<Session>,
    into: &'a mut Session,
    owner: Option<Session>,
}

impl CombineHost for LocalCombine<'_> {
    type Error = CliError;

    fn inspect<T>(
        &self,
        f: impl FnOnce(&Account, &[&Account], &Account, &Account) -> colophon_core::v05::Result<T>,
    ) -> CliResult<T> {
        let readers: Vec<_> = self.readers
            .iter()
            .chain(std::iter::once(&self.from))
            .filter(|session| !session.member.controller)
            .map(|session| session.engine.account())
            .collect();
        Ok(f(
            self.from.engine.account(),
            &readers,
            self.into.engine.account(),
            self.owner.as_ref().unwrap_or(self.into).engine.account(),
        )?)
    }

    fn import(&mut self, batches: Vec<(String, ImportBatch)>) -> CliResult<()> {
        let names = batches
            .iter()
            .any(|(namespace, _)| namespace == colophon_core::v05::names::NAMESPACE);
        let account = self.into.engine.account();
        if matches!(account.me(), Standing::Member(m)
            if m.member.grant.as_ref().is_some_and(|grant| grant.import == Some(true)))
        {
            if names && !account.can_import_display_names() {
                let owner = self.owner.as_mut().ok_or_else(|| {
                    CliError::refused(
                        "notGranted",
                        "display names need the kept library's control key",
                    )
                })?;
                link_importer(owner, &self.into.member.member)?;
                owner.sync_required(self.env)?;
                self.into.sync_required(self.env)?;
            }
            return self.into.publish_imports(batches, |namespace, digest| {
                read_source_blob(
                    self.env,
                    &mut self.readers,
                    &mut self.from,
                    namespace,
                    digest,
                )
            });
        }

        let spaces = account.combine_import_scope();
        if batches
            .iter()
            .any(|(namespace, _)| !spaces.contains(namespace))
        {
            return Err(CliError::refused(
                "notGranted",
                "the selected member needs unrestricted write access or an import grant for these namespaces",
            ));
        }
        let owner = self.owner.as_mut().ok_or_else(|| {
            CliError::refused(
                "notGranted",
                "combine needs the kept library's key to grant import access",
            )
        })?;
        let dir = prepare_importer(self.env, owner, &self.from.dir.account, self.into, &spaces)?;
        let path = dir.path.clone();
        let mut importer = crate::join::open(self.env, dir)?;
        importer.sync_required(self.env)?;
        if names && !importer.engine.account().can_import_display_names() {
            link_importer(owner, &importer.member.member)?;
            owner.sync_required(self.env)?;
            importer.sync_required(self.env)?;
        }
        importer.publish_imports(batches, |namespace, digest| {
            read_source_blob(
                self.env,
                &mut self.readers,
                &mut self.from,
                namespace,
                digest,
            )
        })?;
        importer.sync_required(self.env)?;
        drop(importer);
        std::fs::remove_dir_all(path)?;
        self.into.sync_required(self.env)?;
        owner.sync_required(self.env)
    }

    fn adopt(&mut self, evidence: LawEvidence) -> CliResult<()> {
        let session = self.owner.as_mut().unwrap_or(self.into);
        session.adopt(evidence)?;
        session.sync_required(self.env)
    }

    fn publish_destination(&mut self) -> CliResult<()> {
        self.into.sync_required(self.env)
    }

    fn record_successor(&mut self, action: PendingAction) -> CliResult<()> {
        self.from.act(action)?;
        Ok(())
    }

    fn freeze(&mut self, evidence: LawEvidence) -> CliResult<()> {
        self.from.adopt(evidence).map(drop)
    }

    fn publish_source(&mut self) -> CliResult<()> {
        self.from.sync_required(self.env)?;
        let branch = self.from.engine.account().branch_digests();
        let source = self.from.engine.source();
        // The closed home can acknowledge the upload but no longer produces current heads.
        // Give the source readers we used the already verified closing entries locally.
        for reader in &self.readers {
            let prefix = reader.engine.account().branch_digests();
            if prefix.len() < branch.len().saturating_sub(2) || !branch.starts_with(prefix) {
                continue;
            }
            for seq in prefix.len() + 1..=branch.len() {
                let path = format!("authority/{seq:08}.json");
                let bytes = source
                    .read(&path)
                    .map_err(|error| CliError::local(error.to_string()))?;
                reader.engine.source().store(&[(path, bytes)])?;
            }
        }
        Ok(())
    }
}

fn read_source_blob(
    env: &mut Env,
    readers: &mut [Session],
    signer: &mut Session,
    namespace: &str,
    digest: &str,
) -> CliResult<Vec<u8>> {
    for reader in readers.iter_mut().chain(std::iter::once(signer)) {
        if reader.member.controller || reader.engine.account().access(namespace).is_some() {
            continue;
        }
        if let Ok(bytes) = reader.import_blob(env, namespace, digest) {
            return Ok(bytes);
        }
    }
    Err(CliError::refused(
        "unavailable",
        &format!("no source reader could fetch blob {namespace}/{digest}"),
    ))
}

/// Resume the same grant on retry. A hosted, single-key library has to let the grant go
/// through its recovery window before the importer can receive any epoch shares.
fn prepare_importer(
    env: &mut Env,
    owner: &mut Session,
    source: &str,
    into: &Session,
    spaces: &[String],
) -> CliResult<MemberDir> {
    const IMPORT_ROOT: &str = ".combine";
    Dir::root(&env.root)?.sub(IMPORT_ROOT, true)?;
    let scope = digest(
        &serde_json::to_vec(&(source, &into.member.member, spaces))
            .map_err(|e| CliError::local(e.to_string()))?,
    );
    let dir = MemberDir::new(&env.root.join(IMPORT_ROOT), &into.dir.account, &scope)?;
    let now = env.now();
    let opened = dir.open(true)?;
    if opened.has(MEMBER_FILE) {
        let file = MemberFile::load(&dir)?;
        let expires = file.terms["expires"]
            .as_str()
            .and_then(|value| date(value, "expires").ok());
        if expires.is_some_and(|end| end <= now) {
            std::fs::remove_dir_all(&dir.path)?;
        }
    }
    if !dir.open(true)?.has(MEMBER_FILE) {
        let delay = owner
            .engine
            .account()
            .import_grant_delay(ImportDestination::Existing) as i64;
        let expiry = (now.div_euclid(1000) + delay + 300 + 7 * 86_400) * 1000;
        prepare_device(
            owner,
            &dir,
            &into.member.home,
            "Library combine importer",
            spaces,
            Some(expiry),
            now,
        )?;
    }
    let file = MemberFile::load(&dir)?;
    if owner.act_due()? != 0 {
        owner.sync_required(env)?;
    }
    let admission = |owner: &Session| {
        owner
            .engine
            .members()
            .into_iter()
            .find(|m| m.member.id == file.member)
    };
    let request = file.request_bytes()?;
    if admission(owner).is_none() && owner.engine.account().pending_combine_import(&request).is_none() {
        approve_request(owner, &request, file.terms.clone())?;
        owner.sync_required(env)?;
    }
    match admission(owner) {
        Some(m) if m.member.revoked_at.is_some() => {
            return Err(CliError::refused(
                "revoked",
                "the combine import grant was revoked",
            ));
        }
        Some(m) if !m.provisional => {}
        _ => {
            let due = owner.engine.account().pending_combine_import(&request).and_then(|p| p.due_ms);
            let detail = match due {
                Some(at) => format!(
                    "the import grant waits until {}; rerun combine after it takes effect",
                    format_date(at)
                ),
                None => {
                    "the import grant is waiting for the home; rerun combine to check it".into()
                }
            };
            return Err(CliError::refused("importPending", &detail));
        }
    }
    if share_import_epochs(owner, &file.member)? {
        owner.sync_required(env)?;
    }
    Ok(dir)
}
