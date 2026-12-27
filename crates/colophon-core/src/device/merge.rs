//! Two libraries on one device: which ones belong together, which to keep, and the one screen that asks.
//!
//! The host says what it saw ([`Sighting`]), without opening anything: the app's own records, the device's note, the
//! other apps here, copies set aside. [`find`] answers with the pairs worth asking about, the library to keep already
//! chosen. [`offer`] then turns the plan both libraries give into one screen: what comes together, the rules, one button.
//! What was decided about a pair is never asked again, and a pair with nothing to bring is never shown.
use super::journey::{journey_step, ApprovalRoute, ImportRequest, JourneyFacts, JourneyStep, PlanFacts};
use super::launch::{Decisions, PairChoice};
use crate::merge::Summary;
use serde::{Deserialize, Serialize};
use std::cmp::Reverse;
use std::collections::BTreeMap;

/// Where a library stands.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Standing {
    /// In use.
    #[default]
    Open,
    /// Closed, or combined into another one.
    Closed,
    /// This device's access to it ended.
    Ended,
    /// Made to try something out.
    Test,
}

/// A library this device has seen, by any way.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Sighting {
    /// Its ID.
    pub library: String,
    /// What the person calls it.
    pub name: Option<String>,
    /// The apps on this device that use it, by name.
    pub apps: Vec<String>,
    /// The device itself is in it: its note names it.
    pub device: bool,
    /// How many things it holds, where this device can read it.
    pub items: Option<u64>,
    /// When it last changed.
    pub changed_ms: Option<u64>,
    /// The version of its format.
    pub format: u32,
    /// Where it stands.
    pub standing: Standing,
    /// The library that takes its place, by its own history.
    pub combined_into: Option<String>,
}

/// What was decided about a pair before, on this device.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Decided {
    /// One of the two.
    pub earlier: String,
    /// The other.
    pub kept: String,
    /// What the person chose.
    pub choice: PairChoice,
}

/// Why this library is the one to keep.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum KeptBecause {
    /// The other one names it as its successor.
    Successor,
    /// Its format is newer.
    Newer,
    /// More apps here use it.
    MoreApps,
    /// This device is in it.
    ThisDevice,
    /// It holds more.
    HoldsMore,
    /// It changed last, or nothing tells them apart.
    ChangedLast,
}

/// Two libraries to bring together.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Pair {
    /// Its records come in.
    pub earlier: String,
    /// It stays, and every app here goes on with it.
    pub kept: String,
    /// Why that one.
    pub because: KeptBecause,
}

/// The pairs to ask about, the one that brings the most first. All go into one library, so a person with three is not
/// asked to choose an order. Nothing about a pair with a decision, or about a library that isn't in use.
pub fn find(sightings: &[Sighting], decided: &[Decided]) -> Vec<Pair> {
    // One library can be seen by several ways.
    let mut all: BTreeMap<&str, Sighting> = BTreeMap::new();
    for seen in sightings {
        let one = all.entry(&seen.library).or_insert_with(|| Sighting { library: seen.library.clone(), ..Sighting::default() });
        one.name = one.name.take().or_else(|| seen.name.clone());
        one.apps.extend(seen.apps.iter().filter(|app| !one.apps.contains(app)).cloned().collect::<Vec<_>>());
        one.device |= seen.device;
        one.items = one.items.max(seen.items);
        one.changed_ms = one.changed_ms.max(seen.changed_ms);
        one.format = one.format.max(seen.format);
        one.combined_into = one.combined_into.take().or_else(|| seen.combined_into.clone());
        if seen.standing != Standing::Open {
            one.standing = seen.standing;
        }
    }
    let open: Vec<&Sighting> = all.values().filter(|one| one.standing == Standing::Open).collect();
    let named = |one: &Sighting| open.iter().any(|other| other.combined_into.as_deref() == Some(&one.library));
    let rank = |one: &Sighting| {
        (named(one), one.combined_into.is_none(), one.format, one.apps.len(), one.device, one.items, one.changed_ms, Reverse(one.library.clone()))
    };
    let Some(kept) = open.iter().max_by_key(|one| rank(one)) else { return Vec::new() };
    let because = |other: &Sighting| {
        if other.combined_into.as_deref() == Some(&kept.library) {
            KeptBecause::Successor
        } else if kept.format != other.format {
            KeptBecause::Newer
        } else if kept.apps.len() != other.apps.len() {
            KeptBecause::MoreApps
        } else if kept.device != other.device {
            KeptBecause::ThisDevice
        } else if kept.items != other.items {
            KeptBecause::HoldsMore
        } else {
            KeptBecause::ChangedLast
        }
    };
    let settled = |other: &Sighting| {
        decided.iter().any(|d| {
            let pair = [d.earlier.as_str(), d.kept.as_str()];
            pair.contains(&other.library.as_str()) && pair.contains(&kept.library.as_str())
                // One that was begun goes on; the journey says where it is.
                && d.choice != PairChoice::BringIn
        })
    };
    let mut others: Vec<_> = open.iter()
        .filter(|one| one.library != kept.library && one.items != Some(0) && !settled(one))
        .collect();
    others.sort_by_key(|one| (Reverse(one.items), one.library.clone()));
    others.into_iter()
        .map(|one| Pair { earlier: one.library.clone(), kept: kept.library.clone(), because: because(one) })
        .collect()
}

/// One of the two, as the person knows it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Named {
    /// Its name, or the name of the app that uses it.
    pub name: String,
    /// What it holds, counted and worded by the app: "14 shows and 1,204 episodes". `None`: not known here.
    #[serde(default)]
    pub holds: Option<String>,
}

/// What an offer is made of.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OfferFacts {
    /// The library whose records come in.
    pub earlier: Named,
    /// The one that stays.
    pub kept: Named,
    /// Why that one stays.
    pub because: KeptBecause,
    /// The apps here that go on with the kept one.
    #[serde(default)]
    pub apps: Vec<String>,
    /// The bring-in's plan, as `bring_in_plan_json` gave it.
    pub plan: serde_json::Value,
    /// The permission request, when there is one.
    #[serde(default)]
    pub import_request: Option<ImportRequest>,
    /// The kept library doesn't hold this kind of thing yet, and must say that it does first.
    #[serde(default)]
    pub needs_catalog: bool,
    /// What this device decided about the pair.
    #[serde(default)]
    pub decisions: Decisions,
    /// Who holds the kept library's keys.
    #[serde(default)]
    pub keys: JourneyFacts,
    /// The person came for this, from the app's settings: what they turned down before is offered again.
    #[serde(default)]
    pub asked: bool,
    /// Milliseconds since the Unix epoch.
    pub now_ms: u64,
    /// When a waiting one goes on, mid-sentence ("tomorrow at 9:14").
    #[serde(default)]
    pub when: Option<String>,
}

/// How much of the person an offer needs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Form {
    /// Nothing: there is nothing to bring. The app opens the kept library.
    Quiet,
    /// One tap, with the device's own key or passkey.
    OneTap,
    /// One tap here, and a yes on another device.
    AskDevice,
    /// Nothing now: it was asked for and goes on by itself.
    Waiting,
    /// Nothing now: the records are on their way.
    Working,
    /// Nothing: it is done.
    Done,
}

/// The one screen. Every word is here, so each platform says the same.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Offer {
    /// Where the journey stands.
    pub step: JourneyStep,
    /// How much it needs.
    pub form: Form,
    /// What is asked, or what happened.
    pub title: String,
    /// One line under it.
    pub line: String,
    /// The button that goes on.
    pub primary: Option<String>,
    /// The quiet one next to it.
    pub secondary: Option<String>,
    /// What holds in any case, one short sentence each.
    pub rules: Vec<String>,
    /// What that comes to here, for whoever opens the details.
    pub details: Vec<String>,
    /// In the details: goes on with two libraries for good.
    pub separate: Option<String>,
    /// How many texts wait for the person to pick from, after.
    pub to_pick: usize,
}

fn things(n: usize, one: &str, many: &str) -> String {
    if n == 1 { format!("1 {one}") } else { format!("{n} {many}") }
}

fn list(names: &[String]) -> String {
    match names {
        [] => String::new(),
        [one] => one.clone(),
        [most @ .., last] => format!("{} and {last}", most.join(", ")),
    }
}

/// How many the plan counts under `field`, over every part and kind.
fn total(plan: &serde_json::Value, field: &str) -> usize {
    let of = |v: &serde_json::Value| match v {
        serde_json::Value::Object(kinds) => kinds.values().filter_map(serde_json::Value::as_u64).sum(),
        other => other.as_u64().unwrap_or_default(),
    };
    let sum: u64 = plan[field].as_object().into_iter().flat_map(|spaces| spaces.values()).map(of).sum();
    usize::try_from(sum).unwrap_or(usize::MAX)
}

/// The screen for a pair.
pub fn offer(facts: &OfferFacts) -> Offer {
    let (earlier, kept) = (&facts.earlier.name, &facts.kept.name);
    let merge: Summary = serde_json::from_value(facts.plan["merge"].clone()).unwrap_or_default();
    let mut plan = PlanFacts::of_plan(&facts.plan, facts.needs_catalog);
    plan.import_request.clone_from(&facts.import_request);
    let at = |decisions: &Decisions| journey_step(decisions, &plan, &facts.keys, facts.now_ms);
    let step = at(&facts.decisions);
    let brings = facts.plan["operations"].as_object().is_some_and(|spaces| !spaces.is_empty());
    let behind = total(&facts.plan, "cantBringHere");
    let holds = |one: &Named| one.holds.as_ref().map(|holds| format!("{} has {holds}.", one.name));
    let mut out = Offer {
        step: step.clone(),
        form: Form::OneTap,
        title: "Put your two libraries together?".into(),
        line: [holds(&facts.earlier), holds(&facts.kept)].into_iter().flatten().collect::<Vec<_>>().join(" "),
        primary: Some("Combine".into()),
        secondary: Some("Not now".into()),
        rules: vec![
            "Everything in both is kept.".into(),
            "If something is in both, the newest change is used.".into(),
        ],
        details: details(facts, &merge, behind),
        separate: Some("Keep them separate".into()),
        to_pick: merge.to_pick,
    };
    if out.line.is_empty() {
        out.line = format!("{earlier} and {kept} each have their own.");
    }
    if merge.to_pick > 0 {
        out.rules.push("If a text was changed in both, you get both and pick.".into());
    }
    out.rules.push("You can undo it.".into());
    let went = |out: &mut Offer, form, title: String, line: String, primary: Option<&str>, secondary: Option<&str>| {
        *out = Offer {
            form,
            title,
            line,
            primary: primary.map(str::to_owned),
            secondary: secondary.map(str::to_owned),
            separate: None,
            ..out.clone()
        };
    };
    match step {
        JourneyStep::BroughtIn => {
            let line = if merge.to_pick > 0 {
                format!("Everything is in {kept}. {} changed in both, so you can pick the one to keep.",
                    things(merge.to_pick, "text was", "texts were"))
            } else {
                format!("Everything from {earlier} is in {kept}.")
            };
            let pick = (merge.to_pick > 0).then_some("Pick");
            went(&mut out, Form::Done, "Your libraries are together".into(), line, pick.or(Some("Done")), Some("Undo"));
            out.rules.clear();
            out.details.clear();
        }
        JourneyStep::Bringing => {
            went(&mut out, Form::Working, "Putting them together".into(),
                "You can go on using the app. If it closes, this goes on the next time you open it.".into(), None, None);
            out.rules.clear();
            out.details.clear();
        }
        JourneyStep::Waiting { finish_on, .. } => {
            let when = facts.when.as_deref().map(|when| format!(" {when}")).unwrap_or_default();
            let line = if finish_on.is_empty() {
                format!("It goes on by itself{when}. You can take it back until then.")
            } else {
                format!("Open the app on {} to finish{when}. You can take it back until then.", list(&finish_on))
            };
            went(&mut out, Form::Waiting, "Your libraries come together soon".into(), line, None, Some("Take it back"));
        }
        // Decided, or nothing the kept one lacks: nobody needs to be asked.
        JourneyStep::NotNow | JourneyStep::Separate if !facts.asked => quiet(&mut out),
        _ if plan.everything_in || !brings && behind == 0 => quiet(&mut out),
        JourneyStep::Found | JourneyStep::Approval { .. } | JourneyStep::NotNow | JourneyStep::Separate => {
            // Whose yes it takes is said before the person gives theirs.
            let next = at(&Decisions { choice: Some(PairChoice::BringIn), ..facts.decisions.clone() });
            if let JourneyStep::Approval { route: ApprovalRoute::AnotherDevice { names }, .. } = next {
                out.form = Form::AskDevice;
                if !names.is_empty() {
                    out.line = format!("{} You say yes on {}.", out.line, list(&names));
                }
            }
        }
    }
    out
}

fn quiet(out: &mut Offer) {
    *out = Offer {
        form: Form::Quiet,
        title: String::new(),
        line: String::new(),
        primary: None,
        secondary: None,
        rules: Vec::new(),
        details: Vec::new(),
        separate: None,
        ..out.clone()
    };
}

/// What the rules come to for these two.
fn details(facts: &OfferFacts, merge: &Summary, behind: usize) -> Vec<String> {
    let (earlier, kept) = (&facts.earlier.name, &facts.kept.name);
    let mut out = Vec::new();
    let why = match facts.because {
        KeptBecause::Successor => format!("{earlier} already names it as the one to go on with"),
        KeptBecause::Newer => "it is the newer kind".into(),
        KeptBecause::MoreApps => "more of your apps use it".into(),
        KeptBecause::ThisDevice => "this device already uses it".into(),
        KeptBecause::HoldsMore => "it has more in it".into(),
        KeptBecause::ChangedLast => "you used it last".into(),
    };
    out.push(format!("{kept} is the one that stays, because {why}."));
    if !facts.apps.is_empty() {
        out.push(format!("{} will use it from then on.", list(&facts.apps)));
    }
    if merge.in_both == 0 {
        out.push("Nothing is in both, so nothing has to give way.".into());
    } else {
        let mut line = format!("{} in both.", things(merge.in_both, "thing is", "things are"));
        let parts: Vec<_> = [
            (merge.newest_here, format!("the newer version from {kept}")),
            (merge.newest_there, format!("the newer version from {earlier}")),
            (merge.from_each, "the newer parts of each".into()),
        ].into_iter().filter(|(n, _)| *n > 0).map(|(n, what)| format!("{n} {} {what}", if n == 1 { "gets" } else { "get" })).collect();
        if parts.is_empty() {
            if merge.to_pick == 0 {
                line.push_str(" They are the same in each.");
            }
        } else {
            line.push_str(&format!(" {}.", list(&parts)));
            let same = merge.in_both.saturating_sub(merge.newest_here + merge.newest_there + merge.from_each + merge.to_pick);
            if same > 0 {
                line.push_str(if same == 1 { " The other one is the same in each." } else { " The rest are the same in each." });
            }
        }
        out.push(line);
    }
    if merge.queues_joined > 0 {
        out.push("Your two queues become one: the newer first, then the rest of the other.".into());
    }
    if merge.to_pick > 0 {
        out.push(format!("{} changed in both. You get both versions and pick.", things(merge.to_pick, "text was", "texts were")));
    }
    let used = total(&facts.plan, "stillInUse");
    if used > 0 {
        out.push(format!("{} removed in {earlier} but still used in {kept}, so {}.", things(used, "thing was", "things were"),
            if used == 1 { "it stays" } else { "they stay" }));
    }
    if behind > 0 {
        out.push(format!("{} move yet, and {} in {earlier}.", things(behind, "change can't", "changes can't"),
            if behind == 1 { "stays" } else { "stay" }));
    }
    out.push(format!("{earlier} is not deleted. You can close it later."));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn seen(library: &str, items: u64) -> Sighting {
        Sighting { library: library.into(), items: Some(items), ..Sighting::default() }
    }

    fn kept(sightings: &[Sighting]) -> Vec<(String, String, KeptBecause)> {
        find(sightings, &[]).into_iter().map(|p| (p.earlier, p.kept, p.because)).collect()
    }

    #[test]
    fn the_one_to_keep_is_chosen_by_the_first_thing_that_tells_them_apart() {
        let of = |earlier: &str, kept: &str, because| vec![(earlier.to_owned(), kept.to_owned(), because)];
        let small = seen("a", 1);
        let big = seen("b", 9);
        assert_eq!(kept(&[small.clone(), big.clone()]), of("a", "b", KeptBecause::HoldsMore));
        let device = Sighting { device: true, ..small.clone() };
        assert_eq!(kept(&[device.clone(), big.clone()]), of("b", "a", KeptBecause::ThisDevice));
        let apps = Sighting { apps: vec!["Tawny".into()], ..big.clone() };
        assert_eq!(kept(&[device.clone(), apps.clone()]), of("a", "b", KeptBecause::MoreApps));
        let newer = Sighting { format: 2, ..small.clone() };
        assert_eq!(kept(&[newer.clone(), apps.clone()]), of("b", "a", KeptBecause::Newer));
        let named = Sighting { combined_into: Some("b".into()), ..newer };
        assert_eq!(kept(&[named, apps]), of("a", "b", KeptBecause::Successor));
        // However they are listed.
        assert_eq!(kept(&[seen("a", 1), seen("b", 1)]), kept(&[seen("b", 1), seen("a", 1)]));
    }

    #[test]
    fn nobody_is_asked_about_what_is_empty_over_or_decided() {
        assert!(kept(&[seen("a", 5)]).is_empty());
        assert!(kept(&[seen("a", 5), seen("a", 3)]).is_empty(), "one library seen twice");
        assert!(kept(&[seen("a", 5), seen("b", 0)]).is_empty(), "nothing in it");
        for standing in [Standing::Closed, Standing::Ended, Standing::Test] {
            assert!(kept(&[seen("a", 5), Sighting { standing, ..seen("b", 9) }]).is_empty(), "{standing:?}");
        }
        let two = [seen("a", 5), seen("b", 9)];
        for (choice, asked) in [(PairChoice::NotNow, 0), (PairChoice::Separate, 0), (PairChoice::BringIn, 1)] {
            // Decided is decided, whichever of the two was to stay then.
            for (earlier, kept) in [("a", "b"), ("b", "a")] {
                let decided = Decided { earlier: earlier.into(), kept: kept.into(), choice };
                assert_eq!(find(&two, &[decided]).len(), asked, "{choice:?}");
            }
        }
        // Not read yet: worth asking, once it is.
        assert_eq!(kept(&[seen("a", 5), Sighting { items: None, ..seen("b", 0) }]).len(), 1);
    }

    #[test]
    fn three_go_into_one() {
        let pairs = kept(&[seen("a", 5), seen("b", 9), seen("c", 7)]);
        assert_eq!(pairs.iter().map(|(e, k, _)| (e.as_str(), k.as_str())).collect::<Vec<_>>(), [("c", "b"), ("a", "b")]);
    }

    fn facts(plan: serde_json::Value, brought_in: bool, devices: &[&str]) -> OfferFacts {
        let named = |name: &str, holds: &str| Named { name: name.into(), holds: Some(holds.into()) };
        OfferFacts { earlier: named("Podcasts", "14 shows"), kept: named("Home", "4,055 books"), because: KeptBecause::MoreApps,
            apps: vec!["Taupe".into(), "Tawny".into()], plan, import_request: None, needs_catalog: false,
            decisions: Decisions { brought_in, ..Decisions::default() },
            keys: JourneyFacts { passkey_is_key: devices.is_empty(), key_devices: devices.iter().map(|d| d.to_string()).collect(), ..JourneyFacts::default() },
            asked: false, now_ms: 1, when: None }
    }

    #[test]
    fn the_common_case_is_one_screen_and_one_button() {
        let plan = json!({"review": "r", "operations": {"n": {"a": 3}}, "alreadyImported": 0,
            "merge": {"inBoth": 0, "newestHere": 0, "newestThere": 0, "fromEach": 0, "queuesJoined": 0, "toPick": 0}});
        let shown = offer(&facts(plan, false, &[]));
        assert_eq!((shown.form, shown.primary.as_deref(), shown.secondary.as_deref()), (Form::OneTap, Some("Combine"), Some("Not now")));
        assert_eq!(shown.line, "Podcasts has 14 shows. Home has 4,055 books.");
        assert_eq!(shown.rules, ["Everything in both is kept.", "If something is in both, the newest change is used.", "You can undo it."]);
        assert_eq!(shown.details, ["Home is the one that stays, because more of your apps use it.", "Taupe and Tawny will use it from then on.",
            "Nothing is in both, so nothing has to give way.", "Podcasts is not deleted. You can close it later."]);
    }

    #[test]
    fn what_both_have_is_counted_in_the_details() {
        let plan = json!({"review": "r", "operations": {"n": {"a": 3}}, "alreadyImported": 0, "stillInUse": {"n": {"a": 1}},
            "cantBringHere": {"m": {"a": 2}},
            "merge": {"inBoth": 9, "newestHere": 5, "newestThere": 1, "fromEach": 1, "queuesJoined": 1, "toPick": 2}});
        let shown = offer(&facts(plan.clone(), false, &[]));
        assert!(!shown.details.join(" ").contains("the same in each"));
        assert_eq!(shown.rules[2], "If a text was changed in both, you get both and pick.");
        let details = shown.details.join("\n");
        for line in ["9 things are in both. 5 get the newer version from Home, 1 gets the newer version from Podcasts and 1 gets the newer parts of each.",
            "Your two queues become one", "2 texts were changed in both.", "1 thing was removed in Podcasts but still used in Home, so it stays.",
            "2 changes can't move yet, and stay in Podcasts."] {
            assert!(details.contains(line), "{line}\n---\n{details}");
        }
        let done = offer(&facts(plan, true, &[]));
        assert_eq!((done.form, done.primary.as_deref(), done.secondary.as_deref()), (Form::Done, Some("Pick"), Some("Undo")));
        assert!(done.rules.is_empty() && done.details.is_empty(), "what would change is said before, not after");
    }

    #[test]
    fn what_was_turned_down_is_offered_only_to_who_comes_for_it() {
        let plan = json!({"review": "r", "operations": {"n": {"a": 3}}, "alreadyImported": 0});
        for choice in [PairChoice::NotNow, PairChoice::Separate] {
            let mut facts = facts(plan.clone(), false, &[]);
            facts.decisions.choice = Some(choice);
            assert_eq!(offer(&facts).form, Form::Quiet, "{choice:?}");
            facts.asked = true;
            assert_eq!((offer(&facts).form, offer(&facts).primary.as_deref()), (Form::OneTap, Some("Combine")), "{choice:?}");
        }
    }

    #[test]
    fn nothing_to_bring_is_never_shown() {
        for plan in [json!({"review": "r", "operations": {}, "alreadyImported": 0}),
            json!({"review": "r", "operations": {"n": {"a": 3}}, "alreadyImported": 3})] {
            assert_eq!(offer(&facts(plan, false, &[])).form, Form::Quiet);
        }
    }

    #[test]
    fn another_device_is_named_when_its_yes_is_needed() {
        // Not let in yet: this device's plan says why.
        let plan = json!({"review": "r", "operations": {"n": {"a": 3}}, "alreadyImported": 0, "blockers": ["access"]});
        let shown = offer(&facts(plan.clone(), false, &["MacBook"]));
        assert_eq!((shown.form, shown.line.as_str()), (Form::AskDevice, "Podcasts has 14 shows. Home has 4,055 books. You say yes on MacBook."));
        assert_eq!(offer(&facts(plan, false, &[])).form, Form::OneTap);
    }
}
