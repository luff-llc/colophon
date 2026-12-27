/**
 * Two libraries on one device: which ones belong together, which one stays, and the one screen that asks. The core
 * decides and has every word (`device_libraries_found`, `device_merge_offer`); an app says what it saw and draws it.
 */
import type { JourneyStep } from './journey.js';
import { glue } from './wasm.js';

/** A library this device has seen, by any way: the app's own records, the device's note, another app here, a copy set aside. */
export interface LibrarySighting {
  library: string;
  /** What the person calls it. */
  name?: string;
  /** The apps on this device that use it, by name. */
  apps?: string[];
  /** The device itself is in it. */
  device?: boolean;
  /** How many things it holds, where this device can read it. */
  items?: number;
  changedMs?: number;
  /** The version of its format. */
  format?: number;
  standing?: 'open' | 'closed' | 'ended' | 'test';
  /** The library that takes its place, by its own history. */
  combinedInto?: string;
}
/** What was decided about a pair before, on this device. It is not asked again. */
export interface PairDecided { earlier: string; kept: string; choice: 'notNow' | 'separate' | 'bringIn' }
/** Why a library is the one that stays. */
export type KeptBecause = 'successor' | 'newer' | 'moreApps' | 'thisDevice' | 'holdsMore' | 'changedLast';
export interface LibraryToMerge { earlier: string; kept: string; because: KeptBecause }
/** One of the two, as the person knows it. `holds`: what is in it, counted and worded by the app ("14 shows and 1,204 episodes"). */
export interface NamedLibrary { name: string; holds?: string }
/** How the things that two libraries both hold come together. */
export interface MergeSummary { inBoth: number; newestHere: number; newestThere: number; fromEach: number; queuesJoined: number; toPick: number }
/** How much of the person an offer needs: nothing (`quiet`: show nothing), one tap, or a yes on another device too. */
export type MergeForm = 'quiet' | 'oneTap' | 'askDevice' | 'waiting' | 'working' | 'done';
/** The one screen, every word of it. */
export interface MergeOffer {
  step: JourneyStep;
  form: MergeForm;
  title: string;
  line: string;
  primary: string | null;
  secondary: string | null;
  /** What holds in any case, one short sentence each. */
  rules: string[];
  /** What that comes to here, for whoever opens the details. */
  details: string[];
  /** In the details: goes on with two libraries for good. */
  separate: string | null;
  /** How many texts wait for the person to pick from, after. */
  toPick: number;
}
export interface MergeOfferFacts {
  earlier: NamedLibrary; kept: NamedLibrary; because: KeptBecause; apps: string[];
  /** The plan as the engine wrote it, and the rest as `device_journey_step` takes it. */
  plan: unknown; decisions: unknown; keys: unknown; importRequest: unknown; needsCatalog: boolean; asked?: boolean; nowMs: number; when?: string;
}

/** The pairs worth asking about, the library to keep already chosen. Empty when nobody needs to be asked. */
export const findLibraries = (sightings: LibrarySighting[], decided: PairDecided[] = []): LibraryToMerge[] =>
  JSON.parse(glue.device_libraries_found(JSON.stringify({ sightings, decided }))) as LibraryToMerge[];

/** The screen for a pair. A page with a `LibraryJourney` calls its `offer`. */
export const mergeOffer = (facts: MergeOfferFacts): MergeOffer => JSON.parse(glue.device_merge_offer(JSON.stringify(facts))) as MergeOffer;
