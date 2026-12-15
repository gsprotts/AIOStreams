import { createLive } from '@/lib/live-value';
import { storage } from '@/lib/storage';
import type { BaseItemDto } from '@/lib/jellyfin/types';

export const AUTO_COUNTS = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10];
export type AutoTrigger = 'start' | 'watched';
export interface AutoPolicy {
  count: number;
  trigger: AutoTrigger;
}

interface AutoEvent {
  itemId: string;
  trigger: AutoTrigger;
  at: number;
}

type Scope = { base: string; userId: string };
type SeriesSettings = Record<
  string,
  { policy: AutoPolicy; pending?: AutoEvent }
>;

const key = ({ base, userId }: Scope) =>
  'aiostreams-web-auto-downloads:' + JSON.stringify([base, userId]);

export const autoDownloadRevision = createLive(0);

function read(scope: Scope): SeriesSettings {
  return storage.get<SeriesSettings>(key(scope)) ?? {};
}

function save(scope: Scope, value: SeriesSettings) {
  storage.set(key(scope), value);
  autoDownloadRevision.set(autoDownloadRevision.get() + 1);
}

export function autoPolicy(scope: Scope, seriesId: string) {
  return read(scope)[seriesId]?.policy;
}

export function hasAutoPolicy(scope: Scope, trigger: AutoTrigger) {
  return Object.values(read(scope)).some(
    (entry) => entry.policy.trigger === trigger
  );
}

export function setAutoPolicy(
  scope: Scope,
  seriesId: string,
  policy: AutoPolicy | undefined
) {
  const state = read(scope);
  if (policy) {
    const previous = state[seriesId]?.pending;
    const pending = previous?.trigger === policy.trigger ? previous : undefined;
    save(scope, { ...state, [seriesId]: { policy, pending } });
  } else {
    delete state[seriesId];
    save(scope, state);
  }
}

/** The latest playback event per opted-in series survives offline playback or a reload. */
export function noteAutoEpisode(
  scope: Scope,
  item: BaseItemDto,
  trigger: AutoTrigger
) {
  const { Id, SeriesId, Type } = item;
  if (Type !== 'Episode' || !Id || !SeriesId || item.ParentIndexNumber === 0)
    return;
  const state = read(scope);
  const entry = state[SeriesId];
  if (entry?.policy.trigger !== trigger || entry.pending?.itemId === Id) return;
  save(scope, {
    ...state,
    [SeriesId]: { ...entry, pending: { itemId: Id, trigger, at: Date.now() } },
  });
}

export function autoPending(scope: Scope) {
  return Object.entries(read(scope)).flatMap(([seriesId, entry]) =>
    entry.pending
      ? [{ seriesId, event: entry.pending, policy: entry.policy }]
      : []
  );
}

export function clearAutoEvent(
  scope: Scope,
  seriesId: string,
  event: AutoEvent
) {
  const state = read(scope);
  const entry = state[seriesId];
  if (entry?.pending?.at === event.at && entry.pending.itemId === event.itemId)
    save(scope, { ...state, [seriesId]: { policy: entry.policy } });
}
