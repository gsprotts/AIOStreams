export interface AutoEpisode {
  Id?: string | null;
  ParentIndexNumber?: number | null;
  IndexNumber?: number | null;
  UserData?: { Played?: boolean | null } | null;
}

/** Missing, watched and special episodes don't occupy slots in the buffer. */
export function nextDownloadWindow<T extends AutoEpisode>(
  episodes: T[],
  anchor: string,
  count: number,
  available: (episode: T) => boolean
): T[] {
  if (count <= 0) return [];
  const ordered = episodes
    .filter(
      (e) => e.Id && (e.ParentIndexNumber ?? 0) > 0 && e.IndexNumber != null
    )
    .sort(
      (a, b) =>
        a.ParentIndexNumber! - b.ParentIndexNumber! ||
        a.IndexNumber! - b.IndexNumber!
    );
  const at = ordered.findIndex((e) => e.Id === anchor);
  if (at < 0) return [];
  const seen = new Set([anchor]);
  return ordered
    .slice(at + 1)
    .filter((e) => {
      if (seen.has(e.Id!)) return false;
      seen.add(e.Id!);
      return !e.UserData?.Played && available(e);
    })
    .slice(0, count);
}
