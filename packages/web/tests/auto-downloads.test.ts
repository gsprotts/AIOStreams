import assert from 'node:assert/strict';
import test from 'node:test';
import { nextDownloadWindow } from '../src/lib/downloads/auto-window.ts';

const episode = (season: number, number: number, played = false) => ({
  Id: `s${season}e${number}`,
  ParentIndexNumber: season,
  IndexNumber: number,
  UserData: { Played: played },
});
const ids = (episodes: ReturnType<typeof episode>[]) =>
  episodes.map((entry) => entry.Id);

test('fills three slots after episode one, then moves the buffer forward by one', () => {
  const all = [1, 2, 3, 4, 5].map((number) => episode(1, number));
  assert.deepEqual(ids(nextDownloadWindow(all, 's1e1', 3, () => true)), [
    's1e2',
    's1e3',
    's1e4',
  ]);
  assert.deepEqual(ids(nextDownloadWindow(all, 's1e2', 3, () => true)), [
    's1e3',
    's1e4',
    's1e5',
  ]);
});

test('counts only eligible, unwatched episodes and crosses the season boundary', () => {
  const duplicate = episode(2, 2);
  const all = [
    episode(2, 3),
    duplicate,
    episode(1, 9),
    episode(1, 10, true),
    episode(2, 1),
    duplicate,
    episode(0, 1),
    episode(2, 4),
  ];
  assert.deepEqual(
    ids(nextDownloadWindow(all, 's1e9', 3, (e) => e.Id !== 's2e1')),
    ['s2e2', 's2e3', 's2e4']
  );
});

test('does not guess an anchor, include specials, or wrap the series', () => {
  const all = [episode(0, 1), episode(1, 1), episode(1, 2)];
  for (const anchor of ['missing', 's0e1', 's1e2'])
    assert.deepEqual(
      nextDownloadWindow(all, anchor, 3, () => true),
      []
    );
});
