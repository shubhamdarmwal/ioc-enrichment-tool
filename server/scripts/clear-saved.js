#!/usr/bin/env node
// clear-saved.js - deletes every saved lookup result:  npm run clear-saved
//
// The limit counts stay. VirusTotal still counts the calls you made, so
// forgetting them would only lead to refused lookups.

import { existsSync } from 'node:fs';
import { config } from '../src/config.js';
import { openStore } from '../src/services/store.js';

if (!existsSync(config.dataFile)) {
  console.log('Nothing to clear: no saved results on this computer.');
} else {
  let problem = null;
  const store = await openStore({ file: config.dataFile, onProblem: (message) => { problem = message; } });
  const { size } = store?.cache.stats() ?? { size: 0 };
  store?.cache.clear();
  store?.compact();
  store?.close();
  if (problem) {
    console.error(`${problem}\nTo remove everything, stop the server and delete this file: ${config.dataFile}`);
    process.exitCode = 1;
  } else {
    console.log(`Cleared ${size} saved result${size === 1 ? '' : 's'}. The limit counts were kept.`);
  }
}
